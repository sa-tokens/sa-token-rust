//! 签发登录 | Issuing a login

use std::sync::Arc;

use chrono::Utc;
use tokio::time::Instant;

use super::{IssuedLogin, MIN_TOMBSTONE_TTL, SessionLifecycle, deadline, later, millis, now_ms};
use crate::config::{ReplacedLoginExitMode, ReplacedRange, positive_secs};
use crate::dao::{MAX_CAS_ATTEMPTS, cas_backoff};
use crate::disable::ensure_not_disabled;
use crate::error::{SaTokenError, SaTokenResult};
use crate::nonce::NonceManager;
use crate::repository::account_repo::AccountCell;
use crate::repository::token_repo::TokenCell;
use crate::service::LoginRequest;
use crate::session::account::{
    Account, AccountRecord, EntryState, LoginEntry, RefreshRecord, RevokeReason,
};
use crate::session::hook::LoginSnapshot;
use crate::token::{TokenGenerator, TokenInfo, TokenValue, generate_unique};

/// 对账号记录计算的结果 | Outcome of planning against the account record
enum Plan {
    /// 可以签发 | Go ahead
    Issue,
    /// `is_share`：直接使用已有登录 | Reuse the existing login
    Reuse(Arc<TokenInfo>),
}

pub(crate) fn new_refresh_token(login_id: &str) -> String {
    format!(
        "refresh_{}_{login_id}_{}",
        now_ms(),
        uuid::Uuid::new_v4().simple()
    )
}

impl SessionLifecycle {
    /// 签发一次登录。
    ///
    /// 对账号记录的 CAS 是提交点：新登录与它顶掉的旧登录在同一次写入中生效。旧 token 的
    /// 墓碑先于新 token 写入，所以新 token 生效时旧 token 一定已失效。之后任何一步失败，
    /// 新登录都不成立，但已被顶掉的登录仍会下线。
    ///
    /// Issue a login. The CAS on the account record is the commit point: the new login and
    /// the ones it replaces take effect in one write. Old tokens are buried before the new
    /// one is written, so they are never valid together. If a later step fails, the new
    /// login does not come into being, yet the replaced ones still go offline.
    pub async fn issue(&self, req: LoginRequest) -> SaTokenResult<IssuedLogin> {
        let started = Instant::now();
        let account = Self::account(req.effective_login_type(), &req.login_id)?;
        ensure_not_disabled(&self.dao, &account.login_type, &account.login_id).await?;
        self.consume_nonce(&req).await?;
        self.import_legacy(&account).await?;

        let mut draft = None;
        let mut committed = None;
        for attempt in 0..MAX_CAS_ATTEMPTS {
            let AccountCell { mut record, raw } = self.accounts.load(&account).await?;
            if let Plan::Reuse(token_info) = self.make_room(&mut record, &req).await? {
                return Ok(IssuedLogin {
                    token_info,
                    reused: true,
                });
            }
            let (info, entry) = match &mut draft {
                Some(draft) => draft,
                none => none.insert(self.draft_login(&account, &req).await?),
            };
            entry.index = record.next_index();
            record.logins.push(entry.clone());
            if self
                .accounts
                .commit(&account, raw.as_deref(), &mut record)
                .await?
            {
                committed = Some((info.clone(), entry.clone(), record));
                break;
            }
            cas_backoff(attempt).await;
        }
        let (info, entry, record) = committed.ok_or(SaTokenError::StorageConflict)?;

        let preset = req.preset_token.as_deref().is_some_and(|t| !t.is_empty());
        let written = self
            .write_login(&account, &info, &entry, &record, preset, started)
            .await;
        if let Err(error) = written {
            self.abandon(&account, &entry.uid).await;
            return Err(error);
        }

        // 登录已经生效；旧条目清理失败时由下一次读修复完成。
        // The login is in effect. Leftover entries are finished by the next read repair.
        if let Err(error) = self.settle(&account, &record.revoking(), None).await {
            tracing::warn!(%error, "failed to clean up replaced logins");
        }
        if let Err(error) = self
            .sessions
            .extend(
                &account.login_type,
                &account.login_id,
                &entry.access,
                entry.expires_at.map(deadline_ttl),
            )
            .await
        {
            tracing::warn!(%error, "failed to extend the account session");
        }
        self.notify_issued(&LoginSnapshot::new(&account, &entry))
            .await;
        Ok(IssuedLogin {
            token_info: Arc::new(info),
            reused: false,
        })
    }

    /// 提交之后的写入：旧 token 的墓碑、新 token、封禁复查、refresh 记录。
    /// The writes after the commit: tombstones, new token, ban re-check, refresh record.
    async fn write_login(
        &self,
        account: &Account,
        info: &TokenInfo,
        entry: &LoginEntry,
        record: &AccountRecord,
        preset: bool,
        started: Instant,
    ) -> SaTokenResult<()> {
        self.bury_all(account, &record.revoking()).await?;

        Self::check_deadline(started)?;
        let written =
            self.tokens.insert(info).await? || (preset && self.reclaim_preset(info).await?);
        if !written {
            // 期间被撤销（墓碑），或与别的 token 重名 | Revoked meanwhile, or the value is taken
            return Err(match self.tokens.read(info.token.as_str()).await? {
                TokenCell::Revoked(Some(t)) if t.uid == entry.uid => t.reason.as_error(),
                _ => SaTokenError::InvalidToken("the token value is already in use".into()),
            });
        }

        // 封禁先写记录再撤销登录。写完 token 后复查，并发登录要么在此看到封禁，
        // 要么已写完 token 而被封禁的撤销步骤处理。
        // A ban is stored before it revokes logins. Re-checking after our token is stored
        // means a concurrent ban is either seen here or revokes the token just written.
        ensure_not_disabled(&self.dao, &account.login_type, &account.login_id).await?;

        if let Some(refresh) = &entry.refresh {
            self.refreshes
                .save(refresh, &RefreshRecord::live(account, &entry.uid))
                .await?;
        }
        if self.config.session.create_token_session_on_login {
            self.sessions.create_token_session(&info.token).await?;
        }
        Ok(())
    }

    /// 预设 token 遇到已过保护期的墓碑时，用新 token 替换它。
    /// Replace a tombstone that is past its guard period with a preset token.
    async fn reclaim_preset(&self, info: &TokenInfo) -> SaTokenResult<bool> {
        let key = self.dao.keys().token_info(info.token.as_str());
        let Some(raw) = self.dao.get_string(&key).await? else {
            return self.tokens.insert(info).await;
        };
        let guard = i64::try_from(MIN_TOMBSTONE_TTL.as_millis()).unwrap_or(i64::MAX);
        match crate::session::account::Tombstone::parse(&raw) {
            Some(t) if t.at.saturating_add(guard) < now_ms() => {
                self.tokens.replace(&raw, info).await
            }
            _ => Ok(false),
        }
    }

    /// 撤销没能完成的登录。它从未生效，因此不发通知。
    /// Revoke a login that failed to complete. It never took effect, so nobody is notified.
    async fn abandon(&self, account: &Account, uid: &str) {
        let undone = async {
            let record = self
                .accounts
                .update(account, |record| {
                    record
                        .find_mut(uid)
                        .filter(|e| e.is_active())
                        .is_some_and(|entry| {
                            entry.revoke(RevokeReason::Logout);
                            true
                        })
                })
                .await?;
            self.finish(account, &record, Some(uid)).await
        };
        if let Err(error) = undone.await {
            // 残留的条目没有有效 token，不授予任何权限，由后续写入清理。
            // The leftover entry has no valid token and grants nothing.
            tracing::warn!(%error, "failed to clean up an aborted login");
        }
    }

    /// 按并发、顶号和数量规则，把要下线的旧登录标为撤销中。
    /// Mark the logins that must go, following the concurrency, replacement and count rules.
    async fn make_room(
        &self,
        record: &mut AccountRecord,
        req: &LoginRequest,
    ) -> SaTokenResult<Plan> {
        let now = now_ms();
        for entry in &mut record.logins {
            if entry.is_past_grace(now) {
                entry.revoke(RevokeReason::Logout);
            }
        }

        let cfg = &self.config;
        let limit = self.login_limit();
        if cfg.session.share_token || !cfg.session.concurrent || record.active_count() >= limit {
            for entry in &mut record.logins {
                // token 体已不在的登录不占名额。它可能属于刚提交、还没写 token 的并发登录，
                // 所以同样先写墓碑再移除：那次登录随后会写入失败。
                // A login without a token does not count. It may belong to a concurrent login
                // that has committed but not written its token yet, so it is buried before
                // removal like any other, which makes that login's write fail.
                if entry.is_active()
                    && !entry.has_live_refresh(now)
                    && !self.is_live(&entry.access).await?
                {
                    entry.revoke(RevokeReason::Logout);
                }
            }
        }

        if cfg.session.share_token {
            for entry in record.active().rev() {
                match self.authenticate(&TokenValue::new(&entry.access)).await {
                    Ok(info) => return Ok(Plan::Reuse(info)),
                    Err(e) if e.is_storage_error() => return Err(e),
                    Err(_) => {}
                }
            }
        }

        if !cfg.session.concurrent {
            // 设备类型缺失时无法只顶同设备，退化为全部设备，否则会漏掉旧登录。
            // Without a device type "same device" is meaningless; fall back to all devices.
            let device = match cfg.session.replaced_range {
                ReplacedRange::CurrDeviceType => req.effective_device(),
                ReplacedRange::AllDeviceType => None,
            };
            for entry in record
                .logins
                .iter_mut()
                .filter(|e| e.is_active() && device.is_none_or(|d| e.device_type == d))
            {
                if cfg.session.replaced_login_exit_mode == ReplacedLoginExitMode::NewDevice {
                    return Err(SaTokenError::AccountReplaced);
                }
                entry.revoke(RevokeReason::Replaced);
            }
        }
        self.evict_overflow(record, limit);
        Ok(Plan::Issue)
    }

    fn login_limit(&self) -> usize {
        let hard = self.config.session.max_logins_per_account.max(1);
        match usize::try_from(self.config.session.max_login_count) {
            Ok(max) if max > 0 && self.config.session.concurrent => max.min(hard),
            _ => hard,
        }
    }

    /// 为再加入一个登录腾出名额，最旧的先下线 | Free one slot, evicting the oldest first
    pub(super) fn evict_overflow(&self, record: &mut AccountRecord, limit: usize) {
        let excess = (record.active_count() + 1).saturating_sub(limit);
        let reason = self.config.session.overflow_logout_mode.into();
        for entry in record
            .logins
            .iter_mut()
            .filter(|e| e.is_active())
            .take(excess)
        {
            entry.revoke(reason);
        }
    }

    async fn draft_login(
        &self,
        account: &Account,
        req: &LoginRequest,
    ) -> SaTokenResult<(TokenInfo, LoginEntry)> {
        let token = match req.preset_token.as_deref() {
            Some(preset) if !preset.is_empty() => TokenValue::new(preset),
            _ => {
                generate_unique(
                    self.config.token.max_try_times,
                    || self.generate_token(&account.login_id, req.extra_data.as_ref()),
                    |t| {
                        let token = t.to_string();
                        async move {
                            Ok(!matches!(
                                self.tokens.read(&token).await?,
                                TokenCell::Missing
                            ))
                        }
                    },
                )
                .await?
            }
        };
        let uid = uuid::Uuid::new_v4().simple().to_string();
        let refresh = self
            .config
            .session
            .enable_refresh_token
            .then(|| new_refresh_token(&account.login_id));
        let refresh_until = refresh
            .as_ref()
            .and_then(|_| deadline(positive_secs(self.config.session.refresh_token_timeout)));

        let mut info = TokenInfo::new(token, &account.login_id);
        info.login_type = crate::token::intern_login_type(&account.login_type);
        info.device.clone_from(&req.device);
        info.extra_data.clone_from(&req.extra_data);
        info.nonce.clone_from(&req.nonce);
        info.expire_time = req.expire_time.or_else(|| deadline(self.dao.default_ttl()));
        info.registered_until = self.registration_limit(info.expire_time);
        info.refresh_token.clone_from(&refresh);
        info.refresh_token_expire_time = refresh_until;
        info.login_uid = Some(uid.clone());

        let registered = millis(info.registered_until);
        let entry = LoginEntry {
            uid,
            state: EntryState::Active,
            access: info.token.to_string(),
            expires_at: if refresh.is_some() {
                later(registered, millis(refresh_until))
            } else {
                registered
            },
            refresh,
            refresh_until: millis(refresh_until),
            index: 0,
            device_type: req.effective_device().unwrap_or_default().to_string(),
            device_id: req.device_id.clone(),
            extra_data: req.extra_data.clone(),
            created_at: Utc::now().timestamp_millis(),
        };
        Ok((info, entry))
    }

    pub(super) fn generate_token(
        &self,
        login_id: &str,
        extra: Option<&serde_json::Value>,
    ) -> SaTokenResult<TokenValue> {
        match extra {
            Some(extra) => {
                TokenGenerator::generate_with_login_id_and_extra(&self.config, login_id, extra)
            }
            None => TokenGenerator::generate_with_login_id(&self.config, login_id),
        }
    }

    /// nonce 一经消费不再恢复：登录失败后需要换新的。
    /// A consumed nonce is never restored; a failed login needs a new one.
    async fn consume_nonce(&self, req: &LoginRequest) -> SaTokenResult<()> {
        let Some(nonce) = req
            .nonce
            .as_deref()
            .filter(|_| self.config.guard.enable_nonce)
        else {
            return Ok(());
        };
        let timeout = if self.config.guard.nonce_timeout > 0 {
            self.config.guard.nonce_timeout
        } else {
            self.config.token.timeout
        };
        NonceManager::from_dao(self.dao.clone(), timeout)
            .validate_and_consume(nonce, &req.login_id)
            .await
    }
}

/// 毫秒期限到现在的时长 | Time left until a deadline in milliseconds
pub(super) fn deadline_ttl(at: i64) -> std::time::Duration {
    std::time::Duration::from_millis(u64::try_from(at - now_ms()).unwrap_or(0))
}
