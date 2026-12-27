//! 撤销登录 | Revoking logins

use std::time::Duration;

use super::{MIN_TOMBSTONE_TTL, PERMANENT_TOMBSTONE_TTL, SessionLifecycle};
use crate::dao::{MAX_CAS_ATTEMPTS, cas_backoff};
use crate::error::{SaTokenError, SaTokenResult};
use crate::repository::token_repo::{TokenCell, ttl_until};
use crate::session::account::{Account, AccountRecord, LoginEntry, RevokeReason, Tombstone};
use crate::session::hook::LoginSnapshot;
use crate::token::{TokenInfo, TokenValue};

/// 要撤销什么 | What to revoke
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum RevokeTarget {
    /// 持有该 access token 的登录 | The login holding this access token
    Token(TokenValue),
    /// 账号的某一次登录 | One particular login of an account
    Login {
        /// 账号体系 | Login type
        login_type: String,
        /// 账号 ID | Login id
        login_id: String,
        /// 登录的稳定标识 | Stable id of the login
        login_uid: String,
    },
    /// 账号的全部登录 | Every login of an account
    Account {
        /// 账号体系 | Login type
        login_type: String,
        /// 账号 ID | Login id
        login_id: String,
    },
}

/// 本次调用实际撤销的登录 | Logins actually revoked by this call
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct RevokeReport {
    /// 已撤销的登录 | The revoked logins
    pub logins: Vec<LoginSnapshot>,
}

/// 写墓碑的结果 | Outcome of burying a token
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Burial {
    /// 已是墓碑，附带生效的原因 | A tombstone is in place, with the reason it carries
    Done(RevokeReason),
    /// 键属于别的登录 | The key belongs to another login
    Foreign,
}

/// token 是否属于该条目。0.2 写入的 token 没有 uid，改为比较账号。
/// Whether a token belongs to an entry; tokens from 0.2 lack a uid, so compare the account.
fn owns(account: &Account, uid: &str, info: &TokenInfo) -> bool {
    info.login_uid.as_deref().map_or_else(
        || &Account::new(&info.login_type, &info.login_id) == account,
        |owner| owner == uid,
    )
}

/// 选出要撤销的登录 | Picks the logins to revoke
type LoginFilter = Box<dyn Fn(&LoginEntry) -> bool + Send + Sync>;

impl SessionLifecycle {
    /// 撤销登录：access token 和 refresh token 都立即失效。
    ///
    /// 出错时可能只完成了一部分，应当重试；重试是幂等的。
    ///
    /// Revoke logins, ending both access and refresh tokens. After an error the revocation
    /// may be partial and should be retried, which is idempotent.
    pub async fn revoke(
        &self,
        target: RevokeTarget,
        reason: RevokeReason,
    ) -> SaTokenResult<RevokeReport> {
        let (account, selected): (Account, LoginFilter) = match target {
            RevokeTarget::Token(token) => {
                let Some(account) = self.bury_token(&token, reason).await? else {
                    return Ok(RevokeReport::default());
                };
                (account, Box::new(move |e| e.access == token.as_str()))
            }
            RevokeTarget::Login {
                login_type,
                login_id,
                login_uid,
            } => (
                Self::account(&login_type, &login_id)?,
                Box::new(move |e| e.uid == login_uid),
            ),
            RevokeTarget::Account {
                login_type,
                login_id,
            } => {
                let account = Self::account(&login_type, &login_id)?;
                // 必须在标记账号记录之前：迁移中的旧登录要么被这里拦下，要么已经登记。
                // Must precede marking the record: a legacy login being migrated is either
                // stopped by the cut-off or already registered by the time we mark.
                self.cut_off_legacy(&account).await?;
                self.import_legacy(&account).await?;
                (account, Box::new(|_| true))
            }
        };

        let record = self
            .accounts
            .update(&account, |record| {
                let mut changed = false;
                for entry in record.logins.iter_mut().filter(|e| e.is_active()) {
                    if selected(entry) {
                        entry.revoke(reason);
                        changed = true;
                    }
                }
                changed
            })
            .await?;
        self.finish(&account, &record, None).await
    }

    pub(super) async fn revoke_by_uid(
        &self,
        account: &Account,
        uid: &str,
        reason: RevokeReason,
    ) -> SaTokenResult<RevokeReport> {
        let record = self
            .accounts
            .update(account, |record| {
                record
                    .find_mut(uid)
                    .filter(|e| e.is_active())
                    .is_some_and(|entry| {
                        entry.revoke(reason);
                        true
                    })
            })
            .await?;
        self.finish(account, &record, None).await
    }

    /// 把单个 token 改为墓碑，返回它所属的账号；不存在时返回 `None`。
    /// Turn one token into a tombstone and return its account, `None` when absent.
    async fn bury_token(
        &self,
        token: &TokenValue,
        reason: RevokeReason,
    ) -> SaTokenResult<Option<Account>> {
        for attempt in 0..MAX_CAS_ATTEMPTS {
            let live = match self.tokens.read(token.as_str()).await? {
                TokenCell::Missing => return Ok(None),
                TokenCell::Revoked(tombstone) => return Ok(tombstone.map(|t| t.account)),
                TokenCell::Live(live) => *live,
            };
            let live = if live.info.login_uid.is_some() {
                live
            } else {
                match self.adopt(live).await {
                    Ok(live) => live,
                    Err(e) if e.is_storage_error() => return Err(e),
                    // 旧登录已经被撤销 | The legacy login has been revoked already
                    Err(_) => return Ok(None),
                }
            };
            let account = Account::new(&live.info.login_type, &live.info.login_id);
            let uid = live.info.login_uid.as_deref().unwrap_or_default();
            let tombstone = Tombstone::new(reason, uid, &account);
            let ttl = self.tombstone_ttl(&live.info);
            if self
                .tokens
                .bury(token.as_str(), Some(&live.raw), &tombstone, ttl)
                .await?
            {
                return Ok(Some(account));
            }
            cas_backoff(attempt).await;
        }
        Err(SaTokenError::StorageConflict)
    }

    /// 给一次登录的 access token 写墓碑；键属于别的登录时不动它。
    /// Bury the access token of a login, leaving the key alone if another login owns it.
    pub(super) async fn bury(
        &self,
        account: &Account,
        uid: &str,
        access: &str,
        reason: RevokeReason,
    ) -> SaTokenResult<Burial> {
        let tombstone = Tombstone::new(reason, uid, account);
        for attempt in 0..MAX_CAS_ATTEMPTS {
            let (expected, ttl) = match self.tokens.read(access).await? {
                TokenCell::Revoked(Some(t)) if t.uid != uid => return Ok(Burial::Foreign),
                TokenCell::Revoked(existing) => {
                    return Ok(Burial::Done(existing.map_or(reason, |t| t.reason)));
                }
                TokenCell::Live(live) if !owns(account, uid, &live.info) => {
                    return Ok(Burial::Foreign);
                }
                TokenCell::Live(live) => {
                    let ttl = self.tombstone_ttl(&live.info);
                    (Some(live.raw), ttl)
                }
                // 可能是已提交、还没写 token 的登录或刷新；墓碑会让它写入失败。
                // Possibly an issue or refresh that has not written its token yet; the
                // tombstone makes that write fail.
                TokenCell::Missing => (None, MIN_TOMBSTONE_TTL),
            };
            if self
                .tokens
                .bury(access, expected.as_deref(), &tombstone, ttl)
                .await?
            {
                return Ok(Burial::Done(reason));
            }
            cas_backoff(attempt).await;
        }
        Err(SaTokenError::StorageConflict)
    }

    fn tombstone_ttl(&self, info: &TokenInfo) -> Duration {
        info.expire_time
            .map(ttl_until)
            .or_else(|| self.dao.default_ttl())
            .unwrap_or(PERMANENT_TOMBSTONE_TTL)
            .max(MIN_TOMBSTONE_TTL)
    }

    /// 让所有撤销中的条目彻底失效，全部尝试后返回第一个错误。
    /// Make every revoking entry unusable. All are attempted; the first error is returned.
    pub(super) async fn bury_all(
        &self,
        account: &Account,
        entries: &[LoginEntry],
    ) -> SaTokenResult<()> {
        let mut first_error = None;
        for entry in entries {
            if let Err(error) = self.bury_login(account, entry).await {
                tracing::warn!(%error, "revoking one login of the account failed");
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    async fn bury_login(&self, account: &Account, entry: &LoginEntry) -> SaTokenResult<()> {
        let reason = entry.revoking().unwrap_or(RevokeReason::Logout);
        let burial = self
            .bury(account, &entry.uid, &entry.access, reason)
            .await?;
        if let Some(refresh) = &entry.refresh {
            self.refreshes.delete(refresh).await?;
        }
        if !self.config.session.keep_token_session_on_logout && burial != Burial::Foreign {
            self.sessions
                .delete_token_session(&TokenValue::new(&entry.access))
                .await?;
        }
        Ok(())
    }

    /// 完成记录中所有撤销中的条目，包括此前中断的撤销（读修复）。
    /// `silent` 指定的登录不发通知。
    /// Finish every revoking entry in the record, including revocations that were interrupted
    /// earlier (read repair). The login named by `silent` is not announced.
    pub(super) async fn finish(
        &self,
        account: &Account,
        record: &AccountRecord,
        silent: Option<&str>,
    ) -> SaTokenResult<RevokeReport> {
        let revoking = record.revoking();
        self.bury_all(account, &revoking).await?;
        self.settle(account, &revoking, silent).await
    }

    /// 移除已写好墓碑的条目。通知由真正移除条目的一方发出，因此每次登录只通知一次。
    /// Remove entries whose tombstones are in place. Whoever removes an entry announces it,
    /// so each login is announced exactly once.
    pub(super) async fn settle(
        &self,
        account: &Account,
        buried: &[LoginEntry],
        silent: Option<&str>,
    ) -> SaTokenResult<RevokeReport> {
        if buried.is_empty() {
            return Ok(RevokeReport::default());
        }
        // 先读 Session，移除之后若内容没变才删除，不会误删期间新登录写入的数据。
        // Read the session first and delete it only if unchanged, so data written by a login
        // arriving in between survives.
        let session = self
            .sessions
            .raw_account_session(&account.login_type, &account.login_id)
            .await?;
        let mut removed = Vec::new();
        let record = self
            .accounts
            .update(account, |record| {
                removed.clear();
                record.logins.retain(|entry| {
                    let done =
                        entry.revoking().is_some() && buried.iter().any(|b| b.uid == entry.uid);
                    if done {
                        removed.push(entry.clone());
                    }
                    !done
                });
                !removed.is_empty()
            })
            .await?;

        if record.logins.is_empty()
            && let Some(raw) = session
            && removed
                .iter()
                .any(|e| e.revoking() != Some(RevokeReason::Replaced))
        {
            self.sessions
                .delete_if_unchanged(&account.login_type, &account.login_id, &raw)
                .await?;
        }

        let mut report = RevokeReport::default();
        for entry in &removed {
            let login = LoginSnapshot::new(account, entry);
            if silent != Some(entry.uid.as_str()) {
                self.notify_revoked(&login, entry.revoking().unwrap_or(RevokeReason::Logout))
                    .await;
            }
            report.logins.push(login);
        }
        Ok(report)
    }
}
