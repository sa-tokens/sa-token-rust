//! 续期、活跃时间与字段修改 | Renewal, activity time and field updates

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;

use super::issue::deadline_ttl;
use super::{SessionLifecycle, deadline, from_millis, later, millis};
use crate::dao::{MAX_CAS_ATTEMPTS, cas_backoff};
use crate::error::{SaTokenError, SaTokenResult};
use crate::event::SaTokenEvent;
use crate::repository::token_repo::{LiveToken, TokenCell};
use crate::session::account::{Account, RevokeReason};
use crate::token::{TokenInfo, TokenValue};

/// 续期到多久 | How far to renew
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RenewPolicy {
    /// 按配置自动续期。存储故障或冲突只记日志，token 仍按当前有效期处理。
    /// As configured. Storage trouble is only logged and the token keeps its expiry.
    Auto,
    /// 把剩余寿命设为给定值，`None` 为永久 | Set the remaining lifetime, `None` = permanent
    Exact(Option<Duration>),
}

impl SessionLifecycle {
    /// 续期 token 并更新活跃时间 | Renew a token and refresh its activity time
    pub async fn renew(
        &self,
        token: &TokenValue,
        policy: RenewPolicy,
    ) -> SaTokenResult<Arc<TokenInfo>> {
        let live = self.load_valid(token).await?;
        let info = self.renew_live(live, policy).await?;
        if let RenewPolicy::Exact(ttl) = policy
            && self.events.has_listeners()
        {
            let secs = ttl.map_or(-1, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            let event = SaTokenEvent::renew_timeout(info.login_id.as_ref(), token.as_str(), secs)
                .with_login_type(info.login_type.as_ref());
            self.events.publish(event).await;
        }
        Ok(info)
    }

    /// 是否需要自动续期 | Whether to renew automatically
    pub(super) fn should_auto_renew(&self, info: &TokenInfo) -> bool {
        let cfg = &self.config;
        cfg.token.auto_renew
            && (cfg.token.renew_threshold < 0
                || info.expire_time.map_or(cfg.token.active_timeout > 0, |t| {
                    (t - Utc::now()).num_seconds() <= cfg.token.renew_threshold
                }))
    }

    /// 活跃时间按 `active_timeout / 4` 节流，避免每次请求都写存储。
    /// Activity updates are throttled to `active_timeout / 4`.
    pub(super) fn should_touch(&self, info: &TokenInfo) -> bool {
        let limit = info.effective_active_timeout(&self.config);
        limit > 0
            && (Utc::now() - info.last_active_time).num_milliseconds()
                >= limit.saturating_mul(1000) / 4
    }

    pub(super) async fn renew_live(
        &self,
        live: LiveToken,
        policy: RenewPolicy,
    ) -> SaTokenResult<Arc<TokenInfo>> {
        let ttl = match policy {
            RenewPolicy::Exact(ttl) => ttl,
            RenewPolicy::Auto => match self.dao.renew_ttl() {
                Some(ttl) => Some(ttl),
                None => return self.touch(live).await,
            },
        };
        let current = live.info.clone();
        match self.extend(live, ttl, policy).await {
            Err(error) if policy == RenewPolicy::Auto && error.is_storage_error() => {
                tracing::warn!(%error, "renewal failed, keeping the current expiry");
                Ok(Arc::new(current))
            }
            other => other.map(Arc::new),
        }
    }

    async fn extend(
        &self,
        mut live: LiveToken,
        ttl: Option<Duration>,
        policy: RenewPolicy,
    ) -> SaTokenResult<TokenInfo> {
        for attempt in 0..MAX_CAS_ATTEMPTS {
            let expires = deadline(ttl);
            let mut info = live.info;
            // 账号记录先于 token 延长，否则踢账号会漏掉续期后的 token。
            // The account record is extended first, or an account-wide kick would miss it.
            if later(millis(expires), millis(info.registered_until))
                != millis(info.registered_until)
            {
                info.registered_until = self.extend_registration(&info, expires).await?;
            }
            info.expire_time = expires;
            info.update_active_time();
            if self.tokens.replace(&live.raw, &info).await? {
                return Ok(info);
            }
            live = self.reload(&info.token).await?;
            if policy == RenewPolicy::Auto {
                // 别的请求刚更新过，直接使用 | Another request has just updated it
                return Ok(live.info);
            }
            cas_backoff(attempt).await;
        }
        Err(SaTokenError::StorageConflict)
    }

    /// 延长账号记录中的登记，返回新的登记上限。条目已失效时让 token 一并失效。
    /// Extend the registration in the account record and return its new limit. If the entry
    /// is gone or being revoked, the token is invalidated too.
    async fn extend_registration(
        &self,
        info: &TokenInfo,
        expires: Option<chrono::DateTime<Utc>>,
    ) -> SaTokenResult<Option<chrono::DateTime<Utc>>> {
        let account = Account::new(&info.login_type, &info.login_id);
        let token = info.token.as_str();
        let uid = info.login_uid.as_deref().unwrap_or_default();
        let limit = self.registration_limit(expires);

        let mut registered = false;
        let record = self
            .accounts
            .update(&account, |record| {
                let entry = record
                    .find_mut(uid)
                    .filter(|e| e.is_active() && e.access == token);
                registered = entry.is_some();
                entry.is_some_and(|entry| {
                    let extended = later(entry.expires_at, millis(limit));
                    let changed = extended != entry.expires_at;
                    entry.expires_at = extended;
                    changed
                })
            })
            .await?;

        if !registered {
            tracing::warn!("a token without a registered login was presented, revoking it");
            self.finish(&account, &record, None).await?;
            self.bury(&account, uid, token, RevokeReason::Logout)
                .await?;
            return Err(SaTokenError::TokenNotFound);
        }
        let expires_at = record.find(uid).and_then(|e| e.expires_at);
        if let Err(error) = self
            .sessions
            .extend(
                &account.login_type,
                &account.login_id,
                token,
                expires_at.map(deadline_ttl),
            )
            .await
        {
            tracing::warn!(%error, "failed to extend the sessions of a renewed login");
        }
        // 以毫秒精度返回，保证不超过条目中登记的值
        // Rounded to milliseconds so that it never exceeds what the entry says
        Ok(from_millis(millis(limit)))
    }

    /// 更新活跃时间。失败不影响本次请求 | Update the activity time; failures do not matter
    pub(super) async fn touch(&self, live: LiveToken) -> SaTokenResult<Arc<TokenInfo>> {
        let current = live.info.clone();
        let mut info = live.info;
        info.update_active_time();
        match self.tokens.replace_keep_ttl(&live.raw, &info).await {
            Ok(true) => Ok(Arc::new(info)),
            Ok(false) => match self.reload(&info.token).await {
                Ok(live) => Ok(Arc::new(live.info)),
                Err(e) if e.is_storage_error() => Ok(Arc::new(current)),
                Err(e) => Err(e),
            },
            Err(error) => {
                tracing::warn!(%error, "failed to refresh the activity time");
                Ok(Arc::new(current))
            }
        }
    }

    /// 原子修改 token 的业务字段，保留剩余寿命。`change` 可能被调用多次。
    /// Atomically modify a token's fields, keeping its lifetime. `change` may run repeatedly.
    pub(crate) async fn patch<F>(
        &self,
        token: &TokenValue,
        mut change: F,
    ) -> SaTokenResult<Arc<TokenInfo>>
    where
        F: FnMut(&mut TokenInfo) + Send,
    {
        let mut live = self.load_valid(token).await?;
        for attempt in 0..MAX_CAS_ATTEMPTS {
            let mut info = live.info;
            change(&mut info);
            if self.tokens.replace_keep_ttl(&live.raw, &info).await? {
                return Ok(Arc::new(info));
            }
            cas_backoff(attempt).await;
            live = self.reload(token).await?;
        }
        Err(SaTokenError::StorageConflict)
    }

    /// CAS 失败后重读：已撤销的按原因报错 | Reload after a lost CAS; report a revocation
    pub(super) async fn reload(&self, token: &TokenValue) -> SaTokenResult<LiveToken> {
        match self.tokens.read(token.as_str()).await? {
            TokenCell::Live(live) if !live.info.is_expired() => Ok(*live),
            TokenCell::Live(_) => Err(SaTokenError::TokenExpired),
            TokenCell::Revoked(Some(t)) => Err(t.reason.as_error()),
            TokenCell::Missing | TokenCell::Revoked(None) => Err(SaTokenError::TokenNotFound),
        }
    }
}
