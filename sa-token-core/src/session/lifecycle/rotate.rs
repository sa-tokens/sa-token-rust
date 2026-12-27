//! 用 refresh token 换新的 access token | Exchanging a refresh token for a new access token

use std::sync::Arc;

use tokio::time::Instant;

use super::revoke::Burial;
use super::{
    IssuedLogin, SessionLifecycle, deadline, from_millis, later, millis, new_refresh_token, now_ms,
};
use crate::config::positive_secs;
use crate::dao::{MAX_CAS_ATTEMPTS, cas_backoff};
use crate::disable::ensure_not_disabled;
use crate::error::{SaTokenError, SaTokenResult};
use crate::repository::account_repo::AccountCell;
use crate::session::account::{Account, LoginEntry, RefreshRecord, RefreshState, RevokeReason};
use crate::session::hook::LoginSnapshot;
use crate::token::{TokenInfo, TokenValue};

impl SessionLifecycle {
    /// 用 refresh token 换新的 access token，旧的 access token 随即失效。
    ///
    /// 旧 token 在被换下之前就已写成墓碑，所以任何时刻崩溃都不会出现两个有效 token；
    /// 用同一个 refresh token 重试即可。开启 `rotate_refresh_token` 时 refresh token 也会
    /// 更换，再次使用旧的会撤销整个登录。
    ///
    /// Exchange a refresh token for a new access token; the old one stops working. It is
    /// buried before being replaced, so a crash never leaves two valid tokens and retrying
    /// with the same refresh token succeeds. With `rotate_refresh_token` the refresh token
    /// changes too, and using the old one again revokes the whole login.
    pub async fn rotate(&self, refresh_token: &str) -> SaTokenResult<IssuedLogin> {
        let started = Instant::now();
        let (record, raw) = self
            .refreshes
            .load(refresh_token)
            .await?
            .ok_or(SaTokenError::RefreshTokenNotFound)?;
        if record.login_id.is_empty() {
            return Err(SaTokenError::RefreshTokenMissingLoginId);
        }
        let (account, uid) = match (&record.login_uid, &record.login_type) {
            (Some(uid), Some(login_type)) => {
                (Account::new(login_type, &record.login_id), uid.clone())
            }
            _ => {
                self.adopt_refresh(refresh_token, record.clone(), raw)
                    .await?
            }
        };
        if record.state == RefreshState::Superseded {
            tracing::warn!(login_id = %account.login_id, "a superseded refresh token was used, revoking its login");
            self.revoke_by_uid(&account, &uid, RevokeReason::KickOut)
                .await?;
            return Err(SaTokenError::RefreshTokenReused);
        }
        ensure_not_disabled(&self.dao, &account.login_type, &account.login_id).await?;

        let mut next_refresh = None;
        for attempt in 0..MAX_CAS_ATTEMPTS {
            let AccountCell { mut record, raw } = self.accounts.load(&account).await?;
            let mut entry = match record.find(&uid) {
                Some(e) if e.is_active() && e.refresh.as_deref() == Some(refresh_token) => {
                    e.clone()
                }
                _ => {
                    // 顺带完成中断的撤销 | Finish interrupted revocations while here
                    self.finish(&account, &record, None).await?;
                    return Err(SaTokenError::RefreshTokenNotFound);
                }
            };
            if !entry.has_live_refresh(now_ms()) {
                return Err(SaTokenError::TokenExpired);
            }

            // 旧 token 若已因登出或踢下线成为墓碑，说明撤销正在进行（或中断），由这里完成。
            // An old token already buried for another reason means a revocation is under way
            // or was interrupted: finish it instead of refreshing.
            let burial = self
                .bury(&account, &uid, &entry.access, RevokeReason::Rotated)
                .await?;
            if let Burial::Done(reason) = burial
                && reason != RevokeReason::Rotated
            {
                self.revoke_by_uid(&account, &uid, reason).await?;
                return Err(SaTokenError::RefreshTokenNotFound);
            }

            if self.config.session.rotate_refresh_token && next_refresh.is_none() {
                let token = new_refresh_token(&account.login_id);
                self.refreshes
                    .save(&token, &RefreshRecord::live(&account, &uid))
                    .await?;
                next_refresh = Some(token);
            }

            let old = TokenValue::new(&entry.access);
            let info = self.next_token(&account, &mut entry, next_refresh.as_deref())?;
            if let Some(slot) = record.find_mut(&uid) {
                slot.clone_from(&entry);
            }
            if self
                .accounts
                .commit(&account, raw.as_deref(), &mut record)
                .await?
            {
                return self
                    .write_rotated(&account, &entry, info, &old, refresh_token, started)
                    .await;
            }
            cas_backoff(attempt).await;
        }
        Err(SaTokenError::StorageConflict)
    }

    async fn write_rotated(
        &self,
        account: &Account,
        entry: &LoginEntry,
        info: TokenInfo,
        old: &TokenValue,
        old_refresh: &str,
        started: Instant,
    ) -> SaTokenResult<IssuedLogin> {
        Self::check_deadline(started)?;
        if !self.tokens.insert(&info).await? {
            // 提交之后被撤销，或被另一次刷新换下 | Revoked or superseded after the commit
            return Err(SaTokenError::RefreshTokenNotFound);
        }
        if entry.refresh.as_deref() != Some(old_refresh)
            && let Err(error) = self.refreshes.supersede(old_refresh).await
        {
            // 旧 refresh token 已不在账号记录中，本来就无法使用；只是识别不出重用。
            // The account record no longer lists it, so it is unusable either way; only the
            // reuse detection is lost.
            tracing::warn!(%error, "failed to mark the old refresh token as superseded");
        }
        if !self.config.session.keep_token_session_on_logout
            && let Err(error) = self.sessions.delete_token_session(old).await
        {
            tracing::warn!(%error, "failed to delete the token session of a refreshed token");
        }
        self.notify_rotated(old, &LoginSnapshot::new(account, entry))
            .await;
        Ok(IssuedLogin {
            token_info: Arc::new(info),
            reused: false,
        })
    }

    /// 生成新 token 并更新条目 | Generate the next token and update the entry to match
    fn next_token(
        &self,
        account: &Account,
        entry: &mut LoginEntry,
        next_refresh: Option<&str>,
    ) -> SaTokenResult<TokenInfo> {
        let token = self.generate_token(&account.login_id, entry.extra_data.as_ref())?;
        if let Some(refresh) = next_refresh {
            entry.refresh = Some(refresh.to_string());
            entry.refresh_until = millis(deadline(positive_secs(
                self.config.session.refresh_token_timeout,
            )));
        }

        let mut info = TokenInfo::new(token, &account.login_id);
        info.login_type = crate::token::intern_login_type(&account.login_type);
        info.device = Some(entry.device_type.clone()).filter(|d| !d.is_empty());
        info.extra_data.clone_from(&entry.extra_data);
        info.expire_time = deadline(self.dao.default_ttl());
        info.registered_until = self.registration_limit(info.expire_time);
        info.refresh_token.clone_from(&entry.refresh);
        info.refresh_token_expire_time = from_millis(entry.refresh_until);
        info.login_uid = Some(entry.uid.clone());

        entry.access = info.token.to_string();
        entry.expires_at = later(millis(info.registered_until), entry.refresh_until);
        Ok(info)
    }
}
