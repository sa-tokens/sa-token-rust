//! 为已有登录附加或移除 refresh token | Attaching and detaching refresh tokens

use super::{SessionLifecycle, deadline, later, millis, now_ms};
use crate::config::positive_secs;
use crate::error::{SaTokenError, SaTokenResult};
use crate::session::account::{Account, RefreshRecord, RefreshState};
use crate::token::TokenValue;

impl SessionLifecycle {
    /// 为 access token 所属的登录设置 refresh token，取代原有的。
    /// Set the refresh token of the login behind an access token, replacing any other.
    pub(crate) async fn attach_refresh(
        &self,
        token: &TokenValue,
        refresh: &str,
        extra_data: Option<&serde_json::Value>,
    ) -> SaTokenResult<()> {
        let info = self.inspect(token).await?;
        let account = Account::new(&info.login_type, &info.login_id);
        let uid = info.login_uid.as_deref().unwrap_or_default();
        let until = millis(deadline(positive_secs(
            self.config.session.refresh_token_timeout,
        )));

        // 先写 refresh 记录：没有登记的记录换不到 token，反过来则会短暂不可用。
        // The record goes first: unregistered it is merely useless.
        self.refreshes
            .save(refresh, &RefreshRecord::live(&account, uid))
            .await?;
        let mut previous = None;
        let mut attached = false;
        self.accounts
            .update(&account, |record| {
                let entry = record.find_mut(uid).filter(|e| e.is_active());
                attached = entry.is_some();
                let Some(entry) = entry else { return false };
                previous = entry
                    .refresh
                    .replace(refresh.to_string())
                    .filter(|old| old != refresh);
                entry.refresh_until = until;
                entry.expires_at = later(entry.expires_at, until);
                if let Some(extra) = extra_data {
                    entry.extra_data = Some(extra.clone());
                }
                true
            })
            .await?;
        if !attached {
            self.refreshes.delete(refresh).await?;
            return Err(SaTokenError::TokenNotFound);
        }
        if let Some(previous) = previous {
            self.refreshes.delete(&previous).await?;
        }
        Ok(())
    }

    /// 校验 refresh token，返回它所属的账号 | Validate a refresh token and return its account
    pub(crate) async fn refresh_owner(&self, refresh: &str) -> SaTokenResult<Account> {
        let (record, raw) = self
            .refreshes
            .load(refresh)
            .await?
            .ok_or(SaTokenError::RefreshTokenNotFound)?;
        if record.login_id.is_empty() {
            return Err(SaTokenError::RefreshTokenMissingLoginId);
        }
        if record.state == RefreshState::Superseded {
            return Err(SaTokenError::RefreshTokenNotFound);
        }
        let (account, uid) = match (&record.login_type, &record.login_uid) {
            (Some(login_type), Some(uid)) => {
                (Account::new(login_type, &record.login_id), uid.clone())
            }
            _ => self.adopt_refresh(refresh, record, raw).await?,
        };
        let logins = self.accounts.load(&account).await?.record;
        match logins.find(&uid) {
            Some(e) if e.is_active() && e.refresh.as_deref() == Some(refresh) => {
                if e.has_live_refresh(now_ms()) {
                    Ok(account)
                } else {
                    Err(SaTokenError::TokenExpired)
                }
            }
            _ => Err(SaTokenError::RefreshTokenNotFound),
        }
    }

    /// 让 refresh token 失效，登录本身不受影响 | Invalidate a refresh token, not its login
    pub(crate) async fn detach_refresh(&self, refresh: &str) -> SaTokenResult<()> {
        match self.refresh_owner(refresh).await {
            Ok(account) => self.detach_where(&account, |r| r == refresh).await,
            Err(e) if e.is_storage_error() => Err(e),
            Err(_) => self.refreshes.delete(refresh).await,
        }
    }

    /// 账号当前的 refresh token | Refresh tokens of an account
    pub(crate) async fn refresh_tokens(
        &self,
        login_type: &str,
        login_id: &str,
    ) -> SaTokenResult<Vec<String>> {
        let account = Self::account(login_type, login_id)?;
        self.import_legacy(&account).await?;
        let now = now_ms();
        let record = self.accounts.load(&account).await?.record;
        Ok(record
            .active()
            .filter(|e| e.has_live_refresh(now))
            .filter_map(|e| e.refresh.clone())
            .collect())
    }

    /// 让账号的全部 refresh token 失效，登录本身不受影响
    /// Invalidate every refresh token of an account, leaving its logins alone
    pub(crate) async fn detach_all_refreshes(
        &self,
        login_type: &str,
        login_id: &str,
    ) -> SaTokenResult<()> {
        let account = Self::account(login_type, login_id)?;
        self.import_legacy(&account).await?;
        self.detach_where(&account, |_| true).await
    }

    async fn detach_where(
        &self,
        account: &Account,
        affected: impl Fn(&str) -> bool + Send + Sync,
    ) -> SaTokenResult<()> {
        let mut detached = Vec::new();
        self.accounts
            .update(account, |record| {
                detached.clear();
                for entry in record.logins.iter_mut().filter(|e| e.is_active()) {
                    if entry.refresh.as_deref().is_some_and(&affected) {
                        detached.extend(entry.refresh.take());
                        entry.refresh_until = None;
                    }
                }
                !detached.is_empty()
            })
            .await?;
        for refresh in &detached {
            self.refreshes.delete(refresh).await?;
        }
        Ok(())
    }
}
