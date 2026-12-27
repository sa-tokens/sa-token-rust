//! refresh token 的单独管理。
//!
//! 通常不需要它：开启 `enable_refresh_token` 后，登录结果自带 refresh token，用
//! [`SaTokenManager::refresh`] 刷新即可。它用于为已有登录自行设置、查询或撤销 refresh token。
//!
//! Managing refresh tokens separately. Usually unnecessary: with `enable_refresh_token` a login
//! already comes with one and [`SaTokenManager::refresh`] uses it. This type sets, lists or
//! revokes refresh tokens of existing logins.

use std::sync::Arc;

use sa_token_adapter::storage::SaStorage;

use crate::config::SaTokenConfig;
use crate::dao::SaTokenDao;
use crate::error::SaTokenResult;
use crate::event::SaTokenEventBus;
use crate::manager::SaTokenManager;
use crate::session::SessionLifecycle;
use crate::token::TokenValue;

/// refresh token 管理器，见[模块说明](self) | Refresh token manager, see the [module docs](self)
#[derive(Debug, Clone)]
pub struct RefreshTokenManager {
    lifecycle: Arc<SessionLifecycle>,
}

impl RefreshTokenManager {
    /// 使用 Manager 的事件总线和钩子 | Share the manager's event bus and hooks
    #[must_use]
    pub fn new(manager: &SaTokenManager) -> Self {
        Self {
            lifecycle: manager.shared_lifecycle(),
        }
    }

    /// 只用存储访问层创建，刷新时**不触发**生命周期钩子和事件；有 Manager 时用
    /// [`new`](Self::new)。
    ///
    /// Create from a storage access layer alone. Refreshes then trigger **no** lifecycle hooks
    /// or events; prefer [`new`](Self::new) when there is a manager.
    #[must_use]
    pub fn from_dao(dao: Arc<SaTokenDao>) -> Self {
        Self {
            lifecycle: Arc::new(SessionLifecycle::new(
                dao,
                SaTokenEventBus::new(),
                Vec::new(),
            )),
        }
    }

    /// 同 [`from_dao`](Self::from_dao) | Same as [`from_dao`](Self::from_dao)
    #[must_use]
    pub fn from_storage(storage: Arc<dyn SaStorage>, config: Arc<SaTokenConfig>) -> Self {
        Self::from_dao(Arc::new(SaTokenDao::new(storage, config)))
    }

    /// 生成一个 refresh token，不保存 | Generate a refresh token without storing it
    #[must_use]
    pub fn generate(&self, login_id: &str) -> String {
        crate::session::new_refresh_token(login_id)
    }

    /// 为 access token 所属的登录设置 refresh token，取代原有的。access token 必须有效；
    /// 账号以它为准，后两个参数不使用。
    ///
    /// Set the refresh token of the login behind `access_token`, replacing any other. The
    /// access token must be valid and determines the account; the last two parameters are
    /// ignored.
    pub async fn store(
        &self,
        refresh_token: &str,
        access_token: &str,
        login_type: &str,
        login_id: &str,
    ) -> SaTokenResult<()> {
        self.store_with_extra(refresh_token, access_token, login_type, login_id, None)
            .await
    }

    /// 同 [`store`](Self::store)，并替换刷新后写入新 token 的附加数据
    /// Same as [`store`](Self::store), also replacing the data that refreshed tokens carry
    pub async fn store_with_extra(
        &self,
        refresh_token: &str,
        access_token: &str,
        _login_type: &str,
        _login_id: &str,
        extra_data: Option<&serde_json::Value>,
    ) -> SaTokenResult<()> {
        self.lifecycle
            .attach_refresh(&TokenValue::new(access_token), refresh_token, extra_data)
            .await
    }

    /// 校验 refresh token，返回账号 ID | Validate a refresh token and return its login id
    pub async fn validate(&self, refresh_token: &str) -> SaTokenResult<String> {
        Ok(self.lifecycle.refresh_owner(refresh_token).await?.login_id)
    }

    /// 刷新，返回新的 access token 和账号 ID | Refresh; returns the new access token and login id
    pub async fn refresh_access_token(
        &self,
        refresh_token: &str,
    ) -> SaTokenResult<(TokenValue, String)> {
        let issued = self.lifecycle.rotate(refresh_token).await?;
        Ok((
            issued.token().clone(),
            issued.token_info.login_id.to_string(),
        ))
    }

    /// 让 refresh token 失效，登录本身不受影响 | Invalidate a refresh token, not its login
    pub async fn delete(&self, refresh_token: &str) -> SaTokenResult<()> {
        self.lifecycle.detach_refresh(refresh_token).await
    }

    /// 账号当前的 refresh token | Refresh tokens of an account
    pub async fn get_user_refresh_tokens(
        &self,
        login_type: &str,
        login_id: &str,
    ) -> SaTokenResult<Vec<String>> {
        self.lifecycle.refresh_tokens(login_type, login_id).await
    }

    /// 让账号的全部 refresh token 失效，登录本身不受影响；要下线请用 `kick_out`。
    /// Invalidate every refresh token of an account, leaving its logins alone; use
    /// `kick_out` to end them.
    pub async fn revoke_all_for_user(&self, login_type: &str, login_id: &str) -> SaTokenResult<()> {
        self.lifecycle
            .detach_all_refreshes(login_type, login_id)
            .await
    }
}
