//! WebSocket 认证。
//!
//! 握手时用 [`WsAuthManager::authenticate`] 校验 token，依次从 `Authorization`、
//! `Sec-WebSocket-Protocol`、Cookie 和查询参数中读取，具体位置取决于配置。连接期间定期调用
//! [`refresh_ws_session`](WsAuthManager::refresh_ws_session)，它会重新校验 token，因此被踢
//! 下线的连接能在这里发现；断开时调用 [`end_ws_session`](WsAuthManager::end_ws_session)。
//!
//! WebSocket authentication. Validate the token during the handshake with
//! [`WsAuthManager::authenticate`]; where it is read from follows the configuration. While the
//! connection lives, call [`refresh_ws_session`](WsAuthManager::refresh_ws_session) from time
//! to time: it validates the token again, which is how a kicked-out connection is noticed.
//! Call [`end_ws_session`](WsAuthManager::end_ws_session) when it closes.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sa_token_core::token_io::{apply_token_prefix, read_token_from_maps};
use sa_token_core::{SaTokenError, SaTokenEvent, SaTokenManager, SaTokenResult, TokenValue};

use crate::online::{OnlineManager, OnlineUser};

/// 一条已认证的连接 | An authenticated connection
#[derive(Clone)]
#[non_exhaustive]
pub struct WsAuthInfo {
    /// 账号体系 | Login type
    pub login_type: String,
    /// 账号 ID | Login id
    pub login_id: String,
    /// 登录的稳定标识，刷新 token 后不变 | Stable login id, unchanged by refreshes
    pub login_uid: Option<String>,
    /// 握手时使用的 token | Token used in the handshake
    pub token: String,
    /// 连接标识，格式为 `ws:{login_id}:{uuid}` | Connection id, `ws:{login_id}:{uuid}`
    pub session_id: String,
    /// 连接时间 | Connect time
    pub connect_time: DateTime<Utc>,
    /// 业务数据 | Application data
    pub metadata: HashMap<String, String>,
}

sa_token_core::redact::redacted_debug!(WsAuthInfo {
    login_type, login_id, login_uid, session_id, connect_time, metadata
} secret { token });

impl WsAuthInfo {
    fn presence_id(&self) -> &str {
        self.login_uid.as_deref().unwrap_or(&self.token)
    }
}

/// 自定义 token 的读取方式 | Customises where the token is read from
#[async_trait]
pub trait WsTokenExtractor: Send + Sync {
    /// 返回 token；`None` 表示按配置读取 | The token, or `None` to read it as configured
    async fn extract_token(
        &self,
        headers: &HashMap<String, String>,
        query: &HashMap<String, String>,
    ) -> Option<String>;
}

/// 默认实现：总是按配置读取 | The default: always read as configured
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultWsTokenExtractor;

#[async_trait]
impl WsTokenExtractor for DefaultWsTokenExtractor {
    async fn extract_token(
        &self,
        _headers: &HashMap<String, String>,
        _query: &HashMap<String, String>,
    ) -> Option<String> {
        None
    }
}

/// WebSocket 认证入口，见[模块说明](self) | WebSocket authentication, see the [module docs](self)
pub struct WsAuthManager {
    manager: SaTokenManager,
    extractor: Arc<dyn WsTokenExtractor>,
    online: Option<Arc<OnlineManager>>,
}

impl std::fmt::Debug for WsAuthManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsAuthManager")
            .field("tracks_presence", &self.online.is_some())
            .finish_non_exhaustive()
    }
}

impl WsAuthManager {
    /// 按配置读取 token | Read tokens as configured
    pub fn new(manager: impl Into<SaTokenManager>) -> Self {
        Self::with_extractor(manager, Arc::new(DefaultWsTokenExtractor))
    }

    /// 使用自定义的读取方式 | Use a custom extractor
    pub fn with_extractor(
        manager: impl Into<SaTokenManager>,
        extractor: Arc<dyn WsTokenExtractor>,
    ) -> Self {
        Self {
            manager: manager.into(),
            extractor,
            online: None,
        }
    }

    /// 随连接的建立和断开更新在线状态 | Track presence as connections open and close
    #[must_use]
    pub fn with_online(mut self, online: Arc<OnlineManager>) -> Self {
        self.online = Some(online);
        self
    }

    /// 认证一条连接，成功后发布 `login_type` 为 `websocket` 的登录事件。没有 token 时返回
    /// `NotLogin`，其余错误说明 token 失效的原因。
    ///
    /// Authenticate a connection and publish a login event whose `login_type` is
    /// `websocket`. Fails with `NotLogin` without a token; other errors say why it is invalid.
    pub async fn authenticate(
        &self,
        headers: &HashMap<String, String>,
        query: &HashMap<String, String>,
    ) -> SaTokenResult<WsAuthInfo> {
        let config = self.manager.config();
        let token = match self.extractor.extract_token(headers, query).await {
            Some(raw) => apply_token_prefix(raw.trim(), config.token.prefix.as_deref()),
            None => read_token_from_maps(headers, query, config),
        }
        .ok_or(SaTokenError::NotLogin)?;

        let info = self
            .manager
            .authenticate(&TokenValue::new(token.as_str()))
            .await?;
        let now = Utc::now();
        let auth = WsAuthInfo {
            login_type: info.login_type.to_string(),
            login_id: info.login_id.to_string(),
            login_uid: info.login_uid.clone(),
            session_id: format!("ws:{}:{}", info.login_id, uuid::Uuid::new_v4()),
            token,
            connect_time: now,
            metadata: HashMap::new(),
        };

        if let Some(online) = &self.online {
            let user = OnlineUser {
                login_type: auth.login_type.clone(),
                login_id: auth.login_id.clone(),
                login_uid: auth.login_uid.clone(),
                token: auth.token.clone(),
                device: info.device.clone().unwrap_or_else(|| "ws".into()),
                connect_time: now,
                last_activity: now,
                metadata: HashMap::new(),
            };
            if let Err(error) = online.mark_online(user).await {
                tracing::warn!(%error, "failed to mark websocket presence");
            }
        }
        if self.manager.event_bus().has_listeners() {
            let event =
                SaTokenEvent::login(&auth.login_id, &auth.token).with_login_type("websocket");
            self.manager.event_bus().publish(event).await;
        }
        Ok(auth)
    }

    /// 校验 token 并返回账号 ID | Validate a token and return its login id
    pub async fn verify_token(&self, token: &str) -> SaTokenResult<String> {
        let info = self.manager.authenticate(&TokenValue::new(token)).await?;
        Ok(info.login_id.to_string())
    }

    /// 重新校验连接的 token，按配置续期，并更新活跃时间。返回错误时应断开连接。
    /// Validate the connection's token again, renewing it as configured, and update its
    /// activity time. Close the connection on an error.
    pub async fn refresh_ws_session(&self, auth: &WsAuthInfo) -> SaTokenResult<()> {
        self.manager
            .authenticate(&TokenValue::new(auth.token.as_str()))
            .await?;
        if let Some(online) = &self.online
            && let Err(error) = online
                .update_activity_with_type(&auth.login_type, &auth.login_id, auth.presence_id())
                .await
        {
            tracing::warn!(%error, "failed to update websocket presence");
        }
        Ok(())
    }

    /// 连接断开时移除在线状态 | Remove the presence when the connection closes
    pub async fn end_ws_session(&self, auth: &WsAuthInfo) -> SaTokenResult<()> {
        match &self.online {
            Some(online) => {
                online
                    .mark_offline_with_type(&auth.login_type, &auth.login_id, auth.presence_id())
                    .await
            }
            None => Ok(()),
        }
    }
}
