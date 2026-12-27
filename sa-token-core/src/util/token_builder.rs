//! `StpUtil::builder` 返回的登录构建器 | The login builder returned by `StpUtil::builder`

use chrono::{DateTime, Utc};
use serde_json::Value;

use super::{LoginId, StpUtil};
use crate::error::SaTokenResult;
use crate::service::LoginRequest;
use crate::token::TokenValue;

/// 链式设置登录参数，由 [`StpUtil::builder`] 创建
/// Sets login options in a chain, created by [`StpUtil::builder`]
#[derive(Debug, Clone)]
#[must_use = "nothing happens until `login` is called"]
pub struct TokenBuilder {
    request: LoginRequest,
}

impl TokenBuilder {
    /// 为账号创建构建器 | Create a builder for an account
    pub fn new(login_id: String) -> Self {
        Self {
            request: LoginRequest::new(login_id),
        }
    }

    /// 附带的数据 | Data attached to the login
    pub fn extra_data(mut self, data: Value) -> Self {
        self.request.extra_data = Some(data);
        self
    }

    /// 设备类型 | Device type
    pub fn device(mut self, device: impl Into<String>) -> Self {
        self.request.device = Some(device.into());
        self
    }

    /// 账号体系 | Login type
    pub fn login_type(mut self, login_type: impl Into<String>) -> Self {
        self.request.login_type = login_type.into();
        self
    }

    /// 一次性 nonce，需要开启 `enable_nonce` | One-shot nonce, requires `enable_nonce`
    pub fn nonce(mut self, nonce: impl Into<String>) -> Self {
        self.request.nonce = Some(nonce.into());
        self
    }

    /// 绝对过期时间 | Absolute expiry
    pub fn expire_at(mut self, expire_time: DateTime<Utc>) -> Self {
        self.request.expire_time = Some(expire_time);
        self
    }

    /// 绝对过期时间，Unix 秒 | Absolute expiry in Unix seconds
    pub fn expire_at_unix(mut self, unix_seconds: i64) -> Self {
        self.request.expire_time = DateTime::from_timestamp(unix_seconds, 0);
        self
    }

    /// 同 [`expire_at`](Self::expire_at) | Same as [`expire_at`](Self::expire_at)
    #[deprecated(since = "0.2.0", note = "use `expire_at`")]
    pub fn expire_time(self, expire_time: DateTime<Utc>) -> Self {
        self.expire_at(expire_time)
    }

    /// 执行登录；`login_id` 不为 `None` 时覆盖创建时的账号。
    /// Log in; a `login_id` other than `None` overrides the one given at creation.
    pub async fn login<T: LoginId>(mut self, login_id: Option<T>) -> SaTokenResult<TokenValue> {
        if let Some(login_id) = login_id {
            self.request.login_id = login_id.to_login_id();
        }
        Ok(StpUtil::issue(self.request).await?.token().clone())
    }
}
