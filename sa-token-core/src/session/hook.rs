//! 登录生命周期钩子 | Login lifecycle hooks

use async_trait::async_trait;

use super::account::{Account, LoginEntry, RevokeReason};
use crate::error::SaTokenResult;
use crate::token::TokenValue;

/// 某次登录在事件发生时的快照 | A login as it was when the event happened
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct LoginSnapshot {
    /// 登录的稳定标识，刷新 token 后不变 | Stable login id, unchanged by refreshes
    pub login_uid: String,
    /// 账号体系 | Login type
    pub login_type: String,
    /// 账号 ID | Login id
    pub login_id: String,
    /// 当前 access token | Current access token
    pub token: TokenValue,
    /// 设备类型，未指定时为空 | Device type, empty when unspecified
    pub device_type: String,
    /// 设备唯一标识 | Unique device id
    pub device_id: Option<String>,
    /// 登录时附带的数据 | Data attached at login
    pub extra_data: Option<serde_json::Value>,
    /// 登录时间（Unix 毫秒）| Login time in Unix milliseconds
    pub created_at: i64,
}

impl LoginSnapshot {
    pub(crate) fn new(account: &Account, entry: &LoginEntry) -> Self {
        Self {
            login_uid: entry.uid.clone(),
            login_type: account.login_type.clone(),
            login_id: account.login_id.clone(),
            token: TokenValue::new(&entry.access),
            device_type: entry.device_type.clone(),
            device_id: entry.device_id.clone(),
            extra_data: entry.extra_data.clone(),
            created_at: entry.created_at,
        }
    }
}

/// 在登录、刷新、撤销生效之后调用。按注册顺序依次执行，失败只记日志，不影响结果。
///
/// 与事件监听器的区别：事件总线可以配置成分离派发，不保证顺序；钩子保证。
///
/// Called after a login, refresh or revocation has taken effect. Hooks run in registration
/// order and their failures are only logged. Unlike event listeners, whose dispatch may be
/// detached, hooks are always ordered.
#[async_trait]
pub trait LifecycleHook: Send + Sync {
    /// 登录成功 | A login succeeded
    async fn on_issued(&self, login: &LoginSnapshot) -> SaTokenResult<()> {
        let _ = login;
        Ok(())
    }

    /// access token 已更换，`login` 中是新 token | The access token changed; `login` has the new one
    async fn on_rotated(&self, old: &TokenValue, login: &LoginSnapshot) -> SaTokenResult<()> {
        let _ = (old, login);
        Ok(())
    }

    /// 登录已撤销 | A login was revoked
    async fn on_revoked(&self, login: &LoginSnapshot, reason: RevokeReason) -> SaTokenResult<()> {
        let _ = (login, reason);
        Ok(())
    }
}
