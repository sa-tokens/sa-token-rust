// Author: 金书记 | Author: Jin Shuji
//! SLO callback notifier.
//! SLO 回调通知器。

use async_trait::async_trait;

use sa_token_core::SaTokenResult;

/// Notifies client apps on single logout.
/// 单点登出时通知客户端应用。
#[async_trait]
pub trait SloNotifier: Send + Sync {
    /// Notify one client logout URL.
    /// 通知单个客户端登出 URL。
    async fn notify_logout(&self, logout_url: &str, login_id: &str) -> SaTokenResult<()>;
}

/// Default: do not call the network.
/// 默认：不发起网络请求。
pub struct NoopSloNotifier;

#[async_trait]
impl SloNotifier for NoopSloNotifier {
    async fn notify_logout(&self, _logout_url: &str, _login_id: &str) -> SaTokenResult<()> {
        Ok(())
    }
}

impl std::fmt::Debug for NoopSloNotifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NoopSloNotifier { .. }")
    }
}
