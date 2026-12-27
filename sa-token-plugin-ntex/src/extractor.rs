//! 提取器。需要外层中间件已建立上下文 | Extractors; an outer middleware must provide the context

use std::sync::Arc;

use ntex::web::HttpRequest;
use sa_token_core::{SaTokenContext, TokenInfo, TokenValue};
use sa_token_plugin_common::known_login;

fn login(req: &HttpRequest) -> Option<(TokenValue, Arc<TokenInfo>)> {
    known_login(req.extensions().get::<SaTokenContext>().cloned()).ok()
}

/// 当前有效的 token；未登录时为 `None` | The valid token; `None` when not logged in
#[derive(Debug, Clone)]
pub struct SaTokenExtractor(pub Option<TokenValue>);

impl SaTokenExtractor {
    /// 从请求读取 | Read from a request
    #[must_use]
    pub fn from_request(req: &HttpRequest) -> Self {
        Self(login(req).map(|(token, _)| token))
    }
}

/// 与 [`SaTokenExtractor`] 相同，保留旧名字 | Same as [`SaTokenExtractor`], under its older name
pub type OptionalSaTokenExtractor = SaTokenExtractor;

/// 当前账号 ID；未登录时为 `None` | Id of the current account; `None` when not logged in
#[derive(Debug, Clone)]
pub struct LoginIdExtractor(pub Option<String>);

impl LoginIdExtractor {
    /// 从请求读取 | Read from a request
    #[must_use]
    pub fn from_request(req: &HttpRequest) -> Self {
        Self(login(req).map(|(_, info)| info.login_id.to_string()))
    }
}
