//! 提取器。需要外层中间件已建立上下文 | Extractors; an outer middleware must provide the context

use std::sync::Arc;

use sa_token_core::{SaTokenContext, SaTokenError, TokenInfo, TokenValue};
use sa_token_plugin_common::{http_rejection_for, known_login};
use salvo::{Depot, Request, Response, Writer};

use crate::middleware::sa_token_error_response;

/// 提取失败 | An extraction failure
#[derive(Debug)]
pub struct AuthError(SaTokenError);

impl AuthError {
    /// “未登录”错误 | The "not logged in" error
    #[must_use]
    pub const fn new() -> Self {
        Self(SaTokenError::NotLogin)
    }

    /// 具体原因 | The reason
    #[must_use]
    pub const fn reason(&self) -> &SaTokenError {
        &self.0
    }

    /// 公开给客户端的说明 | The message meant for clients
    #[must_use]
    pub fn message(&self) -> String {
        self.0.to_string()
    }

    /// JSON 响应体 | The JSON response body
    #[must_use]
    pub fn to_json(&self) -> String {
        http_rejection_for(&self.0).1.to_string()
    }
}

impl Default for AuthError {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for AuthError {}

fn login(req: &Request) -> Result<(TokenValue, Arc<TokenInfo>), AuthError> {
    known_login(req.extensions().get::<SaTokenContext>().cloned()).map_err(AuthError)
}

/// 当前有效的 token | The valid token of the request
#[derive(Debug, Clone)]
pub struct SaTokenExtractor(pub TokenValue);

impl SaTokenExtractor {
    /// 当前 token | The current token
    #[must_use]
    pub const fn token(&self) -> &TokenValue {
        &self.0
    }

    /// 从请求读取；未登录时返回错误 | Read from a request; an error when not logged in
    pub fn from_request(req: &Request) -> Result<Self, AuthError> {
        login(req).map(|(token, _)| Self(token))
    }
}

/// 当前有效的 token；未登录时为 `None` | The valid token; `None` when not logged in
#[derive(Debug, Clone)]
pub struct OptionalSaTokenExtractor(pub Option<TokenValue>);

impl OptionalSaTokenExtractor {
    /// 当前 token | The current token
    #[must_use]
    pub const fn token(&self) -> Option<&TokenValue> {
        self.0.as_ref()
    }

    /// 从请求读取 | Read from a request
    #[must_use]
    pub fn from_request(req: &Request) -> Self {
        Self(login(req).ok().map(|(token, _)| token))
    }
}

/// 当前账号 ID | Id of the current account
#[derive(Debug, Clone)]
pub struct LoginIdExtractor(pub String);

impl LoginIdExtractor {
    /// 当前账号 ID | Id of the current account
    #[must_use]
    pub fn login_id(&self) -> &str {
        &self.0
    }

    /// 从请求读取；未登录时返回错误 | Read from a request; an error when not logged in
    pub fn from_request(req: &Request) -> Result<Self, AuthError> {
        login(req).map(|(_, info)| Self(info.login_id.to_string()))
    }
}

/// 可以直接作为处理函数的错误返回 | Can be returned as the error of a handler
#[salvo::async_trait]
impl Writer for AuthError {
    async fn write(self, _req: &mut Request, _depot: &mut Depot, res: &mut Response) {
        sa_token_error_response(res, &self.0);
    }
}
