//! 请求守卫 | Request guards

use rocket::http::Status;
use rocket::request::{FromRequest, Outcome, Request};
use rocket::response::{self, Responder};
use sa_token_core::{SaTokenContext, SaTokenError, TokenValue};
use sa_token_plugin_common::http_rejection_for;

use crate::fairing::sa_token_error_response;
use crate::request::request_context;

/// 守卫失败的原因；作为响应返回时按统一映射生成 JSON。
/// Why a guard failed; as a response it becomes JSON through the common mapping.
#[derive(Debug)]
pub struct AuthError(SaTokenError);

impl AuthError {
    /// 具体原因 | The reason
    #[must_use]
    pub const fn reason(&self) -> &SaTokenError {
        &self.0
    }
}

impl From<SaTokenError> for AuthError {
    fn from(error: SaTokenError) -> Self {
        Self(error)
    }
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for AuthError {}

impl<'r> Responder<'r, 'static> for AuthError {
    fn respond_to(self, _: &'r Request<'_>) -> response::Result<'static> {
        Ok(sa_token_error_response(&self.0))
    }
}

fn refuse<T>(error: SaTokenError) -> Outcome<T, AuthError> {
    let status = Status::new(http_rejection_for(&error).0 as u16);
    Outcome::Error((status, AuthError(error)))
}

/// 当前有效的 token；未登录时返回 401 | The valid token of the request; 401 when not logged in
#[derive(Debug, Clone)]
pub struct SaTokenGuard(pub TokenValue);

impl SaTokenGuard {
    /// 当前 token | The current token
    #[must_use]
    pub const fn token(&self) -> &TokenValue {
        &self.0
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for SaTokenGuard {
    type Error = AuthError;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        match request_context(request).require_login().await {
            Ok(info) => Outcome::Success(Self(info.token.clone())),
            Err(error) => refuse(error),
        }
    }
}

/// 当前有效的 token；未登录时为 `None`，从不拒绝请求。
/// The valid token of the request; `None` when not logged in, never a rejection.
#[derive(Debug, Clone)]
pub struct OptionalSaTokenGuard(pub Option<TokenValue>);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for OptionalSaTokenGuard {
    type Error = std::convert::Infallible;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let login = request_context(request).require_login().await.ok();
        Outcome::Success(Self(login.map(|info| info.token.clone())))
    }
}

/// 请求上下文 | The request context
#[derive(Debug, Clone)]
pub struct SaCtx(pub SaTokenContext);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for SaCtx {
    type Error = std::convert::Infallible;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        Outcome::Success(Self(request_context(request)))
    }
}

/// 当前账号 ID；未登录时返回 401 | Id of the current account; 401 when not logged in
#[derive(Debug, Clone)]
pub struct LoginIdGuard(pub String);

impl LoginIdGuard {
    /// 当前账号 ID | Id of the current account
    #[must_use]
    pub fn login_id(&self) -> &str {
        &self.0
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for LoginIdGuard {
    type Error = AuthError;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        match request_context(request).require_login().await {
            Ok(info) => Outcome::Success(Self(info.login_id.to_string())),
            Err(error) => refuse(error),
        }
    }
}
