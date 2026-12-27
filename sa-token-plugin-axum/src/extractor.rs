//! 提取器。需要外层的 [`SaTokenLayer`](crate::SaTokenLayer) 已建立上下文。
//! Extractors. They need the context established by an outer
//! [`SaTokenLayer`](crate::SaTokenLayer).

use std::convert::Infallible;
use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::response::Response;
use sa_token_core::{SaTokenContext, SaTokenError, TokenInfo, TokenValue};
use sa_token_plugin_common::{current_login, http_response_for};

async fn login(parts: &Parts) -> Result<(TokenValue, Arc<TokenInfo>), SaTokenError> {
    current_login(parts.extensions.get::<SaTokenContext>().cloned()).await
}

/// 当前有效的 token；未登录时返回 401 | The valid token of the request; 401 when not logged in
#[derive(Debug, Clone)]
pub struct SaTokenExtractor(pub TokenValue);

impl<S: Send + Sync> FromRequestParts<S> for SaTokenExtractor {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Response> {
        let (token, _) = login(parts).await.map_err(|e| http_response_for(&e))?;
        Ok(Self(token))
    }
}

/// 当前有效的 token；未登录时为 `None`，从不拒绝请求。
/// The valid token of the request; `None` when not logged in, never a rejection.
#[derive(Debug, Clone)]
pub struct OptionalSaTokenExtractor(pub Option<TokenValue>);

impl<S: Send + Sync> FromRequestParts<S> for OptionalSaTokenExtractor {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Infallible> {
        Ok(Self(login(parts).await.ok().map(|(token, _)| token)))
    }
}

/// 当前账号 ID；未登录时返回 401 | Id of the current account; 401 when not logged in
#[derive(Debug, Clone)]
pub struct LoginIdExtractor(pub String);

impl<S: Send + Sync> FromRequestParts<S> for LoginIdExtractor {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Response> {
        let (_, info) = login(parts).await.map_err(|e| http_response_for(&e))?;
        Ok(Self(info.login_id.to_string()))
    }
}
