//! 提取器。需要外层中间件已建立上下文 | Extractors; an outer middleware must provide the context

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use actix_web::{Error, FromRequest, HttpMessage, HttpRequest, dev::Payload};
use sa_token_core::{SaTokenContext, SaTokenResult, TokenInfo, TokenValue};
use sa_token_plugin_common::current_login;

use crate::middleware::sa_token_error;

type LocalFuture<T> = Pin<Box<dyn Future<Output = Result<T, Error>>>>;

fn login(
    req: &HttpRequest,
) -> impl Future<Output = SaTokenResult<(TokenValue, Arc<TokenInfo>)>> + 'static {
    let stored = req.extensions().get::<SaTokenContext>().cloned();
    current_login(stored)
}

/// 当前有效的 token；未登录时返回 401 | The valid token of the request; 401 when not logged in
#[derive(Debug, Clone)]
pub struct SaTokenExtractor(pub TokenValue);

impl FromRequest for SaTokenExtractor {
    type Error = Error;
    type Future = LocalFuture<Self>;

    fn from_request(req: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        let login = login(req);
        Box::pin(async move {
            let (token, _) = login.await.map_err(|e| sa_token_error(&e))?;
            Ok(Self(token))
        })
    }
}

/// 当前有效的 token；未登录时为 `None`，从不拒绝请求。
/// The valid token of the request; `None` when not logged in, never a rejection.
#[derive(Debug, Clone)]
pub struct OptionalSaTokenExtractor(pub Option<TokenValue>);

impl FromRequest for OptionalSaTokenExtractor {
    type Error = Error;
    type Future = LocalFuture<Self>;

    fn from_request(req: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        let login = login(req);
        Box::pin(async move { Ok(Self(login.await.ok().map(|(token, _)| token))) })
    }
}

/// 当前账号 ID；未登录时返回 401 | Id of the current account; 401 when not logged in
#[derive(Debug, Clone)]
pub struct LoginIdExtractor(pub String);

impl FromRequest for LoginIdExtractor {
    type Error = Error;
    type Future = LocalFuture<Self>;

    fn from_request(req: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        let login = login(req);
        Box::pin(async move {
            let (_, info) = login.await.map_err(|e| sa_token_error(&e))?;
            Ok(Self(info.login_id.to_string()))
        })
    }
}
