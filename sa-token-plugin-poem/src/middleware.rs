//! 中间件 | Middleware

use poem::{Endpoint, Error, Middleware, Request, Response, Result};
use sa_token_core::{SaTokenConfig, SaTokenContext, SaTokenError};
use sa_token_plugin_common::{Guarded, RequestGuard, http_response_for, store_context};

use crate::adapter::PoemRequestAdapter;

/// 把错误转为响应，见 [`http_rejection_for`](sa_token_plugin_common::http_rejection_for)。
/// Turn an error into a response, see
/// [`http_rejection_for`](sa_token_plugin_common::http_rejection_for).
#[must_use]
pub fn sa_token_error_response(err: &SaTokenError) -> Response {
    let (parts, body) = http_response_for::<Vec<u8>>(err).into_parts();
    let mut response = Response::default();
    response.set_status(parts.status);
    *response.headers_mut() = parts.headers;
    response.set_body(body);
    response
}

/// 同 [`sa_token_error_response`]，包装为 Poem 错误，可以用 `?` 返回。
/// Like [`sa_token_error_response`], wrapped as a Poem error to return with `?`.
#[must_use]
pub fn sa_token_error(err: &SaTokenError) -> Error {
    Error::from_response(sa_token_error_response(err))
}

/// 按配置取出请求携带的 token，不校验 | Take the token of a request as configured, unvalidated
#[must_use]
pub fn extract_token_from_request(req: &Request, config: &SaTokenConfig) -> Option<String> {
    sa_token_core::extract_token_from(&PoemRequestAdapter::new(req), config)
}

/// 本 crate 所有中间件产生的端点 | The endpoint every middleware of this crate produces
#[derive(Debug)]
pub struct GuardEndpoint<E> {
    inner: E,
    guard: RequestGuard,
}

impl<E: Endpoint> Endpoint for GuardEndpoint<E> {
    type Output = E::Output;

    async fn call(&self, mut req: Request) -> Result<Self::Output> {
        let pending = self.guard.begin(&PoemRequestAdapter::new(&req));
        let context = pending.finish().await.map_err(|e| sa_token_error(&e))?;
        store_context(req.extensions_mut(), &context);
        SaTokenContext::scope(context, self.inner.call(req)).await
    }
}

sa_token_plugin_common::guard_types!();

/// [`SaTokenLayer`] 的另一个名字 | Another name of [`SaTokenLayer`]
pub type SaTokenMiddleware = SaTokenLayer;

macro_rules! impl_middleware {
    ($($name:ident),+) => {$(
        impl<E: Endpoint> Middleware<E> for $name {
            type Output = GuardEndpoint<E>;

            fn transform(&self, ep: E) -> Self::Output {
                GuardEndpoint {
                    inner: ep,
                    guard: self.guard().into_owned(),
                }
            }
        }
    )+};
}

impl_middleware!(
    SaTokenLayer,
    SaCheckLoginMiddleware,
    SaCheckPermissionMiddleware,
    SaCheckRoleMiddleware
);
