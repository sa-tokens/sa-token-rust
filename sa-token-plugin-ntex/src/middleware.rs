//! 中间件 | Middleware

#![expect(
    clippy::future_not_send,
    reason = "ntex handles each request on a single thread"
)]

use ntex::http::{StatusCode, header};
use ntex::service::{Middleware, Service, ServiceCtx};
use ntex::web::error::InternalError;
use ntex::web::{Error, ErrorRenderer, HttpResponse, WebRequest, WebResponse};
use sa_token_core::{SaTokenContext, SaTokenError};
use sa_token_plugin_common::{
    CONTENT_TYPE_JSON, Guarded, RequestGuard, http_rejection_for, store_context,
};

use crate::adapter::{Extensions, NtexRequestAdapter};

/// 把错误转为响应，见 [`http_rejection_for`]。
/// Turn an error into a response, see [`http_rejection_for`].
#[must_use]
pub fn sa_token_error_response(err: &SaTokenError) -> HttpResponse {
    let (status, body, challenge) = http_rejection_for(err);
    let status = StatusCode::from_u16(status as u16).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = HttpResponse::build(status);
    builder.set_header(header::CONTENT_TYPE, CONTENT_TYPE_JSON);
    if let Some(challenge) = challenge {
        builder.set_header(header::WWW_AUTHENTICATE, challenge);
    }
    builder.body(body.to_string())
}

/// 同 [`sa_token_error_response`]，包装为 ntex 错误，可以用 `?` 返回。
/// Like [`sa_token_error_response`], wrapped as an ntex error to return with `?`.
#[must_use]
pub fn sa_token_error(err: &SaTokenError) -> Error {
    let response = sa_token_error_response(err);
    // 只带公开的响应内容，不带存储错误的细节 | Carries no details of storage failures
    let summary = format!("sa-token rejected the request: {}", response.status());
    InternalError::from_response(summary, response).into()
}

/// 本 crate 所有中间件产生的服务 | The service every middleware of this crate produces
#[derive(Debug)]
pub struct GuardService<S> {
    service: S,
    guard: RequestGuard,
}

impl<S, Err> Service<WebRequest<Err>> for GuardService<S>
where
    S: Service<WebRequest<Err>, Response = WebResponse, Error = Error>,
    Err: ErrorRenderer,
{
    type Response = WebResponse;
    type Error = Error;

    ntex::forward_ready!(service);
    ntex::forward_shutdown!(service);

    async fn call(
        &self,
        req: WebRequest<Err>,
        ctx: ServiceCtx<'_, Self>,
    ) -> Result<Self::Response, Error> {
        let pending = self.guard.begin(&NtexRequestAdapter::from_web(&req));
        let context = pending.finish().await.map_err(|e| sa_token_error(&e))?;
        store_context(&mut Extensions(&mut req.extensions_mut()), &context);
        SaTokenContext::scope(context, ctx.call(&self.service, req)).await
    }
}

sa_token_plugin_common::guard_types!();
sa_token_plugin_common::guard_types!(legacy);

/// [`SaTokenLayer`] 的另一个名字 | Another name of [`SaTokenLayer`]
pub type SaTokenMiddleware = SaTokenLayer;

macro_rules! impl_middleware {
    ($($(#[$attr:meta])* $name:ident),+ $(,)?) => {$(
        $(#[$attr])*
        impl<S> Middleware<S> for $name {
            type Service = GuardService<S>;

            fn create(&self, service: S) -> Self::Service {
                GuardService {
                    service,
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
    SaCheckRoleMiddleware,
    #[expect(deprecated, reason = "kept for existing users")]
    AuthMiddleware,
    #[expect(deprecated, reason = "kept for existing users")]
    PermissionMiddleware,
);
