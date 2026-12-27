//! 中间件 | Middleware

use async_trait::async_trait;
use sa_token_core::{SaTokenConfig, SaTokenContext, SaTokenError};
use sa_token_plugin_common::{
    CONTENT_TYPE_JSON, Guarded, RequestGuard, WWW_AUTHENTICATE, http_rejection_for, store_context,
};
use tide::{Middleware, Next, Request, Response, StatusCode};

use crate::adapter::{Extensions, TideRequestAdapter};

/// 把错误转为响应，见 [`http_rejection_for`]。
/// Turn an error into a response, see [`http_rejection_for`].
#[must_use]
pub fn sa_token_error_response(err: &SaTokenError) -> Response {
    let (status, body, challenge) = http_rejection_for(err);
    let status = StatusCode::try_from(status as u16).unwrap_or(StatusCode::InternalServerError);
    let mut response = Response::new(status);
    response.set_body(body.to_string());
    response.insert_header("content-type", CONTENT_TYPE_JSON);
    if let Some(challenge) = challenge {
        response.insert_header(WWW_AUTHENTICATE, challenge);
    }
    response
}

/// 按配置取出请求携带的 token，不校验 | Take the token of a request as configured, unvalidated
#[must_use]
pub fn extract_token_from_request<State>(
    req: &Request<State>,
    config: &SaTokenConfig,
) -> Option<String> {
    sa_token_core::extract_token_from(&TideRequestAdapter::new(req), config)
}

async fn handle<State: Clone + Send + Sync + 'static>(
    guard: &RequestGuard,
    mut req: Request<State>,
    next: Next<'_, State>,
) -> tide::Result {
    let pending = guard.begin(&TideRequestAdapter::new(&req));
    match pending.finish().await {
        Ok(context) => {
            store_context(&mut Extensions(&mut req), &context);
            Ok(SaTokenContext::scope(context, next.run(req)).await)
        }
        Err(error) => Ok(sa_token_error_response(&error)),
    }
}

sa_token_plugin_common::guard_types!();
sa_token_plugin_common::guard_types!(legacy);

/// [`SaTokenLayer`] 的另一个名字 | Another name of [`SaTokenLayer`]
pub type SaTokenMiddleware = SaTokenLayer;

macro_rules! impl_middleware {
    ($($(#[$attr:meta])* $name:ident),+ $(,)?) => {$(
        $(#[$attr])*
        #[async_trait]
        impl<State: Clone + Send + Sync + 'static> Middleware<State> for $name {
            async fn handle(
                &self,
                req: Request<State>,
                next: Next<'_, State>,
            ) -> tide::Result {
                handle(&self.guard(), req, next).await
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
