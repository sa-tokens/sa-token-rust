//! 中间件 | Middleware

use std::pin::Pin;

use gotham::handler::HandlerFuture;
use gotham::hyper::header::{CONTENT_TYPE, HeaderValue, WWW_AUTHENTICATE};
use gotham::hyper::{Body, Response, StatusCode};
use gotham::middleware::{Middleware, NewMiddleware};
use gotham::state::State;
use sa_token_core::{SaTokenContext, SaTokenError};
use sa_token_plugin_common::{CONTENT_TYPE_JSON, Guarded, RequestGuard, http_rejection_for};

use crate::adapter::GothamRequestAdapter;
use crate::wrapper::{ContextWrapper, LoginIdWrapper, TokenValueWrapper};

/// 把错误转为响应，见 [`http_rejection_for`]。
/// Turn an error into a response, see [`http_rejection_for`].
#[must_use]
pub fn sa_token_error_response(err: &SaTokenError) -> Response<Body> {
    let (status, body, challenge) = http_rejection_for(err);
    let mut response = Response::new(Body::from(body.to_string()));
    *response.status_mut() =
        StatusCode::from_u16(status as u16).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE_JSON));
    if let Some(Ok(challenge)) = challenge.map(HeaderValue::try_from) {
        headers.insert(WWW_AUTHENTICATE, challenge);
    }
    response
}

fn handle<Chain>(guard: &RequestGuard, mut state: State, chain: Chain) -> Pin<Box<HandlerFuture>>
where
    Chain: FnOnce(State) -> Pin<Box<HandlerFuture>> + Send + 'static,
{
    let pending = guard.begin(&GothamRequestAdapter::from_state(&state));
    Box::pin(async move {
        match pending.finish().await {
            Ok(context) => {
                if let Some(token) = context.token() {
                    state.put(TokenValueWrapper(token));
                }
                if let Some(login_id) = context.login_id() {
                    state.put(LoginIdWrapper(login_id));
                }
                state.put(ContextWrapper(context.clone()));
                SaTokenContext::scope(context, async move { chain(state).await }).await
            }
            Err(error) => Ok((state, sa_token_error_response(&error))),
        }
    })
}

sa_token_plugin_common::guard_types!();
sa_token_plugin_common::guard_types!(legacy);

/// [`SaTokenLayer`] 的另一个名字 | Another name of [`SaTokenLayer`]
pub type SaTokenMiddleware = SaTokenLayer;

macro_rules! impl_middleware {
    ($($(#[$attr:meta])* $name:ident),+ $(,)?) => {$(
        $(#[$attr])*
        impl Middleware for $name {
            fn call<Chain>(self, state: State, chain: Chain) -> Pin<Box<HandlerFuture>>
            where
                Chain: FnOnce(State) -> Pin<Box<HandlerFuture>> + Send + 'static,
            {
                handle(&self.guard(), state, chain)
            }
        }

        $(#[$attr])*
        impl NewMiddleware for $name {
            type Instance = Self;

            fn new_middleware(&self) -> gotham::anyhow::Result<Self> {
                Ok(self.clone())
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
