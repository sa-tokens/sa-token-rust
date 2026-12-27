//! 中间件 | Middleware

use std::future::{Future, Ready, ready};
use std::pin::Pin;
use std::rc::Rc;

use actix_web::dev::{Service, ServiceRequest, ServiceResponse, Transform, forward_ready};
use actix_web::error::InternalError;
use actix_web::http::{StatusCode, header};
use actix_web::{Error, HttpMessage, HttpResponse};
use sa_token_core::{SaTokenContext, SaTokenError};
use sa_token_plugin_common::{
    CONTENT_TYPE_JSON, Guarded, RequestGuard, SaTokenState, http_rejection_for, store_context,
};

use crate::adapter::{ActixRequestAdapter, Extensions};

/// 把错误转为响应，见 [`http_rejection_for`]。
/// Turn an error into a response, see [`http_rejection_for`].
#[must_use]
pub fn sa_token_error_response(err: &SaTokenError) -> HttpResponse {
    let (status, body, challenge) = http_rejection_for(err);
    let status = StatusCode::from_u16(status as u16).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = HttpResponse::build(status);
    builder.insert_header((header::CONTENT_TYPE, CONTENT_TYPE_JSON));
    if let Some(challenge) = challenge {
        builder.insert_header((header::WWW_AUTHENTICATE, challenge));
    }
    builder.body(body.to_string())
}

/// 同 [`sa_token_error_response`]，包装为 actix 错误，可以用 `?` 返回。
/// Like [`sa_token_error_response`], wrapped as an actix error to return with `?`.
#[must_use]
pub fn sa_token_error(err: &SaTokenError) -> Error {
    let response = sa_token_error_response(err);
    // 只带公开的响应内容，不带存储错误的细节 | Carries no details of storage failures
    let summary = format!("sa-token rejected the request: {}", response.status());
    InternalError::from_response(summary, response).into()
}

/// 按配置取出请求携带的 token，不校验 | Take the token of a request as configured, unvalidated
#[must_use]
pub fn extract_token_from_request(req: &ServiceRequest, state: &SaTokenState) -> Option<String> {
    let adapter = ActixRequestAdapter::new(req.request());
    sa_token_core::extract_token_from(&adapter, state.manager.config())
}

/// 本 crate 所有中间件产生的服务 | The service every middleware of this crate produces
#[derive(Debug)]
pub struct GuardService<S> {
    service: Rc<S>,
    guard: RequestGuard,
}

impl<S, B> Service<ServiceRequest> for GuardService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Error>>>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let service = Rc::clone(&self.service);
        let pending = self.guard.begin(&ActixRequestAdapter::new(req.request()));
        Box::pin(async move {
            let context = pending.finish().await.map_err(|e| sa_token_error(&e))?;
            store_context(&mut Extensions(&mut req.extensions_mut()), &context);
            SaTokenContext::scope(context, async move { service.call(req).await }).await
        })
    }
}

sa_token_plugin_common::guard_types!();

/// [`SaTokenLayer`] 的另一个名字 | Another name of [`SaTokenLayer`]
pub type SaTokenMiddleware = SaTokenLayer;

macro_rules! impl_transform {
    ($($name:ident),+) => {$(
        impl<S, B> Transform<S, ServiceRequest> for $name
        where
            S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
            S::Future: 'static,
            B: 'static,
        {
            type Response = ServiceResponse<B>;
            type Error = Error;
            type InitError = ();
            type Transform = GuardService<S>;
            type Future = Ready<Result<Self::Transform, ()>>;

            fn new_transform(&self, service: S) -> Self::Future {
                ready(Ok(GuardService {
                    service: Rc::new(service),
                    guard: self.guard().into_owned(),
                }))
            }
        }
    )+};
}

impl_transform!(
    SaTokenLayer,
    SaCheckLoginMiddleware,
    SaCheckPermissionMiddleware,
    SaCheckRoleMiddleware
);
