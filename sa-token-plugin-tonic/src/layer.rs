//! Tower 鉴权层 | Tower authentication layer

use std::pin::Pin;
use std::task::{Context, Poll};

use http::{Request, Response};
use sa_token_core::SaTokenContext;
use sa_token_plugin_common::{Guarded, RequestGuard, store_context};
use tower::{Layer, Service};

use crate::adapter::TonicRequestAdapter;
use crate::interceptor::{SaTokenBearerToken, SaTokenGrpcPath};
use crate::status::sa_token_status;

sa_token_plugin_common::guard_types!();

/// [`SaTokenLayer`] 的另一个名字 | Another name of [`SaTokenLayer`]
pub type SaTokenGrpcLayer = SaTokenLayer;

macro_rules! impl_layer {
    ($($name:ident),+) => {$(
        impl<S> Layer<S> for $name {
            type Service = SaTokenGrpcMiddleware<S>;

            fn layer(&self, inner: S) -> Self::Service {
                SaTokenGrpcMiddleware {
                    inner,
                    guard: self.guard().into_owned(),
                }
            }
        }
    )+};
}

impl_layer!(
    SaTokenLayer,
    SaCheckLoginMiddleware,
    SaCheckPermissionMiddleware,
    SaCheckRoleMiddleware
);

/// 本 crate 所有层产生的服务 | The service every layer of this crate produces
#[derive(Debug, Clone)]
pub struct SaTokenGrpcMiddleware<S> {
    inner: S,
    guard: RequestGuard,
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for SaTokenGrpcMiddleware<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
    ResBody: Default + Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        // 使用已经 `poll_ready` 的服务，留下克隆 | Use the service polled ready, leave the clone
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let pending = self.guard.begin(&TonicRequestAdapter::from_http(&req));
        Box::pin(async move {
            match pending.finish().await {
                Ok(context) => {
                    let path = req.uri().path().to_string();
                    let extensions = req.extensions_mut();
                    extensions.insert(SaTokenGrpcPath(path));
                    if let Some(token) = context.token() {
                        extensions.insert(SaTokenBearerToken(token));
                    }
                    store_context(extensions, &context);
                    SaTokenContext::scope(context, async move { inner.call(req).await }).await
                }
                Err(error) => {
                    // 只含响应头的 gRPC 错误（Trailers-Only） | A Trailers-Only gRPC error
                    let (parts, _) = sa_token_status(&error).into_http().into_parts();
                    Ok(Response::from_parts(parts, ResBody::default()))
                }
            }
        })
    }
}
