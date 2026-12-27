//! Tower 中间件 | Tower middleware

use std::mem;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::{Request, Response};
use sa_token_core::{PathAuthConfig, SaTokenContext};
use sa_token_plugin_common::{
    RequestGuard, SaTokenState, http_response_for, store_context, stored_or_current,
};
use tower::{Layer, Service};

use crate::adapter::AxumRequestAdapter;

type BoxFuture<T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send>>;

/// 取出已经 `poll_ready` 的服务，留下一个克隆供下次使用。
/// Take the service that was polled ready, leaving a clone for the next call.
fn take_ready<S: Clone>(inner: &mut S) -> S {
    let next = inner.clone();
    mem::replace(inner, next)
}

/// 为每个请求建立上下文，可按路径规则要求登录。
/// Establishes the context of each request and optionally requires a login by path.
#[derive(Debug, Clone)]
pub struct SaTokenLayer {
    guard: RequestGuard,
}

impl SaTokenLayer {
    /// 只建立上下文，不拦截 | Establish the context without rejecting
    #[must_use]
    pub fn new(state: SaTokenState) -> Self {
        Self {
            guard: RequestGuard::authenticate(state),
        }
    }

    /// 按路径规则要求登录 | Require a login where the rules say so
    #[must_use]
    pub fn with_path_auth(state: SaTokenState, config: PathAuthConfig) -> Self {
        Self {
            guard: RequestGuard::with_path_auth(state, config),
        }
    }
}

impl<S> Layer<S> for SaTokenLayer {
    type Service = SaTokenMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        SaTokenMiddleware {
            inner,
            guard: self.guard.clone(),
        }
    }
}

/// [`SaTokenLayer`] 产生的服务 | The service produced by [`SaTokenLayer`]
#[derive(Debug, Clone)]
pub struct SaTokenMiddleware<S> {
    inner: S,
    guard: RequestGuard,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for SaTokenMiddleware<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
    ResBody: From<Vec<u8>> + Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<ReqBody>) -> Self::Future {
        let mut inner = take_ready(&mut self.inner);
        let pending = self.guard.begin(&AxumRequestAdapter::new(&request));
        Box::pin(async move {
            match pending.finish().await {
                Ok(context) => {
                    store_context(request.extensions_mut(), &context);
                    SaTokenContext::scope(context, async move { inner.call(request).await }).await
                }
                Err(error) => Ok(http_response_for(&error)),
            }
        })
    }
}

/// 要求登录；放在 [`SaTokenLayer`] 内层 | Requires a login; goes inside a [`SaTokenLayer`]
#[derive(Debug, Clone, Default)]
pub struct SaCheckLoginLayer;

impl SaCheckLoginLayer {
    /// 创建 | Create
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl<S> Layer<S> for SaCheckLoginLayer {
    type Service = SaCheckLoginMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        SaCheckLoginMiddleware { inner }
    }
}

/// [`SaCheckLoginLayer`] 产生的服务 | The service produced by [`SaCheckLoginLayer`]
#[derive(Debug, Clone)]
pub struct SaCheckLoginMiddleware<S> {
    inner: S,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for SaCheckLoginMiddleware<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
    ResBody: From<Vec<u8>> + Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<ReqBody>) -> Self::Future {
        let mut inner = take_ready(&mut self.inner);
        let context = stored_or_current(request.extensions().get().cloned());
        Box::pin(async move {
            match context.require_login().await {
                Ok(_) => inner.call(request).await,
                Err(error) => Ok(http_response_for(&error)),
            }
        })
    }
}

macro_rules! grant_layer {
    ($(#[$doc:meta])* $layer:ident, $(#[$svc_doc:meta])* $service:ident, $check:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone)]
        pub struct $layer {
            grant: Arc<str>,
        }

        impl $layer {
            /// 指定名称 | Give its name
            pub fn new(grant: impl Into<String>) -> Self {
                Self {
                    grant: grant.into().into(),
                }
            }
        }

        impl<S> Layer<S> for $layer {
            type Service = $service<S>;

            fn layer(&self, inner: S) -> Self::Service {
                $service {
                    inner,
                    grant: self.grant.clone(),
                }
            }
        }

        $(#[$svc_doc])*
        #[derive(Debug, Clone)]
        pub struct $service<S> {
            inner: S,
            grant: Arc<str>,
        }

        impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for $service<S>
        where
            S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
            S::Future: Send + 'static,
            ReqBody: Send + 'static,
            ResBody: From<Vec<u8>> + Send + 'static,
        {
            type Response = S::Response;
            type Error = S::Error;
            type Future = BoxFuture<Self::Response, Self::Error>;

            fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
                self.inner.poll_ready(cx)
            }

            fn call(&mut self, request: Request<ReqBody>) -> Self::Future {
                let mut inner = take_ready(&mut self.inner);
                let grant = self.grant.clone();
                let context = stored_or_current(request.extensions().get().cloned());
                Box::pin(async move {
                    match context.$check(&grant).await {
                        Ok(()) => inner.call(request).await,
                        Err(error) => Ok(http_response_for(&error)),
                    }
                })
            }
        }
    };
}

grant_layer!(
    /// 要求权限；放在 [`SaTokenLayer`] 内层。未登录返回 401，没有权限返回 403。
    /// Requires a permission; goes inside a [`SaTokenLayer`]. Answers 401 when not logged in
    /// and 403 without the permission.
    SaCheckPermissionLayer,
    /// [`SaCheckPermissionLayer`] 产生的服务 | The service produced by [`SaCheckPermissionLayer`]
    SaCheckPermissionMiddleware,
    require_permission
);
grant_layer!(
    /// 要求角色；放在 [`SaTokenLayer`] 内层。未登录返回 401，没有角色返回 403。
    /// Requires a role; goes inside a [`SaTokenLayer`]. Answers 401 when not logged in and 403
    /// without the role.
    SaCheckRoleLayer,
    /// [`SaCheckRoleLayer`] 产生的服务 | The service produced by [`SaCheckRoleLayer`]
    SaCheckRoleMiddleware,
    require_role
);
