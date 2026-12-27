//! Tower 中间件 | Tower middleware

use std::convert::Infallible;
use std::mem;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::Router;
use axum::body::Body;
use axum::routing::IntoMakeService;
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

impl SaTokenLayer {
    /// 保护整个应用，与路由的注册顺序无关。
    ///
    /// axum 的 `Router::layer` 只对**之前**注册的路由生效，之后添加的路由不经过鉴权，也没有
    /// 任何提示。这里包住整个 `Router`，返回值不能再添加路由，从而避免遗漏。
    ///
    /// Protect a whole application whatever the order of its routes. `Router::layer` in axum
    /// only covers routes added *before* it and silently leaves later ones unprotected. This
    /// wraps the finished `Router`; no route can be added to the result.
    ///
    /// ```rust,no_run
    /// # use std::sync::Arc;
    /// # use axum::{Router, routing::get};
    /// # use sa_token_plugin_axum::*;
    /// # async fn run() -> std::io::Result<()> {
    /// # let state = SaTokenState::builder().storage(Arc::new(MemoryStorage::new())).build();
    /// let rules = PathAuthConfig::new().include(vec!["/api/**".into()]);
    /// let app = Router::new().route("/api/me", get(|| async { "me" }));
    /// let app = SaTokenLayer::with_path_auth(state, rules).protect(app);
    /// axum::serve(
    ///     tokio::net::TcpListener::bind("127.0.0.1:3000").await?,
    ///     app.into_make_service(),
    /// )
    /// .await
    /// # }
    /// ```
    #[must_use]
    pub fn protect(self, router: Router) -> ProtectedRouter {
        // 用 `Router::layer` 而不是包在外面：中间件要在路由匹配之后运行，才知道命中了哪条路由，
        // 否则 `#[sa_ignore("/user/{id}")]` 会连带放行 `/user/admin`。
        // `Router::layer` rather than wrapping from outside: the middleware must run after
        // routing to know the matched route, or `#[sa_ignore("/user/{id}")]` would exempt
        // `/user/admin` too.
        ProtectedRouter {
            router: router.layer(self),
        }
    }
}

/// [`SaTokenLayer::protect`] 的结果，不能再添加路由。
/// The result of [`SaTokenLayer::protect`]; no route can be added to it.
#[derive(Debug, Clone)]
pub struct ProtectedRouter {
    router: Router,
}

impl ProtectedRouter {
    /// 转为 `axum::serve` 接受的类型 | Convert into what `axum::serve` accepts
    #[must_use]
    pub fn into_make_service(self) -> IntoMakeService<Router> {
        self.router.into_make_service()
    }
}

impl Service<Request<Body>> for ProtectedRouter {
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = <Router as Service<Request<Body>>>::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        <Router as Service<Request<Body>>>::poll_ready(&mut self.router, cx)
    }

    fn call(&mut self, request: Request<Body>) -> Self::Future {
        self.router.call(request)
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
