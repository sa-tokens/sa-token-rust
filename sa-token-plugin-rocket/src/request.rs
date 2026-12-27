//! 请求的校验与缓存，以及为处理函数建立上下文的路由包装
//! Validating requests, caching the outcome, and wrapping routes to provide a context

use std::sync::{Mutex, PoisonError};

use rocket::route::{Handler, Outcome, Route};
use rocket::{Data, Request};
use sa_token_core::{SaTokenContext, SaTokenManager, SaTokenResult};
use sa_token_plugin_common::{RequestGuard, SaTokenState};

use crate::adapter::RocketRequestAdapter;
use crate::fairing::sa_token_error_response;

/// 本请求已建立的上下文，每个 Manager 一个 | Contexts of this request, one per manager
#[derive(Default)]
struct Contexts(Mutex<Vec<SaTokenContext>>);

impl Contexts {
    fn of(&self, manager: &SaTokenManager) -> Option<SaTokenContext> {
        let contexts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        contexts
            .iter()
            .find(|ctx| ctx.manager().is_some_and(|m| m.is_same(manager)))
            .cloned()
    }

    fn first(&self) -> Option<SaTokenContext> {
        let contexts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        contexts.first().cloned()
    }

    fn add(&self, context: SaTokenContext) {
        let mut contexts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        contexts.push(context);
    }
}

/// 检查请求；同一请求、同一 Manager 只校验一次。
/// Check a request, validating at most once per request and manager.
pub(crate) async fn check(
    request: &Request<'_>,
    guard: &RequestGuard,
) -> SaTokenResult<SaTokenContext> {
    let contexts = request.local_cache(Contexts::default);
    let adapter = RocketRequestAdapter::new(request);
    let known = contexts.of(guard.manager()?);
    let is_new = known.is_none();
    let pending = match known {
        Some(context) => SaTokenContext::sync_scope(context, || guard.begin(&adapter)),
        None => guard.begin(&adapter),
    };
    let context = pending.finish().await?;
    if is_new {
        contexts.add(context.clone());
    }
    Ok(context)
}

/// 当前请求的上下文。包装过的路由以其绑定的 Manager 为准，**不会**回落到其他 Manager 缓存在
/// 请求上的结果；未包装的路由使用 Fairing 的缓存。
///
/// The context of this request. On a wrapped route the manager bound to that route is
/// authoritative, with no fallback to what another manager cached on the request; unwrapped
/// routes use what the fairing cached.
pub(crate) fn request_context(request: &Request<'_>) -> SaTokenContext {
    SaTokenContext::try_current()
        .filter(|ctx| ctx.manager().is_some())
        .or_else(|| request.local_cache(Contexts::default).first())
        .unwrap_or_default()
}

/// 让路由处理函数在请求级 [`SaTokenContext`] 中运行。
/// Runs route handlers inside a request-scoped [`SaTokenContext`].
pub trait SaTokenRoutes {
    /// 包装全部路由，使处理函数和守卫能读到本请求的登录态。
    /// Wrap every route so that its handler and guards see the request's login.
    #[must_use]
    fn with_sa_token(self, state: &SaTokenState) -> Vec<Route>;
}

impl SaTokenRoutes for Vec<Route> {
    fn with_sa_token(mut self, state: &SaTokenState) -> Vec<Route> {
        for route in &mut self {
            route.handler = Box::new(ScopedHandler {
                inner: route.handler.clone(),
                guard: RequestGuard::authenticate(state.clone()),
            });
        }
        self
    }
}

#[derive(Clone)]
struct ScopedHandler {
    inner: Box<dyn Handler>,
    guard: RequestGuard,
}

#[rocket::async_trait]
impl Handler for ScopedHandler {
    async fn handle<'r>(&self, request: &'r Request<'_>, data: Data<'r>) -> Outcome<'r> {
        match check(request, &self.guard).await {
            Ok(context) => SaTokenContext::scope(context, self.inner.handle(request, data)).await,
            Err(error) => Outcome::Success(sa_token_error_response(&error)),
        }
    }
}
