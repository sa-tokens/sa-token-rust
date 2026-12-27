//! 过滤器 | Filters

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use sa_token_core::{
    AuthFlowResult, PathAuthConfig, PendingAuth, SaTokenContext, SaTokenResult, TokenValue,
};
use sa_token_plugin_common::{RequestGuard, SaLoginId, SaTokenState};
use warp::http::{HeaderMap, Method};
use warp::path::FullPath;
use warp::{Filter, Rejection};

use crate::adapter::WarpRequestAdapter;
use crate::rejection::reject;

/// 鉴权所需的请求内容 | What validation needs from a request
struct Parts {
    headers: HeaderMap,
    query: String,
    path: FullPath,
    method: Method,
    remote: Option<SocketAddr>,
}

impl Parts {
    fn adapter(&self) -> WarpRequestAdapter<'_> {
        WarpRequestAdapter::new(&self.headers, &self.query)
            .with_path(self.path.as_str())
            .with_method(self.method.as_str())
            .with_remote(self.remote)
    }
}

fn parts() -> impl Filter<Extract = (Parts,), Error = Rejection> + Clone {
    let query =
        warp::query::raw().or_else(|_| async { Ok::<(String,), Rejection>((String::new(),)) });
    warp::header::headers_cloned()
        .and(query)
        .and(warp::path::full())
        .and(warp::method())
        .and(warp::addr::remote())
        .map(|headers, query, path, method, remote| Parts {
            headers,
            query,
            path,
            method,
            remote,
        })
}

/// 满足要求时给出上下文，否则拒绝 | Yields the context, or rejects if the requirement is unmet
fn guarded(
    guard: RequestGuard,
) -> impl Filter<Extract = (SaTokenContext,), Error = Rejection> + Clone {
    parts().and_then(move |parts: Parts| {
        let pending = guard.begin(&parts.adapter());
        async move { pending.finish().await.map_err(reject) }
    })
}

/// 只检查、不产出值 | Checks without yielding a value
fn check(guard: RequestGuard) -> impl Filter<Extract = (), Error = Rejection> + Clone {
    guarded(guard).map(|_| ()).untuple_one()
}

/// 本请求的鉴权结果 | The validation outcome of this request
#[derive(Debug, Clone)]
pub struct TokenData {
    /// 鉴权结果，由各提取器共享 | The outcome, shared across extractors
    pub flow: Arc<AuthFlowResult>,
}

impl TokenData {
    /// 在本请求的上下文中执行 `fut`，其中的 `StpUtil::*_current` 和 `#[sa_check_*]` 宏
    /// 能读到本请求的登录态。
    ///
    /// Run `fut` inside this request's context, so `StpUtil::*_current` and the
    /// `#[sa_check_*]` macros see the request's login.
    ///
    /// ```rust,ignore
    /// sa_token_filter(state, None)
    ///     .and(warp::path!("users" / u64))
    ///     .and_then(|auth: TokenData, id| async move {
    ///         auth.scope(async move { get_user(id).await }).await
    ///     })
    /// ```
    pub async fn scope<F: Future>(&self, fut: F) -> F::Output {
        SaTokenContext::scope(self.flow.context.clone(), fut).await
    }

    /// 路径规则要求登录时校验登录 | Check the login if the path rules require one
    async fn enforce(self) -> SaTokenResult<Self> {
        if self.flow.auth.need_auth {
            self.flow.context.require_login().await?;
        }
        Ok(self)
    }
}

/// 校验请求但**不拦截**，把结果交给处理函数。
/// Validates the request **without rejecting it** and hands the outcome to the handler.
pub fn sa_token_filter(
    state: SaTokenState,
    path_config: Option<PathAuthConfig>,
) -> impl Filter<Extract = (TokenData,), Error = Rejection> + Clone {
    let path_config = path_config.map(Arc::new);
    parts().and_then(move |parts: Parts| {
        let flow = PendingAuth::extract(&parts.adapter(), &state.manager, path_config.as_deref())
            .authenticate();
        async move {
            Ok::<_, Rejection>(TokenData {
                flow: Arc::new(flow.await),
            })
        }
    })
}

/// 同 [`sa_token_filter`]，但拒绝路径规则要求登录而未登录的请求。
/// Like [`sa_token_filter`], rejecting requests without the login that the path rules require.
#[must_use]
pub fn sa_check_login_filter(
    state: SaTokenState,
    path_config: Option<PathAuthConfig>,
) -> impl Filter<Extract = (TokenData,), Error = Rejection> + Clone {
    sa_token_filter(state, path_config)
        .and_then(|data: TokenData| async move { data.enforce().await.map_err(reject) })
}

/// 按配置取出请求携带的 token，不校验 | Take the token of a request as configured, unvalidated
#[must_use]
pub fn extract_token_from_request(
    headers: &HeaderMap,
    query: &str,
    state: &SaTokenState,
) -> Option<String> {
    let adapter = WarpRequestAdapter::new(headers, query);
    sa_token_core::extract_token_from(&adapter, state.manager.config())
}

/// 要求登录 | Requires a login
#[must_use]
pub fn with_auth(state: SaTokenState) -> impl Filter<Extract = (), Error = Rejection> + Clone {
    check(RequestGuard::require_login(state))
}

/// 要求权限 | Requires a permission
pub fn with_permission(
    state: SaTokenState,
    permission: impl Into<String> + Send + Sync + 'static,
) -> impl Filter<Extract = (), Error = Rejection> + Clone {
    check(RequestGuard::require_permission(state, permission))
}

/// 要求角色 | Requires a role
pub fn with_role(
    state: SaTokenState,
    role: impl Into<String> + Send + Sync + 'static,
) -> impl Filter<Extract = (), Error = Rejection> + Clone {
    check(RequestGuard::require_role(state, role))
}

pub use with_auth as sa_check_login;
pub use with_permission as sa_check_permission;
pub use with_role as sa_check_role;

/// 用全局 Manager 要求登录 | Requires a login through the global manager
#[must_use]
pub fn require_auth() -> impl Filter<Extract = (), Error = Rejection> + Clone {
    check(RequestGuard::global_login())
}

/// 用全局 Manager 要求权限 | Requires a permission through the global manager
pub fn require_permission(
    permission: impl Into<String> + Send + Sync + 'static,
) -> impl Filter<Extract = (), Error = Rejection> + Clone {
    check(RequestGuard::global_permission(permission))
}

/// 用全局 Manager 要求角色 | Requires a role through the global manager
pub fn require_role(
    role: impl Into<String> + Send + Sync + 'static,
) -> impl Filter<Extract = (), Error = Rejection> + Clone {
    check(RequestGuard::global_role(role))
}

/// 用全局 Manager 校验并给出当前 token；未登录时拒绝。
/// Validates through the global manager and yields the current token, or rejects.
#[must_use]
pub fn extract_token_value() -> impl Filter<Extract = (TokenValue,), Error = Rejection> + Clone {
    guarded(RequestGuard::global_login()).and_then(|context: SaTokenContext| async move {
        let info = context.require_login().await.map_err(reject)?;
        Ok::<_, Rejection>(info.token.clone())
    })
}

/// 用全局 Manager 校验并给出当前账号 ID；未登录时拒绝。
/// Validates through the global manager and yields the current login id, or rejects.
#[must_use]
pub fn extract_login_id() -> impl Filter<Extract = (SaLoginId,), Error = Rejection> + Clone {
    guarded(RequestGuard::global_login()).and_then(|context: SaTokenContext| async move {
        let info = context.require_login().await.map_err(reject)?;
        Ok::<_, Rejection>(SaLoginId(info.login_id.to_string()))
    })
}

/// 同 [`extract_token_value`]，未登录时给出 `None`。
/// Like [`extract_token_value`], yielding `None` when not logged in.
#[must_use]
pub fn extract_optional_token_value()
-> impl Filter<Extract = (Option<TokenValue>,), Error = Infallible> + Clone {
    extract_token_value()
        .map(Some)
        .or_else(|_| async { Ok::<(Option<TokenValue>,), Infallible>((None,)) })
}
