//! 已弃用的过滤器 | Deprecated filters

use std::convert::Infallible;

use sa_token_plugin_common::SaTokenState;
use warp::{Filter, Rejection, Reply};

use crate::filter::{TokenData, sa_token_filter};

/// 已弃用：空操作。warp 的过滤器无法为其他过滤器建立上下文，请使用 [`TokenData::scope`]。
/// Deprecated no-op: a warp filter cannot establish a context for other filters. Use
/// [`TokenData::scope`].
#[deprecated(
    since = "0.2.2",
    note = "no-op; use `sa_token_filter` + `TokenData::scope`"
)]
pub fn sa_token_layer() -> impl Filter<Extract = impl Reply, Error = Infallible> + Clone {
    warp::any().map(warp::reply)
}

/// 已弃用：空操作。上下文随 [`TokenData::scope`] 结束自动释放。
/// Deprecated no-op: the context is dropped when [`TokenData::scope`] ends.
#[deprecated(
    since = "0.2.2",
    note = "no-op; use `sa_token_filter` + `TokenData::scope`"
)]
pub fn sa_token_cleanup() -> impl Filter<Extract = impl Reply, Error = Infallible> + Clone {
    warp::any().map(warp::reply)
}

/// 已弃用：`inner` 会在上下文建立**之前**执行完，其中的宏一律返回未登录。
/// 请改用 [`TokenData::scope`]。
///
/// Deprecated: `inner` finishes *before* any context could exist, so macros inside it always
/// report "not logged in". Use [`TokenData::scope`].
#[deprecated(
    since = "0.2.2",
    note = "`inner` never sees the context; use `sa_token_filter` + `TokenData::scope`"
)]
pub fn with_sa_token_scope<F, T>(
    state: SaTokenState,
    inner: F,
) -> impl Filter<Extract = (T,), Error = Rejection> + Clone
where
    F: Filter<Extract = (T,), Error = Rejection> + Clone + Send + Sync + 'static,
    T: Send + 'static,
{
    sa_token_filter(state, None)
        .and(inner)
        .map(|_: TokenData, value: T| value)
}
