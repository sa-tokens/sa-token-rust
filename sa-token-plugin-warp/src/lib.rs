//! # sa-token-plugin-warp
//!
//! sa-token 的 Warp 集成。特性 **`warp-03`**（默认）对应 Warp 0.3。
//! Warp integration of sa-token. Feature **`warp-03`** (default) selects Warp 0.3.
//!
//! Warp 的过滤器无法为其他过滤器建立上下文。需要 `StpUtil::*_current` 或 `#[sa_check_*]`
//! 宏时，用 [`sa_token_filter`] 取得 [`TokenData`]，并在 [`TokenData::scope`] 中运行处理函数。
//!
//! A warp filter cannot establish a context for other filters. For `StpUtil::*_current` or the
//! `#[sa_check_*]` macros, take [`TokenData`] from [`sa_token_filter`] and run the handler in
//! [`TokenData::scope`].
//!
//! ```rust,ignore
//! use std::sync::Arc;
//! use sa_token_plugin_warp::{
//!     MemoryStorage, SaTokenState, TokenData, handle_sa_rejection, sa_token_filter,
//!     with_permission,
//! };
//! use warp::Filter;
//!
//! let state = SaTokenState::builder()
//!     .storage(Arc::new(MemoryStorage::new()))
//!     .timeout(7200)
//!     .build();
//! let me = warp::path!("me")
//!     .and(sa_token_filter(state.clone(), None))
//!     .and_then(|auth: TokenData| async move { auth.scope(user_info()).await });
//! let admin = warp::path!("admin")
//!     .and(with_permission(state, "admin:access"))
//!     .map(|| "admin");
//! let routes = me.or(admin).recover(handle_sa_rejection);
//! ```

#[cfg(not(feature = "warp-03"))]
compile_error!("sa-token-plugin-warp: enable feature `warp-03` (default)");

#[cfg(feature = "warp-03")]
pub mod adapter;
#[cfg(feature = "warp-03")]
mod filter;
#[cfg(feature = "warp-03")]
mod legacy;
#[cfg(feature = "warp-03")]
mod rejection;

#[cfg(feature = "warp-03")]
pub use adapter::{WarpRequestAdapter, WarpResponseAdapter};
#[cfg(feature = "warp-03")]
pub use filter::{
    TokenData, extract_login_id, extract_optional_token_value, extract_token_from_request,
    extract_token_value, require_auth, require_permission, require_role, sa_check_login,
    sa_check_login_filter, sa_check_permission, sa_check_role, sa_token_filter, with_auth,
    with_permission, with_role,
};
#[cfg(feature = "warp-03")]
#[expect(deprecated, reason = "kept for existing users")]
pub use legacy::{sa_token_cleanup, sa_token_layer, with_sa_token_scope};
#[cfg(feature = "warp-03")]
pub use rejection::{
    SaTokenRejection, handle_rejection, handle_sa_rejection, sa_token_error_response,
};

pub use sa_token_plugin_common as common;
sa_token_plugin_common::export_common!();

/// 编译 README 中的示例 | Compiles the README example
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
