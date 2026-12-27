//! # sa-token-plugin-gotham
//!
//! sa-token 的 Gotham 集成。特性 **`gotham-07`**（默认，旧名 `v074`）对应 Gotham 0.7。
//! Gotham integration of sa-token. Feature **`gotham-07`** (default, formerly `v074`) selects
//! Gotham 0.7.
//!
//! ```rust,ignore
//! use std::sync::Arc;
//! use gotham::pipeline::{single_middleware, single_pipeline};
//! use gotham::router::{build_router, builder::*};
//! use gotham::state::State;
//! use sa_token_plugin_gotham::{
//!     LoginIdExtractor, MemoryStorage, SaCheckLoginMiddleware, SaTokenState,
//! };
//!
//! fn me(state: State) -> (State, String) {
//!     let id = LoginIdExtractor::from_state(&state).0.unwrap_or_default();
//!     (state, id)
//! }
//!
//! let state = SaTokenState::builder()
//!     .storage(Arc::new(MemoryStorage::new()))
//!     .build();
//! let (chain, pipelines) = single_pipeline(single_middleware(SaCheckLoginMiddleware::new(state)));
//! let router = build_router(chain, pipelines, |route| route.get("/me").to(me));
//! ```

#[cfg(not(feature = "gotham-07"))]
compile_error!("sa-token-plugin-gotham: enable feature `gotham-07` (default)");

#[cfg(feature = "gotham-07")]
pub mod adapter;
#[cfg(feature = "gotham-07")]
mod extractor;
#[cfg(feature = "gotham-07")]
mod middleware;
#[cfg(feature = "gotham-07")]
mod wrapper;

#[cfg(feature = "gotham-07")]
pub use adapter::{GothamRequestAdapter, GothamResponseAdapter};
#[cfg(feature = "gotham-07")]
pub use extractor::{LoginIdExtractor, OptionalSaTokenExtractor, SaTokenExtractor};
#[cfg(feature = "gotham-07")]
#[expect(deprecated, reason = "kept for existing users")]
pub use middleware::{AuthMiddleware, PermissionMiddleware};
#[cfg(feature = "gotham-07")]
pub use middleware::{
    SaCheckLoginMiddleware, SaCheckPermissionMiddleware, SaCheckRoleMiddleware, SaTokenLayer,
    SaTokenMiddleware, sa_token_error_response,
};
#[cfg(feature = "gotham-07")]
pub use wrapper::{ContextWrapper, LoginIdWrapper, TokenValueWrapper};

pub use sa_token_plugin_common as common;
sa_token_plugin_common::export_common!();

/// 编译 README 中的示例 | Compiles the README example
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
