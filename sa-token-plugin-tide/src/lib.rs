//! # sa-token-plugin-tide
//!
//! sa-token 的 Tide 集成。特性 **`tide-017`**（默认）对应 Tide 0.17。
//! Tide integration of sa-token. Feature **`tide-017`** (default) selects Tide 0.17.
//!
//! ```rust,ignore
//! use std::sync::Arc;
//! use sa_token_plugin_tide::{LoginIdExtractor, MemoryStorage, SaCheckLoginMiddleware, SaTokenState};
//!
//! let state = SaTokenState::builder()
//!     .storage(Arc::new(MemoryStorage::new()))
//!     .timeout(7200)
//!     .build();
//! let mut app = tide::new();
//! app.at("/me").with(SaCheckLoginMiddleware::new(state)).get(|req: tide::Request<()>| async move {
//!     match LoginIdExtractor::from_request(&req) {
//!         Ok(id) => Ok(id.0.into()),
//!         Err(error) => Ok(error.to_response()),
//!     }
//! });
//! ```

#[cfg(not(feature = "tide-017"))]
compile_error!("sa-token-plugin-tide: enable feature `tide-017` (default)");

#[cfg(feature = "tide-017")]
pub mod adapter;
#[cfg(feature = "tide-017")]
mod extractor;
#[cfg(feature = "tide-017")]
mod middleware;

#[cfg(feature = "tide-017")]
pub use adapter::{TideRequestAdapter, TideResponseAdapter};
#[cfg(feature = "tide-017")]
pub use extractor::{AuthError, LoginIdExtractor, OptionalSaTokenExtractor, SaTokenExtractor};
#[cfg(feature = "tide-017")]
#[expect(deprecated, reason = "kept for existing users")]
pub use middleware::{AuthMiddleware, PermissionMiddleware};
#[cfg(feature = "tide-017")]
pub use middleware::{
    SaCheckLoginMiddleware, SaCheckPermissionMiddleware, SaCheckRoleMiddleware, SaTokenLayer,
    SaTokenMiddleware, extract_token_from_request, sa_token_error_response,
};

pub use sa_token_plugin_common as common;
sa_token_plugin_common::export_common!();

/// 编译 README 中的示例 | Compiles the README example
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
