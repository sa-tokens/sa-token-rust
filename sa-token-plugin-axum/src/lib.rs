//! # sa-token-plugin-axum
//!
//! sa-token 的 Axum 集成。特性 **`axum-08`**（默认）对应 Axum 0.8。
//! Axum integration of sa-token. Feature **`axum-08`** (default) selects Axum 0.8.
//!
//! ```rust,ignore
//! use std::sync::Arc;
//! use axum::{Router, routing::get};
//! use sa_token_plugin_axum::{
//!     LoginIdExtractor, MemoryStorage, PathAuthConfig, SaTokenLayer, SaTokenState,
//! };
//!
//! let state = SaTokenState::builder()
//!     .storage(Arc::new(MemoryStorage::new()))
//!     .timeout(7200)
//!     .build();
//! let rules = PathAuthConfig::new().include(vec!["/api/**".into()]);
//! let app: Router = Router::new()
//!     .route("/api/me", get(|LoginIdExtractor(id): LoginIdExtractor| async move { id }))
//!     .layer(SaTokenLayer::with_path_auth(state, rules));
//! ```

#[cfg(not(feature = "axum-08"))]
compile_error!("sa-token-plugin-axum: enable feature `axum-08` (default)");

pub mod adapter;
#[cfg(feature = "axum-08")]
mod extractor;
#[cfg(feature = "axum-08")]
mod layer;

pub use adapter::{AxumRequestAdapter, AxumResponseAdapter};
#[cfg(feature = "axum-08")]
pub use extractor::{LoginIdExtractor, OptionalSaTokenExtractor, SaTokenExtractor};
#[cfg(feature = "axum-08")]
pub use layer::{
    SaCheckLoginLayer, SaCheckLoginMiddleware, SaCheckPermissionLayer, SaCheckPermissionMiddleware,
    SaCheckRoleLayer, SaCheckRoleMiddleware, SaTokenLayer, SaTokenMiddleware,
};

pub use sa_token_plugin_common as common;
sa_token_plugin_common::export_common!();

/// 把错误转为响应，见 [`http_rejection_for`](common::http_rejection_for)。
/// Turn an error into a response, see [`http_rejection_for`](common::http_rejection_for).
#[cfg(feature = "axum-08")]
#[must_use]
pub fn sa_token_error_response(err: &SaTokenError) -> axum::response::Response {
    common::http_response_for(err)
}

/// 编译 README 中的示例 | Compiles the README example
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
