//! # sa-token-plugin-salvo
//!
//! sa-token 的 Salvo 集成。特性 **`salvo-079`**（默认，旧名 `v079`）对应 Salvo 0.79。
//! Salvo integration of sa-token. Feature **`salvo-079`** (default, formerly `v079`) selects
//! Salvo 0.79.
//!
//! ```rust,ignore
//! use std::sync::Arc;
//! use salvo::prelude::*;
//! use sa_token_plugin_salvo::{LoginIdExtractor, MemoryStorage, SaCheckLoginMiddleware, SaTokenState};
//!
//! #[handler]
//! async fn me(req: &mut Request) -> String {
//!     LoginIdExtractor::from_request(req).map(|id| id.0).unwrap_or_default()
//! }
//!
//! let state = SaTokenState::builder()
//!     .storage(Arc::new(MemoryStorage::new()))
//!     .build();
//! let router = Router::with_path("me").hoop(SaCheckLoginMiddleware::new(state)).get(me);
//! ```

#[cfg(not(feature = "salvo-079"))]
compile_error!("sa-token-plugin-salvo: enable feature `salvo-079` (default)");

#[cfg(feature = "salvo-079")]
pub mod adapter;
#[cfg(feature = "salvo-079")]
mod extractor;
#[cfg(feature = "salvo-079")]
mod middleware;

#[cfg(feature = "salvo-079")]
pub use adapter::{SalvoRequestAdapter, SalvoResponseAdapter};
#[cfg(feature = "salvo-079")]
pub use extractor::{AuthError, LoginIdExtractor, OptionalSaTokenExtractor, SaTokenExtractor};
#[cfg(feature = "salvo-079")]
pub use middleware::{
    SaCheckLoginMiddleware, SaCheckPermissionMiddleware, SaCheckRoleMiddleware, SaTokenLayer,
    SaTokenMiddleware, auth_middleware, extract_token_from_request, permission_middleware,
    sa_token_error_response,
};

pub use sa_token_plugin_common as common;
sa_token_plugin_common::export_common!();

/// 编译 README 中的示例 | Compiles the README example
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
