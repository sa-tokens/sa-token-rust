//! # sa-token-plugin-ntex
//!
//! sa-token 的 Ntex 集成。特性 **`ntex-2`**（默认，旧名 `v212`）对应 ntex 2.x。
//! Ntex integration of sa-token. Feature **`ntex-2`** (default, formerly `v212`) selects
//! ntex 2.x.
//!
//! ```rust,ignore
//! use std::sync::Arc;
//! use ntex::web;
//! use sa_token_plugin_ntex::{LoginIdExtractor, MemoryStorage, SaCheckLoginMiddleware, SaTokenState};
//!
//! async fn me(req: web::HttpRequest) -> String {
//!     LoginIdExtractor::from_request(&req).0.unwrap_or_default()
//! }
//!
//! let state = SaTokenState::builder()
//!     .storage(Arc::new(MemoryStorage::new()))
//!     .build();
//! web::App::new()
//!     .wrap(SaCheckLoginMiddleware::new(state))
//!     .route("/me", web::get().to(me));
//! ```

#[cfg(not(feature = "ntex-2"))]
compile_error!("sa-token-plugin-ntex: enable feature `ntex-2` (default)");

#[cfg(feature = "ntex-2")]
pub mod adapter;
#[cfg(feature = "ntex-2")]
mod extractor;
#[cfg(feature = "ntex-2")]
mod middleware;

#[cfg(feature = "ntex-2")]
pub use adapter::{NtexRequestAdapter, NtexResponseAdapter};
#[cfg(feature = "ntex-2")]
pub use extractor::{LoginIdExtractor, OptionalSaTokenExtractor, SaTokenExtractor};
#[cfg(feature = "ntex-2")]
#[expect(deprecated, reason = "kept for existing users")]
pub use middleware::{AuthMiddleware, PermissionMiddleware};
#[cfg(feature = "ntex-2")]
pub use middleware::{
    GuardService, SaCheckLoginMiddleware, SaCheckPermissionMiddleware, SaCheckRoleMiddleware,
    SaTokenLayer, SaTokenMiddleware, sa_token_error, sa_token_error_response,
};

pub use sa_token_plugin_common as common;
sa_token_plugin_common::export_common!();

/// 编译 README 中的示例 | Compiles the README example
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
