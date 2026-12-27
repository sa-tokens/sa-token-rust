//! # sa-token-plugin-actix-web
//!
//! sa-token 的 Actix-web 集成。特性 **`actix-4`**（默认，旧名 `v4`）对应 actix-web 4.x。
//! Actix-web integration of sa-token. Feature **`actix-4`** (default, formerly `v4`) selects
//! actix-web 4.x.
//!
//! ```rust,ignore
//! use std::sync::Arc;
//! use actix_web::{App, HttpServer, web};
//! use sa_token_plugin_actix_web::{LoginIdExtractor, MemoryStorage, SaTokenLayer, SaTokenState};
//!
//! async fn me(LoginIdExtractor(id): LoginIdExtractor) -> String { id }
//!
//! let state = SaTokenState::builder()
//!     .storage(Arc::new(MemoryStorage::new()))
//!     .build();
//! HttpServer::new(move || {
//!     App::new()
//!         .wrap(SaTokenLayer::new(state.clone()))
//!         .route("/me", web::get().to(me))
//! });
//! ```

#[cfg(not(feature = "actix-4"))]
compile_error!("sa-token-plugin-actix-web: enable feature `actix-4` (default)");

#[cfg(feature = "actix-4")]
pub mod adapter;
#[cfg(feature = "actix-4")]
mod extractor;
#[cfg(feature = "actix-4")]
mod middleware;

#[cfg(feature = "actix-4")]
pub use adapter::{ActixRequestAdapter, ActixResponseAdapter};
#[cfg(feature = "actix-4")]
pub use extractor::{LoginIdExtractor, OptionalSaTokenExtractor, SaTokenExtractor};
#[cfg(feature = "actix-4")]
pub use middleware::{
    GuardService, SaCheckLoginMiddleware, SaCheckPermissionMiddleware, SaCheckRoleMiddleware,
    SaTokenLayer, SaTokenMiddleware, extract_token_from_request, sa_token_error,
    sa_token_error_response,
};

pub use sa_token_plugin_common as common;
sa_token_plugin_common::export_common!();

/// 共享给处理函数的状态 | State shared with handlers
#[cfg(feature = "actix-4")]
pub type SaTokenData = actix_web::web::Data<SaTokenState>;

/// 包装为 `web::Data` | Wrap as `web::Data`
#[cfg(feature = "actix-4")]
#[must_use]
pub fn into_data(state: SaTokenState) -> SaTokenData {
    SaTokenData::new(state)
}

/// 编译 README 中的示例 | Compiles the README example
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
