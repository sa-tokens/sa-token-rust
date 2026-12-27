//! # sa-token-plugin-poem
//!
//! sa-token 的 Poem 集成。特性 **`poem-03`**（默认）对应 Poem 3.x。
//! Poem integration of sa-token. Feature **`poem-03`** (default) selects Poem 3.x.
//!
//! ```rust,ignore
//! use std::sync::Arc;
//! use poem::{EndpointExt, Route, get, handler};
//! use sa_token_plugin_poem::{
//!     MemoryStorage, PathAuthConfig, SaTokenExtractor, SaTokenLayer, SaTokenState,
//! };
//!
//! #[handler]
//! fn me(login: SaTokenExtractor) -> String {
//!     login.login_id().to_string()
//! }
//!
//! let state = SaTokenState::builder()
//!     .storage(Arc::new(MemoryStorage::new()))
//!     .timeout(7200)
//!     .build();
//! let rules = PathAuthConfig::new().include(vec!["/api/**".into()]);
//! let app = Route::new()
//!     .at("/api/me", get(me))
//!     .with(SaTokenLayer::with_path_auth(state, rules));
//! ```

#[cfg(not(feature = "poem-03"))]
compile_error!("sa-token-plugin-poem: enable feature `poem-03` (default)");

#[cfg(feature = "poem-03")]
pub mod adapter;
#[cfg(feature = "poem-03")]
mod extractor;
#[cfg(feature = "poem-03")]
mod middleware;

#[cfg(feature = "poem-03")]
pub use adapter::{PoemRequestAdapter, PoemResponseAdapter};
#[cfg(feature = "poem-03")]
pub use extractor::{LoginIdExtractor, OptionalSaTokenExtractor, SaTokenExtractor};
#[cfg(feature = "poem-03")]
pub use middleware::{
    GuardEndpoint, SaCheckLoginMiddleware, SaCheckPermissionMiddleware, SaCheckRoleMiddleware,
    SaTokenLayer, SaTokenMiddleware, extract_token_from_request, sa_token_error,
    sa_token_error_response,
};

pub use sa_token_plugin_common as common;
sa_token_plugin_common::export_common!();

/// 编译 README 中的示例 | Compiles the README example
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
