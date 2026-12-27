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
    ProtectedRouter, SaCheckLoginLayer, SaCheckLoginMiddleware, SaCheckPermissionLayer,
    SaCheckPermissionMiddleware, SaCheckRoleLayer, SaCheckRoleMiddleware, SaTokenLayer,
    SaTokenMiddleware,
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

/// 可以作为处理函数错误类型的 [`SaTokenError`]，配合 `#[sa_check_*]` 使用。
///
/// axum 要求错误类型实现 `IntoResponse`，而 [`SaTokenError`] 属于不依赖任何框架的核心库，没有
/// 实现它，所以处理函数不能直接返回 `SaTokenResult`。
///
/// A [`SaTokenError`] usable as the error of a handler, for use with `#[sa_check_*]`. axum
/// requires errors to implement `IntoResponse`, which the framework-independent core type does
/// not, so a handler cannot return `SaTokenResult` directly.
///
/// ```rust
/// use sa_token_plugin_axum::{SaTokenRejection, sa_check_login};
///
/// #[sa_check_login]
/// async fn me() -> Result<&'static str, SaTokenRejection> {
///     Ok("me")
/// }
/// # let _: axum::Router = axum::Router::new().route("/me", axum::routing::get(me));
/// ```
#[cfg(feature = "axum-08")]
#[derive(Debug)]
pub struct SaTokenRejection(pub SaTokenError);

#[cfg(feature = "axum-08")]
impl From<SaTokenError> for SaTokenRejection {
    fn from(error: SaTokenError) -> Self {
        Self(error)
    }
}

#[cfg(feature = "axum-08")]
impl axum::response::IntoResponse for SaTokenRejection {
    fn into_response(self) -> axum::response::Response {
        sa_token_error_response(&self.0)
    }
}

/// 编译 README 中的示例 | Compiles the README example
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
