//! # sa-token-plugin-tonic
//!
//! sa-token 的 Tonic gRPC 集成。特性 **`tonic-012`**（默认）对应 Tonic 0.12。
//! Tonic gRPC integration of sa-token. Feature **`tonic-012`** (default) selects Tonic 0.12.
//!
//! 推荐使用 Tower 层 [`SaTokenGrpcLayer`]：它为处理函数建立上下文，`StpUtil::*_current` 和
//! `#[sa_check_*]` 宏都可用。[`GrpcServerInterceptor`] 是不能使用 Tower 层时的备选。
//!
//! Prefer the Tower layer [`SaTokenGrpcLayer`]: it provides the context to handlers, so
//! `StpUtil::*_current` and the `#[sa_check_*]` macros work. [`GrpcServerInterceptor`] is the
//! alternative where a Tower layer cannot be used.
//!
//! ```rust,ignore
//! use std::sync::Arc;
//! use sa_token_plugin_tonic::{MemoryStorage, PathAuthConfig, SaTokenGrpcLayer, SaTokenState};
//!
//! let state = SaTokenState::builder()
//!     .storage(Arc::new(MemoryStorage::new()))
//!     .timeout(7200)
//!     .build();
//! let rules = PathAuthConfig::new()
//!     .include(vec!["/auth.AuthService/**".to_string()])
//!     .exclude(vec!["/auth.AuthService/Login".to_string()]);
//! tonic::transport::Server::builder().layer(SaTokenGrpcLayer::with_path_auth(state, rules));
//! ```

#[cfg(not(feature = "tonic-012"))]
compile_error!("sa-token-plugin-tonic: enable feature `tonic-012` (default)");

#[cfg(feature = "tonic-012")]
pub mod adapter;
#[cfg(feature = "tonic-012")]
mod interceptor;
#[cfg(feature = "tonic-012")]
mod layer;
#[cfg(feature = "tonic-012")]
mod status;

#[cfg(feature = "tonic-012")]
pub use adapter::{TonicRequestAdapter, TonicResponseAdapter};
#[cfg(feature = "tonic-012")]
pub use interceptor::{
    GrpcServerInterceptor, SaTokenBearerToken, SaTokenGrpcPath, check_permission,
    check_permissions, check_role, check_roles, get_bearer_token_from_request,
    get_login_id_from_request, validate_token_from_request,
};
#[cfg(feature = "tonic-012")]
pub use layer::{
    SaCheckLoginMiddleware, SaCheckPermissionMiddleware, SaCheckRoleMiddleware, SaTokenGrpcLayer,
    SaTokenGrpcMiddleware, SaTokenLayer,
};
#[cfg(feature = "tonic-012")]
pub use status::{AuthError, PermissionError, sa_token_status};

pub use sa_token_plugin_common as common;
sa_token_plugin_common::export_common!();
/// [`SaLoginId`] 的旧名字 | The older name of [`SaLoginId`]
pub use sa_token_plugin_common::SaLoginId as SaTokenLoginId;
