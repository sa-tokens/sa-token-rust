//! # sa-token-plugin-rocket
//!
//! sa-token 的 Rocket 集成。特性 **`rocket-05`**（默认，旧名 `v05`）对应 Rocket 0.5。
//! Rocket integration of sa-token. Feature **`rocket-05`** (default, formerly `v05`) selects
//! Rocket 0.5.
//!
//! Rocket 的 Fairing 只在处理函数之前运行，无法包裹它，因此仅靠 Fairing 无法为
//! `StpUtil::*_current` 和 `#[sa_check_*]` 宏提供上下文。需要上下文的路由用
//! [`SaTokenRoutes::with_sa_token`] 挂载；未包装的路由上，这些 API 一律返回未登录。守卫
//! （[`LoginIdGuard`]、[`SaCtx`] 等）直接读取请求，在任何路由上都可用。
//!
//! Rocket fairings run before a handler and cannot wrap it, so a fairing alone cannot provide
//! a context for `StpUtil::*_current` or the `#[sa_check_*]` macros. Mount the routes that need
//! one through [`SaTokenRoutes::with_sa_token`]; on other routes those APIs report "not logged
//! in". The guards ([`LoginIdGuard`], [`SaCtx`], …) read the request and work on any route.
//!
//! ```rust,ignore
//! rocket::build()
//!     .attach(SaTokenLayer::new(state.clone()))
//!     .mount("/", routes![me, admin].with_sa_token(&state))
//! ```

#[cfg(not(feature = "rocket-05"))]
compile_error!("sa-token-plugin-rocket: enable feature `rocket-05` (default)");

#[cfg(feature = "rocket-05")]
pub mod adapter;
#[cfg(feature = "rocket-05")]
mod extractor;
#[cfg(feature = "rocket-05")]
mod fairing;
#[cfg(feature = "rocket-05")]
mod request;

#[cfg(feature = "rocket-05")]
pub use adapter::{RocketRequestAdapter, RocketResponseAdapter};
#[cfg(feature = "rocket-05")]
pub use extractor::{AuthError, LoginIdGuard, OptionalSaTokenGuard, SaCtx, SaTokenGuard};
#[cfg(feature = "rocket-05")]
pub use fairing::{
    SaCheckLoginFairing, SaCheckLoginMiddleware, SaCheckPermissionFairing,
    SaCheckPermissionMiddleware, SaCheckRoleFairing, SaCheckRoleMiddleware, SaTokenFairing,
    SaTokenLayer, sa_token_error_response,
};
#[cfg(feature = "rocket-05")]
pub use request::SaTokenRoutes;

pub use sa_token_plugin_common as common;
sa_token_plugin_common::export_common!();

/// 编译 README 中的示例 | Compiles the README example
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
