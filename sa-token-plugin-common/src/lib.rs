//! # sa-token-plugin-common
//!
//! 所有框架插件共用的部分，不含任何框架类型：
//! Parts shared by every framework plugin, free of framework types:
//!
//! - [`SaTokenState`]：应用状态 | application state;
//! - [`RequestGuard`]：中间件的鉴权逻辑 | what a middleware does;
//! - [`RequestView`] 与 [`impl_sa_request!`]：适配框架请求 | adapting framework requests;
//! - [`http_rejection_for`]：错误到响应的统一映射 | the one mapping from errors to responses.

pub mod ext;
pub mod guard;
pub mod rejection;
pub mod request;
pub mod state;

pub use ext::{ExtensionStore, SaLoginId, store_context};
pub use guard::{
    Guarded, PendingRequest, RequestGuard, current_login, known_login, stored_or_current,
};
pub use rejection::{
    CONTENT_TYPE_JSON, SaTokenHttpStatus, WWW_AUTHENTICATE, forbidden_json, forbidden_role_json,
    http_rejection_for, http_response_for, safe_required_json, service_unavailable_json,
    unauthorized_basic_json, unauthorized_json, write_json_body, www_authenticate_basic,
};
pub use request::{RequestView, full_path};
pub use state::{SaTokenState, SaTokenStateBuilder};

pub use sa_token_adapter;
pub use sa_token_core;
pub use sa_token_macro;
#[cfg(feature = "database")]
pub use sa_token_storage_database;
#[cfg(feature = "memory")]
pub use sa_token_storage_memory;
#[cfg(feature = "redis")]
pub use sa_token_storage_redis;

/// 在插件 crate 的根部导出应用需要的类型、宏和存储后端，使应用只依赖一个插件 crate。
/// Export the types, macros and storage backends an application needs from the root of a
/// plugin crate, so that it depends on that one crate only.
#[macro_export]
macro_rules! export_common {
    () => {
        #[doc(no_inline)]
        pub use $crate::sa_token_adapter::{
            self,
            context::{CookieOptions, SaRequest, SaResponse, SameSite},
            storage::SaStorage,
        };
        #[doc(no_inline)]
        pub use $crate::sa_token_core::{
            self, AuthFailureKind, AuthFlowResult, AuthResult, BackgroundCleanupTask,
            CleanupConfig, IssuedLogin, JwtAlgorithm, JwtClaims, JwtManager, LifecycleHook,
            LoggingListener, LoginId, LoginRequest, NonceManager, PathAuthConfig, PendingAuth,
            RefreshTokenManager, RequestAuthMeta, RequestSign, SaLogic, SaSession, SaTerminalInfo,
            SaTokenConfig, SaTokenContext, SaTokenContextBuilder, SaTokenError, SaTokenEvent,
            SaTokenEventBus, SaTokenEventType, SaTokenListener, SaTokenManager, SaTokenResult,
            StpInterface, StpUtil, TempTokenManager, TempTokenRecord, TokenBuilder, TokenInfo,
            TokenValue, apply_token_prefix, config::TokenStyle, delete_token_cookie, error,
            extract_token, extract_token_from, generate_unique, intern_login_type, match_any,
            match_path, need_auth, read_token, run_auth_flow, token, write_token_cookie,
        };
        #[doc(no_inline)]
        pub use $crate::sa_token_macro::{
            sa_check_disable, sa_check_http_basic, sa_check_login, sa_check_or,
            sa_check_permission, sa_check_permissions_and, sa_check_permissions_or, sa_check_role,
            sa_check_roles_and, sa_check_roles_or, sa_check_safe, sa_check_same_token,
            sa_check_terminal, sa_ignore,
        };
        #[doc(no_inline)]
        pub use $crate::{SaLoginId, SaTokenState, SaTokenStateBuilder};

        #[cfg(feature = "database")]
        #[doc(no_inline)]
        pub use $crate::sa_token_storage_database::DatabaseStorage;
        #[cfg(feature = "memory")]
        #[doc(no_inline)]
        pub use $crate::sa_token_storage_memory::MemoryStorage;
        #[cfg(feature = "redis")]
        #[doc(no_inline)]
        pub use $crate::sa_token_storage_redis::{RedisConfig, RedisStorage};
    };
}

/// 编译 README 中的示例 | Compiles the README example
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
