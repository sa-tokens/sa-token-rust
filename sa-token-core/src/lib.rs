// Author: 金书记
//
//! # sa-token-core
//!
//! sa-token-rust 的核心库，提供与框架无关的认证授权功能
//!
//! ## 主要功能
//!
//! - Token 管理：生成、验证、刷新
//! - Session 管理：会话存储与管理
//! - 权限验证：基于角色/权限的访问控制
//! - 账号管理：登录、登出、踢人下线、封禁等
//!
//! ## 使用示例
//!
//! ```rust,ignore
//! use sa_token_core::SaTokenManager;
//!
//! let manager = SaTokenManager::new(storage, config);
//! let token = manager.login("user_123").await?;
//! ```

pub mod builder;
pub mod cleanup;
pub mod codec;
pub mod config;
pub mod context;
pub mod crypto;
pub mod dao;
pub mod disable;
pub mod event;
pub mod guard;
pub mod keys;
pub mod permission;
#[deprecated(since = "0.3.0", note = "import from the crate root instead")]
pub mod prelude;
#[doc(hidden)]
pub mod redact;
pub mod refresh;
pub mod repository;
pub mod router;
pub mod safe;
pub mod service;
pub mod session;
pub mod stp_interface;
pub mod stp_logic;
pub mod token;
pub mod token_io;
pub mod util;

pub mod error;
mod manager;

pub use builder::SaTokenConfigBuilder;
pub use config::{
    GrantConfig, GrantWritePolicy, GuardConfig, JwtConfig, LogoutMode, LogoutRange,
    ReplacedLoginExitMode, ReplacedRange, SaTokenConfig, SessionConfig, TokenConfig,
    TokenCookieConfig,
};
pub use context::{AuthFailureKind, RequestAuthMeta, SaTokenContext, SaTokenContextBuilder};
pub use dao::SaTokenDao;
pub use error::{SaTokenError, SaTokenResult};
pub use guard::{http_basic, nonce, same_token, sign, temp_token};
pub use keys::{
    AccountNs, KeyError, LOGIN_TYPE_DEFAULT, LOGIN_TYPE_LOGIN, LOGIN_TYPE_SSO,
    LOGIN_TYPE_SSO_CLIENT, SaKeyLayout, SaKeys,
};
pub use manager::SaTokenManager;
pub use repository::{GrantRepo, SessionRepo, TokenRepo};
#[cfg(feature = "fory")]
pub use sa_token_adapter::serializer::ForySerializer;
pub use sa_token_adapter::serializer::{JsonSerializer, SaSerializer, SharedSerializer, ValueKind};
pub use service::{AuthzService, GrantCache, GrantKind, LoginRequest};
pub use stp_interface::{StorageStpInterface, StpInterface};
pub use util::{LoginId, StpUtil, TokenBuilder};

// 重新导出核心类型
pub use cleanup::{BackgroundCleanupTask, CleanupConfig, CleanupTask};
pub use disable::{
    DEFAULT_DISABLE_LEVEL, DEFAULT_DISABLE_SERVICE, MIN_DISABLE_LEVEL, NOT_DISABLE_LEVEL,
};
pub use event::{
    DispatchMode, EventBusConfig, LoggingListener, SaTokenEvent, SaTokenEventBus, SaTokenEventType,
    SaTokenListener,
};
pub use nonce::{NonceManager, NonceRecord};
pub use permission::{AntPermissionMatcher, ExactMatcher, PermissionMatcher};
pub use refresh::RefreshTokenManager;
pub use router::{
    AuthFlowResult, AuthResult, PathAuthConfig, PendingAuth, extract_token, extract_token_from,
    match_any, match_path, need_auth, run_auth_flow,
};
pub use safe::{DEFAULT_SAFE_SERVICE, SAFE_AUTH_VALUE};
pub use same_token::SameTokenManager;
pub use session::{
    IssuedLogin, LifecycleHook, LoginSnapshot, RenewPolicy, RevokeReason, RevokeReport,
    RevokeTarget, SaSession, SaTerminalInfo, SessionLifecycle,
};
pub use sign::RequestSign;
pub use stp_logic::SaLogic;
pub use temp_token::{
    DEFAULT_NAMESPACE as TEMP_TOKEN_DEFAULT_NAMESPACE, TempTokenManager, TempTokenRecord,
};
pub use token::{
    JwtAlgorithm, JwtClaims, JwtManager, TokenInfo, TokenValue, generate_unique, intern_login_type,
};
pub use token_io::{apply_token_prefix, delete_token_cookie, read_token, write_token_cookie};
