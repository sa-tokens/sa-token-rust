//! # sa-token-rust
//!
//! 聚合入口：一个依赖即可使用核心、宏、存储后端和可选扩展。Web 框架集成请使用对应的插件
//! crate，例如 `sa-token-plugin-axum`，它已包含本 crate 的核心内容。
//!
//! The umbrella crate: one dependency for the core, the macros, the storage backends and the
//! optional extensions. For a web framework use its plugin crate, such as
//! `sa-token-plugin-axum`, which includes the core already.
//!
//! | 特性 Feature | 内容 Contents |
//! |---|---|
//! | `memory`（默认 default） | `MemoryStorage` |
//! | `redis` | `RedisStorage` |
//! | `database` | `DatabaseStorage` |
//! | `oauth2` | `sa_token_rust::oauth2`：OAuth2 授权服务器 authorization server |
//! | `sso`、`sso-http` | `sa_token_rust::sso`：单点登录 single sign-on |
//! | `online` | `sa_token_rust::online`：在线用户、WebSocket、分布式会话 online users, WebSocket, distributed sessions |
//! | `fory` | 二进制序列化 binary serialization |

#![cfg_attr(docsrs, feature(doc_cfg))]

#[doc(no_inline)]
pub use sa_token_adapter as adapter;
#[doc(no_inline)]
pub use sa_token_core as core;
#[doc(no_inline)]
pub use sa_token_macro as macro_exports;
#[cfg(feature = "oauth2")]
#[doc(no_inline)]
pub use sa_token_oauth2 as oauth2;
#[cfg(feature = "online")]
#[doc(no_inline)]
pub use sa_token_online as online;
#[cfg(feature = "sso")]
#[doc(no_inline)]
pub use sa_token_sso as sso;

/// 供宏展开的代码使用 | Used by code the macros expand to
#[doc(hidden)]
pub use sa_token_core;

#[doc(no_inline)]
pub use sa_token_core::{
    JsonSerializer, LifecycleHook, LoginRequest, SaLogic, SaSerializer, SaSession, SaTerminalInfo,
    SaTokenConfig, SaTokenContext, SaTokenError, SaTokenManager, SaTokenResult, SharedSerializer,
    StpInterface, StpUtil, TokenInfo, TokenValue, ValueKind,
};
#[doc(no_inline)]
pub use sa_token_macro::{
    sa_check_disable, sa_check_http_basic, sa_check_login, sa_check_or, sa_check_permission,
    sa_check_permissions_and, sa_check_permissions_or, sa_check_role, sa_check_roles_and,
    sa_check_roles_or, sa_check_safe, sa_check_same_token, sa_check_terminal, sa_ignore,
};

#[cfg(feature = "fory")]
#[doc(no_inline)]
pub use sa_token_adapter::serializer::ForySerializer;
#[cfg(feature = "database")]
#[doc(no_inline)]
pub use sa_token_storage_database::DatabaseStorage;
#[cfg(feature = "memory")]
#[doc(no_inline)]
pub use sa_token_storage_memory::MemoryStorage;
#[cfg(feature = "redis")]
#[doc(no_inline)]
pub use sa_token_storage_redis::RedisStorage;
