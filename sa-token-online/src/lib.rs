//! sa-token 的在线扩展：
//!
//! - [`online`]：在线用户与消息推送
//! - [`ws`]：WebSocket 认证
//! - [`distributed`]：多个服务共享的 Session
//!
//! [`OnlineManager`] 和 [`DistributedSessionManager`] 都实现了
//! [`LifecycleHook`](sa_token_core::LifecycleHook)，在构建 Manager 时用 `hook(..)` 注册后，
//! 会随登录、刷新和下线自动更新。
//!
//! Online extensions of sa-token: online users with message push, WebSocket authentication
//! and sessions shared by several services. [`OnlineManager`] and [`DistributedSessionManager`]
//! implement [`LifecycleHook`](sa_token_core::LifecycleHook); register them with `hook(..)`
//! when building the manager and they follow logins, refreshes and revocations.
//!
//! ```rust
//! use std::sync::Arc;
//! use sa_token_core::SaTokenConfig;
//! use sa_token_online::OnlineManager;
//! use sa_token_storage_memory::MemoryStorage;
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let online = Arc::new(OnlineManager::new());
//! let manager = SaTokenConfig::builder()
//!     .storage(Arc::new(MemoryStorage::new()))
//!     .hook(online.clone())
//!     .try_build_local()?;
//!
//! manager.login("user_1").await?;
//! assert!(online.is_online("user_1").await?);
//! # Ok(())
//! # }
//! ```

pub mod distributed;
pub mod online;
pub mod ws;

pub use distributed::{
    DistributedSession, DistributedSessionManager, DistributedSessionStorage,
    InMemoryDistributedStorage, SaStorageDistributedStorage, ServiceCredential,
};
pub use online::{
    DistributedOnlineStore, InMemoryPusher, LocalOnlineStore, MessagePusher, MessageType,
    OnlineManager, OnlineStore, OnlineUser, PushMessage, StoredOnlineUser,
};
pub use ws::{DefaultWsTokenExtractor, WsAuthInfo, WsAuthManager, WsTokenExtractor};

/// 编译并运行 README 中的示例 | Compiles and runs the README example
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
