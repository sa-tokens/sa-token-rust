//! 多个服务共享的 Session，以及服务之间的凭证校验。
//!
//! 登录态本身已经能跨实例共享（使用 Redis 等共享存储即可）。只有当多个服务需要在同一个
//! 用户名下保存共享属性，或需要互相验证身份时，才需要这个模块。
//!
//! Sessions shared by several services, plus credentials between services. Login state is
//! already shared between instances by a shared storage such as Redis; this module is only for
//! services that keep common attributes per user or have to verify each other.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sa_token_core::{
    LifecycleHook, LoginSnapshot, RevokeReason, SaTokenError, SaTokenResult, TokenValue,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

mod storage;

pub use storage::{InMemoryDistributedStorage, SaStorageDistributedStorage};

/// Distributed session data structure
/// 分布式 Session 数据结构
///
/// Represents a session that can be shared across multiple services
/// 表示可以在多个服务之间共享的 Session
#[derive(Clone, Serialize, Deserialize)]
pub struct DistributedSession {
    /// Unique session identifier | 唯一 Session 标识符
    pub session_id: String,

    /// User login ID | 用户登录 ID
    pub login_id: String,

    /// Authentication token | 认证 Token
    pub token: String,

    /// ID of the service that created this session | 创建此 Session 的服务 ID
    pub service_id: String,

    /// Session creation time | Session 创建时间
    pub create_time: DateTime<Utc>,

    /// Last access time | 最后访问时间
    pub last_access: DateTime<Utc>,

    /// Session attributes (key-value pairs) | Session 属性（键值对）
    pub attributes: HashMap<String, String>,
}

sa_token_core::redact::redacted_debug!(DistributedSession {
    session_id, login_id, service_id, create_time, last_access, attributes
} secret { token });

/// Service credential for inter-service authentication
/// 服务间认证的服务凭证
///
/// Contains service identification and permission information
/// 包含服务标识和权限信息
#[derive(Clone, Serialize, Deserialize)]
pub struct ServiceCredential {
    /// Unique service identifier | 唯一服务标识符
    pub service_id: String,

    /// Human-readable service name | 可读的服务名称
    pub service_name: String,

    /// Service authentication secret key | 服务认证密钥
    pub secret_key: String,

    /// Service registration time | 服务注册时间
    pub created_at: DateTime<Utc>,

    /// List of permissions this service has | 该服务拥有的权限列表
    pub permissions: Vec<String>,
}

sa_token_core::redact::redacted_debug!(ServiceCredential {
    service_id, service_name, created_at, permissions
} secret { secret_key });

/// Distributed session storage trait
/// 分布式 Session 存储 trait
///
/// Implement this trait to provide custom storage backends
/// 实现此 trait 以提供自定义存储后端
#[async_trait]
pub trait DistributedSessionStorage: Send + Sync {
    /// Save a session to storage with optional TTL
    /// 保存 Session 到存储，可选 TTL
    async fn save_session(
        &self,
        session: DistributedSession,
        ttl: Option<Duration>,
    ) -> Result<(), SaTokenError>;

    /// Get a session from storage
    /// 从存储获取 Session
    async fn get_session(
        &self,
        session_id: &str,
    ) -> Result<Option<DistributedSession>, SaTokenError>;

    /// Delete a session from storage
    /// 从存储删除 Session
    async fn delete_session(&self, session_id: &str) -> Result<(), SaTokenError>;

    /// Get all sessions for a specific user
    /// 获取特定用户的所有 Sessions
    async fn get_sessions_by_login_id(
        &self,
        login_id: &str,
    ) -> Result<Vec<DistributedSession>, SaTokenError>;

    /// 保存服务凭证 | Save a service credential
    /// 用于把 `register_service` 的凭证持久化到存储
    async fn save_credential(&self, credential: ServiceCredential) -> Result<(), SaTokenError>;

    /// 按 `service_id` 获取服务凭证 | Get a service credential by `service_id`
    /// 未找到返回 Ok(None)
    async fn get_credential(
        &self,
        service_id: &str,
    ) -> Result<Option<ServiceCredential>, SaTokenError>;
}

/// Distributed session manager
/// 分布式 Session 管理器
///
/// Manages distributed sessions and service authentication
/// 管理分布式 Sessions 和服务认证
pub struct DistributedSessionManager {
    /// Session 存储后端
    storage: Arc<dyn DistributedSessionStorage>,
    /// 当前服务 ID
    service_id: String,
    /// 默认 Session 超时时间
    session_timeout: Duration,
}

impl std::fmt::Debug for DistributedSessionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DistributedSessionManager { .. }")
    }
}

impl DistributedSessionManager {
    /// Create a new distributed session manager
    /// 创建新的分布式 Session 管理器
    pub fn new(
        storage: Arc<dyn DistributedSessionStorage>,
        service_id: String,
        session_timeout: Duration,
    ) -> Self {
        Self {
            storage,
            service_id,
            session_timeout,
        }
    }

    /// 注册服务凭证（持久化到底层存储）
    /// 返回 Result 以便调用方处理存储错误
    pub async fn register_service(
        &self,
        credential: ServiceCredential,
    ) -> Result<(), SaTokenError> {
        self.storage.save_credential(credential).await
    }

    /// Verify a service's credentials
    /// 验证服务的凭证
    pub async fn verify_service(
        &self,
        service_id: &str,
        secret: &str,
    ) -> Result<ServiceCredential, SaTokenError> {
        if let Some(cred) = self.storage.get_credential(service_id).await?
            && sa_token_core::crypto::ct_eq(cred.secret_key.as_bytes(), secret.as_bytes())
        {
            return Ok(cred);
        }
        Err(SaTokenError::PermissionDenied)
    }

    /// Create a new distributed session
    /// 创建新的分布式 Session
    pub async fn create_session(
        &self,
        login_id: String,
        token: String,
    ) -> Result<DistributedSession, SaTokenError> {
        let session = DistributedSession {
            session_id: uuid::Uuid::new_v4().to_string(),
            login_id,
            token,
            service_id: self.service_id.clone(),
            create_time: Utc::now(),
            last_access: Utc::now(),
            attributes: HashMap::new(),
        };

        self.storage
            .save_session(session.clone(), Some(self.session_timeout))
            .await?;
        Ok(session)
    }

    /// Get a session by ID
    /// 通过 ID 获取 Session
    pub async fn get_session(&self, session_id: &str) -> Result<DistributedSession, SaTokenError> {
        self.storage
            .get_session(session_id)
            .await?
            .ok_or(SaTokenError::SessionNotFound)
    }

    /// Update an existing session
    /// 更新现有 Session
    pub async fn update_session(&self, session: DistributedSession) -> Result<(), SaTokenError> {
        self.storage
            .save_session(session, Some(self.session_timeout))
            .await
    }

    /// Delete a session
    /// 删除 Session
    pub async fn delete_session(&self, session_id: &str) -> Result<(), SaTokenError> {
        self.storage.delete_session(session_id).await
    }

    /// Refresh a session (update last access time)
    /// 刷新 Session（更新最后访问时间）
    pub async fn refresh_session(&self, session_id: &str) -> Result<(), SaTokenError> {
        let mut session = self.get_session(session_id).await?;
        session.last_access = Utc::now();
        self.update_session(session).await
    }

    /// Set a session attribute
    /// 设置 Session 属性
    pub async fn set_attribute(
        &self,
        session_id: &str,
        key: String,
        value: String,
    ) -> Result<(), SaTokenError> {
        let mut session = self.get_session(session_id).await?;
        session.attributes.insert(key, value);
        session.last_access = Utc::now();
        self.update_session(session).await
    }

    /// Get a session attribute
    /// 获取 Session 属性
    pub async fn get_attribute(
        &self,
        session_id: &str,
        key: &str,
    ) -> Result<Option<String>, SaTokenError> {
        let session = self.get_session(session_id).await?;
        Ok(session.attributes.get(key).cloned())
    }

    /// Remove a session attribute
    /// 移除 Session 属性
    pub async fn remove_attribute(&self, session_id: &str, key: &str) -> Result<(), SaTokenError> {
        let mut session = self.get_session(session_id).await?;
        session.attributes.remove(key);
        session.last_access = Utc::now();
        self.update_session(session).await
    }

    /// Get all sessions for a specific user
    /// 获取特定用户的所有 Sessions
    pub async fn get_sessions_by_login_id(
        &self,
        login_id: &str,
    ) -> Result<Vec<DistributedSession>, SaTokenError> {
        self.storage.get_sessions_by_login_id(login_id).await
    }

    /// Delete all sessions for a specific user
    /// 删除特定用户的所有 Sessions
    pub async fn delete_all_sessions(&self, login_id: &str) -> Result<(), SaTokenError> {
        let sessions = self.get_sessions_by_login_id(login_id).await?;
        for session in sessions {
            self.delete_session(&session.session_id).await?;
        }
        Ok(())
    }

    /// Delete distributed sessions that carry this access token (one device).
    /// 只删携带该 access token 的分布式会话（单设备），避免误杀其它终端。
    pub async fn delete_sessions_by_token(
        &self,
        login_id: &str,
        token: &str,
    ) -> Result<(), SaTokenError> {
        let sessions = self.storage.get_sessions_by_login_id(login_id).await?;
        for session in sessions {
            if sa_token_core::crypto::ct_eq(session.token.as_bytes(), token.as_bytes()) {
                self.storage.delete_session(&session.session_id).await?;
            }
        }
        Ok(())
    }
}

/// 登录时创建共享 Session，刷新时更新其中的 token，下线时删除。
/// Creates a shared session at login, updates its token on refresh and deletes it on revocation.
#[async_trait]
impl LifecycleHook for DistributedSessionManager {
    async fn on_issued(&self, login: &LoginSnapshot) -> SaTokenResult<()> {
        self.create_session(login.login_id.clone(), login.token.to_string())
            .await?;
        Ok(())
    }

    async fn on_rotated(&self, old: &TokenValue, login: &LoginSnapshot) -> SaTokenResult<()> {
        for mut session in self.get_sessions_by_login_id(&login.login_id).await? {
            if session.token == old.as_str() {
                session.token = login.token.to_string();
                session.last_access = Utc::now();
                self.update_session(session).await?;
            }
        }
        Ok(())
    }

    async fn on_revoked(&self, login: &LoginSnapshot, _reason: RevokeReason) -> SaTokenResult<()> {
        self.delete_sessions_by_token(&login.login_id, login.token.as_str())
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_distributed_session_manager() {
        let storage = Arc::new(InMemoryDistributedStorage::new());
        let manager = DistributedSessionManager::new(
            storage,
            "service1".to_string(),
            Duration::from_secs(3600),
        );

        let session = manager
            .create_session("user1".to_string(), "token1".to_string())
            .await
            .unwrap();

        let retrieved = manager.get_session(&session.session_id).await.unwrap();
        assert_eq!(retrieved.login_id, "user1");
    }

    #[tokio::test]
    async fn test_session_attributes() {
        let storage = Arc::new(InMemoryDistributedStorage::new());
        let manager = DistributedSessionManager::new(
            storage,
            "service1".to_string(),
            Duration::from_secs(3600),
        );

        let session = manager
            .create_session("user2".to_string(), "token2".to_string())
            .await
            .unwrap();

        manager
            .set_attribute(
                &session.session_id,
                "key1".to_string(),
                "value1".to_string(),
            )
            .await
            .unwrap();

        let value = manager
            .get_attribute(&session.session_id, "key1")
            .await
            .unwrap();
        assert_eq!(value, Some("value1".to_string()));
    }

    #[tokio::test]
    async fn test_service_verification() {
        let storage = Arc::new(InMemoryDistributedStorage::new());
        let manager = DistributedSessionManager::new(
            storage,
            "service1".to_string(),
            Duration::from_secs(3600),
        );

        let credential = ServiceCredential {
            service_id: "service2".to_string(),
            service_name: "Service 2".to_string(),
            secret_key: "secret123".to_string(),
            created_at: Utc::now(),
            permissions: vec!["read".to_string(), "write".to_string()],
        };

        manager.register_service(credential.clone()).await.unwrap();

        let verified = manager
            .verify_service("service2", "secret123")
            .await
            .unwrap();
        assert_eq!(verified.service_id, "service2");

        let result = manager.verify_service("service2", "wrong_secret").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_delete_all_sessions() {
        let storage = Arc::new(InMemoryDistributedStorage::new());
        let manager = DistributedSessionManager::new(
            storage,
            "service1".to_string(),
            Duration::from_secs(3600),
        );

        manager
            .create_session("user3".to_string(), "token1".to_string())
            .await
            .unwrap();
        manager
            .create_session("user3".to_string(), "token2".to_string())
            .await
            .unwrap();

        let sessions = manager.get_sessions_by_login_id("user3").await.unwrap();
        assert_eq!(sessions.len(), 2);

        manager.delete_all_sessions("user3").await.unwrap();

        let sessions = manager.get_sessions_by_login_id("user3").await.unwrap();
        assert_eq!(sessions.len(), 0);
    }
}
