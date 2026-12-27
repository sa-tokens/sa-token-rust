//! 共享 Session 的存储实现 | Storage backends of shared sessions

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sa_token_adapter::storage::SaStorage;
use sa_token_core::{SaTokenConfig, SaTokenDao, SaTokenError};
use tokio::sync::RwLock;

use super::{DistributedSession, DistributedSessionStorage, ServiceCredential};

/// In-memory distributed session storage (process-local only; not cross-instance).
/// 内存分布式 Session 存储（仅进程内，不能跨实例）。
///
/// For testing and local demos — do not use as shared multi-node storage.
/// 用于测试与本地演示 —— 不可作为多节点共享存储。
pub struct InMemoryDistributedStorage {
    /// Sessions 存储: `session_id` -> `DistributedSession`
    sessions: Arc<RwLock<HashMap<String, DistributedSession>>>,
    /// 登录索引: `login_id` -> Vec<`session_id`>
    login_index: Arc<RwLock<HashMap<String, Vec<String>>>>,
    /// 服务凭证: `service_id` -> `ServiceCredential`
    credentials: Arc<RwLock<HashMap<String, ServiceCredential>>>,
}

impl std::fmt::Debug for InMemoryDistributedStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InMemoryDistributedStorage { .. }")
    }
}

impl InMemoryDistributedStorage {
    /// 创建新的内存存储
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            login_index: Arc::new(RwLock::new(HashMap::new())),
            credentials: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

impl Default for InMemoryDistributedStorage {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl DistributedSessionStorage for InMemoryDistributedStorage {
    /// Save session to memory storage | 保存会话到内存存储
    async fn save_session(
        &self,
        session: DistributedSession,
        _ttl: Option<Duration>,
    ) -> Result<(), SaTokenError> {
        let session_id = session.session_id.clone();
        let login_id = session.login_id.clone();

        // 1. Store session in main map
        // 在主映射中存储会话
        let mut sessions = self.sessions.write().await;
        sessions.insert(session_id.clone(), session);

        // 2. Update login index for this user
        // 更新此用户的登录索引
        let mut index = self.login_index.write().await;
        let session_list = index.entry(login_id).or_insert_with(Vec::new);

        // Add only if not already present (prevent duplicates)
        // 仅在不存在时添加（防止重复）
        if !session_list.contains(&session_id) {
            session_list.push(session_id);
        }

        Ok(())
    }

    /// Get session from memory storage | 从内存存储获取会话
    async fn get_session(
        &self,
        session_id: &str,
    ) -> Result<Option<DistributedSession>, SaTokenError> {
        let sessions = self.sessions.read().await;
        Ok(sessions.get(session_id).cloned())
    }

    /// Delete session from memory storage | 从内存存储删除会话
    async fn delete_session(&self, session_id: &str) -> Result<(), SaTokenError> {
        // 1. Remove from main storage and get session data
        // 从主存储中移除并获取会话数据
        let mut sessions = self.sessions.write().await;
        if let Some(session) = sessions.remove(session_id) {
            // 2. Update login index
            // 更新登录索引
            let mut index = self.login_index.write().await;
            if let Some(session_ids) = index.get_mut(&session.login_id) {
                // Remove this session_id from the list
                // 从列表中移除此 session_id
                session_ids.retain(|id| id != session_id);

                // 3. Clean up: remove login_id entry if no sessions left
                // 清理：如果没有剩余会话，移除 login_id 条目
                if session_ids.is_empty() {
                    index.remove(&session.login_id);
                }
            }
        }
        Ok(())
    }

    /// Get all sessions for a user | 获取用户的所有会话
    async fn get_sessions_by_login_id(
        &self,
        login_id: &str,
    ) -> Result<Vec<DistributedSession>, SaTokenError> {
        // 1. Get session IDs from index
        // 从索引中获取会话 IDs
        //
        // 索引锁必须在取会话锁之前释放：写入方按「会话 → 索引」的顺序加锁，
        // 同时持有两把锁会死锁。
        // Release the index lock before taking the session lock: writers lock
        // sessions first, then the index, so holding both here could deadlock.
        let session_ids = self
            .login_index
            .read()
            .await
            .get(login_id)
            .cloned()
            .unwrap_or_default();

        // 2. Retrieve full session data
        // 检索完整的会话数据
        let sessions = self.sessions.read().await;
        let mut result = Vec::new();

        for session_id in session_ids {
            if let Some(session) = sessions.get(&session_id) {
                result.push(session.clone());
            }
            // Note: If session not found, it was deleted but index not updated
            // This is a minor inconsistency acceptable in memory storage
            // 注意：如果未找到会话，说明会话已删除但索引未更新
            // 这是内存存储中可接受的小不一致
        }

        Ok(result)
    }

    /// 保存服务凭证到内存
    async fn save_credential(&self, credential: ServiceCredential) -> Result<(), SaTokenError> {
        let mut creds = self.credentials.write().await;
        creds.insert(credential.service_id.clone(), credential);
        Ok(())
    }

    /// 从内存获取服务凭证
    async fn get_credential(
        &self,
        service_id: &str,
    ) -> Result<Option<ServiceCredential>, SaTokenError> {
        let creds = self.credentials.read().await;
        Ok(creds.get(service_id).cloned())
    }
}

/// Persist distributed sessions through `SaTokenDao` (same serializer and keys as login).
/// 经 `SaTokenDao` 持久化分布式会话（与登录共用序列化器和键）。
pub struct SaStorageDistributedStorage {
    dao: Arc<SaTokenDao>,
}

impl std::fmt::Debug for SaStorageDistributedStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SaStorageDistributedStorage { .. }")
    }
}

impl SaStorageDistributedStorage {
    /// `from_dao` — from dao | `from_dao`
    #[must_use]
    pub fn from_dao(dao: Arc<SaTokenDao>) -> Self {
        Self { dao }
    }

    /// Compatibility wrapper: builds a Dao from raw storage + prefix.
    /// 兼容包装：从原始存储与前缀构造 Dao。
    pub fn from_config(storage: Arc<dyn SaStorage>, config: &SaTokenConfig) -> Self {
        Self::from_dao(Arc::new(SaTokenDao::new(storage, Arc::new(config.clone()))))
    }

    /// Create a new instance | 创建新实例
    pub fn new(storage: Arc<dyn SaStorage>, key_prefix: impl Into<String>) -> Self {
        let config = SaTokenConfig::builder()
            .storage_key_prefix(key_prefix.into())
            .build_config();
        Self::from_config(storage, &config)
    }
}

#[async_trait]
impl DistributedSessionStorage for SaStorageDistributedStorage {
    async fn save_session(
        &self,
        session: DistributedSession,
        ttl: Option<Duration>,
    ) -> Result<(), SaTokenError> {
        let session_key = self.dao.keys().distributed_session(&session.session_id);
        let index_key = self.dao.keys().distributed_session_index(&session.login_id);
        self.dao.set_object(&session_key, &session, ttl).await?;
        self.dao
            .list_push_unique(&index_key, &session.session_id, None)
            .await?;
        Ok(())
    }

    async fn get_session(
        &self,
        session_id: &str,
    ) -> Result<Option<DistributedSession>, SaTokenError> {
        self.dao
            .get_object(&self.dao.keys().distributed_session(session_id))
            .await
    }

    async fn delete_session(&self, session_id: &str) -> Result<(), SaTokenError> {
        if let Some(session) = self.get_session(session_id).await? {
            self.dao
                .delete(&self.dao.keys().distributed_session(session_id))
                .await?;
            let index_key = self.dao.keys().distributed_session_index(&session.login_id);
            self.dao.list_remove(&index_key, session_id).await?;
        } else {
            self.dao
                .delete(&self.dao.keys().distributed_session(session_id))
                .await?;
        }
        Ok(())
    }

    async fn get_sessions_by_login_id(
        &self,
        login_id: &str,
    ) -> Result<Vec<DistributedSession>, SaTokenError> {
        let index_key = self.dao.keys().distributed_session_index(login_id);
        let ids = self.dao.list_range(&index_key, 0, None).await?;
        let mut out = Vec::new();
        for id in ids {
            match self.get_session(&id).await? {
                Some(s) => out.push(s),
                None => {
                    self.dao.list_remove(&index_key, &id).await?;
                }
            }
        }
        Ok(out)
    }

    async fn save_credential(&self, credential: ServiceCredential) -> Result<(), SaTokenError> {
        let key = self.dao.keys().distributed_service(&credential.service_id);
        self.dao.set_object(&key, &credential, None).await
    }

    async fn get_credential(
        &self,
        service_id: &str,
    ) -> Result<Option<ServiceCredential>, SaTokenError> {
        self.dao
            .get_object(&self.dao.keys().distributed_service(service_id))
            .await
    }
}
