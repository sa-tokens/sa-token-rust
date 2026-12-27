//! 日志里不能出现可用来登录的 token | Logs must never contain a usable token

#![allow(clippy::unwrap_used, reason = "test helpers fail by panicking")]

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sa_token_adapter::storage::{Expiry, SaStorage, StorageResult};
use sa_token_core::{SaTokenConfig, SaTokenError};
use sa_token_storage_memory::MemoryStorage;

/// 拒绝一切对已有键的条件写入，相当于永远有人抢先写入
/// Refuses every conditional write to an existing key, as if somebody always wrote first
#[derive(Debug)]
struct AlwaysContended(MemoryStorage);

#[async_trait]
impl SaStorage for AlwaysContended {
    async fn get(&self, key: &str) -> StorageResult<Option<String>> {
        self.0.get(key).await
    }
    async fn set(&self, key: &str, value: &str, expiry: Expiry) -> StorageResult<()> {
        self.0.set(key, value, expiry).await
    }
    async fn delete(&self, key: &str) -> StorageResult<bool> {
        self.0.delete(key).await
    }
    async fn take(&self, key: &str) -> StorageResult<Option<String>> {
        self.0.take(key).await
    }
    async fn swap(
        &self,
        key: &str,
        expected: Option<&str>,
        new: Option<&str>,
        expiry: Expiry,
    ) -> StorageResult<bool> {
        if expected.is_some() {
            return Ok(false);
        }
        self.0.swap(key, expected, new, expiry).await
    }
    async fn expire(&self, key: &str, expiry: Expiry) -> StorageResult<bool> {
        self.0.expire(key, expiry).await
    }
    async fn ttl(&self, key: &str) -> StorageResult<Option<Duration>> {
        self.0.ttl(key).await
    }
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("poisoned"))?
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn a_contended_write_does_not_log_the_token() {
    let logs = Captured::default();
    let writer = logs.clone();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let manager = SaTokenConfig::builder()
        .storage(Arc::new(AlwaysContended(MemoryStorage::new())))
        .build_local();
    let token = manager.login("alice").await.unwrap();

    // token session 的键名包含 token；第一次写入新建，第二次遇到冲突
    // A token session key contains the token; the first save creates it, the second conflicts
    let mut session = manager.get_token_session(&token).await.unwrap();
    session.set("k", 1).unwrap();
    manager.save_token_session(&token, &session).await.unwrap();
    session.set("k", 2).unwrap();
    let result = manager.save_token_session(&token, &session).await;

    assert!(
        matches!(result, Err(SaTokenError::StorageConflict)),
        "{result:?}"
    );
    let logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("too many concurrent updates"), "{logs}");
    assert!(!logs.contains(token.as_str()), "{logs}");
}
