//! 统计存储访问次数，用来断言一次请求读写几次存储。
//! Counts storage calls, to assert how often a request reads or writes.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;

use sa_token_adapter::storage::{Capabilities, Expiry, SaStorage, ScanPage, StorageResult};

/// 包装任意 [`SaStorage`]，统计 get / set / delete 调用次数
pub struct CountingStorage {
    inner: Arc<dyn SaStorage>,
    get_count: AtomicUsize,
    set_count: AtomicUsize,
    delete_count: AtomicUsize,
}

impl std::fmt::Debug for CountingStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CountingStorage { .. }")
    }
}

impl CountingStorage {
    /// Create a new instance | 创建新实例
    pub fn new(inner: Arc<dyn SaStorage>) -> Self {
        Self {
            inner,
            get_count: AtomicUsize::new(0),
            set_count: AtomicUsize::new(0),
            delete_count: AtomicUsize::new(0),
        }
    }

    /// Number of `get` calls observed | 观测到的 `get` 调用次数
    pub fn get_count(&self) -> usize {
        self.get_count.load(Ordering::Relaxed)
    }

    /// Number of `set` calls observed | 观测到的 `set` 调用次数
    pub fn set_count(&self) -> usize {
        self.set_count.load(Ordering::Relaxed)
    }

    /// Number of `delete` calls observed | 观测到的 `delete` 调用次数
    pub fn delete_count(&self) -> usize {
        self.delete_count.load(Ordering::Relaxed)
    }

    /// Reset all call counters | 重置全部调用计数
    pub fn reset_counts(&self) {
        self.get_count.store(0, Ordering::Relaxed);
        self.set_count.store(0, Ordering::Relaxed);
        self.delete_count.store(0, Ordering::Relaxed);
    }

    /// Underlying storage handle | 底层存储句柄
    pub fn inner(&self) -> &Arc<dyn SaStorage> {
        &self.inner
    }
}

#[async_trait]
impl SaStorage for CountingStorage {
    async fn get(&self, key: &str) -> StorageResult<Option<String>> {
        self.get_count.fetch_add(1, Ordering::Relaxed);
        self.inner.get(key).await
    }

    async fn set(&self, key: &str, value: &str, expiry: Expiry) -> StorageResult<()> {
        self.set_count.fetch_add(1, Ordering::Relaxed);
        self.inner.set(key, value, expiry).await
    }

    async fn delete(&self, key: &str) -> StorageResult<bool> {
        self.delete_count.fetch_add(1, Ordering::Relaxed);
        self.inner.delete(key).await
    }

    // 以下方法透明转发，不计数 | The rest is forwarded without counting
    async fn take(&self, key: &str) -> StorageResult<Option<String>> {
        self.inner.take(key).await
    }

    async fn swap(
        &self,
        key: &str,
        expected: Option<&str>,
        new: Option<&str>,
        expiry: Expiry,
    ) -> StorageResult<bool> {
        self.inner.swap(key, expected, new, expiry).await
    }

    async fn expire(&self, key: &str, expiry: Expiry) -> StorageResult<bool> {
        self.inner.expire(key, expiry).await
    }

    async fn ttl(&self, key: &str) -> StorageResult<Option<Duration>> {
        self.inner.ttl(key).await
    }

    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn limitation(&self) -> Option<&'static str> {
        self.inner.limitation()
    }

    async fn clear(&self) -> StorageResult<()> {
        self.inner.clear().await
    }

    async fn list_push(
        &self,
        key: &str,
        member: &str,
        unique: bool,
        ttl: Option<Duration>,
    ) -> StorageResult<usize> {
        self.inner.list_push(key, member, unique, ttl).await
    }

    async fn list_remove(&self, key: &str, member: &str) -> StorageResult<bool> {
        self.inner.list_remove(key, member).await
    }

    async fn list_range(
        &self,
        key: &str,
        start: usize,
        limit: Option<usize>,
    ) -> StorageResult<Vec<String>> {
        self.inner.list_range(key, start, limit).await
    }

    async fn list_len(&self, key: &str) -> StorageResult<usize> {
        self.inner.list_len(key).await
    }

    async fn scan(&self, pattern: &str, cursor: u64, limit: usize) -> StorageResult<ScanPage> {
        self.inner.scan(pattern, cursor, limit).await
    }
}
