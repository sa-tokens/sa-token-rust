// Author: 金书记
//
//! 内存存储实现（开发/单机/无持久化场景）

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sa_token_adapter::storage::{
    Capabilities, Expiry, SaStorage, ScanPage, StorageError, StorageResult,
};
use tokio::sync::RwLock;

/// 分片数：2 的幂，用位与代替取模。同一 key 的标量与 list 必须落在同一分片。
/// Shard count (power of two). Scalar and list for the same key must share a shard.
const SHARD_COUNT: usize = 16;
const SHARD_MASK: usize = SHARD_COUNT - 1;

/// 标量键值项
#[derive(Debug, Clone)]
struct StorageItem {
    value: String,
    expire_at: Option<DateTime<Utc>>,
}

impl StorageItem {
    fn is_expired(&self) -> bool {
        self.expire_at.is_some_and(|t| Utc::now() >= t)
    }
}

/// 由 `Expiry` 计算到期时刻；`current` 是现有键的到期时刻
/// Resolve an `Expiry` to a deadline; `current` is the deadline of the existing key
fn deadline(expiry: Expiry, current: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    match expiry {
        Expiry::Keep => current,
        Expiry::Never => None,
        Expiry::In(ttl) => after(ttl),
    }
}

/// 超出可表示范围的时长视为永久 | A duration beyond the representable range is permanent
fn after(ttl: Duration) -> Option<DateTime<Utc>> {
    let delta = chrono::Duration::from_std(ttl.max(Duration::from_millis(1))).ok()?;
    Utc::now().checked_add_signed(delta)
}

/// 集合键项
#[derive(Debug, Clone, Default)]
struct ListItem {
    members: Vec<String>,
    expire_at: Option<DateTime<Utc>>,
}

impl ListItem {
    /// 只延长、不缩短：同一账号的短寿命 token 不能让索引早于长寿命 token 过期。
    /// 已有成员且无过期时间的列表保持永久。
    ///
    /// Extend-only: a short-lived push must never make the list expire before
    /// members that live longer. A populated list without expiry stays permanent.
    fn touch_ttl(&mut self, ttl: Option<Duration>, fresh: bool) {
        let target = ttl.and_then(after);
        if fresh {
            self.expire_at = target;
        } else if let (Some(current), Some(target)) = (self.expire_at, target) {
            self.expire_at = Some(current.max(target));
        }
    }

    fn is_expired(&self) -> bool {
        self.expire_at.is_some_and(|t| Utc::now() >= t)
    }
}

/// 单分片状态（同 key 的 scalar / list 同锁）
/// Per-shard state (scalar and list for one key share the lock)
#[derive(Debug, Default)]
struct MemoryState {
    scalars: HashMap<String, StorageItem>,
    lists: HashMap<String, ListItem>,
}

impl MemoryState {
    /// 未过期的标量；顺便移除过期的 | The live scalar, dropping an expired one
    fn live(&mut self, key: &str) -> Option<&mut StorageItem> {
        if self.scalars.get(key).is_some_and(StorageItem::is_expired) {
            self.scalars.remove(key);
        }
        self.scalars.get_mut(key)
    }

    fn put(&mut self, key: &str, value: &str, expiry: Expiry) {
        let current = self.live(key).and_then(|item| item.expire_at);
        let item = StorageItem {
            value: value.to_string(),
            expire_at: deadline(expiry, current),
        };
        self.scalars.insert(key.to_string(), item);
    }
}

/// 将 glob 风格 pattern 转为锚定正则（转义元字符，`*` → `.*`）
///
/// 修复 1.2-E：旧版 `pattern.replace("*", ".*")` 未锚定，导致 `sa:token:*` 误匹配 `x-sa:token:y`
fn glob_to_regex(pattern: &str) -> Result<regex::Regex, StorageError> {
    let mut re = String::from("^");
    for ch in pattern.chars() {
        match ch {
            '*' => re.push_str(".*"),
            '?' => re.push('.'),
            c if ".^$+{}[]|()\\".contains(c) => {
                re.push('\\');
                re.push(c);
            }
            c => re.push(c),
        }
    }
    re.push('$');
    regex::Regex::new(&re)
        .map_err(|e| StorageError::OperationFailed(format!("Invalid pattern: {e}")))
}

/// 内部可控 key 用 FNV-1a；不引入 ahash。
/// FNV-1a for library-controlled keys; no ahash dependency.
#[expect(
    clippy::cast_possible_truncation,
    reason = "only the low bits select a shard"
)]
#[inline]
fn shard_index(key: &str) -> usize {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in key.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) & SHARD_MASK
}

/// In-memory [`SaStorage`] for tests and single-node use.
/// 进程内内存存储，适用于测试与单机场景。
#[derive(Debug, Clone)]
pub struct MemoryStorage {
    shards: Arc<[RwLock<MemoryState>]>,
}

impl MemoryStorage {
    /// Create an empty memory store | 创建空的内存存储
    #[must_use]
    pub fn new() -> Self {
        let shards: Vec<_> = (0..SHARD_COUNT)
            .map(|_| RwLock::new(MemoryState::default()))
            .collect();
        Self {
            shards: shards.into(),
        }
    }

    #[inline]
    fn shard(&self, key: &str) -> &RwLock<MemoryState> {
        // `shard_index` is masked to `0..SHARD_COUNT`; get avoids clippy::indexing_slicing.
        // `shard_index` 经掩码落在 `0..SHARD_COUNT`；用 get 规避 indexing_slicing。
        match self.shards.get(shard_index(key)) {
            Some(s) => s,
            None => unreachable!("shard_index always in 0..SHARD_COUNT"),
        }
    }

    /// 清理过期标量与集合（逐分片写锁，禁止同时持多把写锁）
    /// Drop expired scalars/lists (one write lock at a time; never hold multiple)
    pub async fn cleanup_expired(&self) {
        for shard in self.shards.iter() {
            let mut s = shard.write().await;
            s.scalars.retain(|_, v| !v.is_expired());
            s.lists.retain(|_, v| !v.is_expired());
        }
    }
}

impl Default for MemoryStorage {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SaStorage for MemoryStorage {
    async fn get(&self, key: &str) -> StorageResult<Option<String>> {
        // 过期项留给写操作和 `cleanup_expired` 清理，读操作只取读锁。
        // Expired items are left to writers and `cleanup_expired`; reads only share the lock.
        let s = self.shard(key).read().await;
        Ok(s.scalars
            .get(key)
            .filter(|item| !item.is_expired())
            .map(|item| item.value.clone()))
    }

    async fn set(&self, key: &str, value: &str, expiry: Expiry) -> StorageResult<()> {
        self.shard(key).write().await.put(key, value, expiry);
        Ok(())
    }

    async fn delete(&self, key: &str) -> StorageResult<bool> {
        Ok(self.take(key).await?.is_some())
    }

    async fn take(&self, key: &str) -> StorageResult<Option<String>> {
        let removed = self.shard(key).write().await.scalars.remove(key);
        Ok(removed
            .filter(|item| !item.is_expired())
            .map(|item| item.value))
    }

    async fn swap(
        &self,
        key: &str,
        expected: Option<&str>,
        new: Option<&str>,
        expiry: Expiry,
    ) -> StorageResult<bool> {
        let mut s = self.shard(key).write().await;
        if s.live(key).map(|item| item.value.as_str()) != expected {
            return Ok(false);
        }
        match new {
            Some(value) => s.put(key, value, expiry),
            None => {
                s.scalars.remove(key);
            }
        }
        Ok(true)
    }

    async fn expire(&self, key: &str, expiry: Expiry) -> StorageResult<bool> {
        let mut s = self.shard(key).write().await;
        let Some(item) = s.live(key) else {
            return Ok(false);
        };
        item.expire_at = deadline(expiry, item.expire_at);
        Ok(true)
    }

    async fn ttl(&self, key: &str) -> StorageResult<Option<Duration>> {
        let s = self.shard(key).read().await;
        // 已过期时差值为负，`to_std` 返回 Err，即 `None`
        // A past deadline gives a negative difference, for which `to_std` fails: `None`
        Ok(s.scalars
            .get(key)
            .and_then(|item| item.expire_at)
            .and_then(|at| (at - Utc::now()).to_std().ok()))
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::LIST | Capabilities::SCAN
    }

    async fn clear(&self) -> StorageResult<()> {
        for shard in self.shards.iter() {
            let mut s = shard.write().await;
            s.scalars.clear();
            s.lists.clear();
        }
        Ok(())
    }

    async fn list_push(
        &self,
        key: &str,
        member: &str,
        unique: bool,
        ttl: Option<Duration>,
    ) -> StorageResult<usize> {
        let mut s = self.shard(key).write().await;
        let entry = s.lists.entry(key.to_string()).or_default();
        if entry.is_expired() {
            entry.members.clear();
            entry.expire_at = None;
        }
        let fresh = entry.members.is_empty();
        if unique && entry.members.iter().any(|m| m == member) {
            entry.touch_ttl(ttl, fresh);
            return Ok(entry.members.len());
        }
        entry.members.push(member.to_string());
        entry.touch_ttl(ttl, fresh);
        Ok(entry.members.len())
    }

    async fn list_remove(&self, key: &str, member: &str) -> StorageResult<bool> {
        let mut s = self.shard(key).write().await;
        let Some(entry) = s.lists.get_mut(key) else {
            return Ok(false);
        };
        if entry.is_expired() {
            s.lists.remove(key);
            return Ok(false);
        }
        let before = entry.members.len();
        entry.members.retain(|m| m != member);
        let after = entry.members.len();
        if after == 0 {
            s.lists.remove(key);
        }
        Ok(after < before)
    }

    async fn list_range(
        &self,
        key: &str,
        start: usize,
        limit: Option<usize>,
    ) -> StorageResult<Vec<String>> {
        let s = self.shard(key).read().await;
        let Some(entry) = s.lists.get(key) else {
            return Ok(Vec::new());
        };
        if entry.is_expired() {
            return Ok(Vec::new());
        }
        let slice: Vec<String> = entry
            .members
            .iter()
            .skip(start)
            .take(limit.unwrap_or(usize::MAX))
            .cloned()
            .collect();
        Ok(slice)
    }

    async fn list_len(&self, key: &str) -> StorageResult<usize> {
        let s = self.shard(key).read().await;
        Ok(s.lists
            .get(key)
            .filter(|l| !l.is_expired())
            .map_or(0, |l| l.members.len()))
    }

    async fn scan(&self, pattern: &str, cursor: u64, limit: usize) -> StorageResult<ScanPage> {
        let re = glob_to_regex(pattern)?;
        // 逐分片读锁收集，禁止同时持多把锁。
        // Collect under one shard read lock at a time.
        let mut keys: Vec<String> = Vec::new();
        for shard in self.shards.iter() {
            let s = shard.read().await;
            for (k, v) in &s.scalars {
                if !v.is_expired() {
                    keys.push(k.clone());
                }
            }
        }
        keys.sort();
        keys.dedup();
        keys.retain(|k| re.is_match(k));
        let start = usize::try_from(cursor).unwrap_or(usize::MAX);
        if start >= keys.len() {
            return Ok(ScanPage {
                keys: Vec::new(),
                next_cursor: 0,
            });
        }
        let end = (start + limit).min(keys.len());
        let page_keys = keys.get(start..end).unwrap_or(&[]).to_vec();
        let next = if end >= keys.len() { 0 } else { end as u64 };
        Ok(ScanPage {
            keys: page_keys,
            next_cursor: next,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sa_token_storage_testkit::CountingStorage;
    use std::sync::Arc;

    #[tokio::test]
    async fn test_scan_pagination_complete() {
        let storage = MemoryStorage::new();
        for i in 0..1000 {
            storage
                .set(&format!("sa:token:{i:04}"), "v", Expiry::Never)
                .await
                .unwrap();
        }
        let mut cursor = 0u64;
        let mut all = Vec::new();
        loop {
            let page = storage.scan("sa:token:*", cursor, 100).await.unwrap();
            all.extend(page.keys);
            if page.next_cursor == 0 {
                break;
            }
            cursor = page.next_cursor;
        }
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 1000);
    }

    #[tokio::test]
    async fn test_counting_storage_decorator() {
        let inner = Arc::new(MemoryStorage::new()) as Arc<dyn SaStorage>;
        let counting = CountingStorage::new(Arc::clone(&inner));

        counting.set("k", "v", Expiry::Never).await.unwrap();
        assert_eq!(counting.get("k").await.unwrap(), Some("v".into()));
        assert_eq!(counting.get_count(), 1);
        assert_eq!(counting.set_count(), 1);

        counting.reset_counts();
        counting.get("k").await.unwrap();
        counting.delete("k").await.unwrap();
        assert_eq!(counting.get_count(), 1);
        assert_eq!(counting.delete_count(), 1);
        assert_eq!(counting.set_count(), 0);
    }
}
