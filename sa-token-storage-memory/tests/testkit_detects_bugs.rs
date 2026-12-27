//! 一致性测试必须能发现常见的实现错误，否则通过测试没有意义。
//! The conformance suite must catch common mistakes, or passing it means nothing.

#![allow(clippy::unwrap_used, reason = "test helpers fail by panicking")]

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use async_trait::async_trait;
use sa_token_adapter::storage::{Capabilities, Expiry, SaStorage, ScanPage, StorageResult};
use sa_token_storage_memory::MemoryStorage;
use sa_token_storage_testkit::{cases, run};

#[derive(Clone, Copy, PartialEq)]
enum Bug {
    None,
    /// 先读后写，不是原子操作 | Reads, then writes: not atomic
    RacySwap,
    RacyTake,
    /// `Keep` 清掉过期时间 | `Keep` drops the expiry
    KeepIsNever,
    /// 不足 1 秒取整为 0，变成永久 | Sub-second durations round to zero and mean "never"
    WholeSeconds,
    /// 空字符串当作不存在 | Treats the empty string as absent
    EmptyIsAbsent,
    /// 忽略大小写 | Ignores case
    CaseInsensitive,
    /// `expire` 总是返回成功 | `expire` always claims success
    ExpireAlwaysTrue,
    /// 扫描漏掉第一个键 | A scan skips a key
    ScanSkips,
}

struct Buggy {
    inner: MemoryStorage,
    bug: Bug,
}

impl Buggy {
    fn expiry(&self, expiry: Expiry) -> Expiry {
        match (self.bug, expiry) {
            (Bug::KeepIsNever, Expiry::Keep) => Expiry::Never,
            (Bug::WholeSeconds, Expiry::In(ttl)) if ttl.as_secs() == 0 => Expiry::Never,
            _ => expiry,
        }
    }
}

#[async_trait]
impl SaStorage for Buggy {
    async fn get(&self, key: &str) -> StorageResult<Option<String>> {
        let value = self.inner.get(key).await?;
        Ok(value.filter(|v| self.bug != Bug::EmptyIsAbsent || !v.is_empty()))
    }
    async fn set(&self, key: &str, value: &str, expiry: Expiry) -> StorageResult<()> {
        self.inner.set(key, value, self.expiry(expiry)).await
    }
    async fn delete(&self, key: &str) -> StorageResult<bool> {
        self.inner.delete(key).await
    }
    async fn take(&self, key: &str) -> StorageResult<Option<String>> {
        if self.bug == Bug::RacyTake {
            let value = self.inner.get(key).await?;
            tokio::task::yield_now().await;
            self.inner.delete(key).await?;
            return Ok(value);
        }
        self.inner.take(key).await
    }
    async fn swap(
        &self,
        key: &str,
        expected: Option<&str>,
        new: Option<&str>,
        expiry: Expiry,
    ) -> StorageResult<bool> {
        let expiry = self.expiry(expiry);
        if self.bug == Bug::RacySwap {
            if self.inner.get(key).await?.as_deref() != expected {
                return Ok(false);
            }
            tokio::task::yield_now().await;
            match new {
                Some(value) => self.inner.set(key, value, expiry).await?,
                None => {
                    self.inner.delete(key).await?;
                }
            }
            return Ok(true);
        }
        if self.bug == Bug::CaseInsensitive
            && let (Some(e), Some(current)) = (expected, self.inner.get(key).await?)
            && e.eq_ignore_ascii_case(&current)
        {
            return self.inner.swap(key, Some(&current), new, expiry).await;
        }
        self.inner.swap(key, expected, new, expiry).await
    }
    async fn expire(&self, key: &str, expiry: Expiry) -> StorageResult<bool> {
        let existed = self.inner.expire(key, self.expiry(expiry)).await?;
        Ok(existed || self.bug == Bug::ExpireAlwaysTrue)
    }
    async fn ttl(&self, key: &str) -> StorageResult<Option<Duration>> {
        self.inner.ttl(key).await
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities::SCAN
    }
    async fn scan(&self, pattern: &str, cursor: u64, limit: usize) -> StorageResult<ScanPage> {
        let mut page = self.inner.scan(pattern, cursor, limit).await?;
        if self.bug == Bug::ScanSkips && cursor == 0 && !page.keys.is_empty() {
            page.keys.remove(0);
        }
        Ok(page)
    }
}

macro_rules! caught {
    ($bug:ident by $case:ident) => {{
        let factory = |bug| {
            move || async move {
                Buggy {
                    inner: MemoryStorage::new(),
                    bug,
                }
            }
        };
        run(factory(Bug::None), cases::$case);
        let result = catch_unwind(AssertUnwindSafe(|| run(factory(Bug::$bug), cases::$case)));
        assert!(
            result.is_err(),
            concat!(stringify!($bug), " went unnoticed")
        );
    }};
}

#[test]
fn every_seeded_bug_is_caught() {
    caught!(RacySwap by concurrent_swap_from_absent_has_one_winner);
    caught!(RacySwap by concurrent_swap_loses_no_update);
    caught!(RacySwap by concurrent_removal_has_one_winner);
    caught!(RacyTake by concurrent_removal_has_one_winner);
    caught!(KeepIsNever by keep_preserves_the_expiry);
    caught!(WholeSeconds by sub_second_expiry);
    caught!(EmptyIsAbsent by empty_string_is_a_value);
    caught!(CaseInsensitive by keys_and_values_compare_by_bytes);
    caught!(ExpireAlwaysTrue by expire_changes_only_existing_keys);
    caught!(ScanSkips by scan_finds_exactly_the_matches);
}
