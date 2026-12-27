// Author: 金书记
//
//! 存储适配器 trait 定义

use async_trait::async_trait;
use std::time::Duration;
use thiserror::Error;

/// Storage operation result | 存储操作结果
pub type StorageResult<T> = Result<T, StorageError>;

/// Storage backend error | 存储后端错误
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StorageError {
    /// Generic storage operation failure | 通用存储操作失败
    #[error("Storage operation failed: {0}")]
    OperationFailed(String),

    /// Key does not exist | 键不存在
    #[error("Key not found: {0}")]
    KeyNotFound(String),

    /// Value serialize/deserialize failed | 值序列化或反序列化失败
    #[error("Serialization error: {0}")]
    SerializationError(String),

    /// Backend connection failure | 后端连接失败
    #[error("Connection error: {0}")]
    ConnectionError(String),

    /// Unexpected storage internal error | 未预期的存储内部错误
    #[error("Internal error: {0}")]
    InternalError(String),

    /// 当前存储后端尚未实现该操作（A1-8：携带操作名称，便于调试）
    #[error("Unsupported operation '{0}' on this storage backend")]
    Unsupported(&'static str),
}

/// 游标扫描的一页结果
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanPage {
    /// 本页命中的逻辑键（不含 Redis 物理前缀）
    pub keys: Vec<String>,
    /// 下一页游标；为 0 表示遍历结束
    pub next_cursor: u64,
}

/// 写入时如何处理键的过期时间，精度为毫秒。
/// How a write treats the key's expiry, with millisecond precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    /// 保留现有过期时间；键不存在时等同 [`Expiry::Never`]
    /// Keep the current expiry; same as [`Expiry::Never`] when the key is absent
    Keep,
    /// 永不过期 | Never expires
    Never,
    /// 从现在起经过指定时长后过期；不足 1 毫秒按 1 毫秒处理
    /// Expires after this long; anything below one millisecond counts as one
    In(Duration),
}

/// `None` 表示永不过期 | `None` means "never expires"
impl From<Option<Duration>> for Expiry {
    fn from(ttl: Option<Duration>) -> Self {
        ttl.map_or(Self::Never, Self::In)
    }
}

/// 后端声明支持的可选能力，用 `|` 组合。
/// Optional features a backend declares; combine them with `|`.
///
/// ```
/// use sa_token_adapter::storage::Capabilities;
///
/// let both = Capabilities::LIST | Capabilities::SCAN;
/// assert!(both.contains(Capabilities::LIST));
/// assert!(!Capabilities::NONE.contains(Capabilities::SCAN));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Capabilities(u8);

impl Capabilities {
    /// 只有必需方法 | Required methods only
    pub const NONE: Self = Self(0);
    /// 支持全部 `list_*` 方法 | All `list_*` methods work
    pub const LIST: Self = Self(1);
    /// 支持 [`SaStorage::scan`] | [`SaStorage::scan`] works
    pub const SCAN: Self = Self(1 << 1);

    /// 是否包含 `other` 的全部能力 | Whether every feature in `other` is present
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl std::ops::BitOr for Capabilities {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// `incr` / `decr` 默认实现的最大尝试次数 | Attempt budget of the default counters
const MAX_COUNTER_ATTEMPTS: u32 = 1_000;

/// 存储适配器 trait | Storage adapter trait
///
/// 只有前 7 个方法必须实现，其余都有默认实现。用 `sa-token-storage-testkit` 验证实现是否正确。
///
/// Only the first seven methods are required; the rest have defaults. Verify an
/// implementation with `sa-token-storage-testkit`.
///
/// ## 规则 | Rules
///
/// - `key` 是由 `SaKeys` 构造的**逻辑键**。后端可以加一个物理前缀做隔离，但对外始终使用逻辑键。
/// - 已过期的键在所有方法中都等同于不存在，也不能被 `expire` 或 [`Expiry::Keep`] 复活。
/// - “不存在”与空字符串是两种状态；键和值按字节比较。
/// - `swap` 和 `take` 必须原子，并且**不得在后端内部自动重试**：响应丢失时无法判断是否已生效，
///   只有调用方能重新读取后判断。返回 `Err` 表示结果不确定。
/// - 标量键与列表键互不影响：标量方法不作用于列表，反之亦然。
///
/// - `key` is a **logical key** built by `SaKeys`. A backend may add one physical prefix,
///   but callers only ever see logical keys.
/// - An expired key is absent for every method; `expire` and [`Expiry::Keep`] never revive it.
/// - "Absent" and the empty string are different; keys and values compare byte by byte.
/// - `swap` and `take` must be atomic and **must not be retried inside the backend**: after a
///   lost reply only the caller can re-read and decide. An `Err` means "outcome unknown".
/// - Scalars and lists are separate: scalar methods never act on a list, nor the reverse.
#[async_trait]
pub trait SaStorage: Send + Sync {
    // ---------- 必需 | Required ----------

    /// 读取值 | Read a value
    async fn get(&self, key: &str) -> StorageResult<Option<String>>;

    /// 写入值，覆盖已有值 | Write a value, replacing any existing one
    async fn set(&self, key: &str, value: &str, expiry: Expiry) -> StorageResult<()>;

    /// 删除键，返回它此前是否存在。
    ///
    /// 后端可以重试删除，因此返回值仅供参考；要确定是谁删除的，请用 [`take`](Self::take)
    /// 或 [`swap`](Self::swap)。
    ///
    /// Delete a key and report whether it existed. Backends may retry a delete, so the
    /// result is advisory; use [`take`](Self::take) or [`swap`](Self::swap) to pick a winner.
    async fn delete(&self, key: &str) -> StorageResult<bool>;

    /// 原子地读取并删除：并发调用中只有一个能拿到值。
    /// Atomically read and delete; only one of several concurrent callers gets the value.
    async fn take(&self, key: &str) -> StorageResult<Option<String>>;

    /// 仅当当前值等于 `expected` 时改为 `new`，返回是否成功。
    ///
    /// 两个参数中的 `None` 都表示“不存在”：
    ///
    /// | `expected` | `new` | 含义 |
    /// |---|---|---|
    /// | `None` | `Some` | 不存在才写入 |
    /// | `Some` | `Some` | 比较并替换 |
    /// | `Some` | `None` | 比较并删除 |
    /// | `None` | `None` | 只检查是否不存在 |
    ///
    /// `new` 为 `None` 时忽略 `expiry`。失败时不得改动任何内容，包括过期时间。
    ///
    /// Change the value to `new` only if it currently equals `expected`; `None` means
    /// "absent" on either side. `expiry` is ignored when `new` is `None`. A failed swap
    /// changes nothing, the expiry included.
    async fn swap(
        &self,
        key: &str,
        expected: Option<&str>,
        new: Option<&str>,
        expiry: Expiry,
    ) -> StorageResult<bool>;

    /// 修改过期时间，返回键是否存在 | Change the expiry and report whether the key exists
    async fn expire(&self, key: &str, expiry: Expiry) -> StorageResult<bool>;

    /// 剩余时间；键不存在或永不过期时为 `None`
    /// Remaining lifetime; `None` when the key is absent or never expires
    async fn ttl(&self, key: &str) -> StorageResult<Option<Duration>>;

    // ---------- 能力声明 | Capabilities ----------

    /// 支持的可选能力。实现了 `list_*` 或 `scan` 就必须在此声明，否则框架视为不支持。
    /// Supported optional features. Declare `list_*` and `scan` here when implemented,
    /// otherwise the framework treats them as missing.
    fn capabilities(&self) -> Capabilities {
        Capabilities::NONE
    }

    /// 后端不能保存登录态时说明原因，构建 Manager 时会据此报错。
    /// 正确实现了全部必需方法的后端不需要覆盖它。
    ///
    /// Why this backend cannot keep logins, reported when a manager is built. Backends that
    /// implement every required method correctly leave this alone.
    fn limitation(&self) -> Option<&'static str> {
        None
    }

    // ---------- 由必需方法推导 | Derived from the required methods ----------

    /// 键是否存在 | Whether the key exists
    async fn exists(&self, key: &str) -> StorageResult<bool> {
        Ok(self.get(key).await?.is_some())
    }

    /// 不存在才写入，返回是否写入 | Write only when absent; reports whether it wrote
    async fn set_if_absent(
        &self,
        key: &str,
        value: &str,
        ttl: Option<Duration>,
    ) -> StorageResult<bool> {
        self.swap(key, None, Some(value), ttl.into()).await
    }

    /// [`take`](Self::take) 的旧名称 | Former name of [`take`](Self::take)
    async fn get_del(&self, key: &str) -> StorageResult<Option<String>> {
        self.take(key).await
    }

    /// 比较并替换；`expected` 为 `None` 表示要求键不存在
    /// Compare and replace; an `expected` of `None` requires the key to be absent
    async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<&str>,
        new_value: &str,
        ttl: Option<Duration>,
    ) -> StorageResult<bool> {
        self.swap(key, expected, Some(new_value), ttl.into()).await
    }

    /// 比较并删除 | Compare and delete
    async fn compare_and_delete(&self, key: &str, expected: &str) -> StorageResult<bool> {
        self.swap(key, Some(expected), None, Expiry::Keep).await
    }

    /// 批量读，结果与 `keys` 顺序一致 | Read many keys, results in the order of `keys`
    async fn mget(&self, keys: &[&str]) -> StorageResult<Vec<Option<String>>> {
        let mut results = Vec::with_capacity(keys.len());
        for key in keys {
            results.push(self.get(key).await?);
        }
        Ok(results)
    }

    /// 批量写，整体不保证原子 | Write many keys; not atomic as a whole
    async fn mset(&self, items: &[(&str, &str)], expiry: Expiry) -> StorageResult<()> {
        for (key, value) in items {
            self.set(key, value, expiry).await?;
        }
        Ok(())
    }

    /// 批量删，整体不保证原子 | Delete many keys; not atomic as a whole
    async fn mdel(&self, keys: &[&str]) -> StorageResult<()> {
        for key in keys {
            self.delete(key).await?;
        }
        Ok(())
    }

    /// 原子加 1 并返回新值。不存在时从 0 开始，保留过期时间；值不是整数时报错。
    /// Atomically add one and return the result. Starts at 0 when absent, keeps the
    /// expiry, and fails when the value is not an integer.
    async fn incr(&self, key: &str) -> StorageResult<i64> {
        add(self, key, 1).await
    }

    /// 原子减 1，规则同 [`incr`](Self::incr) | Atomically subtract one, like [`incr`](Self::incr)
    async fn decr(&self, key: &str) -> StorageResult<i64> {
        add(self, key, -1).await
    }

    /// 清空本实例的全部键。没有物理隔离、可能误删他人数据时必须拒绝执行。
    /// Remove every key of this instance. Must refuse when it cannot tell its own
    /// keys from those of others.
    async fn clear(&self) -> StorageResult<()> {
        Err(StorageError::Unsupported("clear"))
    }

    // ---------- 列表：Capabilities::LIST | Lists ----------

    /// 追加成员，返回追加后的长度。
    ///
    /// - `unique` 为真时不追加已有成员；检查与追加是一个原子操作；
    /// - `ttl` 只延长、不缩短现有过期时间；`None` 不改变已有列表的过期时间；
    ///   没有过期时间的已有列表保持永久。
    ///
    /// Append a member and return the new length. With `unique` an existing member is not
    /// added again, atomically. `ttl` only ever extends the expiry; `None` leaves that of an
    /// existing list alone, and an existing list without expiry stays permanent.
    async fn list_push(
        &self,
        _key: &str,
        _member: &str,
        _unique: bool,
        _ttl: Option<Duration>,
    ) -> StorageResult<usize> {
        Err(StorageError::Unsupported("list_push"))
    }

    /// 移除全部相同成员，返回是否移除了内容；移除最后一个成员后列表不再存在。
    /// Remove every matching member and report whether any was removed. A list ceases to
    /// exist once its last member is gone.
    async fn list_remove(&self, _key: &str, _member: &str) -> StorageResult<bool> {
        Err(StorageError::Unsupported("list_remove"))
    }

    /// 从 `start` 起按写入顺序读取最多 `limit` 个成员
    /// Read up to `limit` members from `start`, in insertion order
    async fn list_range(
        &self,
        _key: &str,
        _start: usize,
        _limit: Option<usize>,
    ) -> StorageResult<Vec<String>> {
        Err(StorageError::Unsupported("list_range"))
    }

    /// 列表长度，不存在时为 0 | List length, 0 when absent
    async fn list_len(&self, _key: &str) -> StorageResult<usize> {
        Err(StorageError::Unsupported("list_len"))
    }

    // ---------- 扫描：Capabilities::SCAN | Scanning ----------

    /// 用游标分页列出匹配的标量键。
    ///
    /// - `pattern` 支持 `*` 和 `?`，匹配整个逻辑键；
    /// - 首次传 `cursor = 0`，之后传上一页的 `next_cursor`，直到它为 0；
    /// - `limit` 只是建议，一页可以更多、更少甚至为空；
    /// - 扫描期间一直存在的键必须至少返回一次；可能重复返回。
    ///
    /// List matching scalar keys page by page. `pattern` supports `*` and `?` over the whole
    /// logical key. Start with `cursor = 0` and continue until `next_cursor` is 0. `limit` is
    /// a hint: pages may be longer, shorter or empty. Keys present for the whole scan are
    /// returned at least once, possibly more.
    async fn scan(&self, _pattern: &str, _cursor: u64, _limit: usize) -> StorageResult<ScanPage> {
        Err(StorageError::Unsupported("scan"))
    }
}

/// 基于 `swap` 的计数器 | Counter built on `swap`
async fn add<S: SaStorage + ?Sized>(storage: &S, key: &str, delta: i64) -> StorageResult<i64> {
    for _ in 0..MAX_COUNTER_ATTEMPTS {
        let current = storage.get(key).await?;
        let next = parse_counter(key, current.as_deref())?
            .checked_add(delta)
            .ok_or_else(|| StorageError::OperationFailed(format!("counter {key} overflowed")))?;
        if storage
            .swap(
                key,
                current.as_deref(),
                Some(&next.to_string()),
                Expiry::Keep,
            )
            .await?
        {
            return Ok(next);
        }
    }
    Err(StorageError::OperationFailed(format!(
        "too many concurrent updates on counter {key}"
    )))
}

fn parse_counter(key: &str, raw: Option<&str>) -> StorageResult<i64> {
    raw.map_or(Ok(0), |value| {
        value
            .parse()
            .map_err(|_| StorageError::OperationFailed(format!("value of {key} is not an integer")))
    })
}

/// 分页扫描直到结束，聚合全部匹配键
///
/// 【A1-9 弱一致性处理】：RedisStorage 可能返回重复键，此函数**不自动去重**。
/// 如需去重，调用 [`scan_all_keys_dedup`]。
pub async fn scan_all_keys(
    storage: &dyn SaStorage,
    pattern: &str,
    page_size: usize,
) -> StorageResult<Vec<String>> {
    let mut cursor = 0u64;
    let mut all = Vec::new();
    loop {
        let page = storage.scan(pattern, cursor, page_size).await?;
        all.extend(page.keys);
        if page.next_cursor == 0 {
            break;
        }
        cursor = page.next_cursor;
    }
    Ok(all)
}

/// 分页扫描直到结束，聚合全部匹配键并去重
///
/// 【A1-9 补充】：应对 Redis SCAN 的弱一致性，自动去重。
pub async fn scan_all_keys_dedup(
    storage: &dyn SaStorage,
    pattern: &str,
    page_size: usize,
) -> StorageResult<Vec<String>> {
    use std::collections::HashSet;
    let all = scan_all_keys(storage, pattern, page_size).await?;
    let deduped: Vec<String> = all
        .into_iter()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    Ok(deduped)
}
