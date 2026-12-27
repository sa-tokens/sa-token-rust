//! 存储访问唯一收口：storage × serializer × keys。
//!
//! Storage funnel: Repository and Service layers **must not** hold
//! `SaStorage`，所有键构造、序列化、TTL 计算都在本层完成，从而保证
//! 「键 schema 唯一来源（A3）」与「序列化器可插拔（A2）」两个约束不被绕过。
//!
//! Single funnel for storage access: storage × serializer × keys.
//! Application services talk to Dao, not raw `SaStorage`:
//! must never touch `SaStorage` directly, so that the single-source key schema
//! (A3) and the pluggable serializer (A2) can never be bypassed.

use crate::config::positive_secs;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use sa_token_adapter::serializer::SharedSerializer;
use sa_token_adapter::storage::{Expiry, SaStorage, ScanPage, StorageError, StorageResult};
use serde::{Serialize, de::DeserializeOwned};

use crate::codec::{decode_value, encode_value};
use crate::config::SaTokenConfig;
use crate::error::{SaTokenError, SaTokenResult};
use crate::keys::SaKeys;
use crate::token::TokenFingerprint;

/// CAS 重试上限。退避最长约 64ms，足以消化同一账号上百个并发写入者。
/// CAS retry budget; with back-off it absorbs over a hundred concurrent writers.
pub(crate) const MAX_CAS_ATTEMPTS: u32 = 128;

/// 原子操作结果不确定时的最大尝试次数 | Attempts when an atomic operation's outcome is unknown
const MAX_UNCERTAIN_ATTEMPTS: u32 = 3;

/// 两次尝试之间的间隔 | Delay between those attempts
const UNCERTAIN_RETRY_DELAY: Duration = Duration::from_millis(10);

#[expect(clippy::needless_pass_by_value, reason = "passed to `map_err`")]
fn storage_error(e: StorageError) -> SaTokenError {
    SaTokenError::StorageError(e.to_string())
}

/// [`SaTokenDao::mutate_object`] 中一次修改的结果 | Outcome of one mutation
pub(crate) enum Mutation {
    /// 不写入 | Leave storage untouched
    Skip,
    /// 写回修改后的对象 | Write the modified object back
    Put(TtlRule),
}

/// 写回时如何处理过期时间 | How a write treats the key's expiry
#[derive(Clone, Copy)]
pub(crate) enum TtlRule {
    /// 保留剩余寿命 | Keep the remaining lifetime
    Keep,
    /// 剩余寿命不低于给定值，绝不缩短 | At least this long, never shortened
    AtLeast(Option<Duration>),
    /// 精确设置；`None` 为永久 | Set exactly; `None` means permanent
    Exact(Option<Duration>),
}

/// 带随机抖动的指数退避，避免竞争者同步重试。
/// Exponential back-off with jitter so that competitors do not retry in lockstep.
pub(crate) async fn cas_backoff(attempt: u32) {
    if attempt == 0 {
        tokio::task::yield_now().await;
        return;
    }
    let ceiling_us = 1_000u64 << attempt.min(6);
    let mut seed = [0u8; 8];
    // 取不到随机数时退化为固定退避 | Fall back to a fixed delay without entropy
    let jitter = match getrandom::getrandom(&mut seed) {
        Ok(()) => u64::from_le_bytes(seed) % ceiling_us,
        Err(_) => ceiling_us / 2,
    };
    tokio::time::sleep(Duration::from_micros(jitter)).await;
}

/// 存储访问层：封装键构造、序列化与底层原子原语。
/// Storage access layer wrapping key building, serialization and atomic primitives.
#[derive(Clone)]
pub struct SaTokenDao {
    /// 底层存储适配器 | Underlying storage adapter
    storage: Arc<dyn SaStorage>,
    /// 配置共享引用：避免逐层克隆 SaTokenConfig（B1-20）
    /// Shared config reference, avoids cloning `SaTokenConfig` per layer
    config: Arc<SaTokenConfig>,
    /// 键构造器（A3：唯一 schema 来源）| Key builder (A3: single schema source)
    keys: SaKeys,
    /// 默认 TTL 快照（config.token.timeout；-1 永久时为 None）
    /// Cached default TTL derived from `config.token.timeout` (`None` when permanent)
    default_ttl: Option<Duration>,
}

impl std::fmt::Debug for SaTokenDao {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SaTokenDao { .. }")
    }
}

impl SaTokenDao {
    /// 从共享配置与存储实例构造。
    ///
    /// 注意入参是 `Arc<SaTokenConfig>`：manager 构造链中 config 只克隆一次，
    /// 其余各层共享同一份，避免 `SharedSerializer` 与十余个 `String` 被反复复制。
    ///
    /// Build from a shared config and a storage instance. Taking
    /// `Arc<SaTokenConfig>` keeps the config cloned exactly once per manager.
    pub fn new(storage: Arc<dyn SaStorage>, config: Arc<SaTokenConfig>) -> Self {
        let keys = SaKeys::from_config(&config);
        let default_ttl = config.timeout_duration();
        Self {
            storage,
            config,
            keys,
            default_ttl,
        }
    }

    /// 底层存储引用 | Underlying storage reference
    #[must_use]
    pub fn storage(&self) -> &Arc<dyn SaStorage> {
        &self.storage
    }

    /// 共享配置引用 | Shared config reference
    #[must_use]
    pub fn config(&self) -> &Arc<SaTokenConfig> {
        &self.config
    }

    /// 当前序列化器 | Current serializer
    #[must_use]
    pub fn serializer(&self) -> &SharedSerializer {
        &self.config.serializer
    }

    /// 键构造器（A3 契约：返回引用，不克隆）| Key builder (A3: returns a reference)
    #[must_use]
    pub fn keys(&self) -> &SaKeys {
        &self.keys
    }

    /// 默认 token TTL（config.token.timeout 秒；-1 永久为 None）
    /// Default token TTL from `config.token.timeout` (`None` when permanent).
    #[must_use]
    pub fn default_ttl(&self) -> Option<Duration> {
        self.default_ttl
    }

    /// 续签秒数**唯一算式**（修 B1-23）：优先 `active_timeout`，回退 `timeout`。
    ///
    /// 返回 `<= 0` 表示"永久/不限制"，调用方应据此把 TTL 置为 `None`。
    /// 此前 `renew_ttl` 与 `apply_auto_renew` 各写一份同样的三元判断，
    /// 一旦语义调整必然漂移，故收敛为单一函数。
    ///
    /// Single source of truth for the renewal window in seconds: prefers
    /// `active_timeout`, falls back to `timeout`. A non-positive result means
    /// "permanent", i.e. the caller should use a `None` TTL.
    #[must_use]
    pub fn renew_secs(&self) -> i64 {
        if self.config.token.active_timeout > 0 {
            self.config.token.active_timeout
        } else {
            self.config.token.timeout
        }
    }

    /// 由 `renew_secs` 派生的续签 TTL | Renewal TTL derived from `renew_secs`
    #[must_use]
    pub fn renew_ttl(&self) -> Option<Duration> {
        positive_secs(self.renew_secs())
    }

    /// 序列化（走配置注入的序列化器，A2 契约）| Encode via the configured serializer
    pub fn encode<T: Serialize + ?Sized>(&self, value: &T) -> SaTokenResult<String> {
        encode_value(&self.config.serializer, value)
    }

    /// 反序列化 | Decode via the configured serializer
    pub fn decode<T: DeserializeOwned>(&self, raw: &str) -> SaTokenResult<T> {
        decode_value(&self.config.serializer, raw)
    }

    // ---------- 标量键读写 | Scalar key operations ----------

    /// 读取字符串 | Read a raw string value
    pub async fn get_string(&self, key: &str) -> SaTokenResult<Option<String>> {
        self.storage.get(key).await.map_err(storage_error)
    }

    /// 写入字符串 | Write a raw string value
    pub async fn set_string(
        &self,
        key: &str,
        value: &str,
        ttl: Option<Duration>,
    ) -> SaTokenResult<()> {
        self.storage
            .set(key, value, ttl.into())
            .await
            .map_err(storage_error)
    }

    /// 删除键 | Delete a key
    pub async fn delete(&self, key: &str) -> SaTokenResult<()> {
        self.storage
            .delete(key)
            .await
            .map(|_| ())
            .map_err(storage_error)
    }

    /// 查询剩余 TTL；键不存在或永不过期时返回 `None`。
    /// Remaining TTL; `None` when the key is missing or never expires.
    pub async fn ttl(&self, key: &str) -> SaTokenResult<Option<Duration>> {
        self.storage.ttl(key).await.map_err(storage_error)
    }

    /// 原子读取并删除，用于一次性消费（nonce、ticket、授权码、refresh token）。
    ///
    /// 后端报错时会重试；若重试发现键已不存在，说明可能是自己取走了但响应丢失，
    /// 此时返回原来的错误，而不是“不存在”。
    ///
    /// Atomically read and delete, for one-shot consumption. Backend errors are retried;
    /// if the key is then gone, our own lost attempt may have taken it, so the original
    /// error is returned rather than "absent".
    pub async fn take_string(&self, key: &str) -> SaTokenResult<Option<String>> {
        self.retry_uncertain(Option::is_none, || self.storage.take(key))
            .await
    }

    /// 键不存在时才写入（A1 `set_if_absent`）。用于分布式互斥占位。
    /// Write only when the key is absent; useful as a distributed placeholder.
    ///
    /// 出错重试后若发现键已存在，无法区分是自己写的还是别人写的，返回原来的错误。
    /// If a retry finds the key present, it may be our own write or someone else's, so
    /// the original error is returned.
    pub async fn set_if_absent(
        &self,
        key: &str,
        value: &str,
        ttl: Option<Duration>,
    ) -> SaTokenResult<bool> {
        self.retry_uncertain(
            |created| !created,
            || self.storage.swap(key, None, Some(value), ttl.into()),
        )
        .await
    }

    /// 重试结果不确定的原子操作；`ambiguous` 判断重试后的结果是否可能由前一次造成。
    /// Retry an atomic operation whose outcome is unknown; `ambiguous` tells whether the
    /// retried result could have been caused by the earlier attempt.
    async fn retry_uncertain<T, Fut>(
        &self,
        ambiguous: impl Fn(&T) -> bool + Send,
        op: impl Fn() -> Fut + Send,
    ) -> SaTokenResult<T>
    where
        T: Send,
        Fut: Future<Output = StorageResult<T>> + Send,
    {
        let mut first_error = None;
        for attempt in 1..=MAX_UNCERTAIN_ATTEMPTS {
            match op().await {
                Ok(value) => {
                    return match first_error {
                        Some(e) if ambiguous(&value) => Err(storage_error(e)),
                        _ => Ok(value),
                    };
                }
                Err(e @ StorageError::Unsupported(_)) => return Err(storage_error(e)),
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
            if attempt < MAX_UNCERTAIN_ATTEMPTS {
                tokio::time::sleep(UNCERTAIN_RETRY_DELAY).await;
            }
        }
        Err(first_error.map_or_else(
            || SaTokenError::StorageError("storage operation never ran".into()),
            storage_error,
        ))
    }

    /// 比较并交换。后端报错时重读当前值来判断结果（方案 5.6）：
    ///
    /// - 等于 `expected`：没有生效，重试；
    /// - 等于 `new`：已生效，只是响应丢失，视为成功；
    /// - 其他值：别人抢先，视为失败，由调用方按最新值重新计算。
    ///
    /// Compare and swap. After a backend error the current value decides: equal to
    /// `expected` means it never applied, so try again; equal to `new` means it applied and
    /// only the reply was lost; anything else means a competitor won.
    async fn swap(
        &self,
        key: &str,
        expected: Option<&str>,
        new: Option<&str>,
        expiry: Expiry,
    ) -> SaTokenResult<bool> {
        let mut attempt = 1;
        loop {
            let error = match self.storage.swap(key, expected, new, expiry).await {
                Ok(swapped) => return Ok(swapped),
                Err(e) => e,
            };
            if attempt >= MAX_UNCERTAIN_ATTEMPTS || matches!(error, StorageError::Unsupported(_)) {
                return Err(storage_error(error));
            }
            tracing::debug!(%error, attempt, "storage swap outcome unknown, reading back");
            tokio::time::sleep(UNCERTAIN_RETRY_DELAY).await;
            let current = self.storage.get(key).await.map_err(storage_error)?;
            if current.as_deref() != expected {
                return Ok(current.as_deref() == new);
            }
            attempt += 1;
        }
    }

    /// 比较并交换（A1 `compare_and_swap`）——登录提交点的原子保护（B1-14）。
    ///
    /// `expected == None` 表示"要求键当前不存在"。返回 `false` 说明有并发写入抢先，
    /// 调用方应视为「登录竞态」并回滚本次全部写入。
    ///
    /// Compare-and-swap, guarding the login commit point. `expected == None`
    /// requires the key to be absent. `false` means a concurrent writer won the
    /// race, so the caller must roll back this login attempt.
    pub async fn cas(
        &self,
        key: &str,
        expected: Option<&str>,
        new_value: &str,
        ttl: Option<Duration>,
    ) -> SaTokenResult<bool> {
        self.swap(key, expected, Some(new_value), ttl.into()).await
    }

    /// 比较并交换，保留键的剩余寿命 | Compare-and-swap, keeping the key's remaining lifetime
    pub(crate) async fn cas_keep_ttl(
        &self,
        key: &str,
        expected: &str,
        new_value: &str,
    ) -> SaTokenResult<bool> {
        self.swap(key, Some(expected), Some(new_value), Expiry::Keep)
            .await
    }

    /// 比较并删除（A1 `compare_and_delete`）。
    ///
    /// logout 清理 `login:token` 映射时使用：仅当映射仍指向本 token 才删除，
    /// 避免并发登录写入新 token 后被旧 token 的 logout 误删。
    ///
    /// Compare-and-delete: used when clearing the `login:token` mapping so that
    /// a stale logout cannot erase a mapping already pointing at a newer token.
    pub async fn cas_delete(&self, key: &str, expected: &str) -> SaTokenResult<bool> {
        self.swap(key, Some(expected), None, Expiry::Keep).await
    }

    /// 只延长、不缩短剩余寿命，`None` 为永久；键不存在或已永久时不做任何事。
    /// Extend-only TTL update, `None` = permanent; a no-op when missing or permanent.
    pub(crate) async fn extend_ttl(&self, key: &str, ttl: Option<Duration>) -> SaTokenResult<()> {
        match self.ttl(key).await? {
            Some(current) if ttl.is_none_or(|ttl| current < ttl) => self
                .storage
                .expire(key, ttl.into())
                .await
                .map(|_| ())
                .map_err(storage_error),
            _ => Ok(()),
        }
    }

    /// 单键乐观更新：读取 → 修改 → CAS，冲突时退避重读。
    ///
    /// 所有「读-改-写」都必须走这里，否则并发写入会互相覆盖，
    /// 已删除的键也可能被旧值写回（token 复活）。
    ///
    /// - `initial`：调用方刚读到的原始值，可省去首次读取；
    /// - `mutate`：收到当前对象（`None` 表示键不存在），返回要执行的写入。
    ///   每次重试都会基于最新值重新调用，因此不能有副作用。
    ///
    /// 返回最终生效的对象；键不存在时为 `None`。
    ///
    /// Optimistic single-key update. Every read-modify-write must go through
    /// here: otherwise concurrent writers clobber each other, and a deleted key
    /// can be written back from a stale copy. `mutate` may run several times.
    pub(crate) async fn mutate_object<T, F>(
        &self,
        key: &str,
        initial: Option<String>,
        mut mutate: F,
    ) -> SaTokenResult<Option<T>>
    where
        T: Serialize + DeserializeOwned,
        F: FnMut(&mut Option<T>) -> SaTokenResult<Mutation>,
    {
        let mut raw = match initial {
            Some(raw) => Some(raw),
            None => self.get_string(key).await?,
        };

        for attempt in 0..MAX_CAS_ATTEMPTS {
            let mut value: Option<T> = raw.as_deref().map(|r| self.decode(r)).transpose()?;
            let new_raw = match mutate(&mut value)? {
                Mutation::Skip => return Ok(value),
                Mutation::Put(rule) => {
                    let Some(ref object) = value else {
                        return Ok(None);
                    };
                    let new_raw = self.encode(object)?;
                    let expiry = self.resolve_expiry(key, raw.is_some(), rule).await?;
                    if self
                        .swap(key, raw.as_deref(), Some(&new_raw), expiry)
                        .await?
                    {
                        return Ok(value);
                    }
                    new_raw
                }
            };

            // 别人先写了。若对方写入的内容恰好相同，目标已经达成。
            // A competitor wrote first. If it wrote the very same content, we are done.
            let current = self.get_string(key).await?;
            if current.as_deref() == Some(new_raw.as_str()) {
                return current.as_deref().map(|r| self.decode(r)).transpose();
            }
            raw = current;
            cas_backoff(attempt).await;
        }

        // 键名可能包含 token，只记录指纹 | The key may contain a token; log a fingerprint only
        tracing::warn!(key = %TokenFingerprint(key), "too many concurrent updates");
        Err(SaTokenError::StorageConflict)
    }

    async fn resolve_expiry(
        &self,
        key: &str,
        exists: bool,
        rule: TtlRule,
    ) -> SaTokenResult<Expiry> {
        Ok(match rule {
            TtlRule::Exact(ttl) => ttl.into(),
            // 由后端原子地保留，不必先读一次 | Kept atomically by the backend, no read needed
            TtlRule::Keep if exists => Expiry::Keep,
            TtlRule::Keep => self.default_ttl.into(),
            TtlRule::AtLeast(ttl) if !exists => ttl.into(),
            TtlRule::AtLeast(None) => Expiry::Never,
            // 现有键永久（或已消失，此时 CAS 会失败）时保持永久。
            // Stay permanent when the key is (if it vanished, the CAS fails).
            TtlRule::AtLeast(Some(min)) => self.ttl(key).await?.map(|cur| cur.max(min)).into(),
        })
    }

    // ---------- 对象读写 | Object operations ----------

    /// 读取并反序列化对象 | Read and deserialize an object
    pub async fn get_object<T: DeserializeOwned>(&self, key: &str) -> SaTokenResult<Option<T>> {
        match self.get_string(key).await? {
            Some(raw) => Ok(Some(self.decode(&raw)?)),
            None => Ok(None),
        }
    }

    /// 序列化并写入对象 | Serialize and write an object
    #[expect(clippy::future_not_send, reason = "Send whenever `T: Sync`")]
    pub async fn set_object<T: Serialize>(
        &self,
        key: &str,
        value: &T,
        ttl: Option<Duration>,
    ) -> SaTokenResult<()> {
        let raw = self.encode(value)?;
        self.set_string(key, &raw, ttl).await
    }

    /// 读取字符串列表（键缺失视为空列表）| Read a string list (absent = empty)
    pub async fn get_string_list(&self, key: &str) -> SaTokenResult<Vec<String>> {
        match self.get_string(key).await? {
            Some(raw) => self.decode(&raw),
            None => Ok(Vec::new()),
        }
    }

    /// 覆盖写入字符串列表 | Overwrite a string list
    pub async fn set_string_list(
        &self,
        key: &str,
        list: &[String],
        ttl: Option<Duration>,
    ) -> SaTokenResult<()> {
        let raw = self.encode(list)?;
        self.set_string(key, &raw, ttl).await
    }

    // ---------- 列表原语 | List primitives ----------

    /// 去重追加成员（A1 `list_push` with unique=true）。
    /// Append a member with de-duplication.
    pub async fn list_push_unique(
        &self,
        key: &str,
        member: &str,
        ttl: Option<Duration>,
    ) -> SaTokenResult<usize> {
        self.storage
            .list_push(key, member, true, ttl)
            .await
            .map_err(storage_error)
    }

    /// 移除成员 | Remove a member
    pub async fn list_remove(&self, key: &str, member: &str) -> SaTokenResult<bool> {
        self.storage
            .list_remove(key, member)
            .await
            .map_err(storage_error)
    }

    /// 分片读取列表 | Read a slice of the list
    pub async fn list_range(
        &self,
        key: &str,
        start: usize,
        limit: Option<usize>,
    ) -> SaTokenResult<Vec<String>> {
        self.storage
            .list_range(key, start, limit)
            .await
            .map_err(storage_error)
    }

    /// 列表长度 | List length
    pub async fn list_len(&self, key: &str) -> SaTokenResult<usize> {
        self.storage.list_len(key).await.map_err(storage_error)
    }

    // ---------- 扫描 | Scan ----------

    /// 游标扫描（A1 `scan`）。仅用于索引缺失时的兜底回退路径。
    ///
    /// 注意 A1 契约：`limit` 是**建议值**而非上界，返回条数可能多于或少于它，
    /// 因此调用方必须以 `next_cursor == 0` 作为终止条件，不能靠计数。
    ///
    /// Cursor-based scan, used only as a fallback when the index is missing.
    /// Per the A1 contract `limit` is advisory, so callers must terminate on
    /// `next_cursor == 0` rather than by counting keys.
    pub async fn scan(&self, pattern: &str, cursor: u64, limit: usize) -> SaTokenResult<ScanPage> {
        self.storage
            .scan(pattern, cursor, limit)
            .await
            .map_err(storage_error)
    }
}
