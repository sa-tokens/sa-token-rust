// Author: 金书记
//
//! # sa-token-storage-redis
//!
//! Redis 存储：`pool_size` 个独立 `ConnectionManager` 轮询 + 命令级短暂重试。
//!
//! 适用于：
//! - 分布式部署
//! - 需要数据持久化
//! - 高性能要求的场景
//!
//! ## 使用方式
//!
//! ### 方式 1: 使用 Redis URL
//! ```rust,ignore
//! use sa_token_storage_redis::RedisStorage;
//!
//! // 无密码（默认建 10 个 ConnectionManager）
//! let storage = RedisStorage::new("redis://localhost:6379/0", "sa-token:").await?;
//!
//! // 有密码
//! let storage = RedisStorage::new("redis://:password@localhost:6379/0", "sa-token:").await?;
//! ```
//!
//! ### 方式 2: 使用配置结构体
//! ```rust,ignore
//! use sa_token_storage_redis::{RedisStorage, RedisConfig};
//!
//! let config = RedisConfig {
//!     host: "localhost".to_string(),
//!     port: 6379,
//!     password: Some("your-password".to_string()),
//!     database: 0,
//!     pool_size: 10,
//! };
//!
//! let storage = RedisStorage::from_config(config, "sa-token:").await?;
//! ```

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use async_trait::async_trait;
use redis::{AsyncCommands, Client, Script, aio::ConnectionManager};
use sa_token_adapter::storage::{
    Capabilities, Expiry, SaStorage, ScanPage, StorageError, StorageResult,
};
use serde::{Deserialize, Serialize};

/// 命令失败时的最大尝试次数（含首次）
const DEFAULT_MAX_ATTEMPTS: u32 = 3;
/// 两次尝试之间的间隔
const RETRY_INTERVAL: Duration = Duration::from_millis(10);

// 脚本只用 GET / SET PX / PTTL / DEL 等基础命令，不依赖 GETDEL（6.2）和 KEEPTTL（6.0）。
// The scripts stick to basic commands and need neither GETDEL (6.2) nor KEEPTTL (6.0).

/// 沿用现有过期时间的写入；剩余不足 1 毫秒时按 1 毫秒处理。
/// Write a value while keeping its expiry; less than a millisecond left counts as one.
static SET_KEEP: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
        local left = redis.call('PTTL', KEYS[1])
        if left >= 0 then
            redis.call('SET', KEYS[1], ARGV[1], 'PX', math.max(left, 1))
        else
            redis.call('SET', KEYS[1], ARGV[1])
        end
        return 1
        ",
    )
});

/// ARGV：期望存在？、期望值、写入？、新值、过期（`keep`、`never` 或毫秒数）。
/// “不存在”与空字符串用独立的标志区分。
///
/// ARGV: expect present?, expected value, write?, new value, expiry (`keep`, `never` or
/// milliseconds). Explicit flags keep "absent" apart from the empty string.
static SWAP: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
        local current = redis.call('GET', KEYS[1])
        if ARGV[1] == '1' then
            if current == false or current ~= ARGV[2] then return 0 end
        elseif current ~= false then
            return 0
        end
        if ARGV[3] == '0' then
            redis.call('DEL', KEYS[1])
            return 1
        end
        local px = ARGV[5]
        if px == 'keep' then
            local left = redis.call('PTTL', KEYS[1])
            px = left >= 0 and math.max(left, 1) or 'never'
        end
        if px == 'never' then
            redis.call('SET', KEYS[1], ARGV[4])
        else
            redis.call('SET', KEYS[1], ARGV[4], 'PX', px)
        end
        return 1
        ",
    )
});

static TAKE: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
        local current = redis.call('GET', KEYS[1])
        if current ~= false then redis.call('DEL', KEYS[1]) end
        return current
        ",
    )
});

/// `PERSIST` 对本来就永久的键返回 0，所以存在性要单独判断。
/// `PERSIST` answers 0 for a key that is already permanent, hence the separate check.
static PERSIST: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
        if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
        redis.call('PERSIST', KEYS[1])
        return 1
        ",
    )
});

/// 去重检查、追加与延长过期时间在同一脚本内完成；过期时间只延长、不缩短。
/// Checks for duplicates, appends and extends the expiry in one step; never shortens it.
static LIST_PUSH: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
        local list_key, member = KEYS[1], ARGV[1]
        local unique, ttl_ms = tonumber(ARGV[2]), tonumber(ARGV[3])
        -- -2 键不存在，-1 永不过期 | -2 missing key, -1 no expiry
        local current = redis.call('PTTL', list_key)

        local function touch()
            if ttl_ms > 0 and (current == -2 or (current >= 0 and current < ttl_ms)) then
                redis.call('PEXPIRE', list_key, ttl_ms)
            end
        end

        if unique == 1 then
            local items = redis.call('LRANGE', list_key, 0, -1)
            for _, v in ipairs(items) do
                if v == member then
                    touch()
                    return #items
                end
            end
        end

        local len = redis.call('RPUSH', list_key, member)
        touch()
        return len
        ",
    )
});

/// Redis 配置
#[derive(Clone, Serialize, Deserialize)]
pub struct RedisConfig {
    /// Redis 主机地址
    #[serde(default = "default_host")]
    pub host: String,

    /// Redis 端口
    #[serde(default = "default_port")]
    pub port: u16,

    /// Redis 密码（可选）
    #[serde(default)]
    pub password: Option<String>,

    /// 数据库编号
    #[serde(default)]
    pub database: u8,

    /// 连接池大小：创建多少个独立的 ConnectionManager（至少 1）
    #[serde(default = "default_pool_size")]
    pub pool_size: u32,
}

impl std::fmt::Debug for RedisConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            host,
            port,
            password,
            database,
            pool_size,
        } = self;
        f.debug_struct("RedisConfig")
            .field("host", host)
            .field("port", port)
            .field("password", &password.as_ref().map(|_| "***"))
            .field("database", database)
            .field("pool_size", pool_size)
            .finish()
    }
}

impl Default for RedisConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
            password: None,
            database: 0,
            pool_size: default_pool_size(),
        }
    }
}

impl RedisConfig {
    /// 转换为 Redis URL
    ///
    /// 支持的格式：
    /// - `redis://localhost:6379/0` （无密码）
    /// - `redis://:password@localhost:6379/0` （有密码）
    #[must_use]
    pub fn to_url(&self) -> String {
        if let Some(password) = &self.password {
            format!(
                "redis://:{}@{}:{}/{}",
                password, self.host, self.port, self.database
            )
        } else {
            format!("redis://{}:{}/{}", self.host, self.port, self.database)
        }
    }
}

fn default_host() -> String {
    "localhost".to_string()
}

fn default_port() -> u16 {
    6379
}

fn default_pool_size() -> u32 {
    10
}

/// Redis 存储：多 `ConnectionManager` 轮询池
#[derive(Clone)]
pub struct RedisStorage {
    /// 独立复用连接集合；clone `RedisStorage` 只增加 Arc 引用
    pool: Arc<Vec<ConnectionManager>>,
    /// 轮询游标
    next: Arc<AtomicUsize>,
    key_prefix: String,
    /// 单次命令最大尝试次数
    max_attempts: u32,
}

impl std::fmt::Debug for RedisStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisStorage")
            .field("pool_len", &self.pool.len())
            .field("key_prefix", &self.key_prefix)
            .field("max_attempts", &self.max_attempts)
            .finish_non_exhaustive()
    }
}

impl RedisStorage {
    /// 使用 Redis URL 创建存储（默认 `pool_size=10`）
    pub async fn new(redis_url: &str, key_prefix: impl Into<String>) -> StorageResult<Self> {
        Self::new_with_pool(redis_url, key_prefix, default_pool_size()).await
    }

    /// URL + 显式池大小
    pub async fn new_with_pool(
        redis_url: &str,
        key_prefix: impl Into<String>,
        pool_size: u32,
    ) -> StorageResult<Self> {
        let n = pool_connection_count(pool_size);
        let client =
            Client::open(redis_url).map_err(|e| StorageError::ConnectionError(e.to_string()))?;

        let mut managers = Vec::with_capacity(n);
        for _ in 0..n {
            // 每个 ConnectionManager 独立建连，分担并发鉴权压力
            let mgr = ConnectionManager::new(client.clone())
                .await
                .map_err(|e| StorageError::ConnectionError(e.to_string()))?;
            managers.push(mgr);
        }

        Ok(Self {
            pool: Arc::new(managers),
            next: Arc::new(AtomicUsize::new(0)),
            key_prefix: key_prefix.into(),
            max_attempts: DEFAULT_MAX_ATTEMPTS,
        })
    }

    /// 使用配置结构体创建存储（**消费 `pool_size`**）
    pub async fn from_config(
        config: RedisConfig,
        key_prefix: impl Into<String>,
    ) -> StorageResult<Self> {
        Self::new_with_pool(&config.to_url(), key_prefix, config.pool_size).await
    }

    /// 使用构建器模式创建存储
    #[must_use]
    pub fn builder() -> RedisStorageBuilder {
        RedisStorageBuilder::default()
    }

    /// 测试/运维：当前池内 `ConnectionManager` 数量
    #[must_use]
    pub fn pool_len(&self) -> usize {
        self.pool.len()
    }

    /// 获取完整的键名（带前缀）
    fn full_key(&self, key: &str) -> String {
        format!("{}{}", self.key_prefix, key)
    }

    /// 列表键使用独立前缀，避免与字符串键类型冲突
    fn list_key(&self, key: &str) -> String {
        format!("{}list:{}", self.key_prefix, key)
    }

    /// 将物理键剥离为逻辑键；前缀不匹配时返回 `None`
    fn strip_prefix<'a>(&self, raw: &'a str) -> Option<&'a str> {
        raw.strip_prefix(&self.key_prefix)
    }

    /// 便捷构造：物理前缀默认为空（逻辑键由 `SaKeys` 提供）
    pub async fn connect(redis_url: &str) -> StorageResult<Self> {
        Self::new(redis_url, "").await
    }

    /// 轮询取出一个 `ConnectionManager` 句柄（clone 廉价）
    #[expect(
        clippy::indexing_slicing,
        reason = "the pool is never empty and `idx < len`"
    )]
    fn acquire(&self) -> ConnectionManager {
        let len = self.pool.len();
        let idx = self.next.fetch_add(1, Ordering::Relaxed) % len;
        self.pool[idx].clone()
    }

    /// 只执行一次：用于 `swap`、`take`、自增、普通列表追加等非幂等操作。
    /// 响应丢失时无法判断命令是否已生效，重试会重复执行，或把自己的成功误报为失败。
    ///
    /// Runs exactly once, for non-idempotent commands such as `swap`, `take`, counters
    /// and plain list pushes. When the reply is lost there is no telling whether the
    /// command applied: a retry may repeat it, or report our own success as a failure.
    async fn once<T, F, Fut>(&self, op: F) -> StorageResult<T>
    where
        F: FnOnce(ConnectionManager) -> Fut,
        Fut: Future<Output = Result<T, redis::RedisError>>,
    {
        op(self.acquire())
            .await
            .map_err(|e| StorageError::OperationFailed(e.to_string()))
    }

    /// 对瞬时失败做有限次重试；每次重试换一条池内连接
    async fn with_retry<T, F, Fut>(&self, mut op: F) -> StorageResult<T>
    where
        F: FnMut(ConnectionManager) -> Fut,
        Fut: Future<Output = Result<T, redis::RedisError>>,
    {
        let mut last_err: Option<redis::RedisError> = None;
        for attempt in 0..self.max_attempts {
            let conn = self.acquire();
            match op(conn).await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    last_err = Some(e);
                    if attempt + 1 < self.max_attempts {
                        tokio::time::sleep(RETRY_INTERVAL).await;
                    }
                }
            }
        }
        Err(StorageError::OperationFailed(last_err.map_or_else(
            || "unknown redis error".to_string(),
            |e| e.to_string(),
        )))
    }
}

/// Redis 存储构建器
#[derive(Default)]
pub struct RedisStorageBuilder {
    config: RedisConfig,
    key_prefix: Option<String>,
}

impl std::fmt::Debug for RedisStorageBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisStorageBuilder")
            .field("key_prefix", &self.key_prefix)
            .finish_non_exhaustive()
    }
}

impl RedisStorageBuilder {
    /// 设置 Redis 主机地址
    #[must_use]
    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.config.host = host.into();
        self
    }

    /// 设置 Redis 端口
    #[must_use]
    pub fn port(mut self, port: u16) -> Self {
        self.config.port = port;
        self
    }

    /// 设置 Redis 密码
    #[must_use]
    pub fn password(mut self, password: impl Into<String>) -> Self {
        self.config.password = Some(password.into());
        self
    }

    /// 设置数据库编号
    #[must_use]
    pub fn database(mut self, database: u8) -> Self {
        self.config.database = database;
        self
    }

    /// 设置连接池大小（创建对应数量的 `ConnectionManager`）
    #[must_use]
    pub fn pool_size(mut self, size: u32) -> Self {
        self.config.pool_size = size;
        self
    }

    /// 设置键前缀
    #[must_use]
    pub fn key_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.key_prefix = Some(prefix.into());
        self
    }

    /// 构建 RedisStorage（未设置 `key_prefix` 时默认为空字符串）
    pub async fn build(self) -> StorageResult<RedisStorage> {
        let key_prefix = self.key_prefix.unwrap_or_default();
        RedisStorage::from_config(self.config, key_prefix).await
    }
}

#[async_trait]
impl SaStorage for RedisStorage {
    async fn get(&self, key: &str) -> StorageResult<Option<String>> {
        let full_key = self.full_key(key);
        self.with_retry(|mut conn| {
            let fk = full_key.clone();
            async move { conn.get(fk).await }
        })
        .await
    }

    async fn set(&self, key: &str, value: &str, expiry: Expiry) -> StorageResult<()> {
        let full_key = &self.full_key(key);
        self.with_retry(|mut conn| async move {
            match expiry {
                Expiry::Never => conn.set(full_key, value).await,
                Expiry::In(ttl) => conn.pset_ex(full_key, value, ttl_millis(ttl)).await,
                Expiry::Keep => {
                    SET_KEEP
                        .key(full_key)
                        .arg(value)
                        .invoke_async(&mut conn)
                        .await
                }
            }
        })
        .await
    }

    async fn delete(&self, key: &str) -> StorageResult<bool> {
        let full_key = &self.full_key(key);
        self.with_retry(|mut conn| async move { conn.del(full_key).await })
            .await
    }

    async fn take(&self, key: &str) -> StorageResult<Option<String>> {
        let full_key = self.full_key(key);
        self.once(|mut conn| async move { TAKE.key(full_key).invoke_async(&mut conn).await })
            .await
    }

    async fn swap(
        &self,
        key: &str,
        expected: Option<&str>,
        new: Option<&str>,
        expiry: Expiry,
    ) -> StorageResult<bool> {
        let full_key = self.full_key(key);
        let expiry = match expiry {
            Expiry::Keep => "keep".to_string(),
            Expiry::Never => "never".to_string(),
            Expiry::In(ttl) => ttl_millis(ttl).to_string(),
        };
        self.once(|mut conn| async move {
            SWAP.key(full_key)
                .arg(i32::from(expected.is_some()))
                .arg(expected.unwrap_or_default())
                .arg(i32::from(new.is_some()))
                .arg(new.unwrap_or_default())
                .arg(expiry)
                .invoke_async(&mut conn)
                .await
        })
        .await
    }

    async fn exists(&self, key: &str) -> StorageResult<bool> {
        let full_key = &self.full_key(key);
        self.with_retry(|mut conn| async move { conn.exists(full_key).await })
            .await
    }

    async fn expire(&self, key: &str, expiry: Expiry) -> StorageResult<bool> {
        let full_key = &self.full_key(key);
        self.with_retry(|mut conn| async move {
            match expiry {
                Expiry::Keep => conn.exists(full_key).await,
                Expiry::Never => PERSIST.key(full_key).invoke_async(&mut conn).await,
                Expiry::In(ttl) => {
                    let millis = i64::try_from(ttl_millis(ttl)).unwrap_or(i64::MAX);
                    conn.pexpire(full_key, millis).await
                }
            }
        })
        .await
    }

    async fn ttl(&self, key: &str) -> StorageResult<Option<Duration>> {
        let full_key = &self.full_key(key);
        let ttl_ms: i64 = self
            .with_retry(|mut conn| async move { conn.pttl(full_key).await })
            .await?;

        // -2：键不存在；-1：永不过期 | -2: missing key; -1: no expiry
        Ok(u64::try_from(ttl_ms).ok().map(Duration::from_millis))
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::LIST | Capabilities::SCAN
    }

    async fn mget(&self, keys: &[&str]) -> StorageResult<Vec<Option<String>>> {
        // Redis 拒绝没有键的 MGET、DEL | Redis rejects MGET and DEL without keys
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let full_keys: Vec<String> = keys.iter().map(|k| self.full_key(k)).collect();
        let full_keys = &full_keys;
        self.with_retry(|mut conn| async move { conn.mget(full_keys).await })
            .await
    }

    async fn mset(&self, items: &[(&str, &str)], expiry: Expiry) -> StorageResult<()> {
        let ttl = match expiry {
            Expiry::Never => None,
            Expiry::In(ttl) => Some(ttl_millis(ttl)),
            Expiry::Keep => {
                for (key, value) in items {
                    self.set(key, value, expiry).await?;
                }
                return Ok(());
            }
        };
        if items.is_empty() {
            return Ok(());
        }
        let mut pipe = redis::pipe();
        for (key, value) in items {
            match ttl {
                Some(ms) => pipe.pset_ex(self.full_key(key), value, ms),
                None => pipe.set(self.full_key(key), value),
            }
            .ignore();
        }
        let pipe = &pipe;
        self.with_retry(|mut conn| async move { pipe.query_async(&mut conn).await })
            .await
    }

    async fn mdel(&self, keys: &[&str]) -> StorageResult<()> {
        if keys.is_empty() {
            return Ok(());
        }
        let full_keys: Vec<String> = keys.iter().map(|k| self.full_key(k)).collect();
        let full_keys = &full_keys;
        self.with_retry(|mut conn| async move { conn.del(full_keys).await })
            .await
    }

    async fn incr(&self, key: &str) -> StorageResult<i64> {
        let full_key = self.full_key(key);
        self.once(|mut conn| async move { conn.incr(full_key, 1).await })
            .await
    }

    async fn decr(&self, key: &str) -> StorageResult<i64> {
        let full_key = self.full_key(key);
        self.once(|mut conn| async move { conn.decr(full_key, 1).await })
            .await
    }

    /// 物理前缀为空时拒绝执行：此时 `*` 会匹配整个 Redis 库，包括其他应用的键。
    /// Refuses to run with an empty physical prefix, where `*` would match every
    /// key in the database, including those of other applications.
    async fn clear(&self) -> StorageResult<()> {
        if self.key_prefix.is_empty() {
            return Err(StorageError::OperationFailed(
                "clear() refused: key_prefix is empty and would wipe the whole Redis database"
                    .to_string(),
            ));
        }
        let pattern = format!("{}*", escape_glob(&self.key_prefix, false));
        let mut cursor: u64 = 0;

        loop {
            let (next, keys): (u64, Vec<String>) = self
                .with_retry(|mut conn| {
                    let p = pattern.clone();
                    async move {
                        redis::cmd("SCAN")
                            .arg(cursor)
                            .arg("MATCH")
                            .arg(&p)
                            .arg("COUNT")
                            .arg(100)
                            .query_async(&mut conn)
                            .await
                    }
                })
                .await?;

            if !keys.is_empty() {
                self.with_retry(|mut conn| {
                    let k = keys.clone();
                    async move { conn.del::<_, ()>(k).await }
                })
                .await?;
            }

            if next == 0 {
                break;
            }
            cursor = next;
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
        let list_key = &self.list_key(key);
        let ttl_ms = ttl.map_or(0, ttl_millis);
        let push = |mut conn: ConnectionManager| async move {
            LIST_PUSH
                .key(list_key)
                .arg(member)
                .arg(i32::from(unique))
                .arg(ttl_ms)
                .invoke_async(&mut conn)
                .await
        };
        // 去重追加是幂等的，可以重试；普通追加不是。
        // A unique push is idempotent and may be retried; a plain one is not.
        if unique {
            self.with_retry(push).await
        } else {
            self.once(push).await
        }
    }

    async fn list_remove(&self, key: &str, member: &str) -> StorageResult<bool> {
        let list_key = self.list_key(key);
        let member = member.to_string();
        let removed: i64 = self
            .with_retry(|mut conn| {
                let lk = list_key.clone();
                let m = member.clone();
                async move { conn.lrem(lk, 0, m).await }
            })
            .await?;
        Ok(removed > 0)
    }

    async fn list_range(
        &self,
        key: &str,
        start: usize,
        limit: Option<usize>,
    ) -> StorageResult<Vec<String>> {
        let list_key = self.list_key(key);
        let stop = match limit {
            Some(0) => return Ok(Vec::new()),
            Some(l) => {
                let end = start.saturating_add(l).saturating_sub(1);
                isize::try_from(end.min(isize::MAX as usize)).unwrap_or(isize::MAX)
            }
            None => -1,
        };
        let start = isize::try_from(start).unwrap_or(isize::MAX);

        self.with_retry(|mut conn| {
            let lk = list_key.clone();
            async move { conn.lrange(lk, start, stop).await }
        })
        .await
    }

    async fn list_len(&self, key: &str) -> StorageResult<usize> {
        let list_key = self.list_key(key);
        let len: i64 = self
            .with_retry(|mut conn| {
                let lk = list_key.clone();
                async move { conn.llen(lk).await }
            })
            .await?;
        Ok(usize::try_from(len).unwrap_or(0))
    }

    async fn scan(&self, pattern: &str, cursor: u64, limit: usize) -> StorageResult<ScanPage> {
        let full_pattern = format!(
            "{}{}",
            escape_glob(&self.key_prefix, false),
            escape_glob(pattern, true)
        );
        let count = limit.max(1);

        let (next, raw_keys): (u64, Vec<String>) = self
            .with_retry(|mut conn| {
                let p = full_pattern.clone();
                async move {
                    redis::cmd("SCAN")
                        .arg(cursor)
                        .arg("MATCH")
                        .arg(&p)
                        .arg("COUNT")
                        .arg(count)
                        .query_async(&mut conn)
                        .await
                }
            })
            .await?;

        let list_prefix = format!("{}list:", self.key_prefix);
        let keys: Vec<String> = raw_keys
            .into_iter()
            .filter(|k| !k.starts_with(&list_prefix))
            .filter_map(|k| self.strip_prefix(&k).map(str::to_string))
            .collect();

        Ok(ScanPage {
            keys,
            next_cursor: next,
        })
    }
}

/// TTL 换算为毫秒，至少 1：Redis 拒绝 0，而不足 1 秒的 TTL 不能变成「永不过期」。
/// TTL in milliseconds, at least 1: Redis rejects 0, and a sub-second TTL must
/// never degrade into "no expiry".
fn ttl_millis(ttl: Duration) -> u64 {
    u64::try_from(ttl.as_millis())
        .unwrap_or(u64::MAX)
        .clamp(1, i64::MAX as u64 / 4)
}

/// 转义 Redis glob 的特殊字符；`wildcards` 为真时保留 `*` 和 `?` 的通配含义。
/// Escape Redis glob syntax; `*` and `?` stay wildcards when `wildcards` is set.
fn escape_glob(raw: &str, wildcards: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '[' | ']' | '^' | '\\') || (!wildcards && matches!(ch, '*' | '?')) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// `pool_size == 0` 按 1 条连接处理，避免空池。
fn pool_connection_count(pool_size: u32) -> usize {
    pool_size.max(1) as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use sa_token_adapter::storage::SaStorage;
    use std::time::Duration;

    #[test]
    fn test_logical_key_stripping_matches_manager_expectations() {
        let prefix = "phys:";
        let raw = vec!["phys:sa:token:a".to_string(), "phys:sa:token:b".to_string()];
        let n = prefix.len();
        let logical: Vec<String> = raw
            .into_iter()
            .map(|k| k.get(n..).map(str::to_string).unwrap_or(k))
            .collect();
        assert_eq!(logical, vec!["sa:token:a", "sa:token:b"]);
    }

    #[test]
    fn test_pool_size_max_one_when_zero() {
        assert_eq!(pool_connection_count(0), 1);
        assert_eq!(pool_connection_count(4), 4);
    }

    // 验证 from_config 真正创建 N 个 manager
    #[tokio::test]
    #[ignore = "requires REDIS_URL"]
    async fn test_from_config_pool_len_matches_pool_size() {
        use redis::IntoConnectionInfo;
        let url = std::env::var("REDIS_URL").expect("REDIS_URL");
        let info = url.as_str().into_connection_info().expect("valid url");
        let redis::ConnectionAddr::Tcp(host, port) = info.addr().clone() else {
            panic!("REDIS_URL must be a plain TCP address");
        };
        let config = RedisConfig {
            host,
            port,
            password: None,
            database: 0,
            pool_size: 4,
        };
        let storage = RedisStorage::from_config(config, "sa-test:")
            .await
            .expect("redis available");
        assert_eq!(storage.pool_len(), 4);

        storage
            .set("k1", "v1", Expiry::In(Duration::from_secs(30)))
            .await
            .unwrap();
        for _ in 0..8 {
            let v = storage.get("k1").await.unwrap();
            assert_eq!(v.as_deref(), Some("v1"));
        }
        storage.delete("k1").await.unwrap();
    }

    #[test]
    fn glob_syntax_is_escaped() {
        assert_eq!(escape_glob(r"a[b]^\*?", true), r"a\[b\]\^\\*?");
        assert_eq!(escape_glob("app*?:", false), r"app\*\?:");
    }

    async fn isolated() -> RedisStorage {
        let url = std::env::var("REDIS_URL").expect("REDIS_URL");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let prefix = format!("sa-test:{}:{nanos}:", std::process::id());
        RedisStorage::new(&url, prefix).await.expect("connect")
    }

    #[tokio::test]
    #[ignore = "requires REDIS_URL"]
    async fn clear_only_touches_its_own_prefix() {
        let url = std::env::var("REDIS_URL").expect("REDIS_URL");
        let unprefixed = RedisStorage::new(&url, "").await.expect("connect");
        assert!(unprefixed.clear().await.is_err());

        let (mine, other) = (isolated().await, isolated().await);
        mine.set("k", "v", Expiry::Never).await.unwrap();
        other.set("k", "v", Expiry::Never).await.unwrap();
        mine.clear().await.unwrap();
        assert_eq!(mine.get("k").await.unwrap(), None);
        assert_eq!(other.get("k").await.unwrap().as_deref(), Some("v"));
        other.clear().await.unwrap();
    }
}
