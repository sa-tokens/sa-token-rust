# 存储后端

[English](/guide/storage.md) | 中文

Token、Session、权限缓存等都落在 `SaStorage` 上。官方维护 Memory 和 Redis 两种实现，其他数据库可以自行接入（见文末）；业务层应通过 `SaTokenDao` 访问，而不是在服务里直接握底层存储。

## 插件 Feature

在框架插件（如 `sa-token-plugin-axum`）上启用对应 feature 后，可直接 `use` 重导出的存储类型：

| Feature | Crate | 说明 |
|---------|-------|------|
| `memory`（默认） | `sa-token-storage-memory` | 进程内存储 |
| `redis` | `sa-token-storage-redis` | Redis |
| `database` | `sa-token-storage-database` | 实验性，不能用来登录 |
| `full` | 上述全部 | 一并启用 |

```toml
sa-token-plugin-axum = { version = "0.2.1", features = ["redis"] }
# 或单独依赖
# sa-token-storage-redis = "0.2.1"
```

## 注入 Builder

所有后端都要包成 `Arc<dyn SaStorage>`（或具体类型的 `Arc`，会自动协变）再交给 Builder：

```rust
use std::sync::Arc;
use sa_token_plugin_axum::*; // 或 MemoryStorage / RedisStorage / DatabaseStorage

let state = SaTokenState::builder()
    .storage(Arc::new(MemoryStorage::new()))
    .timeout(86400)
    .build();
```

库代码更推荐 `SaTokenConfig::builder().storage(...).try_build()?`，再 `StpUtil::try_init_manager`。

## SaTokenDao

`SaTokenManager` 内部用 `SaTokenDao` 作为存储唯一收口：键名（`SaKeys`）、序列化、TTL 都在这一层完成。Repository / Service **不应**直接持有 `SaStorage`。应用侧几乎只需选后端并注入；自定义键或原子原语时再查阅 `SaTokenDao` API。

---

## 可插拔序列化（`SaSerializer`）

写入存储的领域对象（TokenInfo、Session、Nonce、OAuth2/SSO 载荷等）统一经 `SaTokenConfig` 上的可插拔序列化器。调用方优先使用 `SharedSerializer`（Clone 友好枚举）。默认 JSON；可选二进制编码需开启 `fory` feature。

### 默认与选型

| 选择 | 适用场景 |
|------|----------|
| **JSON**（默认） | 兼容 0.1 / 早期 0.2 存量数据；Redis CLI 可读 |
| **fory**（`feature = "fory"`） | 载荷更紧凑；读路径仍可解码存量纯 JSON（滚动升级） |

普通安装**不必**改任何配置：不写 `.serializer(...)` 即保持 JSON。

### 通过 Builder 注入

类型由 `sa-token-core` 再导出（根 crate / 插件在 feature 允许时同样可用）：

```rust
use sa_token_adapter::{JsonSerializer, JsonSerializerConfig};
use sa_token_core::{SaTokenConfig, SharedSerializer};
use sa_token_storage_memory::MemoryStorage;
use std::sync::Arc;

// 默认 JSON — 显式写法
let manager = SaTokenConfig::builder()
    .storage(Arc::new(MemoryStorage::new()))
    .serializer(SharedSerializer::Json(JsonSerializer::default()))
    .try_build()?;

// 仅本地调试用的 pretty JSON（生产勿开）
let debug = SharedSerializer::Json(JsonSerializer::with_config(JsonSerializerConfig {
    pretty_print: true,
    ..Default::default()
}));
```

### 可选 fory（二进制）

在依赖的 crate 上打开 feature：

```toml
# 根 meta-crate
sa-token-rust = { version = "0.2.1", features = ["fory"] }

# 或直接依赖 core / adapter
sa-token-core = { version = "0.2.1", features = ["fory"] }
```

```rust
#[cfg(feature = "fory")]
use sa_token_core::{ForySerializer, SaTokenConfig, SharedSerializer};
use sa_token_storage_memory::MemoryStorage;
use std::sync::Arc;

#[cfg(feature = "fory")]
let manager = SaTokenConfig::builder()
    .storage(Arc::new(MemoryStorage::new()))
    .serializer(SharedSerializer::from(ForySerializer::default()))
    .try_build()?;
```

二进制字符串载荷带魔数前缀 `\u{0001}STF`（`BINARY_MAGIC`），读路径据此区分格式。

### 滚动升级语义

| 当前序列化器 | 读存量纯 JSON | 读魔数前缀二进制 |
|--------------|---------------|------------------|
| JSON | 可以 | `FormatMismatch` → 表现为 `SaTokenError::SerializationError` |
| fory | 可以（兼容路径） | 可以 |

落地建议：全节点具备 `fory` 能力前继续写 JSON；再切换写路径；旧 JSON 过期或改写完成前保持 fory 读兼容。若已有二进制行再切回 JSON，解码会因格式不匹配失败——先迁移或等 TTL。

### 错误

`SerializerError`（`EncodeFailed` / `DecodeFailed` / `FormatMismatch` / `VersionIncompatible`）经 `Display` 映射为 `SaTokenError::SerializationError(String)`。详见 [错误参考](../reference/error-reference.md)。

### Trait 概览

`SaSerializer` 提供 `name` / `kind` / `encode` / `decode`，以及可选的 `encode_bytes` / `decode_bytes`。应用侧通常只通过 `SaTokenConfigBuilder::serializer` 配置，很少直接调用 trait。

---

## MemoryStorage

适合开发、测试与单机无持久化场景。

```rust
use sa_token_storage_memory::MemoryStorage;
use std::sync::Arc;

let storage = Arc::new(MemoryStorage::new());
// 可选：主动清理过期条目
storage.cleanup_expired().await;
```

特点：无外部依赖、读写快；进程重启后数据丢失，不能跨进程共享。

---

## RedisStorage

适合生产、多实例共享会话。常用构造：

```rust
use sa_token_storage_redis::{RedisStorage, RedisConfig};
use std::sync::Arc;

// 1) URL + 键前缀
let storage = RedisStorage::new(
    "redis://:password@localhost:6379/0",
    "sa-token:",
).await?;

// 2) 便捷：物理前缀为空（逻辑键由 SaKeys 提供）
let storage = RedisStorage::connect("redis://localhost:6379/0").await?;

// 3) 配置结构体
let storage = RedisStorage::from_config(
    RedisConfig {
        host: "localhost".into(),
        port: 6379,
        password: Some("password".into()),
        database: 0,
        ..Default::default()
    },
    "sa-token:",
).await?;

let state = SaTokenState::builder()
    .storage(Arc::new(storage))
    .build();
```

也可用 `RedisStorage::builder().host(...).port(...).pool_size(10).key_prefix(...).build().await?`。

`pool_size` 会创建对应数量的独立 `ConnectionManager` 并轮询执行命令（连接失败时只重试可以安全重复的操作）。`RedisStorage::new` 默认 `pool_size = 10`；需要显式大小时用 `new_with_pool(url, prefix, n)`。`pool_len()` 可查看当前池内连接数。

URL 示例：`redis://localhost:6379/0`、`redis://:mypass@localhost:6379/0`。

---

## DatabaseStorage（实验性）

::: warning
该后端只有基本读写，**不能用来登录**，也不会再扩展。生产请用 Redis；需要其他数据库时见下文"接入其他数据库"。
:::

基于 sqlx 的 PostgreSQL KV 存储。crate 默认 feature 为 `postgres`：

```toml
sa-token-storage-database = "0.2.1"
# 等价于 features = ["postgres"]
```

```rust
use sa_token_storage_database::DatabaseStorage;
use std::sync::Arc;

let storage = DatabaseStorage::new("postgres://user:pass@localhost/db").await?;
// 或 DatabaseStorage::from_pool(pool)

let state = SaTokenState::builder()
    .storage(Arc::new(storage))
    .build();
```

`new` 会建连并执行内嵌 DDL（幂等）。当前实现支持基本 KV（`get` / `set` / `delete` 等）；`take`、`swap`、`list_*`、`scan` 会返回 `StorageError::Unsupported`，`try_build()` 也会拒绝它。需要完整原子/列表能力时用 Memory 或 Redis。

---

## 能力对照

| 能力 | Memory | Redis | Database |
|------|--------|-------|----------|
| KV get/set/delete | 是 | 是 | 是 |
| `take` / `swap` | 是 | 是 | 不支持 |
| `list_*` / `scan` | 是 | 是 | 不支持 |

## 接入其他数据库

官方只维护 Memory 和 Redis。其他数据库请在自己的项目里实现 `sa_token_adapter::SaStorage`，再以 `Arc` 注入 Builder。必需的方法有 7 个：

```rust
#[async_trait]
impl SaStorage for MyStorage {
    async fn get(&self, key: &str) -> StorageResult<Option<String>>;
    async fn set(&self, key: &str, value: &str, expiry: Expiry) -> StorageResult<()>;
    async fn delete(&self, key: &str) -> StorageResult<bool>;
    async fn take(&self, key: &str) -> StorageResult<Option<String>>;
    async fn swap(&self, key: &str, expected: Option<&str>, new: Option<&str>, expiry: Expiry)
        -> StorageResult<bool>;
    async fn expire(&self, key: &str, expiry: Expiry) -> StorageResult<bool>;
    async fn ttl(&self, key: &str) -> StorageResult<Option<Duration>>;

}
```

要点：

- **`swap` 和 `take` 必须是原子的**，登录、踢下线和防重放都依赖它们。`swap` 的参数中 `None` 表示“不存在”，因此一个方法涵盖了“不存在才写入”“比较并替换”“比较并删除”。用一条带条件的语句实现，按影响行数判断是否成功，不要先读再写。
- **不要在后端内部重试 `swap` 和 `take`**。响应丢失时直接返回错误，框架会重新读取后判断是否已生效。
- **过期判断写在语句条件里**，已过期的行按不存在处理，`expire` 也不能让它复活。
- `Expiry::Keep` 保留现有过期时间，`Never` 为永久，`In(时长)` 精确到毫秒。
- **区分“键不存在”与空字符串**，键和值按字节比较（MySQL 默认的排序规则不区分大小写）。
- 数据库没有 TTL 时，需要定期删除过期行。
- 这 7 个方法就足以支持登录、刷新、踢下线和封禁。列表和扫描可选：实现后用 `capabilities()` 声明，只有跨实例的在线列表需要 `Capabilities::LIST`。

[`examples/sqlite-storage`](https://github.com/sa-tokens/sa-token-rust/tree/main/examples/sqlite-storage) 是一个完整的 SQL 示例，可以照着改成其他数据库。

用官方的一致性测试验证，全部通过即可使用：

```toml
[dev-dependencies]
# 没有发布到 crates.io。sa-token-adapter 也要用同一个 git 仓库的，保证两边是同一个 `SaStorage`
sa-token-storage-testkit = { git = "https://github.com/sa-tokens/sa-token-rust" }
```

```rust
// tests/conformance.rs
sa_token_storage_testkit::storage_conformance_tests!(
    || async { MyStorage::connect(&std::env::var("MY_DB_URL").unwrap()).await.unwrap() },
    #[ignore = "requires MY_DB_URL"]
);
```

## 相关文档

- [快速入门](./quick-start.md)
- [框架适配器](./adapter.md)
- [框架集成](./framework-integration.md)
- [迁移到 0.2](./migration-0.2.md)
- [错误参考](../reference/error-reference.md)
