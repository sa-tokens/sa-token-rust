# Storage Backends

[中文](/zh/guide/storage.md) | English

Tokens, sessions, and permission caches all land on `SaStorage`. Memory and Redis are maintained officially; other databases can be plugged in (see the end of this page). Application code should go through `SaTokenDao`, not hold raw storage in services.

## Plugin features

Enable the matching feature on a framework plugin (for example `sa-token-plugin-axum`) to re-export the storage type:

| Feature | Crate | Notes |
|---------|-------|-------|
| `memory` (default) | `sa-token-storage-memory` | In-process |
| `redis` | `sa-token-storage-redis` | Redis |
| `database` | `sa-token-storage-database` | Experimental; cannot keep logins |
| `full` | all of the above | Enable together |

```toml
sa-token-plugin-axum = { version = "0.2.1", features = ["redis"] }
# or depend on the storage crate directly
# sa-token-storage-redis = "0.2.1"
```

## Inject into the builder

Wrap every backend as `Arc<dyn SaStorage>` (or `Arc` of a concrete type) and pass it to the builder:

```rust
use std::sync::Arc;
use sa_token_plugin_axum::*; // or MemoryStorage / RedisStorage / DatabaseStorage

let state = SaTokenState::builder()
    .storage(Arc::new(MemoryStorage::new()))
    .timeout(86400)
    .build();
```

For libraries, prefer `SaTokenConfig::builder().storage(...).try_build()?` then `StpUtil::try_init_manager`.

## SaTokenDao

`SaTokenManager` uses `SaTokenDao` as the single storage funnel: key layout (`SaKeys`), serialization, and TTL live there. Repositories and services **must not** hold `SaStorage` directly. Most apps only pick a backend and inject it; dig into `SaTokenDao` when you need custom keys or atomic primitives.

---

## Pluggable serialization (`SaSerializer`)

Domain objects written to storage (token info, sessions, nonce records, OAuth2/SSO payloads, and so on) go through a pluggable serializer on `SaTokenConfig`. Call sites should use `SharedSerializer` (a Clone-friendly enum). The default is JSON; optional binary encoding is available behind the `fory` feature.

### Defaults and when to switch

| Choice | When |
|--------|------|
| **JSON** (default) | Compatible with existing 0.1 / early 0.2 data; human-readable in Redis CLI |
| **fory** (`feature = "fory"`) | Smaller payloads / less Redis string noise; rolling upgrade still reads legacy JSON |

You do **not** need to change anything for a normal install: omit `.serializer(...)` and keep JSON.

### Inject via builder

Types are re-exported from `sa-token-core` (and from the root `sa-token` / plugin crates when features allow):

```rust
use sa_token_adapter::{JsonSerializer, JsonSerializerConfig};
use sa_token_core::{SaTokenConfig, SharedSerializer};
use sa_token_storage_memory::MemoryStorage;
use std::sync::Arc;

// Default JSON — explicit form
let manager = SaTokenConfig::builder()
    .storage(Arc::new(MemoryStorage::new()))
    .serializer(SharedSerializer::Json(JsonSerializer::default()))
    .try_build()?;

// Pretty JSON for local debugging only (do not use in production)
let debug = SharedSerializer::Json(JsonSerializer::with_config(JsonSerializerConfig {
    pretty_print: true,
    ..Default::default()
}));
```

### Optional fory (binary)

Enable the feature on the crate you depend on:

```toml
# root meta-crate
sa-token-rust = { version = "0.2.1", features = ["fory"] }

# or core / adapter directly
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

Binary string payloads are prefixed with magic `\u{0001}STF` (`BINARY_MAGIC`) so the read path can tell formats apart.

### Rolling upgrade semantics

| Active serializer | Reading legacy pure JSON | Reading magic-prefixed binary |
|-------------------|--------------------------|-------------------------------|
| JSON | OK | `FormatMismatch` → surfaces as `SaTokenError::SerializationError` |
| fory | OK (legacy path) | OK |

Practical rollout: keep writing JSON until all nodes can enable `fory`, then switch writers; leave fory readers on until old JSON rows expire or are rewritten. Switching **back** to JSON while binary rows remain will fail decode with a format mismatch — migrate or wait for TTL first.

### Errors

`SerializerError` (`EncodeFailed` / `DecodeFailed` / `FormatMismatch` / `VersionIncompatible`) maps into `SaTokenError::SerializationError(String)` via `Display`. See [Error reference](../reference/error-reference.md).

### Trait overview

`SaSerializer` exposes `name` / `kind` / `encode` / `decode`, plus optional `encode_bytes` / `decode_bytes`. Prefer configuring through `SaTokenConfigBuilder::serializer`; application code rarely calls the trait directly.

---

## MemoryStorage

Best for development, tests, and single-process non-persistent setups.

```rust
use sa_token_storage_memory::MemoryStorage;
use std::sync::Arc;

let storage = Arc::new(MemoryStorage::new());
// optional: sweep expired entries
storage.cleanup_expired().await;
```

Fast and dependency-free; data is lost on restart and is not shared across processes.

---

## RedisStorage

For production and multi-instance shared sessions. Common constructors:

```rust
use sa_token_storage_redis::{RedisStorage, RedisConfig};
use std::sync::Arc;

// 1) URL + key prefix
let storage = RedisStorage::new(
    "redis://:password@localhost:6379/0",
    "sa-token:",
).await?;

// 2) Convenience: empty physical prefix (logical keys come from SaKeys)
let storage = RedisStorage::connect("redis://localhost:6379/0").await?;

// 3) Config struct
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

You can also use `RedisStorage::builder().host(...).port(...).pool_size(10).key_prefix(...).build().await?`.

`pool_size` creates that many independent `ConnectionManager`s and round-robins commands (after a connection error, only operations that are safe to repeat are retried). `RedisStorage::new` defaults to `pool_size = 10`. Use `new_with_pool(url, prefix, n)` when you need an explicit size. `pool_len()` reports the live pool size.

URL examples: `redis://localhost:6379/0`, `redis://:mypass@localhost:6379/0`.

---

## DatabaseStorage (experimental)

::: warning
This backend only offers basic reads and writes: **login does not work on it**, and it will not be extended. Use Redis in production; for another database see "Using another database" below.
:::

sqlx-based PostgreSQL KV storage. The crate’s default feature is `postgres`:

```toml
sa-token-storage-database = "0.2.1"
# equivalent to features = ["postgres"]
```

```rust
use sa_token_storage_database::DatabaseStorage;
use std::sync::Arc;

let storage = DatabaseStorage::new("postgres://user:pass@localhost/db").await?;
// or DatabaseStorage::from_pool(pool)

let state = SaTokenState::builder()
    .storage(Arc::new(storage))
    .build();
```

`new` connects and runs the embedded DDL (idempotent). Basic KV (`get` / `set` / `delete`, …) is supported; `take`, `swap`, `list_*` and `scan` return `StorageError::Unsupported`, and `try_build()` rejects this backend. Use Memory or Redis when you need full atomic/list capabilities.

---

## Capability matrix

| Capability | Memory | Redis | Database |
|------------|--------|-------|----------|
| KV get/set/delete | yes | yes | yes |
| `take` / `swap` | yes | yes | unsupported |
| `list_*` / `scan` | yes | yes | unsupported |

## Using another database

Only Memory and Redis are maintained officially. For any other database, implement `sa_token_adapter::SaStorage` in your own project and pass it to the builder in an `Arc`. Seven methods are required:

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

What matters:

- **`swap` and `take` must be atomic**; login, kick-out and replay protection rely on them. In `swap`, `None` means "absent", so one method covers create-if-absent, compare-and-replace and compare-and-delete. Use one conditional statement and check the affected row count instead of reading first and writing later.
- **Do not retry `swap` or `take` inside the backend.** When a reply is lost, return the error; the framework reads the key back to find out whether it applied.
- **Put the expiry check in the statement's condition.** Expired rows are absent, and `expire` must not revive them.
- `Expiry::Keep` preserves the current expiry, `Never` is permanent, and `In(duration)` has millisecond precision.
- **Tell a missing key from an empty string**, and compare keys and values byte by byte (MySQL's default collations ignore case).
- Without native TTLs, delete expired rows periodically.
- These seven methods are all that logins, refreshes, kick-outs and bans need. Lists and scans are optional: declare them with `capabilities()` once implemented. Only the online list shared between instances needs `Capabilities::LIST`.

[`examples/sqlite-storage`](https://github.com/sa-tokens/sa-token-rust/tree/main/examples/sqlite-storage) is a complete SQL example to adapt to other databases.

Verify it with the official conformance suite; a backend that passes is ready to use:

```toml
[dev-dependencies]
# Not on crates.io. Take sa-token-adapter from the same git repository, so both use the same `SaStorage`
sa-token-storage-testkit = { git = "https://github.com/sa-tokens/sa-token-rust" }
```

```rust
// tests/conformance.rs
sa_token_storage_testkit::storage_conformance_tests!(
    || async { MyStorage::connect(&std::env::var("MY_DB_URL").unwrap()).await.unwrap() },
    #[ignore = "requires MY_DB_URL"]
);
```

## Related

- [Quick start](./quick-start.md)
- [Adapters](./adapter.md)
- [Framework integration](./framework-integration.md)
- [Migrate to 0.2](./migration-0.2.md)
- [Error reference](../reference/error-reference.md)
