# sa-token-storage-redis

sa-token-rust 的 Redis 存储，用于生产环境：多个实例共享登录状态，支持全部存储能力。需要原子性的操作用
Lua 脚本完成。

The Redis storage of sa-token-rust, meant for production: instances share their logins and every
storage capability is supported. Operations that must be atomic run as Lua scripts.

```toml
[dependencies]
sa-token-storage-redis = "0.2.1"
tokio = { version = "1", features = ["full"] }
```

使用框架插件时，也可以启用插件的 `redis` feature，例如
`sa-token-plugin-axum = { version = "0.2.1", features = ["redis"] }`。
With a framework plugin you can enable its `redis` feature instead.

## 连接 | Connecting

```rust
use sa_token_core::SaTokenConfig;
use sa_token_storage_redis::RedisStorage;
use std::sync::Arc;

let storage = RedisStorage::new("redis://:your-password@localhost:6379/0", "sa-token:").await?;

let manager = SaTokenConfig::builder()
    .storage(Arc::new(storage))
    .timeout(7200)
    .try_build()?;
```

也可以逐项设置 | Or set each option:

```rust
use sa_token_storage_redis::{RedisConfig, RedisStorage};

let storage = RedisStorage::builder()
    .host("localhost")
    .port(6379)
    .password("your-password")
    .database(0)
    .pool_size(10)
    .key_prefix("sa-token:")
    .build()
    .await?;

let config = RedisConfig {
    host: "localhost".into(),
    password: Some("your-password".into()),
    ..Default::default()
};
let storage = RedisStorage::from_config(config, "sa-token:").await?;
```

| 字段 Field | 默认值 Default | 说明 | Description |
|---|---|---|---|
| `host` | `localhost` | 服务器地址 | Server address |
| `port` | `6379` | 端口 | Port |
| `password` | 无 none | 密码 | Password |
| `database` | `0` | 数据库编号 | Database number |
| `pool_size` | `10` | 轮流使用的连接数，`0` 按 `1` 处理 | Connections used in turn; `0` counts as `1` |

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
