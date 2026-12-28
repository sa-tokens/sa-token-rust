# sa-token-storage-memory

sa-token-rust 的内存存储，支持全部存储能力和过期时间，无需配置。适合开发、测试和单实例部署：
重启后数据丢失，多个实例之间不共享。生产环境的多实例部署请用
[sa-token-storage-redis](https://github.com/sa-tokens/sa-token-rust/tree/main/sa-token-storage-redis)。

The in-memory storage of sa-token-rust, with every storage capability and expiry, needing no
configuration. It suits development, tests and single-instance deployments: data is lost on restart
and not shared between instances. For several instances use
[sa-token-storage-redis](https://github.com/sa-tokens/sa-token-rust/tree/main/sa-token-storage-redis).

```toml
[dependencies]
sa-token-storage-memory = "0.2.1"
```

```rust
use sa_token_core::SaTokenConfig;
use sa_token_storage_memory::MemoryStorage;
use std::sync::Arc;

let manager = SaTokenConfig::builder()
    .storage(Arc::new(MemoryStorage::new()))
    .timeout(7200)
    .try_build()?;
```

使用框架插件时，默认 feature `memory` 已经包含本 crate。
The framework plugins include this crate through their default feature `memory`.

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
