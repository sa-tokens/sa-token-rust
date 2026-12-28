# sa-token-plugin-common

各框架插件共用的部分：`SaTokenState`、请求守卫、错误到 HTTP 状态码的映射。不依赖任何 Web 框架。
应用通常只需要依赖具体框架的插件；为其他框架编写插件时才直接使用本 crate。

What the framework plugins share: `SaTokenState`, the request guard and the mapping from errors to
HTTP statuses. It depends on no web framework. Applications normally use a framework plugin; use
this crate directly to write a plugin for another framework.

```rust
use std::sync::Arc;
use sa_token_plugin_common::SaTokenState;
use sa_token_storage_memory::MemoryStorage;

let state = SaTokenState::builder()
    .storage(Arc::new(MemoryStorage::new()))
    .timeout(7200)
    .build();
```

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
