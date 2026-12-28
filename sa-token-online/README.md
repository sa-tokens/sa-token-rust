# sa-token-online

sa-token-rust 的在线扩展：在线用户与消息推送、WebSocket 认证、多服务共享 Session。

Online extensions for sa-token-rust: online users with message push, WebSocket authentication
and sessions shared by several services.

```rust
use std::sync::Arc;
use sa_token_core::SaTokenConfig;
use sa_token_online::{InMemoryPusher, OnlineManager};
use sa_token_storage_memory::MemoryStorage;

# #[tokio::main(flavor = "current_thread")]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
let online = Arc::new(OnlineManager::new());
let pusher = Arc::new(InMemoryPusher::new());
online.register_pusher(pusher.clone()).await;
let manager = SaTokenConfig::builder()
    .storage(Arc::new(MemoryStorage::new()))
    .hook(online.clone())
    .try_build_local()?;

manager.login("user_1").await?;
assert!(online.is_online("user_1").await?);

// 踢下线会通知用户并更新在线状态 | Kicking out notifies the user and updates the state
manager.kick_out("default", "user_1").await?;
assert!(!online.is_online("user_1").await?);
assert_eq!(pusher.get_messages("user_1").await.len(), 1);
# Ok(())
# }
```

- `OnlineManager` 和 `DistributedSessionManager` 通过 `.hook(..)` 注册，随登录、刷新和下线自动更新。
- 钩子失败只记录日志，不影响登录和登出的结果。
- 跨实例的在线列表用 `DistributedOnlineStore`，存储需要支持 `Capabilities::LIST`。

- Register `OnlineManager` and `DistributedSessionManager` with `.hook(..)`; they follow
  logins, refreshes and revocations.
- A failing hook is logged and never changes the outcome of a login or logout.
- `DistributedOnlineStore` shares the online list between instances and needs a storage with
  `Capabilities::LIST`.

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
