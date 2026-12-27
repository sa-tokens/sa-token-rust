# 在线用户管理

[English](/guide/online-user-management.md) | 中文

在线用户位于独立的 crate `sa-token-online`（或根 crate 的 `online` feature）。

`OnlineManager` 维护 **presence（在线在场）**，不是「库里有没有 token」。有 token ≠ 一定在线；断开 WS / 主动 `mark_offline` 后，token 仍可能有效。

## 本地 vs 分布式

```rust
use sa_token_online::OnlineManager;
use std::sync::Arc;

// 进程内
let online = OnlineManager::local();
// 或 OnlineManager::new()
```

在构建时注册为钩子。登录后自动上线；登出、踢下线和封禁后自动离线，踢下线时还会推送通知：

```rust
let online = Arc::new(online);
let manager = SaTokenConfig::builder()
    .storage(storage)
    .hook(online.clone())
    .try_build()?;
```

钩子失败只记录日志，不影响登录和登出的结果。

多实例部署时用共享存储，存储后端需要支持 `Capabilities::LIST`（Memory 和 Redis 都支持）：

```rust
// 多实例：共享存储。钩子在 Manager 之前创建，所以用同一份存储和配置构造 Dao
let config = SaTokenConfig::builder().timeout(7200).try_build_config()?;
let dao = Arc::new(SaTokenDao::new(storage.clone(), Arc::new(config.clone())));
let online = Arc::new(OnlineManager::distributed(dao));
let manager = SaTokenConfigBuilder::from(config)
    .storage(storage)
    .hook(online.clone())
    .try_build()?;
```

## 标记上下线

```rust
use sa_token_online::OnlineUser;
use chrono::Utc;
use std::collections::HashMap;

let user = OnlineUser {
    login_type: "default".into(),
    login_id: "user_1".into(),
    login_uid: None,
    token: token_str.clone(),
    device: "pc".into(),
    connect_time: Utc::now(),
    last_activity: Utc::now(),
    metadata: HashMap::new(),
};
online.mark_online(user).await?;

online.is_online("user_1").await?;
online.get_user_sessions("user_1").await?;
online.update_activity("user_1", &token_str).await?;

online.mark_offline("user_1", &token_str).await?;
online.mark_offline_all("user_1").await?;
```

带 `login_type` 的变体：`mark_offline_with_type`、`mark_offline_all_with_type`、`update_activity_with_type`。

`WsAuthManager::authenticate` 成功时若已用 `.with_online(online)` 关联 `OnlineManager`，会自动 `mark_online`。

## 推送

实现 `MessagePusher`，或用测试向 `InMemoryPusher`：

```rust
use sa_token_online::{InMemoryPusher, MessagePusher, PushMessage};
use async_trait::async_trait;
use std::sync::Arc;

online.register_pusher(Arc::new(InMemoryPusher::new())).await;

online.push_to_user("user_1", "hello".into()).await?;
online.broadcast("maintenance".into()).await?;
online.kick_out_notify("user_1", "kicked".into()).await?;
```

自定义 pusher：实现 `MessagePusher::push`，再 `register_pusher`。

## 边界

| 概念 | 含义 |
|------|------|
| presence | 当前连接/会话在场（OnlineManager） |
| token | 登录凭证是否仍有效（Auth / TokenRepo） |
| 分布式 Session | 跨服务业务 Session 数据（见下一篇），不是 presence |

## 相关链接

- [WebSocket 鉴权](/zh/guide/websocket-auth.md)
- [分布式 Session](/zh/guide/distributed-session.md)
- [事件监听](/zh/guide/event-listener.md)
