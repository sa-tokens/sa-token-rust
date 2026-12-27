# Online user management

English | [中文](/zh/guide/online-user-management.md)

Online users live in their own crate, `sa-token-online` (or the `online` feature of the root crate).

`OnlineManager` tracks **presence**, not “whether a token exists in storage”. Having a token does not imply online; after a WS disconnect or `mark_offline`, the token may still be valid.

## Local vs distributed

```rust
use sa_token_online::OnlineManager;
use std::sync::Arc;

// In-process
let online = OnlineManager::local();
// or OnlineManager::new()
```

Register it as a hook when building. Logins then mark the user online; logout, kick-out and bans mark the login offline, and a kick-out also pushes a notice:

```rust
let online = Arc::new(online);
let manager = SaTokenConfig::builder()
    .storage(storage)
    .hook(online.clone())
    .try_build()?;
```

A failing hook is logged and never changes the outcome of a login or logout.

With several instances, share the list through the storage, which needs `Capabilities::LIST` (Memory and Redis have it):

```rust
// Multi-instance: shared storage. The hook exists before the manager, so build the Dao
// from the same storage and configuration
let config = SaTokenConfig::builder().timeout(7200).try_build_config()?;
let dao = Arc::new(SaTokenDao::new(storage.clone(), Arc::new(config.clone())));
let online = Arc::new(OnlineManager::distributed(dao));
let manager = SaTokenConfigBuilder::from(config)
    .storage(storage)
    .hook(online.clone())
    .try_build()?;
```

## Mark online / offline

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

Typed variants: `mark_offline_with_type`, `mark_offline_all_with_type`, `update_activity_with_type`.

`WsAuthManager::authenticate` calls `mark_online` automatically once an `OnlineManager` is attached with `.with_online(online)`.

## Pushing

Implement `MessagePusher`, or use `InMemoryPusher` in tests:

```rust
use sa_token_online::{InMemoryPusher, MessagePusher, PushMessage};
use async_trait::async_trait;
use std::sync::Arc;

online.register_pusher(Arc::new(InMemoryPusher::new())).await;

online.push_to_user("user_1", "hello".into()).await?;
online.broadcast("maintenance".into()).await?;
online.kick_out_notify("user_1", "kicked".into()).await?;
```

Custom pushers implement `MessagePusher::push`, then `register_pusher`.

## Boundaries

| Concept | Meaning |
|---------|---------|
| Presence | Connection / session is present (`OnlineManager`) |
| Token | Login credential still valid (Auth / TokenRepo) |
| Distributed session | Cross-service business session data (next guide), not presence |

## Related

- [WebSocket auth](/guide/websocket-auth.md)
- [Distributed session](/guide/distributed-session.md)
- [Event listeners](/guide/event-listener.md)
