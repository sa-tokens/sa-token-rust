# sa-token-core

sa-token-rust 的核心库，提供登录、会话、权限、封禁和路径规则，不依赖任何 Web 框架。
使用 Web 框架时通常不需要直接依赖它，对应的 `sa-token-plugin-*` 已经重新导出常用类型。

The core library of sa-token-rust: logins, sessions, permissions, bans and path rules, independent
of any web framework. With a web framework you rarely depend on it directly, since the matching
`sa-token-plugin-*` re-exports the common types.

## 功能 | Features

| 功能 | Feature | 入口 Entry point |
|---|---|---|
| 登录、登出、踢下线、续期 | Logins, logouts, kick-outs, renewal | `SaTokenManager`, `StpUtil` |
| 多账号体系 | Several account systems | `SaLogic`, `StpUtil::stp_logic` |
| 权限与角色 | Permissions and roles | `StpUtil::check_permission`, `StpInterface` |
| 封禁、二级认证 | Bans, second-factor windows | `StpUtil::disable`, `StpUtil::open_safe` |
| 路径规则 | Path rules | `PathAuthConfig` |
| JWT、Nonce、签名、临时令牌 | JWT, nonces, request signing, temporary tokens | `JwtManager`, `NonceManager`, `RequestSign`, `TempTokenManager` |
| 事件监听与扩展钩子 | Event listeners and extension hooks | `SaTokenListener`, `LifecycleHook` |

OAuth2、单点登录和在线用户是独立的 crate：`sa-token-oauth2`、`sa-token-sso`、`sa-token-online`。

OAuth2, single sign-on and online users are separate crates: `sa-token-oauth2`, `sa-token-sso` and
`sa-token-online`.

## 安装 | Installation

```toml
[dependencies]
sa-token-core = "0.2.2"
sa-token-storage-memory = "0.2.2"
tokio = { version = "1", features = ["full"] }
```

可选 feature `fory`：用二进制格式保存数据，默认为 JSON。
The optional feature `fory` stores data in a binary format instead of JSON.

## 使用 | Usage

```rust
use sa_token_core::{SaTokenConfig, StpUtil};
use sa_token_storage_memory::MemoryStorage;
use std::sync::Arc;

// 同时初始化全局的 `StpUtil` | Also initializes the global `StpUtil`
let manager = SaTokenConfig::builder()
    .storage(Arc::new(MemoryStorage::new()))
    .timeout(7200)
    .try_build()?;

let token = StpUtil::login("user_123").await?;
assert!(manager.is_valid(&token).await);

StpUtil::set_permissions("user_123", vec!["user:*".into()]).await?;
StpUtil::check_permission("user_123", "user:add").await?;

StpUtil::logout(&token).await?;
```

### JWT

```rust
use sa_token_core::{SaTokenConfig, config::TokenStyle};
use sa_token_storage_memory::MemoryStorage;
use std::sync::Arc;

let manager = SaTokenConfig::builder()
    .storage(Arc::new(MemoryStorage::new()))
    .token_style(TokenStyle::Jwt)
    .jwt_secret_key("your-secret-key")
    .try_build()?;
```

### 事件监听 | Event listeners

```rust
use async_trait::async_trait;
use sa_token_core::{SaTokenListener, StpUtil};
use std::sync::Arc;

struct MyListener;

#[async_trait]
impl SaTokenListener for MyListener {
    async fn on_login(&self, login_id: &str, _token: &str, login_type: &str) {
        println!("{login_type}/{login_id} logged in");
    }
}

StpUtil::register_listener(Arc::new(MyListener));
```

升级说明见[迁移指南](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/zh/guide/migration-0.2.md)。
See the [migration guide](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/guide/migration-0.2.md) for upgrading.

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
