# 安全特性

[English](/guide/security-features.md) | 中文

Nonce、Refresh、二级认证（Safe）、封禁（Disable）、Same-Token、请求签名（Sign）、临时令牌（TempToken）、HTTP Basic，以及对应过程宏。

## Nonce（防重放）

配置开启后，登录可绑定一次性 nonce：

```rust
SaTokenConfig::builder()
    .enable_nonce(true)
    .nonce_timeout(60)
    // ...
```

```rust
use sa_token_core::NonceManager;

let nonce_mgr = NonceManager::from_dao(manager.dao().clone(), 60);
let nonce = nonce_mgr.generate();
nonce_mgr.store(&nonce, "user_1").await?;
nonce_mgr.validate_and_consume(&nonce, "user_1").await?;

// 或登录时带上
StpUtil::builder("user_1").nonce(nonce).login(None::<String>).await?;
```

## Refresh Token

开启后由登录流水线发放 refresh；刷新会签发新的 access token，旧的立即失效；登出、踢下线和封禁会同时撤销 refresh token。

```rust
SaTokenConfig::builder()
    .enable_refresh_token(true)
    .refresh_token_timeout(2_592_000)
    // ...
```

```rust
let issued = manager.refresh(&refresh_token).await?;
let new_access = &issued.token_info.token;
```

默认不更换 refresh token。设置 `.rotate_refresh_token(true)` 后每次刷新都会更换，旧的 refresh token 再次使用会被拒绝。`RefreshTokenManager::new(&manager)` 仍可用，提供 `revoke_all_for_user` 等管理操作。

## Safe（二级认证）

敏感操作前开启短时安全窗口：

```rust
StpUtil::open_safe("transfer", 300).await?; // 秒；当前请求 token
StpUtil::check_safe("transfer").await?;
```

宏：`#[sa_check_safe("transfer")]`。

## Disable（账号封禁）

```rust
StpUtil::disable("user_1", 86400).await?;           // 默认服务；当前 login_type
StpUtil::stp_logic("admin")?.disable("user_1", 86400).await?;
StpUtil::disable_level("user_1", "comment", 2, 3600).await?;
let level = StpUtil::get_disable_level("user_1", "comment").await?;
StpUtil::check_disable("user_1").await?;
StpUtil::untie_disable("user_1", "comment").await?;
```

封禁默认的 `login` 服务会**立即撤销该账号的全部登录**，包括 refresh token；解封后需要重新登录。封禁其他服务（如上面的 `comment`）只限制该服务，不影响登录。返回错误时请重试，重试是幂等的。

通过 `StpInterface::is_disabled` 从自己的系统提供封禁时，框架不知道封禁何时发生，需要同时调用 `StpUtil::disable` 或 `StpUtil::kick_out`。

宏：`#[sa_check_disable]` / 带服务与等级参数（见宏文档）。

## Same-Token

集群内 / 网关到服务的共享口令。默认请求头 `SA-SAME-TOKEN`；当前值与上一值（宽限）均有效。

```rust
let t = StpUtil::get_same_token().await?;
StpUtil::check_same_token(&t).await?;
let t2 = StpUtil::refresh_same_token().await?;
```

宏：`#[sa_check_same_token]`（读当前请求头并校验）。

## Sign（请求签名）

配置 `sign_secret_key`（及可选 `sign_window_secs`）后：

```rust
use std::collections::BTreeMap;

let mut params = BTreeMap::new();
params.insert("userId".into(), "42".into());
let signed = StpUtil::sign_params(params).await?; // 含 timestamp / nonce / sign
StpUtil::check_sign(&signed).await?;
```

底层类型：`RequestSign`（可 `with_dao` 做 nonce 去重）。

## TempToken

短时业务令牌（默认命名空间）：

```rust
let t = StpUtil::create_temp_token("reset:user_1", 300).await?;
let record = StpUtil::parse_temp_token(&t).await?;
StpUtil::delete_temp_token(&t).await?;
```

或 `TempTokenManager::new(dao)` 指定 namespace。

## HTTP Basic

```rust
// 校验当前请求；第二个参数为空时取配置 `http_basic`
StpUtil::check_http_basic("sa-token", "admin:secret")?;
```

宏：

```rust
#[sa_check_http_basic("admin:secret")]
async fn admin_only() -> Result<(), SaTokenError> { Ok(()) }

#[sa_check_http_basic(account = "admin:secret", realm = "sa-token")]
async fn with_realm() -> Result<(), SaTokenError> { Ok(()) }
```

## 相关链接

- [JWT](/zh/guide/jwt.md)
- [StpUtil](/zh/guide/stp-util.md)
- [错误参考](/zh/reference/error-reference.md)
