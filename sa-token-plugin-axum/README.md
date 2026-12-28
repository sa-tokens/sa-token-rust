# sa-token-plugin-axum

sa-token-rust 的 Axum 集成：校验请求中的 token，按路径规则拦截未登录的请求，并让处理函数可以使用
`StpUtil` 和 `#[sa_check_*]` 宏。已重新导出核心类型、宏和存储，只需依赖这一个 crate。

The Axum integration for sa-token-rust: it validates the token of each request, rejects anonymous
requests by path rules, and lets handlers use `StpUtil` and the `#[sa_check_*]` macros. It
re-exports the core types, macros and storages, so this one crate is all you need.

```toml
[dependencies]
sa-token-plugin-axum = "0.2.1"
axum = "0.8"
```

```rust,no_run
use std::sync::Arc;

use axum::{Router, routing::get};
use sa_token_plugin_axum::*;

async fn login() -> String {
    StpUtil::login("user_1").await.map_or_else(|e| e.to_string(), |t| t.to_string())
}

async fn me(LoginIdExtractor(login_id): LoginIdExtractor) -> String {
    login_id
}

#[sa_check_permission("user:delete")]
async fn delete_user() -> Result<&'static str, SaTokenRejection> {
    Ok("deleted")
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let state = SaTokenState::builder()
        .storage(Arc::new(MemoryStorage::new()))
        .timeout(7200)
        .build();

    let app: Router = Router::new()
        .route("/login", get(login))
        .route("/me", get(me))
        .route("/user/delete", get(delete_user))
        .layer(SaTokenLayer::new(state.clone()))
        .with_state(state);
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

- `SaTokenLayer` / `SaTokenMiddleware`：校验请求中的 token，结果在整个请求内共享；有 token 但无效时，
  由提取器、宏或 `SaCheckLogin…` 拒绝。
- `with_path_auth(state, PathAuthConfig)`：按路径规则拦截未登录的请求。
- `SaCheckLogin…`、`SaCheckPermission…`、`SaCheckRole…`：为一组路由要求登录、权限或角色。
- `SaTokenLayer::protect(app)`：保护整个应用，与路由的注册顺序无关。
- `SaTokenRejection`：处理函数使用 `#[sa_check_*]` 时的错误类型。
- 拒绝时的状态码：未登录 401，权限或角色不足 403，需要二级认证 428，存储故障 503。

- `SaTokenLayer` / `SaTokenMiddleware` validates the request's token once and shares the result
  for the whole request. Extractors, macros or `SaCheckLogin…` turn an invalid one away.
- `with_path_auth(state, PathAuthConfig)` rejects anonymous requests by path rules.
- `SaCheckLogin…`, `SaCheckPermission…` and `SaCheckRole…` require a login, permission or role
  for a group of routes.
- `SaTokenLayer::protect(app)` covers a whole application whatever the order of its routes.
- `SaTokenRejection` is the error type for handlers that use `#[sa_check_*]`.
- Rejections: 401 not logged in, 403 missing permission or role, 428 safe-auth required, 503
  storage failure.

| Feature | 作用 | Purpose |
|---|---|---|
| `axum-08`（默认） | Axum 0.8 | Axum 0.8 |
| `memory`（默认） | 内存存储 | In-memory storage |
| `redis` | Redis 存储 | Redis storage |
| `database` | 实验性，不能保存登录态 | Experimental; cannot keep logins |

更多说明见[框架集成指南](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/zh/guide/framework-integration.md)。
See the [framework integration guide](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/guide/framework-integration.md) for more.

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
