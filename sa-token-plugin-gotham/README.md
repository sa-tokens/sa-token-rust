# sa-token-plugin-gotham

sa-token-rust 的 Gotham 集成：校验请求中的 token，按路径规则拦截未登录的请求，并让处理函数可以使用
`StpUtil` 和 `#[sa_check_*]` 宏。已重新导出核心类型、宏和存储，只需依赖这一个 crate。

The Gotham integration for sa-token-rust: it validates the token of each request, rejects anonymous
requests by path rules, and lets handlers use `StpUtil` and the `#[sa_check_*]` macros. It
re-exports the core types, macros and storages, so this one crate is all you need.

```toml
[dependencies]
sa-token-plugin-gotham = "0.2.1"
gotham = "0.7"
```

```rust,no_run
use std::sync::Arc;

use gotham::pipeline::{single_middleware, single_pipeline};
use gotham::router::build_router;
use gotham::router::builder::{DefineSingleRoute, DrawRoutes};
use gotham::state::{FromState, State};
use sa_token_plugin_gotham::*;

fn me(state: State) -> (State, String) {
    let login_id = LoginIdWrapper::borrow_from(&state).0.clone();
    (state, login_id)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let state = SaTokenState::builder()
        .storage(Arc::new(MemoryStorage::new()))
        .timeout(7200)
        .build();

    let (chain, pipelines) =
        single_pipeline(single_middleware(SaCheckLoginMiddleware::new(state)));
    let router = build_router(chain, pipelines, |route| route.get("/me").to(me));
    gotham::start("127.0.0.1:3000", router)?;
    Ok(())
}
```

- `SaTokenLayer` / `SaTokenMiddleware`：校验请求中的 token，结果在整个请求内共享；有 token 但无效时，
  由提取器、宏或 `SaCheckLogin…` 拒绝。
- `with_path_auth(state, PathAuthConfig)`：按路径规则拦截未登录的请求。
- `SaCheckLogin…`、`SaCheckPermission…`、`SaCheckRole…`：为一组路由要求登录、权限或角色。
- 拒绝时的状态码：未登录 401，权限或角色不足 403，需要二级认证 428，存储故障 503。

- `SaTokenLayer` / `SaTokenMiddleware` validates the request's token once and shares the result
  for the whole request. Extractors, macros or `SaCheckLogin…` turn an invalid one away.
- `with_path_auth(state, PathAuthConfig)` rejects anonymous requests by path rules.
- `SaCheckLogin…`, `SaCheckPermission…` and `SaCheckRole…` require a login, permission or role
  for a group of routes.
- Rejections: 401 not logged in, 403 missing permission or role, 428 safe-auth required, 503
  storage failure.

| Feature | 作用 | Purpose |
|---|---|---|
| `gotham-07`（默认） | Gotham 0.7，旧名 `v074` | Gotham 0.7; formerly `v074` |
| `memory`（默认） | 内存存储 | In-memory storage |
| `redis` | Redis 存储 | Redis storage |
| `database` | 实验性，不能保存登录态 | Experimental; cannot keep logins |

更多说明见[框架集成指南](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/zh/guide/framework-integration.md)。
See the [framework integration guide](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/guide/framework-integration.md) for more.

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
