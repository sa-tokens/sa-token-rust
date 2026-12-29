# sa-token-plugin-warp

sa-token-rust 的 Warp 集成：校验请求中的 token，按路径规则拦截未登录的请求，并让处理函数可以使用
`StpUtil` 和 `#[sa_check_*]` 宏。已重新导出核心类型、宏和存储，只需依赖这一个 crate。

The Warp integration for sa-token-rust: it validates the token of each request, rejects anonymous
requests by path rules, and lets handlers use `StpUtil` and the `#[sa_check_*]` macros. It
re-exports the core types, macros and storages, so this one crate is all you need.

```toml
[dependencies]
sa-token-plugin-warp = "0.2.2"
warp = "0.3"
```

```rust,no_run
use std::convert::Infallible;
use std::sync::Arc;

use sa_token_plugin_warp::*;
use warp::Filter;

async fn me(token: TokenData) -> Result<String, Infallible> {
    // 读取当前请求的 `StpUtil` 方法和宏需要在 `scope` 中运行
    // Reading the current request through `StpUtil` or the macros needs to run inside `scope`
    let login_id = token.scope(StpUtil::get_login_id_as_string()).await;
    Ok(login_id.unwrap_or_default())
}

#[tokio::main]
async fn main() {
    let state = SaTokenState::builder()
        .storage(Arc::new(MemoryStorage::new()))
        .timeout(7200)
        .build();

    let me = warp::path("me").and(sa_token_filter(state, None)).and_then(me);
    warp::serve(me.recover(handle_sa_rejection)).run(([127, 0, 0, 1], 3000)).await;
}
```

Warp 的过滤器无法为其他过滤器建立上下文，因此处理函数要在 `TokenData::scope` 中运行，
`StpUtil` 和宏才能取到当前登录。

A warp filter cannot establish a context for other filters, so run the handler in
`TokenData::scope` when it uses `StpUtil` or the macros for the current
request.

- `sa_token_filter`：校验请求但不拦截；`sa_check_login_filter`：拦截路径规则要求登录而未登录的请求。
- `with_auth`、`with_permission`、`with_role`：要求登录、权限或角色。
- `handle_sa_rejection`：把拒绝转换为响应。未登录 401，权限或角色不足 403，需要二级认证 428，存储故障 503。

- `sa_token_filter` validates without rejecting; `sa_check_login_filter` rejects requests without
  the login that the path rules require.
- `with_auth`, `with_permission` and `with_role` require a login, permission or role.
- `handle_sa_rejection` turns rejections into responses: 401 not logged in, 403 missing permission
  or role, 428 safe-auth required, 503 storage failure.

| Feature | 作用 | Purpose |
|---|---|---|
| `warp-03`（默认） | Warp 0.3 | Warp 0.3 |
| `memory`（默认） | 内存存储 | In-memory storage |
| `redis` | Redis 存储 | Redis storage |
| `database` | 实验性，不能保存登录态 | Experimental; cannot keep logins |

更多说明见[框架集成指南](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/zh/guide/framework-integration.md)。
See the [framework integration guide](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/guide/framework-integration.md) for more.

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
