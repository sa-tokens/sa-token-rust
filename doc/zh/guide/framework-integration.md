# 框架集成

[English](/guide/framework-integration.md) | 中文

各 Web 插件共享 `sa-token-plugin-common` 里的 `SaTokenState`。中间件走同一套 `run_auth_flow`；读 token 统一经 core 的 `token_io`（Header / Cookie / Body + 可选 `token_prefix`）。

## SaTokenState

```rust
use sa_token_plugin_axum::*; // 或其它插件门面
use std::sync::Arc;

let state = SaTokenState::builder()
    .storage(Arc::new(MemoryStorage::new()))
    .token_name("Authorization")
    .timeout(86400)
    .is_read_header(true)
    .build(); // 内部 try_init_manager；库代码也可 SaTokenConfig::try_build
```

不要再依赖已删除的 `sa-token-plugin-*-core`。

## Axum：Layer + Extractor

```rust
use axum::{Router, routing::{get, post}};
use sa_token_plugin_axum::*;

let path_auth = PathAuthConfig::new()
    .include(vec!["/**".into()])
    .exclude(vec!["/api/login".into(), "/api/health".into()]);

let app = Router::new()
    .route("/api/login", post(login))
    .route("/api/me", get(me))
    .layer(SaTokenLayer::with_path_auth(state.clone(), path_auth))
    .with_state(state);

async fn me(SaTokenExtractor(token): SaTokenExtractor) -> String {
    token.as_str().to_string()
}
// 另有 OptionalSaTokenExtractor、LoginIdExtractor
```

公开路由写进 `PathAuthConfig::exclude`，或用 `#[sa_ignore("/完整/路由/路径")]`。

## Actix-web：Middleware

默认 feature 为 `actix-4`，对应 Actix-web 4。

```toml
sa-token-plugin-actix-web = "0.2.2" # 默认启用 actix-4 和 memory
```

```rust
use actix_web::{App, HttpServer, web};
use sa_token_plugin_actix_web::*;

// state 必须在闭包外创建：闭包对每个 worker 各执行一次，在里面创建会使内存存储各自独立，
// 有效 token 随机返回 401
HttpServer::new(move || {
    App::new()
        .app_data(web::Data::new(state.clone()))
        .wrap(SaTokenMiddleware::with_path_auth(
            state.clone(),
            PathAuthConfig::new()
                .include(vec!["/**".into()])
                .exclude(vec!["/api/login".into()]),
        ))
        .route("/api/login", web::post().to(login))
})
```

## 其它插件（短表）

| 框架 | Crate | 说明 |
|------|-------|------|
| Poem | `sa-token-plugin-poem` | `SaTokenLayer::with_path_auth` |
| Warp | `sa-token-plugin-warp` | 一体化 |
| Tide | `sa-token-plugin-tide` | 一体化 |
| Rocket | `sa-token-plugin-rocket` | 处理函数需要包装，见下文 |
| Salvo | `sa-token-plugin-salvo` | Handler |
| Gotham | `sa-token-plugin-gotham` | Middleware |
| Ntex | `sa-token-plugin-ntex` | Middleware |
| Tonic | `sa-token-plugin-tonic` | gRPC Layer + PathAuth |

## Rocket 与 Warp：处理函数的上下文

这两个框架的中间件无法包裹处理函数。要在处理函数里使用 `StpUtil::*_current` 或 `#[sa_check_*]` 宏，需要显式建立请求上下文；否则它们一律返回未登录。

```rust
// Rocket：包装路由
use sa_token_plugin_rocket::{SaTokenLayer, SaTokenRoutes};

rocket::build()
    .attach(SaTokenLayer::new(state.clone()))
    .mount("/", routes![me, admin].with_sa_token(&state));

// Warp：在 and_then 内使用 TokenData::scope
use sa_token_plugin_warp::{TokenData, sa_token_filter};
use warp::Filter;

let me = warp::path!("me")
    .and(sa_token_filter(state.clone(), None))
    .and_then(|auth: TokenData| async move { auth.scope(me_handler()).await });
```

不想包装时，Rocket 可以用守卫 `LoginIdGuard`、`SaCtx`，Warp 可以直接读 `TokenData`。

## 拒绝时的状态码

所有插件一致：未登录 401，权限或角色不足 403，需要二级认证 428，存储故障 503（gRPC 为对应的状态码）。旧的 `sa-token-plugin-*-vN` crate 只做转发，已弃用。

## Token 读取（token_io）

插件适配器把请求变成 `SaRequest` 后调用：

- `token_io::read_token` — 按 `is_read_header` / `is_read_cookie` / `is_read_body` 与 `token_name`
- `apply_token_prefix` — 可选前缀
- 写回：`is_write_cookie` + `write_token_cookie`

WebSocket 握手的 map 形态见 `read_token_from_maps`（[WebSocket 鉴权](/zh/guide/websocket-auth.md)）。

## 相关链接

- [快速入门](/zh/guide/quick-start.md)
- [路径鉴权](/zh/guide/path-auth.md)
- [适配器](/zh/guide/adapter.md)
