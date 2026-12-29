# Framework integration

English | [中文](/zh/guide/framework-integration.md)

Web plugins share `SaTokenState` from `sa-token-plugin-common`. Middleware uses the same `run_auth_flow`. Token reading goes through core `token_io` (header / cookie / body + optional `token_prefix`).

## SaTokenState

```rust
use sa_token_plugin_axum::*; // or another plugin facade
use std::sync::Arc;

let state = SaTokenState::builder()
    .storage(Arc::new(MemoryStorage::new()))
    .token_name("Authorization")
    .timeout(86400)
    .is_read_header(true)
    .build(); // try_init_manager inside; library code may use SaTokenConfig::try_build
```

Do not depend on removed `sa-token-plugin-*-core` crates.

## Axum: Layer + Extractor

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
// Also: OptionalSaTokenExtractor, LoginIdExtractor
```

List public routes in `PathAuthConfig::exclude`, or use `#[sa_ignore("/full/route/path")]`.

## Actix-web: Middleware

The default feature is `actix-4`, for Actix-web 4.

```toml
sa-token-plugin-actix-web = "0.2.2" # enables actix-4 and memory by default
```

```rust
use actix_web::{App, HttpServer, web};
use sa_token_plugin_actix_web::*;

// Create the state outside: the closure runs once per worker, and separate in-memory storages
// would randomly answer valid tokens with 401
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

## Other plugins (short table)

| Framework | Crate | Notes |
|-----------|-------|-------|
| Poem | `sa-token-plugin-poem` | `SaTokenLayer::with_path_auth` |
| Warp | `sa-token-plugin-warp` | All-in-one |
| Tide | `sa-token-plugin-tide` | All-in-one |
| Rocket | `sa-token-plugin-rocket` | Handlers need wrapping, see below |
| Salvo | `sa-token-plugin-salvo` | Handler |
| Gotham | `sa-token-plugin-gotham` | Middleware |
| Ntex | `sa-token-plugin-ntex` | Middleware |
| Tonic | `sa-token-plugin-tonic` | gRPC Layer + PathAuth |

## Rocket and Warp: context for handlers

Middleware in these frameworks cannot wrap a handler. To use `StpUtil::*_current` or the `#[sa_check_*]` macros inside a handler, establish the request context explicitly; otherwise they always report "not logged in".

```rust
// Rocket: wrap the routes
use sa_token_plugin_rocket::{SaTokenLayer, SaTokenRoutes};

rocket::build()
    .attach(SaTokenLayer::new(state.clone()))
    .mount("/", routes![me, admin].with_sa_token(&state));

// Warp: use TokenData::scope inside and_then
use sa_token_plugin_warp::{TokenData, sa_token_filter};
use warp::Filter;

let me = warp::path!("me")
    .and(sa_token_filter(state.clone(), None))
    .and_then(|auth: TokenData| async move { auth.scope(me_handler()).await });
```

Without wrapping, use the `LoginIdGuard` / `SaCtx` guards in Rocket, or read `TokenData` directly in Warp.

## Rejection statuses

The same in every plugin: 401 not logged in, 403 missing permission or role, 428 safe-auth required, 503 storage failure (the matching status codes in gRPC). The old `sa-token-plugin-*-vN` crates only forward and are deprecated.

## Token reading (token_io)

Adapters map the request to `SaRequest`, then:

- `token_io::read_token` — respects `is_read_header` / `is_read_cookie` / `is_read_body` and `token_name`
- `apply_token_prefix` — optional prefix
- Write-back: `is_write_cookie` + `write_token_cookie`

Map-shaped handshake reads use `read_token_from_maps` ([WebSocket auth](/guide/websocket-auth.md)).

## Related

- [Quick start](/guide/quick-start.md)
- [Path auth](/guide/path-auth.md)
- [Adapter](/guide/adapter.md)
