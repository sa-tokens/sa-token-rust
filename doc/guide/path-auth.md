# Path auth

English | [中文](/zh/guide/path-auth.md)

HTTP / gRPC middleware uses `PathAuthConfig` to decide which paths require login. Allow anonymous routes with `exclude`, or with `#[sa_ignore("/full/route/path")]` on the handler.

## When to use

- Default auth for the whole app, with a few public paths (`/login`, `/health`).
- Split duties: middleware answers “logged in?”, macros answer “has permission / role?”.

## PathAuthConfig

```rust
use sa_token_core::router::PathAuthConfig;

let config = PathAuthConfig::new()
    .include(vec!["/**".into()])           // paths that require auth (Ant-style)
    .exclude(vec![
        "/api/login".into(),
        "/health".into(),
        "/public/**".into(),
    ])
    // Public routes: skip storage entirely even if the client sends a token
    .check_token_on_exclude(false)
    .validator(|login_id| {                 // optional extra login_id check
        !login_id.is_empty()
    });
```

`check_token_on_exclude` defaults to `true` (soft-login on exclude paths). Set `false` for pure public endpoints so a stray Authorization header never hits Redis.

Rule: `need_auth = matches include AND does not match exclude`.

| Pattern | Meaning |
|---------|---------|
| `/**` | All paths |
| `/api/**` | `/api` itself and every level below it, but **not** `/apixyz` |
| `/api/*` | One segment under `/api` (`/api/user` yes, `/api/a/b` no) |
| `/api/**/user/**` | A `**` in the middle stands for any number of segments, including none: `/api/1/user/login` and `/api/user` both match |
| `/user/{id}` | Exactly one segment, also written `:id` or `<id>`; `{*rest}` takes everything that follows |
| `/pl*` | A wildcard inside one segment; never crosses a `/` |
| `*.html` | Ends with `.html` |
| `/exact` | Exact match |

A missing leading `/` is added. A rule that is empty, includes an HTTP method, is a full URL or has unbalanced braces cannot match as intended and logs a warning when it is built.

The request path is normalised before matching: percent-encoding is decoded, repeated slashes are merged and the trailing slash is dropped. Ambiguity always favours authentication:

- Matching `include` with **either** the raw or the normalised path requires auth; `exclude` only applies when **both** match.
- Paths with invalid encoding, `.` / `..` segments, or `/` or `\` hidden behind encoding require auth whenever `include` is configured.

::: warning Behaviour change in 0.2.1
`/api/**` used to match by string prefix and also covered `/apixyz` and `/api-admin`. If you relied on that to protect such paths, they are **no longer protected** after upgrading: add them to `include`. Conversely, `exclude("/public/**")` no longer lets `/public-admin` through.
:::

## Nested routers

With the layer inside `nest` of axum or poem, rules may use the **full path** (`/api/user/**`) or the **path without the prefix** (`/user/**`). Actix, Salvo, Ntex, Gotham, Rocket, Warp and Tonic always use the full path.

::: warning Tide
`nest` in Tide does not keep the full path, so a middleware inside it only sees the path without the prefix. Put the middleware on the outermost application.
:::

## axum: routes first, then the layer

`Router::layer` in axum only covers routes registered **before** it. Later routes skip authentication without any notice. Wrapping the finished application with `protect` prevents that; no route can be added to its result:

```rust
let app = Router::new().route("/api/me", get(me));
let app = SaTokenLayer::with_path_auth(state, rules).protect(app);
axum::serve(listener, app.into_make_service()).await?;
```

## CORS preflight requests

Browsers never send a token with a preflight (`OPTIONS`) request. Put the CORS middleware **outside** the authentication. If it has to be inside, let preflights pass with `.allow_cors_preflight(true)`, and then do not serve `OPTIONS` with a handler that accepts every method, such as `any` in axum: anyone can forge a preflight.

## run_auth_flow

Framework layers share one pipeline:

```text
PendingAuth::extract(&req, &manager, PathAuthConfig?)   sync: credentials and path rules, no storage
  → authenticate().await                                validates the token, one storage read at most
  → AuthFlowResult::run(next)                           runs the rest inside the request context
```

`run_auth_flow` combines the first two steps. Macros, extractors and `StpUtil` in the handler reuse this result instead of reading storage again; call `StpUtil::recheck_login()` to check anew.

```rust
use sa_token_core::router::run_auth_flow;

// Some(config): include/exclude may produce 401 or 503
// None: validate token if present; never reject by path
let flow = run_auth_flow(&adapter, &manager, Some(&config)).await;
if flow.should_service_unavailable() {
    // binding returns 503 — storage blip, not "logged out"
}
if flow.should_reject() {
    // binding returns 401 — missing / invalid / expired token
}
```

| Outcome | HTTP | Meaning |
|---------|------|---------|
| `should_reject` | 401 | Real auth failure |
| `should_service_unavailable` | 503 | Storage temporarily unavailable |
| neither | continue | Logged in or public path |

Bindings (Actix / Axum / Poem / Tide / Salvo / Ntex / Warp / Tonic) check **503 before 401**.

`AuthFlowResult::run(fut)` runs the handler inside `SaTokenContext::scope` so `StpUtil` parameterless APIs work.

## Layer: `with_path_auth` vs macros

**Axum:**

```rust
use sa_token_plugin_axum::{SaTokenLayer, SaTokenState};
use sa_token_core::PathAuthConfig;

let state = SaTokenState::builder()
    .storage(storage)
    .build();

let path = PathAuthConfig::new()
    .include(vec!["/**".into()])
    .exclude(vec!["/api/login".into()]);

let app = axum::Router::new()
    .route("/api/login", /* ... */)
    .route("/api/user", /* ... */)
    .layer(SaTokenLayer::with_path_auth(state.clone(), path));
```

**Actix:**

```rust
use sa_token_plugin_actix_web::{PathAuthConfig, SaTokenMiddleware};

App::new().wrap(SaTokenMiddleware::with_path_auth(
    state.clone(),
    PathAuthConfig::new()
        .include(vec!["/**".into()])
        .exclude(vec!["/api/login".into()]),
))
```

| Mechanism | Does | Does not |
|-----------|------|----------|
| `SaTokenLayer::with_path_auth` / `SaTokenMiddleware::with_path_auth` | Path-level login gate; fills context | Check permission strings |
| `#[sa_check_login]` / `#[sa_check_permission]` | Fine-grained checks in the handler, also on `exclude` paths | Bypass middleware |
| `#[sa_ignore("/full/route/path")]` | Exempts this route from the path rules | Affect separate middlewares such as `SaCheckLogin…` |

`SaTokenLayer::new(state)` without path config only validates a present token and fills context — anonymous requests pass. Use that when routes protect themselves with macros.

## Pitfalls

1. Forgetting to `exclude` login → clients always get 401.
2. `#[sa_ignore]` without a path → middleware still rejects; the compiler warns.
3. Empty `include` → no path ever `need_auth` (path enforcement off).
4. Soft-login on exclude (`check_token_on_exclude=true`) still hits storage; Redis jitter can leave `login_id` empty while HTTP stays 200 — use `check_token_on_exclude(false)` or treat missing login as anonymous defaults.
5. Frontends must **not** clear the session on 503; retry silently. Clear login state only on real 401.

## 401 with a valid token

Enable debug logs (`RUST_LOG=sa_token_core=debug`): every rejection records the request and the reason. Common causes:

| Symptom | Cause and remedy |
|---------|------------------|
| Random 401 with several workers or instances | `MemoryStorage` is separate in each. With Actix / Ntex create the state **outside** the `HttpServer::new` closure and clone it; use Redis for several instances |
| Only cross-origin browser requests get 401 | The preflight is rejected, see above |
| 401 after a pause | Idle for longer than `active_timeout`, or a fixed `renew_threshold` that is too small; use the default `0` |
| A few of several parallel requests get 401 | One of them refreshed the token, which ends the old one at once. Resend the others after the refresh |
| 401 after logging in on another device | `is_concurrent(false)` replaces the older login |

## Related

- Example: `cargo run --example path_auth_example` ([`examples/path_auth_example.rs`](https://github.com/sa-tokens/sa-token-rust/blob/main/examples/path_auth_example.rs))
- [StpUtil](./stp-util.md)
- [Permissions and macros](./permission-matching.md)
- [Framework integration](./framework-integration.md)
