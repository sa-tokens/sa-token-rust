---
name: sa-token-rust
description: Add or modify authentication and authorization in a Rust web service with sa-token-rust (login, token, logout, kick-out, ban, roles, permissions, path rules, session, refresh token, JWT, SSO, OAuth2) on axum, actix-web, poem, salvo, rocket, warp, tide, gotham, ntex or tonic. 用 sa-token-rust 做登录认证、权限鉴权时使用。
---

# sa-token-rust (0.2.1, Rust 1.101+)

Talk to the user in their language.

## Rules

1. One crate: `sa-token-plugin-<framework>`. It re-exports `StpUtil`, the macros, the config types and the storages. Do not add `sa-token-core`, `-macro` or `-storage-*` next to it.
2. The only function you write around sa-token is `init_sa_token()`. No `AuthService`, no `utils::get_user_id()`, no wrappers: call `StpUtil::*` in the handler.
3. Never check twice. Look at "What each call already checks" first.
4. Use only APIs listed in this skill. Need another one: read the crate source, do not guess.
5. Steps 1 → 5 in order. No code before step 2 is answered.

## 1. Detect

Read `Cargo.toml` (in a workspace, the one of the web binary).

| Dependency | Add | Its major version |
|---|---|---|
| `axum` | `sa-token-plugin-axum` | 0.8 |
| `actix-web` | `sa-token-plugin-actix-web` | 4 |
| `poem` | `sa-token-plugin-poem` | 3 |
| `salvo` | `sa-token-plugin-salvo` | 0.79 |
| `rocket` | `sa-token-plugin-rocket` | 0.5 |
| `warp` | `sa-token-plugin-warp` | 0.3 |
| `tide` | `sa-token-plugin-tide` | 0.17 |
| `gotham` | `sa-token-plugin-gotham` | 0.7 |
| `ntex` | `sa-token-plugin-ntex` | 2 |
| `tonic` | `sa-token-plugin-tonic` | 0.12 |

- Another major version: stop and tell the user. Do not up- or downgrade their framework.
- None or several found: ask.
- `redis`, `deadpool-redis`, `fred` or a Redis URL in the config: suggest Redis storage.
- sa-token already there: edit the existing setup, skip to what was asked.

## 2. Ask, then confirm

Ask in one message (use the interactive question tool if you have one), each with its default. "Default" answers everything.

| # | Question | Builder method | Default | Notes |
|---|---|---|---|---|
| 1 | Storage? | `storage` | Redis if found, else memory | memory: one instance, logins lost on restart |
| 2 | Token name (header, cookie, query key)? | `token_name` | `sa-token` | `Authorization: Bearer <token>` is always read too |
| 3 | Token lifetime, seconds? | `timeout` | `2592000` (30 days) | `-1` never expires |
| 4 | Renew while in use? | `auto_renew` | `false` | `true`: an active user stays logged in, an idle one expires after `timeout` |
| 5 | Token style? | `token_style` | `TokenStyle::Uuid` | `SimpleUuid` `Random32` `Random64` `Random128` `Hash` `Timestamp` `Tik` (8 chars, weak) `Jwt` (needs a secret, see advanced.md) |
| 6 | Same account, several logins? | `is_concurrent` | `true` | `false`: a new login replaces the old one of the same device type |
| 7 | Path rules? | `PathAuthConfig` | yes: all but the login route | no: guard handlers one by one with macros |
| 8 | Where do roles and permissions live? | `stp_interface` | in sa-token, `StpUtil::set_*` | or the project's database |

If 7 is yes, list the project's routes and propose which are public.

Then print the final config as a short table, each value marked *chosen* or *default*, and wait for the OK. Mention without asking: `active_timeout=-1` (no idle limit), `is_share=false`, `max_login_count=-1` (no limit), token read from header, cookie and query (`is_read_header` / `is_read_cookie` / `is_read_body`), cookie not written (`is_write_cookie=false`).

## 3. Install

```bash
cargo add sa-token-plugin-axum@0.2.1                   # memory storage
cargo add sa-token-plugin-axum@0.2.1 --features redis  # Redis storage
```

## 4. Init: one function, called once at startup

Set only what differs from the defaults. Put it in `src/sa_token.rs`:

```rust
use std::sync::Arc;

use sa_token_plugin_axum::*;

pub async fn init_sa_token() -> Result<SaTokenState, Box<dyn std::error::Error>> {
    // memory: let storage = MemoryStorage::new();
    let storage = RedisStorage::new(&std::env::var("REDIS_URL")?, "sa-token:").await?;
    Ok(SaTokenState::builder()
        .storage(Arc::new(storage))
        .token_name("Authorization")
        .timeout(86400)
        .auto_renew(true)
        .try_build()?) // also installs the global instance behind `StpUtil`
}
```

Secrets and URLs come from the environment or the project's config, never literals.

## 5. Protect routes

Path rules decide who must be logged in, macros decide who may do what.

```rust
let rules = PathAuthConfig::new()
    .include(vec!["/api/**".into()])
    .exclude(vec!["/api/login".into()]);

let app = Router::new()
    .route("/api/login", post(login))
    .route("/api/me", get(me))
    .route("/api/users/{id}", delete(delete_user))
    .layer(SaTokenLayer::with_path_auth(init_sa_token().await?, rules)); // after every route
```

- Without path rules: `SaTokenLayer::new(state)`. The layer is always required, macros and `StpUtil::*_current` read the request through it.
- axum's `.layer` covers only the routes added **before** it.
- Patterns: `/api/**` any depth, including `/api`; `/api/*` one level; `/user/{id}` one segment; exact path.
- Other frameworks: same `SaTokenLayer`, mounted as in [references/frameworks.md](references/frameworks.md). Read only that framework's section.

Handlers:

```rust
async fn login(Json(req): Json<LoginReq>) -> Result<String, AppError> {
    let user_id = verify_password(&req).await?; // yours: sa-token does not check passwords
    Ok(StpUtil::login(user_id).await?.to_string())
}

async fn me() -> Result<String, AppError> {
    Ok(StpUtil::get_login_id_as_string().await?) // nothing before it
}

#[sa_check_permission("user:delete")] // includes the login check
async fn delete_user(Path(id): Path<u64>) -> Result<(), AppError> {
    StpUtil::kick_out(id).await?;
    Ok(())
}

async fn logout() -> Result<(), AppError> {
    Ok(StpUtil::logout_current().await?)
}
```

Errors: give the project's error type `From<SaTokenError>` once, then use `?`.

```rust
impl From<SaTokenError> for AppError {
    fn from(e: SaTokenError) -> Self { Self::Auth(e) }
}
// in its IntoResponse:  AppError::Auth(e) => sa_token_error_response(&e),
```

No error type in the project? On axum return `Result<_, SaTokenRejection>`.

`sa_token_error_response` gives 401 not logged in, 403 missing grant or banned, 428 second-level auth needed, 503 storage down. Do not map these by hand.

## What each call already checks

| Call | Already includes | So do not add |
|---|---|---|
| path rules (`include`) | valid login | `#[sa_check_login]`, `check_login*` |
| `get_login_id_as_string()` `get_login_id_as_long()` `get_login_id(&token)` | valid login; `Err` otherwise | `is_login*` / `check_login*` before |
| `#[sa_check_permission]` `#[sa_check_role]` … | login + grant | `#[sa_check_login]`, reading the id first |
| `check_safe(..)` `get_token_session(..)` `get_token_info(..)` | valid login | `check_login*` before |
| `check_permission(id, ..)` `has_role(id, ..)` … | grant only, **not the login** | use an id from `get_login_id*`, never from the request |
| `login(id)` `refresh(..)` | rejects a banned account | `is_disable` before |
| `disable(id, secs)` | ends every login of the account | `kick_out` after |

A valid login means: exists, not expired, not idle-frozen, not kicked, replaced or banned. A request validates its token once and shares the result, so repeated `*_current` / `get_login_id_as_*` calls are free. `check_*` returns `Err`; `has_*` / `is_*` return `bool` and turn storage failures into `false`: guard with `check_*`, use `has_*` to adapt output.

## API by task (`StpUtil::`)

`id`: `&str`, `String` or any integer. Everything is `async` and returns `Result` unless marked: ° sync, ᵇ `bool`.

**Current request** (inside the layer)
`get_login_id_as_string()` · `get_login_id_as_long()` → i64 · `get_token_value()`° · `logout_current()` · `is_login_current_async()`ᵇ (only where anonymous is allowed) · `check_login_current_async()` · `get_token_session_current()`

**Login**
`login(id)` → `TokenValue` (`.to_string()`, `.as_str()`) · `login_with_extra(id, json)` · with a device type: `builder(id)`° `.device("app").login::<&str>(None)`

**By token** (`&TokenValue`; from a string: `create_token(s)`°)
`get_login_id(t)` · `get_token_info(t)` (`login_id` `device` `create_time` `expire_time` `extra_data`) · `get_token_timeout(t)` → seconds, `None` = never · `renew_timeout(t, secs)` · `get_extra_data(t)` / `set_extra_data(t, json)` · `logout(t)` · `kick_out_by_token(t)` · `is_login(t)`ᵇ

**By account**
`logout_by_login_id(id)` · `kick_out(id)` (all logins, also deletes the account session) · `kick_out_batch(&ids)` · `is_login_by_login_id(id)`ᵇ · `get_all_tokens_by_login_id(id)` · `get_terminal_list(id, None | Some("app"))` (`token_value` `device_type` `create_time`)

**Permissions and roles** (`user:*` matches `user:read`)
- Write: `set_permissions(id, Vec<String>)` `add_permission(id, p)` `remove_permission(id, p)` `clear_permissions(id)`; `set_roles` `add_role` `remove_role` `clear_roles`. Kept until changed, whether or not the user is logged in: set them when they change, not at every login.
- Check: `check_permission(id, p)` `check_all_permissions(id, &[..])` `check_any_permission(id, &[..])`; `check_role` `check_all_roles` `check_any_role`; `check_permission_or_role(id, &[p], &[r])`
- `has_…` with the same names, ᵇ. Lists: `try_get_permissions(id)` `try_get_roles(id)`

**Ban**
`disable(id, secs)` (`-1` forever) · `untie_disable(id, "login")` · `is_disable(id)` → `Result<bool>` · one feature only, logins stay: `disable_level(id, "comment", 1, secs)` + `check_disable_service(id, "comment")`

**Account session** (key-value, shared by all logins)
`set_session_value(id, "k", v)` · `get_session_value::<T>(id, "k")` → `Option<T>`

**Second-level auth** (login required; verify the password first)
`open_safe("pay", 300)` · `check_safe("pay")` · `is_safe("pay")` → `Result<bool>` · `close_safe("pay")`

Do not use: deprecated `*_with_type`, `*_with_manager`, `init_manager`.

## Macros

On an `async fn` returning `Result<_, E>` with `E: From<SaTokenError>`:

`#[sa_check_login]` · `#[sa_check_permission("a")]` · `#[sa_check_permissions_and("a", "b")]` · `#[sa_check_permissions_or(..)]` · `#[sa_check_role("r")]` · `#[sa_check_roles_and(..)]` · `#[sa_check_roles_or(..)]` · `#[sa_check_permission(value = "a", or_role = "admin")]` · `#[sa_check_safe("pay")]` · `#[sa_check_disable("comment")]`

One macro per condition; no `#[sa_check_login]` on top of another one.

## Permissions from the project's database

Only if chosen in question 8. Replaces `set_permissions` / `set_roles`; everything that checks stays the same. Needs `async-trait`.

```rust
pub struct Grants(pub PgPool);

#[async_trait::async_trait]
impl StpInterface for Grants {
    async fn get_permission_list(&self, login_id: &str, _login_type: &str) -> SaTokenResult<Vec<String>> {
        query_permissions(&self.0, login_id).await.map_err(|e| SaTokenError::StorageError(e.to_string()))
    }
    async fn get_role_list(&self, login_id: &str, _login_type: &str) -> SaTokenResult<Vec<String>> {
        query_roles(&self.0, login_id).await.map_err(|e| SaTokenError::StorageError(e.to_string()))
    }
}
// in init_sa_token():  .stp_interface(Arc::new(Grants(pool)))
```

Read at most once per account and request. If the query is still too slow: `.grant_cache_ttl(30)`, changes then show up to 30 s late.

## More

Read [references/advanced.md](references/advanced.md) only when the task needs it: JWT, refresh tokens, login limits, cookies, several account systems (users / admins), events, signed requests, one-time tokens, Same-Token, SSO, OAuth2, online users.

## Before finishing

- `cargo check` passes. Try login, one protected route with and without the token, and logout.
- Exactly one `init_sa_token()`, no other wrapper, no login check in front of a call that has one, no secret in the code.
