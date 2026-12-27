# Migration Guide: sa-token-rust 0.1.x → 0.2.0

[简体中文](#简体中文) | [English](#english)

This document is the single source of breaking changes for 0.2.0.
Design is inspired by the Dromara sa-token project; this tree is an independent Rust implementation (MIT OR Apache-2.0). See `NOTICE`.

VitePress mirrors: [English guide](doc/guide/migration-0.2.md) · [中文指南](doc/zh/guide/migration-0.2.md).

---

<a id="english"></a>
# English

## 0.2.2 → 0.3.0 (in development)

### Upgrade steps

1. **Upgrade to 0.2.2 first, then to 0.3**, with all instances done within one token lifetime. Do not kick out or log out accounts on an old instance meanwhile: it cannot reach logins issued by new ones.
2. Change imports and construction as shown below; every place that needs it fails to compile.
3. Review custom error handling: status codes and rejection rules changed, see below.

### Login state

- **Existing logins stay valid** and are migrated when read, with the `fory` serializer too. Rolling back to 0.2 loses logins made after the upgrade.
- A kick-out, logout or ban ends access and refresh tokens at once. Concurrent logins, renewals and kick-outs on several instances no longer leave any behind.
- An account keeps at most 256 logins; beyond that the oldest is ended according to `overflow_logout_mode`. Change it with `max_logins_per_account`.
- New: `manager.refresh(&refresh_token)`. With `rotate_refresh_token(true)` each refresh replaces the refresh token; by default it is kept.
- `RefreshTokenManager::store` needs a valid access token and takes the account from it.
- A revoked token value cannot be used for a new login for 60 seconds, which only matters if you choose token values yourself.

### Moved modules

| 0.2 | 0.3 |
|---|---|
| `sa_token_core::oauth2` | crate `sa-token-oauth2` |
| `sa_token_core::sso`, feature `sso-http` | crate `sa-token-sso`, feature `http` |
| `sa_token_core::{online, ws, distributed}` | crate `sa-token-online` |
| `manager.with_online_manager(..)`, `with_distributed_manager(..)`, `with_distributed_online()` | `.hook(online)` when building; `WsAuthManager::with_online` for WebSocket |
| `sa_token_core::{sign, nonce, temp_token, same_token, http_basic}` | the same modules under `sa_token_core::guard`; common types are still exported at the root |
| `same_token::{get_token, check_token, is_valid}` | `StpUtil::{get_same_token, check_same_token, same_token}` |
| `http_basic::check` | `StpUtil::check_http_basic(realm, account)` |
| `router::process_auth` | `run_auth_flow`, or `PendingAuth::extract(..)` and `.authenticate().await` |
| `sa_token_core::prelude` | deprecated; import from the crate root |
| `sa-token-plugin-*-vN` | deprecated, only forward; use the plugin without a version |
| `sa-token-plugin-actix-web-v5`, `SaTokenPlugin` | removed, neither had an implementation |
| `sa_token_adapter::CountingStorage` | `sa_token_storage_testkit::CountingStorage` |

### Configuration

- The fields of `SaTokenConfig` are grouped: `config.timeout` → `config.token.timeout`, `config.is_concurrent` → `config.session.concurrent`, `config.jwt_secret_key` → `config.jwt.secret_key`, and so on. **Builder methods and the names in configuration files and environment variables are unchanged**; missing options take their defaults.
- Configuration structs are `#[non_exhaustive]`: use the builder instead of struct literals. Public enums are too, so a `match` needs a `_` arm.
- A manager is immutable once built. Its `with_*` methods are deprecated; set these on the builder.
- `StpUtil::*_with_type` is deprecated in favour of the same method of `StpUtil::stp_logic(login_type)?`.

### Request context and plugins

- **A context is only established through `SaTokenContext::scope`**; `set_current` and `clear` are gone. Tests can use `SaTokenContext::builder()` and `sync_scope`.
- Every plugin uses the same statuses: 401 not logged in, 403 missing permission or role, 428 safe-auth required, 503 storage failure. **The permission and role middlewares of ntex, salvo, tide and axum now answer 401 instead of 403 when nobody is logged in.** Tonic returns real gRPC statuses.
- Extractors reject a request whose token was sent but is invalid; some used to let it pass.
- Gotham's deprecated `AuthMiddleware` now really requires a login.
- `SaTokenState.manager` is a `SaTokenManager` instead of an `Arc` of it; a clone is one reference count. Middleware structs no longer expose `state` and `path_config`.
- The `*RequestSnapshot` and `*CapturedRequest` types are gone, Warp rejections are all `SaTokenRejection`, and Rocket's `AuthError` is a struct with `reason()`.
- Custom `SaRequest` implementations keep working; overriding the new `header`, `cookie`, `query` and `path` saves allocations.

### Path rules and `#[sa_ignore]`

- **Review your rules: some that never matched now take effect.** `/api/**/x`, `/{id}`, `/pl*` and rules without a leading `/` used to be plain text. In `include` they now protect more; in `exclude` they **let more through**.
- Inside `nest` of axum and poem, rules match the full path as well as the one without the prefix.
- `#[sa_ignore("/full/route/path")]` exempts a route from path rules. Without a path it triggers a compiler warning.
- `#[sa_ignore]` with `#[sa_check_*]` is now a compile error in either order.
- Mistakes that used to be ignored are compile errors: arguments to `#[sa_check_login]` and `#[sa_check_same_token]`, unknown fields of `#[sa_check_disable]`, blank permissions and roles, and a Basic account without `:`.
- `#[sa_check_permission(value = "..", or_role = "..")]` answers 503 instead of 403 when storage fails; when both are missing the error is `PermissionDeniedDetail`, no longer `RoleDenied`.
- New: `SaTokenLayer::protect` and `SaTokenRejection` for axum, `PathAuthConfig::allow_cors_preflight`.

### Valid tokens answered with 401

- `renew_threshold` now defaults to `0`: renew automatically once less than a full window is left, at most one write a minute. The old default of `300` only renewed in the last five minutes. Remove an explicit `300`.
- A token is no longer frozen before `active_timeout` has passed. It may stay valid for up to a tenth of the limit longer, at most one minute.
- `Basic` credentials, an empty `Bearer`, `null` and `undefined` no longer hide a valid cookie or query parameter. `Bearer` and `token_prefix` are case-insensitive. With `is_write_cookie(true)` the cookie is read without the prefix. Values containing whitespace are no longer taken for a token.
- Debug logs state why a request was rejected, and a second global `build()` explains the per-worker mistake.

### Online users

- A kick-out pushes one message per revoked login.
- `OnlineUser` has a new `login_uid` field.
- Online lists store non-default login types in a new format; old online records simply expire.

### Storage backends

Only custom `SaStorage` implementations and direct storage calls are affected. Stored data does not change.

| 0.2 | 0.3 |
|---|---|
| `set(key, value, Option<Duration>)` | `set(key, value, Expiry)`; an `Option<Duration>` converts with `.into()` |
| `expire(key, Duration) -> ()` | `expire(key, Expiry) -> bool`, telling whether the key exists |
| `delete(key) -> ()` | `delete(key) -> bool` |
| `mset(items, Option<Duration>)` | `mset(items, Expiry)` |
| implement `set_if_absent`, `compare_and_swap`, `compare_and_delete` | implement `swap`; the old methods are derived from it |
| implement `get_del` | implement `take`; `get_del` is derived from it |
| list and scan methods required | optional, declared through `capabilities()` |

- Logins no longer need lists. A backend that has them declares `Capabilities::LIST`; only the online list shared between instances uses it.
- `swap` and `take` must not be retried inside the backend. The Redis backend no longer does so: after a lost reply the framework reads the key back. One-shot operations return a storage error instead of a wrong "already used".
- `incr` / `decr` keep the expiry and reject non-integers; the memory backend used to drop the expiry and count from 0.
- In the memory backend, `delete`, `exists`, `expire` and `ttl` no longer act on a list of the same name, as has always been the case on Redis.
- Redis: marking an account offline left its online index behind; `list_range` with a limit of 0 returned one member; glob characters in the key prefix could make `clear()` and `scan()` match foreign keys.
- `StorageError` is `#[non_exhaustive]`.
- New crate `sa-token-storage-testkit`: conformance tests for backends, and fault injection for code that uses them.

## 0.2.1 → 0.2.2 (unreleased)

### Before you upgrade

- **`/api/**` now matches by path segment** and no longer covers `/apixyz` or `/api-admin`. Paths that relied on the old behaviour are **no longer protected**: add them to `include`. Request paths are normalised, and ambiguous ones (`..`, invalid encoding) always require authentication.
- **Rocket and Warp handlers need an explicit context**, otherwise `StpUtil::*_current` and the `#[sa_check_*]` macros report "not logged in". Use `routes![..].with_sa_token(&state)` in Rocket and `TokenData::scope` in Warp. Rocket previously passed the identity through a thread-local, so concurrent requests could see each other's. Warp's `sa_token_layer`, `sa_token_cleanup` and `with_sa_token_scope` are deprecated.
- **Rust 1.101.0 or newer is required.**
- **Banning an account now logs it out.** `disable` on the `login` service revokes every token and refresh token of the account, and lifting the ban does not bring them back. Bans on other services do not affect logins. Accounts banned before the upgrade keep their tokens until you ban them again.
- **Logout, kick-out and replacement also revoke refresh tokens**, and banned accounts cannot refresh. Old refresh records carry no `login_type`; when it cannot be inferred reliably the refresh is refused and the user must log in again.
- **Macros use the result the middleware produced for this request** instead of re-reading storage. A kick issued by another request takes effect on the next request; call `StpUtil::recheck_login()` in long-lived handlers.
- **`StpUtil` prefers the manager that owns the current request**, falling back to the global one.
- With `active_timeout` set, each token costs at most one extra write per `active_timeout / 4`, to record activity.
- Rocket's `SaTokenGuard` only accepts valid tokens, where any string used to pass; `OptionalSaTokenGuard` yields `None` for invalid ones.
- `RedisStorage::clear()` returns an error when the key prefix is empty instead of wiping the database.
- Cookies written by the Gotham and Ntex adapters now carry `HttpOnly`, `Secure`, `Path` and the other configured attributes, which used to be dropped; Axum and Tonic now send `SameSite`. With `secure` enabled, browsers stop sending the cookie over plain HTTP.
- Log lines carry a short fingerprint instead of the token, and `Debug` output hides tokens, keys and passwords. Use `as_str()` if you relied on `{:?}` to print a token.
- `sa-token-storage-database` stays experimental and will not be extended, and its `mysql` feature, which never compiled, is gone.

### Fixed

- Refreshing changed `login_type` to `default` and dropped the device.
- Renewal did not extend the account index or session, so the token could no longer be kicked; renewing concurrently with a kick brought the token back.
- Concurrent logins overwrote each other's terminals; one token expiring could log out the whole account.
- With an account-wide `logout_range`, exceeding the login limit also logged out the session that had just been created.
- Rocket's `SaCheck*Fairing`s only rewrote the response, so rejected requests still ran their handler.
- Plugin permission and role guards looked up grants under `default` for other login types.
- The in-memory distributed session store could deadlock when saving and listing ran concurrently; the memory store could delete a value written just after the old one expired.
- Redis: millisecond TTLs, no error below one second; compare operations tell a missing key from an empty string; list TTLs are only ever extended.

---

## 1. Behaviour that can silently change production

### 1.1 `auto_renew` defaults to `false`

Previously a token read could rewrite TTL. Since 0.2.0 the default is off to avoid a storage write on every read.

```rust
SaTokenConfig::builder()
    .storage(storage)
    .auto_renew(true)
    .try_build()?;
```

### 1.2 `is_read_header` / `is_read_cookie` / `is_read_body`

These flags now actually control token extraction in framework adapters via `token_io::read_token`. Do not disable `is_read_header` if clients send the token in a header.

### 1.3 JWT construction

- Missing / empty `jwt_secret_key` with `TokenStyle::Jwt` → `Err(SaTokenError::ConfigError)` from `try_build` / `TokenGenerator` (no library-path panic).
- `jwt_fallback_on_error` default is **`false`**. A failed JWT no longer silently becomes a UUID. Opt in with `.jwt_fallback_on_error(true)` only if you understand the risk.

### 1.4 `#[sa_ignore]` does **not** skip middleware

Path allow-lists belong in `PathAuthConfig::exclude`. Since 0.3 `#[sa_ignore("/full/route/path")]` works as well; without a path it still does not affect middleware.

### 1.5 Online users are presence, not “has a token”

`OnlineManager::new()` stays process-local. Cross-instance presence requires `SaTokenManager::with_distributed_online()`. HTTP login does not call `mark_online`.

### 1.6 `token_prefix` (exists)

Optional field on `SaTokenConfig` / builder: `.token_prefix("Bearer ")`.

- Applied by `token_io::apply_token_prefix` when reading tokens.
- `None` (default) still strips a leading `Bearer ` for compatibility.
- Empty string is rejected at `try_build` time.

Token **name** (header / cookie / query key) remains `token_name` (default `"sa-token"`). Do not confuse the two.

### 1.7 Cookie writes: `is_write_cookie` (exists)

Login does **not** automatically `Set-Cookie`. Cookie writes are opt-in:

```rust
SaTokenConfig::builder()
    .storage(storage)
    .is_write_cookie(true)
    .cookie_http_only(true)
    .try_build()?;
```

Handlers / adapters that want to emit the cookie must call `write_token_cookie` (and `delete_token_cookie` on logout). When `is_write_cookie` is `false` (default), those helpers are no-ops. Related cookie options live under `TokenCookieConfig` (`domain`, `path`, `secure`, `same_site`, …).

---

## 2. Removed items

| Removed | Replacement |
|---------|-------------|
| `SaStorage::keys(pattern)` | `SaStorage::scan(pattern, cursor, limit)` until `next_cursor == 0` |
| Direct `SaStorage` in services | `SaTokenDao` (`set_object` / `get_object` / `take_string` / `cas` / `list_*`) |
| `sa-token-plugin-*-core` crates | `sa-token-plugin-common` (`SaTokenState`, rejection helpers) |
| `PermissionChecker` / `RoleChecker` (if still imported) | `StpInterface` + `PermissionMatcher` via `AuthzService` |
| `FrameworkAdapter` | none (`SaTokenPlugin` replaced it in 0.2 and is removed in 0.3) |
| `StpUtil::init_manager` as the happy path | `StpUtil::try_init_manager` → `Result` (`AlreadyInitialized` is recoverable) |
| `TokenGenerator::generate_*` returning `TokenValue` | `SaTokenResult<TokenValue>` |
| `OnlineManager` methods returning `bool`/`usize` without I/O errors | `SaTokenResult<_>` |
| Process-local OAuth2/SSO `HashMap` stores | Dao-backed stores |
| `put_stp_logic` / global SaLogic registry | **Deprecated no-ops** — use `SaLogic::new(login_type, manager)` or `StpUtil::stp_logic` (cloneable façade; no process-wide map) |

### 2.1 Import map (`*-core` → common)

```rust
// 0.1.x
// use sa_token_plugin_axum_core::SaTokenState;

// 0.2.0 — re-exported from each plugin, or:
use sa_token_plugin_common::SaTokenState;
use sa_token_plugin_axum::*; // also `pub use sa_token_plugin_common as common`
```

Actix / Rocket / Salvo / Gotham / Ntex façades likewise re-export `SaTokenState` from `sa-token-plugin-common`. Do not depend on `sa-token-plugin-*-core`.

---

## 3. Signature / API changes

| API | 0.2.0 |
|-----|--------|
| `StpUtil::try_init_manager` / `try_get_manager` | `SaTokenResult` (`AlreadyInitialized` / `NotInitialized`) |
| `SaTokenConfigBuilder::try_build` / `try_build_config` | JWT + storage checks return `Err` |
| `SaTokenConfigBuilder::serializer` | Inject `SharedSerializer` (default JSON; optional `fory`) |
| `SaTokenConfigBuilder::build` | Still panics on missing storage; prefer `try_build` in libraries |
| `TokenGenerator::generate_with_login_id` | `SaTokenResult<TokenValue>` |
| `router::extract_token(req, token_name)` | **Unchanged** (`&str` name, not `&SaTokenConfig`) |
| Token read in adapters | Prefer `token_io::read_token(req, &config)` |
| `SaTokenEventBus` | `DispatchMode::{Sequential, Concurrent, Detached}` + listener timeout |
| `AuthService` / `AuthzService` | Login/logout/grants go through services, not Manager internals |
| `SaTokenContext` | Request-scoped; no `request` field — macros use `RequestAuthMeta` |
| Multi-account | `login_type` + `SaLogic` (no process-wide logic map) |
| `OAuth2` client secret | Argon2id PHC at rest; PKCE on public clients |
| `SsoClient::process_ticket` | Must consume the ticket; HMAC request signing is `sso/sign.rs` (`RequestSign`) |
| `NonceManager` / `RefreshTokenManager` | `from_dao(Arc<SaTokenDao>)` |
| `SaStorageDistributedStorage` | `from_dao`；login wires `DistributedSessionManager` only if `with_distributed_manager` |
| `grant_repo()` on Manager | `#[deprecated]` — use `authz_service()` |

Dao has **no** `set_json`; use `set_object` / `get_object`. Configuration errors use `SaTokenError::ConfigError` (there is no `InvalidConfiguration`).

---

## 4. New modules (real paths)

- `sa-token-core/src/dao.rs` — storage funnel
- `sa-token-core/src/keys.rs` — `SaKeys`
- `sa-token-core/src/token_io.rs` — `read_token`, `apply_token_prefix`, `write_token_cookie`, `delete_token_cookie`
- `sa-token-core/src/service/` — `AuthService`, `AuthzService`
- `sa-token-core/src/stp_logic.rs` — `SaLogic`
- `sa-token-core/src/http_basic.rs` / `same_token.rs`
- `sa-token-core/src/oauth2/` / `sso/` directories
- `sa-token-core/src/cleanup/` — optional background cleanup (off by default)
- `sa-token-plugin-common` — shared plugin state
- `sa-token-adapter` — `scan`, `get_del`, `compare_and_swap`, `list_push`, `SaSerializer` / `SharedSerializer` (optional `fory`)
- `sa-token-core/src/codec.rs` — encode/decode helpers over the configured serializer

SSO API request signing lives under `sso/sign.rs` (`RequestSign`).

---

## 5. Storage capability matrix (documentation only)

| Capability | Memory | Redis | Database crate |
|------------|--------|-------|----------------|
| KV get/set/delete | yes | yes | yes (basic) |
| `get_del` / CAS / `set_if_absent` | yes | yes | **Unsupported** |
| `list_push` / `list_remove` | yes | yes | **Unsupported** |
| `scan` | yes | yes | **Unsupported** |

Do not use the database backend for nonce one-shot consume, online indexes, or multi-device lists. It will not gain those capabilities; implement `SaStorage` to use another database.

---

## 6. Suggested upgrade steps

1. Set every `sa-token-*` dependency to `0.2.0`.
2. Replace `*-core` imports with `sa-token-plugin-common` / plugin prelude.
3. Switch `StpUtil::init_manager` → `try_init_manager`.
4. Handle `TokenGenerator` / `OnlineManager` / JWT `Result`.
5. Set `auto_renew(true)` only if you need 0.1.x renewal.
6. List public routes in `PathAuthConfig::exclude`, or write `#[sa_ignore("/full/route/path")]` (since 0.3).
7. If you need Bearer / custom prefixes or cookie writes, configure `token_prefix` / `is_write_cookie` explicitly.
8. Re-read OAuth2 client registration (hash secrets, PKCE) and SSO ticket consume.
9. Replace any `put_stp_logic` usage with `SaLogic::new` / `StpUtil::stp_logic` (old APIs are deprecated no-ops).
10. Optional: enable `fory` and `.serializer(...)` only if you need non-JSON storage encoding (see `doc/guide/storage.md`).
11. `cargo check --workspace` then `cargo clippy --workspace --lib`.

---

## 7. Help

- Site: `doc/` (VitePress), GitHub Pages base `/sa-token-rust/`
- Issues: https://github.com/sa-tokens/sa-token-rust/issues

---

<a id="简体中文"></a>
# 简体中文

## 0.2.2 → 0.3.0（开发中）

### 升级步骤

1. **先升级到 0.2.2，再升级到 0.3**，并让所有实例在一个 token 有效期内完成升级。升级窗口内不要在旧实例上踢账号或登出账号，它不会影响新实例签发的登录。
2. 按下表修改 import 和构造代码，编译错误即为需要修改之处。
3. 检查自定义的错误处理：状态码和拒绝条件有变化，见"行为变化"。

### 登录态

- **已有登录继续有效**，读取时自动迁移，不需要重新登录。使用 `fory` 序列化时同样有效。回滚到 0.2 会丢失升级后的登录。
- 踢下线、登出、封禁后，access token 和 refresh token 都立即失效；多个实例并发登录、续期和踢下线时不会再漏掉。
- 每个账号最多保留 256 个登录，超出时按 `overflow_logout_mode` 下线最旧的。用 `max_logins_per_account` 调整。
- 新增 `manager.refresh(&refresh_token)`。`rotate_refresh_token(true)` 时每次刷新都更换 refresh token；默认不更换。
- `RefreshTokenManager::store` 要求 access token 仍然有效，账号取自该 token。
- 被撤销的 token 在 60 秒内不能用同一个值重新登录（只影响自己指定 token 值的场景）。

### 模块移动

| 0.2 | 0.3 |
|---|---|
| `sa_token_core::oauth2` | crate `sa-token-oauth2` |
| `sa_token_core::sso`，feature `sso-http` | crate `sa-token-sso`，feature `http` |
| `sa_token_core::{online, ws, distributed}` | crate `sa-token-online` |
| `manager.with_online_manager(..)`、`with_distributed_manager(..)`、`with_distributed_online()` | 构建时 `.hook(online)`，WebSocket 用 `WsAuthManager::with_online` |
| `sa_token_core::{sign, nonce, temp_token, same_token, http_basic}` | `sa_token_core::guard` 下的同名模块；常用类型仍可从根导入 |
| `same_token::{get_token, check_token, is_valid}` | `StpUtil::{get_same_token, check_same_token, same_token}` |
| `http_basic::check` | `StpUtil::check_http_basic(realm, account)` |
| `router::process_auth` | `run_auth_flow`，或 `PendingAuth::extract(..)` 加 `.authenticate().await` |
| `sa_token_core::prelude` | 弃用，从 crate 根导入 |
| `sa-token-plugin-*-vN` | 弃用，只做转发；改用不带版本的插件 |
| `sa-token-plugin-actix-web-v5`、`SaTokenPlugin` | 删除，原本没有实现 |
| `sa_token_adapter::CountingStorage` | `sa_token_storage_testkit::CountingStorage` |

### 配置

- `SaTokenConfig` 的字段按用途分组：`config.timeout` → `config.token.timeout`，`config.is_concurrent` → `config.session.concurrent`，`config.jwt_secret_key` → `config.jwt.secret_key`，以此类推。**构建器方法和配置文件、环境变量中的名字都不变**，缺少的选项使用默认值。
- 配置结构体标注了 `#[non_exhaustive]`，不能再用结构体字面量创建，请用构建器。公开枚举也做了标注，`match` 需要加 `_` 分支。
- Manager 构建后不可变，`with_*` 方法弃用，改在构建器上设置。
- `StpUtil::*_with_type` 弃用，改用 `StpUtil::stp_logic(login_type)?` 上的同名方法。

### 请求上下文与插件

- **上下文只能通过 `SaTokenContext::scope` 建立**，`set_current`、`clear` 已删除；测试可用 `SaTokenContext::builder()` 和 `sync_scope`。
- 所有插件的状态码一致：未登录 401，权限或角色不足 403，需要二级认证 428，存储故障 503。**ntex、salvo、tide、axum 的权限和角色中间件，未登录时从 403 改为 401。** Tonic 返回真正的 gRPC 状态。
- 提取器会拒绝"带了 token 但无效"的请求，以前可能放行。
- Gotham 已弃用的 `AuthMiddleware` 现在会真正要求登录。
- `SaTokenState.manager` 的类型由 `Arc<SaTokenManager>` 改为 `SaTokenManager`，克隆只增加一次引用计数。中间件结构体不再公开 `state`、`path_config` 字段。
- 各插件的 `*RequestSnapshot`、`*CapturedRequest` 类型已删除；Warp 的拒绝类型统一为 `SaTokenRejection`；Rocket 的 `AuthError` 改为结构体，用 `reason()` 取原因。
- 自定义的 `SaRequest` 实现无需修改，覆盖新增的 `header`、`cookie`、`query`、`path` 可以减少分配。

### 路径规则与 `#[sa_ignore]`

- **请核对现有规则：以前从不匹配的写法现在会生效。** `/api/**/x`、`/{id}`、`/pl*` 和漏写开头 `/` 的规则以前只当普通文字。写在 `include` 里会多保护一些路径，写在 `exclude` 里会**多放行**一些路径。
- 在 axum、poem 的 `nest` 内层，规则既匹配完整路径，也匹配去掉前缀后的路径。
- `#[sa_ignore("/完整/路由/路径")]` 让路由不受路径规则限制。不写路径时编译会有警告。
- `#[sa_ignore]` 与 `#[sa_check_*]` 叠用，无论先后顺序都会编译报错。
- 以前被悄悄忽略的写法现在编译报错：给 `#[sa_check_login]`、`#[sa_check_same_token]` 传参数，`#[sa_check_disable]` 的未知字段，空白的权限名和角色名，不含 `:` 的 Basic 账号。
- `#[sa_check_permission(value = "..", or_role = "..")]` 在存储故障时返回 503 而不是 403；两者都不满足时错误为 `PermissionDeniedDetail`，不再是 `RoleDenied`。
- 新增：axum 的 `SaTokenLayer::protect` 和 `SaTokenRejection`，以及 `PathAuthConfig::allow_cors_preflight`。

### 有效 token 被误判为 401

- `renew_threshold` 默认值改为 `0`：剩余寿命不足一个完整窗口就自动续期，至多每分钟写一次。原来的默认值 `300` 只在最后五分钟内续期。显式写了 `300` 的请删掉。
- token 不再会在 `active_timeout` 到达之前被冻结。相应地，它可能多有效一小段时间，为上限的十分之一，最多一分钟。
- `Basic` 凭证、空的 `Bearer`、`null` 和 `undefined` 不再挡住有效的 Cookie 或查询参数。`Bearer` 和 `token_prefix` 不区分大小写。开启 `is_write_cookie(true)` 时，读取 Cookie 不要求前缀。含空白字符的值不再当作 token。
- debug 日志会写明拒绝原因；第二次全局 `build()` 时，日志会说明每个 worker 各建一份的问题。

### 在线用户

- 踢下线时，每个被撤销的登录推送一条消息。
- `OnlineUser` 新增 `login_uid` 字段。
- 非默认账号体系在在线列表中的存储格式有变化，升级后旧的在线记录会自然过期。

### 存储后端

只影响自定义的 `SaStorage` 实现和直接调用存储的代码，已有数据不变。

| 0.2 | 0.3 |
|---|---|
| `set(key, value, Option<Duration>)` | `set(key, value, Expiry)`；`Option<Duration>` 可用 `.into()` 转换 |
| `expire(key, Duration) -> ()` | `expire(key, Expiry) -> bool`，返回键是否存在 |
| `delete(key) -> ()` | `delete(key) -> bool` |
| `mset(items, Option<Duration>)` | `mset(items, Expiry)` |
| 实现 `set_if_absent`、`compare_and_swap`、`compare_and_delete` | 实现 `swap`，旧方法由它推导 |
| 实现 `get_del` | 实现 `take`，`get_del` 由它推导 |
| 必须实现列表和扫描 | 可选，用 `capabilities()` 声明 |

- 登录不再需要列表。支持列表的后端用 `Capabilities::LIST` 声明，只有跨实例的在线列表会用到。
- `swap` 和 `take` 不得在后端内部重试。Redis 后端已不再重试：响应丢失后由框架重新读取判断；一次性操作会返回存储错误，不再误报“已被使用”。
- `incr` / `decr` 保留过期时间，并拒绝非整数；内存存储此前会丢掉过期时间，并从 0 开始计数。
- 内存存储的 `delete`、`exists`、`expire`、`ttl` 不再作用于同名列表，与 Redis 一直以来的行为一致。
- Redis：账号全部离线后在线索引残留；`list_range` 的 limit 为 0 时返回一个成员；键前缀含通配字符时，`clear()` 和 `scan()` 可能匹配到其他应用的键。
- `StorageError` 标注 `#[non_exhaustive]`。
- 新增 `sa-token-storage-testkit`：用于后端的一致性测试，以及用于调用方的故障注入。

## 0.2.1 → 0.2.2（未发布）

### 升级前必读

- **`/api/**` 改为按路径段匹配**，不再命中 `/apixyz`、`/api-admin`。如果依赖旧行为保护这些路径，升级后它们**不再受保护**，请单独加入 `include`。同时会规范化请求路径，含 `..`、无效编码等有歧义的路径一律需要鉴权。
- **Rocket、Warp 的处理函数需要显式建立上下文**，否则 `StpUtil::*_current` 和 `#[sa_check_*]` 宏返回未登录。Rocket 用 `routes![..].with_sa_token(&state)`，Warp 用 `TokenData::scope`。此前 Rocket 通过线程局部变量传递身份，并发时会读到其他请求的身份。Warp 的 `sa_token_layer`、`sa_token_cleanup`、`with_sa_token_scope` 已弃用。
- **最低 Rust 版本提高到 1.101.0。**
- **封禁账号会同时下线。** 对 `login` 服务调用 `disable` 会撤销该账号的全部 token 和 refresh token，解封后需重新登录；封禁其他服务不影响登录。升级前已被封禁的账号不会自动下线，需要重新封禁一次。
- **登出、踢下线、顶下线会同时撤销 refresh token**；被封禁的账号不能刷新。旧的 refresh 记录没有 `login_type`，无法可靠推断时会拒绝刷新，用户需重新登录。
- **宏采用中间件在本请求内的校验结果**，不再重复读存储。其他请求发起的踢下线要到下一次请求才生效；长连接请调用 `StpUtil::recheck_login()`。
- **`StpUtil` 优先使用当前请求所属的 Manager**，没有请求上下文时才用全局实例。
- 设置了 `active_timeout` 时，每个 token 每 `active_timeout / 4` 最多多一次写入，用于记录活跃时间。
- Rocket 的 `SaTokenGuard` 只接受有效 token，此前任意字符串都能通过；`OptionalSaTokenGuard` 遇到无效 token 返回 `None`。
- `RedisStorage::clear()` 在键前缀为空时返回错误，不再清空整个库。
- Gotham、Ntex 适配器写 cookie 时会带上 `HttpOnly`、`Secure`、`Path` 等配置的属性，此前全部丢失；Axum、Tonic 会带上 `SameSite`。启用 `secure` 后，浏览器不再通过明文 HTTP 发送该 cookie。
- 日志中的 token 改为短指纹，`Debug` 输出隐藏 token、密钥和密码。如果依赖 `{:?}` 打印 token，请改用 `as_str()`。
- `sa-token-storage-database` 保持实验性，不再扩展，并移除从未能编译的 `mysql` feature。

### 修复

- 刷新后 `login_type` 被改成 `default`、设备信息丢失。
- 续签 token 时没有延长账号索引和 Session，导致之后踢不下线；续签与踢下线并发时 token 复活。
- 并发登录互相覆盖终端列表；单个 token 自然过期时误登出整个账号。
- 登录数超限且 `logout_range` 为账号级时，刚登录的会话被一起下线。
- Rocket 的 `SaCheckLoginFairing`、`SaCheckPermissionFairing`、`SaCheckRoleFairing` 只改写响应，被拒绝的请求仍会执行处理函数。
- 插件的权限、角色守卫在非默认账号体系下按 `default` 查询授权。
- 分布式 Session 的内存存储在写入与查询并发时可能死锁；内存存储可能误删旧值过期后刚写入的新值。
- Redis：TTL 精确到毫秒，不足 1 秒不再报错；比较操作区分键不存在与空字符串；列表 TTL 只延长不缩短。

---

## 1. 可能静默影响生产的行为

### 1.1 `auto_renew` 默认 `false`

0.1.x 读 token 可能写回 TTL。0.2.0 默认关闭，避免每次读取都写存储。需要旧行为时显式 `.auto_renew(true)`。

```rust
SaTokenConfig::builder()
    .storage(storage)
    .auto_renew(true)
    .try_build()?;
```

### 1.2 `is_read_*` 真正生效

`is_read_header` / `is_read_cookie` / `is_read_body` 现在会经 `token_io::read_token` 真正控制框架适配器的 token 提取。生产若只走 Header，不要关掉 `is_read_header`。

### 1.3 JWT

- 缺 / 空 `jwt_secret_key` 且使用 `TokenStyle::Jwt` → `try_build` / `TokenGenerator` 返回 `Err(SaTokenError::ConfigError)`（库路径不再 panic）。
- `jwt_fallback_on_error` 默认 **`false`**。JWT 失败不再偷偷变成 UUID。仅在理解风险时 `.jwt_fallback_on_error(true)`。

### 1.4 `#[sa_ignore]` 不跳过中间件

路径放行用 `PathAuthConfig::exclude`。该属性只跳过**宏插入**的校验。

### 1.5 在线用户是长连接 presence

`OnlineManager::new()` 仍是进程内。跨实例用 `with_distributed_online()`。HTTP 登录不会 `mark_online`。

### 1.6 `token_prefix`（存在）

`SaTokenConfig` / builder 上的可选字段：`.token_prefix("Bearer ")`。

- 读 token 时由 `token_io::apply_token_prefix` 应用。
- `None`（默认）仍会剥离开头的 `Bearer `，保持兼容。
- 空字符串在 `try_build` 时拒绝。

Token 的 Header/Cookie/query **键名**仍是 `token_name`（默认 `"sa-token"`）。二者不要混淆。

### 1.7 Cookie 写入：`is_write_cookie`（存在）

登录**不会**自动 `Set-Cookie`。写 Cookie 为可选开启：

```rust
SaTokenConfig::builder()
    .storage(storage)
    .is_write_cookie(true)
    .cookie_http_only(true)
    .try_build()?;
```

需要下发 Cookie 的 handler / 适配器须调用 `write_token_cookie`（登出用 `delete_token_cookie`）。`is_write_cookie` 为 `false`（默认）时，这些辅助函数为空操作。相关选项在 `TokenCookieConfig`（`domain`、`path`、`secure`、`same_site` 等）。

---

## 2. 已移除项

| 已移除 | 替代 |
|--------|------|
| `SaStorage::keys(pattern)` | `SaStorage::scan(pattern, cursor, limit)` 直到 `next_cursor == 0` |
| 服务中直接握 `SaStorage` | `SaTokenDao`（`set_object` / `get_object` / `take_string` / `cas` / `list_*`） |
| `sa-token-plugin-*-core` crate | `sa-token-plugin-common`（`SaTokenState`、rejection 辅助） |
| `PermissionChecker` / `RoleChecker`（若仍在 import） | `StpInterface` + `PermissionMatcher`，经 `AuthzService` |
| `FrameworkAdapter` | 无（0.2 改为 `SaTokenPlugin`，0.3 已删除） |
| `StpUtil::init_manager` 作为主路径 | `StpUtil::try_init_manager` → `Result`（`AlreadyInitialized` 可恢复） |
| `TokenGenerator::generate_*` 直接返回 `TokenValue` | `SaTokenResult<TokenValue>` |
| `OnlineManager` 返回 `bool`/`usize` 且无 I/O 错误 | `SaTokenResult<_>` |
| 进程内 OAuth2/SSO `HashMap` 存储 | Dao 后端存储 |
| `put_stp_logic` / 全局 SaLogic 注册表 | **废弃空操作** — 改用 `SaLogic::new(login_type, manager)` 或 `StpUtil::stp_logic`（可克隆门面；无进程级表） |

### 2.1 Import 对照（`*-core` → common）

```rust
// 0.1.x
// use sa_token_plugin_axum_core::SaTokenState;

// 0.2.0 — 从各 plugin 再导出，或：
use sa_token_plugin_common::SaTokenState;
use sa_token_plugin_axum::*; // 亦有 `pub use sa_token_plugin_common as common`
```

Actix / Rocket / Salvo / Gotham / Ntex 门面同样从 `sa-token-plugin-common` 再导出 `SaTokenState`。不要再依赖 `sa-token-plugin-*-core`。

---

## 3. 签名 / API 变更

| API | 0.2.0 |
|-----|--------|
| `StpUtil::try_init_manager` / `try_get_manager` | `SaTokenResult`（`AlreadyInitialized` / `NotInitialized`） |
| `SaTokenConfigBuilder::try_build` / `try_build_config` | JWT + storage 检查返回 `Err` |
| `SaTokenConfigBuilder::serializer` | 注入 `SharedSerializer`（默认 JSON；可选 `fory`） |
| `SaTokenConfigBuilder::build` | 缺 storage 仍会 panic；库代码请用 `try_build` |
| `TokenGenerator::generate_with_login_id` | `SaTokenResult<TokenValue>` |
| `router::extract_token(req, token_name)` | **未变**（`&str` 名称，不是 `&SaTokenConfig`） |
| 适配器读 token | 优先 `token_io::read_token(req, &config)` |
| `SaTokenEventBus` | `DispatchMode::{Sequential, Concurrent, Detached}` + listener 超时 |
| `AuthService` / `AuthzService` | 登录/登出/授权经 service，不经 Manager 内部 |
| `SaTokenContext` | 请求级；无 `request` 字段 — 宏使用 `RequestAuthMeta` |
| 多账号 | `login_type` + `SaLogic`（无进程级 logic 表） |
| OAuth2 client secret | 落库 Argon2id PHC；公有客户端 PKCE |
| `SsoClient::process_ticket` | 必须消费票据；HMAC 请求签名在 `sso/sign.rs`（`RequestSign`） |
| `NonceManager` / `RefreshTokenManager` | `from_dao(Arc<SaTokenDao>)` |
| `SaStorageDistributedStorage` | `from_dao`；0.3 起用 `.hook(..)` 接入登录流程 |
| Manager 上的 `grant_repo()` | `#[deprecated]` — 请用 `authz_service()` |

Dao **没有** `set_json`；用 `set_object` / `get_object`。配置错误类型是 `SaTokenError::ConfigError`，没有 `InvalidConfiguration`。

---

## 4. 新模块（真实路径）

- `sa-token-core/src/dao.rs` — 存储漏斗
- `sa-token-core/src/keys.rs` — `SaKeys`
- `sa-token-core/src/token_io.rs` — `read_token`、`apply_token_prefix`、`write_token_cookie`、`delete_token_cookie`
- `sa-token-core/src/service/` — `AuthService`、`AuthzService`
- `sa-token-core/src/stp_logic.rs` — `SaLogic`
- `sa-token-core/src/http_basic.rs` / `same_token.rs`
- `sa-token-core/src/oauth2/` / `sso/` 目录
- `sa-token-core/src/cleanup/` — 可选后台清理（默认关）
- `sa-token-plugin-common` — 共享插件状态
- `sa-token-adapter` — `scan`、`get_del`、`compare_and_swap`、`list_push`、`SaSerializer` / `SharedSerializer`（可选 `fory`）
- `sa-token-core/src/codec.rs` — 基于配置序列化器的编解码辅助

SSO 的 API 请求签名在 `sso/sign.rs`（`RequestSign`）。

---

## 5. 存储能力矩阵（仅文档）

| 能力 | Memory | Redis | Database crate |
|------|--------|-------|----------------|
| KV get/set/delete | 是 | 是 | 是（基本） |
| `get_del` / CAS / `set_if_absent` | 是 | 是 | **不支持** |
| `list_push` / `list_remove` | 是 | 是 | **不支持** |
| `scan` | 是 | 是 | **不支持** |

不要用 database 后端做登录、nonce 一次性消费、在线索引或多端列表，它不会再补充这些能力。需要使用其他数据库时，请自行实现 `SaStorage`。

---

## 6. 建议升级步骤

1. 所有 `sa-token-*` 依赖升到 `0.2.0`。
2. `*-core` import 改为 `sa-token-plugin-common` / 插件 prelude。
3. `StpUtil::init_manager` → `try_init_manager`。
4. 处理 `TokenGenerator` / `OnlineManager` / JWT 的 `Result`。
5. 仅在需要 0.1.x 续期时设 `auto_renew(true)`。
6. 公开路由写进 `PathAuthConfig::exclude`，或写 `#[sa_ignore("/完整/路由/路径")]`（0.3 起）。
7. 需要 Bearer / 自定义前缀或写 Cookie 时，显式配置 `token_prefix` / `is_write_cookie`。
8. 重读 OAuth2 客户端注册（哈希密钥、PKCE）与 SSO 票据消费。
9. 任何 `put_stp_logic` 用法改为 `SaLogic::new` / `StpUtil::stp_logic`（旧 API 为废弃空操作）。
10. 可选：仅在需要非 JSON 存储编码时启用 `fory` 并 `.serializer(...)`（见 `doc/zh/guide/storage.md`）。
11. `cargo check --workspace`，再 `cargo clippy --workspace --lib`。

---

## 7. 帮助

- 站点：`doc/`（VitePress），GitHub Pages base `/sa-token-rust/`
- Issues：https://github.com/sa-tokens/sa-token-rust/issues
