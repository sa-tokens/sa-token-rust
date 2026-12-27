# sa-token-rust project plan

English | [中文](PROJECT_PLAN_zh-CN.md)

- Updated: 2026-12-28
- Applies to: the development version after 0.2.1, planned as 0.3.0
- This document covers the goals, structure, key rules and next steps of the project. The detailed login-state design is in the [architecture refactoring plan](ARCHITECTURE_REFACTOR_zh-CN.md) (Chinese only), usage in the [guides](../doc/index.md), upgrade steps in the [migration guide](../MIGRATION_0.2.md)

## 1. Purpose

Login, authorization and session management for Rust services. The design is inspired by Sa-Token for Java; the code is an independent implementation, licensed under MIT or Apache-2.0.

**Goals**

1. One API for the common web frameworks and gRPC.
2. Kicking out, logging out or banning ends the affected credentials at once.
3. Refuse access when the state is uncertain. A storage failure answers 503 and is never treated as "not logged in".
4. Surface configuration mistakes at compile or build time rather than ignoring them.

**Non-goals**

- No official backend for relational databases. A minimal interface and conformance tests let you add your own; see `examples/sqlite-storage`.
- No in-process cache of token validity, which would delay revocation.
- No transactions across keys; only atomic operations on single keys.

## 2. Structure

```text
sa-token-rust                    entry point; features select storages and extensions
├─ sa-token-plugin-<framework>   middleware, extractors, request adapter
│    └─ sa-token-plugin-common   shared state and rejection responses
├─ sa-token-oauth2 / -sso / -online
├─ sa-token-macro                #[sa_check_*], #[sa_ignore]
└─ sa-token-core                 login state, authorization, path rules, request context
     └─ sa-token-adapter         SaStorage, SaRequest, SaResponse
          └─ sa-token-storage-*  memory, redis, database (experimental)
```

Dependencies only point downwards. `scripts/check_layers.sh` checks the layers inside the core.

| Kind | Crates |
|---|---|
| Core | `sa-token-core`, `sa-token-adapter`, `sa-token-macro` |
| Storage | `sa-token-storage-memory`, `-redis`, `-database` (experimental, cannot hold logins), `-testkit` (for tests) |
| Extensions | `sa-token-oauth2`, `sa-token-sso`, `sa-token-online` |
| Frameworks | axum, actix-web, poem, rocket, warp, salvo, tide, gotham, ntex, tonic |
| Deprecated | `sa-token-plugin-*-vN`, which only forward |

## 3. What happens to a request

```text
request → middleware
           1. Read the token: token header → Authorization → cookie → query; first usable value
           2. Match the path rules to decide whether a login is required
           3. With a token, validate it once and obtain the login
           4. Login required but not valid → 401; the handler does not run
        → establish the request context
        → handler: #[sa_check_*] uses the result in the context without reading it again
```

| Status | Meaning |
|---|---|
| 401 | Not logged in, or the token is invalid |
| 403 | Logged in, but lacking a permission or role, or banned |
| 428 | A second authentication is required |
| 503 | Storage failure; clients should retry and keep their login |

## 4. Path rules and macros

The middleware and the macros are two separate checks. Failing either one rejects the request.

| Case | Result |
|---|---|
| The path matches `include` and not `exclude` | Login required |
| The same, but the route has `#[sa_ignore("/full/route/path")]` | No login required |
| The path matches `exclude`, the handler has no check | No login required |
| The path matches `exclude`, the handler has `#[sa_check_*]` | Still checked |
| `#[sa_ignore]` and `#[sa_check_*]` on the same function | Compile error |

**Why `#[sa_ignore]` needs the path**: the middleware runs before the handler and cannot see its attributes. The macro registers the path at link time so that the middleware can look it up. Without a path, `#[sa_ignore]` does not affect the middleware and the compiler warns.

```rust
#[sa_ignore("/api/{id}/user/login", method = "POST")]
async fn login() -> &'static str { "ok" }
```

**Patterns**

| Pattern | Matches |
|---|---|
| `/**` | Everything |
| `/api/**` | `/api` and every level below it, not `/apixyz` |
| `/api/**/user/**` | Any number of segments in the middle, including none |
| `/api/*`, `/user/{id}`, `/user/:id` | Exactly one segment |
| `/pl*` | A wildcard inside a segment |
| `*.html` | A suffix |

**Ambiguity favours requiring a login**: matching `include` with either the raw or the normalised path is enough, while `exclude` needs both to match.

**Differences between frameworks**

| Framework | Note |
|---|---|
| axum | `.layer()` only covers routes registered before it; protect a whole application with `SaTokenLayer::protect(router)`. Inside `nest`, rules may use the full path or the one without the prefix |
| poem | Both spellings work inside `nest` as well |
| tide | Inside `nest` only the path without the prefix is visible; put the middleware on the outermost application |
| actix-web, ntex | The `HttpServer::new` closure runs once per worker; create the state outside it |
| rocket, warp | Handlers must be wrapped to use the context, see [framework integration](../doc/guide/framework-integration.md) |

## 5. Login state

- `TokenInfo` decides whether a token is valid; `AccountRecord` lists the logins of an account. Only `SessionLifecycle` may change them, other modules read.
- Revoking replaces the token with a tombstone kept for at least 60 seconds, so a concurrent renewal cannot revive it.
- An account keeps at most 256 logins; change this with `max_logins_per_account`.
- Logins from 0.2 are migrated when read.

**Lifetimes**

| Setting | Meaning | Default |
|---|---|---|
| `timeout` | Lifetime of a token | 30 days |
| `active_timeout` | Longest idle time allowed | Unlimited |
| `auto_renew` | Extend the lifetime on use | Off |
| `renew_threshold` | Renew when this many seconds are left; `0` chooses automatically so that active users stay logged in | `0` |

The activity time is not written on every request. It lags by at most a tenth of the idle limit and never more than a minute. The idle check allows for that, so a token never ends early but may stay valid for up to a minute longer.

## 6. 401 with a valid token

Start with `RUST_LOG=sa_token_core=debug`. Every rejection records the request and the reason; tokens appear only as fingerprints.

| Cause | Status |
|---|---|
| Activity was written back too slowly, freezing tokens before the idle limit | Fixed |
| `renew_threshold` defaulted to 300 seconds, so only requests in the last five minutes renewed | Fixed, automatic by default |
| `Basic` credentials, an empty `Bearer` or `null` hid a valid cookie | Fixed |
| Lowercase `bearer` was rejected; with a prefix configured, so was the cookie the framework itself had written | Fixed |
| A separate in-memory storage for each worker | Usage; now logged and documented |
| Several instances with in-memory storage | Usage; use Redis |
| Cross-origin preflight requests are rejected | Put CORS outside the authentication or turn on `allow_cors_preflight` |
| Using the old token after a refresh; logging in elsewhere with `is_concurrent(false)` | Intended |

## 7. Current state

**Done**

- Every stage of the refactoring: single writer, request context, storage contract, crate split.
- Nested routers, path patterns, registration by `#[sa_ignore]`, `protect` for axum.
- The 401 fixes in section 6.
- Argument checks in the macros: mistakes are compile errors instead of being ignored.

**Known limits**

- Revoking a whole account is not atomic. If it fails half-way the caller gets an error and must retry.
- Requests already past authentication are not affected by a kick-out.
- Frameworks other than axum and actix decide `#[sa_ignore]` by path rather than by route: `/user/{id}` also exempts `/user/admin`. Use `exclude` there.
- Clocks of different instances must agree within 60 seconds.

**Not verified yet**

- Running the experimental PostgreSQL backend.
- Rolling upgrades with 0.2 and 0.3 instances side by side.

## 8. Next steps

The order is a proposal without dates. Agree on the scope in an issue before starting an item.

**0.3.0: release the refactoring**

1. Get the CI to pass on GitHub.
2. Verify rolling upgrades with 0.2.2 and 0.3 instances together.
3. Update versions and the changelog, then publish the crates in dependency order.

**0.3.x: ease of use**

1. Collect 401 reports and compare their rejection logs with section 6.
2. Decide `#[sa_ignore]` by matched route in poem, salvo and ntex too, where the framework reports it.
3. Add a runnable example for every framework.

**0.4.0: stable interfaces**

1. Freeze the stored format, the storage interface and the extension points; from then on only additions.
2. Replace the refresh token on each use by default.
3. Remove the deprecated `-vN` crates and `with_*` methods.
4. Decide whether to keep `DistributedSession`, which overlaps with the account record.

## 9. Quality requirements

These must pass before merging; the CI runs the same checks:

```bash
cargo fmt --all --check
```

```bash
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
```

```bash
cargo test --workspace --locked
```

```bash
scripts/check_layers.sh
```

- Changes to the login state must also pass `lifecycle_interleavings` and the Redis tests.
- New storage backends must pass `sa-token-storage-testkit`.
- Changes to path rules, macros or token reading need tests in `path_rules_and_macros`.
- No `unsafe`. Logs and `Debug` output must not contain tokens, keys or passwords.
- Public documentation comments are bilingual. Changes in behaviour update both guides and the migration guide.

## 10. Contributing

1. Bug reports should state the framework and version, the storage, the number of instances and workers, the relevant settings and the rejection log. Never include a real token.
2. Discuss changes to public interfaces or the stored format in an issue first.
3. When fixing a bug, start with a test that reproduces it.
