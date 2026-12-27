# Permissions and macros

English | [中文](/zh/guide/permission-matching.md)

Permissions default to **Ant segment wildcards** (`AntPermissionMatcher`); roles default to **exact match** (`ExactMatcher`). Set `role_wildcard(true)` to use Ant for roles too. Handler-side `#[sa_check_*]` macros insert `StpUtil` checks.

## Ant vs Exact

Permissions are split on `:`:

| Owned pattern | Covers | Does not cover |
|---------------|--------|----------------|
| `user:read` | `user:read` | anything else |
| `*` / `**` | any permission | — |
| `user:*` | `user:add` | `user`, `user:add:vip` |
| `user:**` | `user`, `user:add`, `user:add:vip` | `userx` |
| `user:*:read` | `user:add:read` | `user:read` |

Roles must match exactly unless you enable wildcards:

```rust
SaTokenConfig::builder()
    .storage(storage)
    .role_wildcard(true) // roles also use AntPermissionMatcher
    .try_build()?;
```

You can also inject a custom `PermissionMatcher` when building, with `.permission_matcher(..)` / `.role_matcher(..)`.

## has_* vs check_*

| Family | Returns | Typical use |
|--------|---------|-------------|
| `has_permission` / `has_role` / `has_all_*` / `has_any_*` | `bool` (`false` if not init) | Branches, UI flags |
| `check_permission` / `check_role` / `check_all_*` / `check_any_*` | `SaTokenResult<()>` | Guards; fail upward |

```rust
StpUtil::set_permissions("10001", vec!["user:*".into()]).await?;

assert!(StpUtil::has_permission("10001", "user:add").await);
StpUtil::check_permission("10001", "user:delete").await?; // denied → Err

StpUtil::has_all_permissions("10001", &["user:add", "user:list"]).await;
StpUtil::has_any_permission("10001", &["admin:all", "user:add"]).await;
```

Aliases: `has_permissions_and` ≡ `has_all_permissions`; `has_permissions_or` ≡ `has_any_permission`.

## Macros `sa_check_*`

The target must be an `async fn` returning `Result<T, E>` where `E: From<SaTokenError>`. Macros insert the matching `StpUtil` call at the start of the function (needs request context / current login id).

```rust
use sa_token_macro::{
    sa_check_login, sa_check_permission, sa_check_role,
    sa_check_permissions_and, sa_check_permissions_or,
    sa_check_roles_and, sa_check_roles_or,
};

#[sa_check_login]
async fn profile() -> Result<String, SaTokenError> {
    Ok(StpUtil::get_login_id_as_string().await?)
}

#[sa_check_permission("user:delete")]
async fn delete_user() -> Result<(), SaTokenError> { Ok(()) }

#[sa_check_role("admin")]
async fn admin_only() -> Result<(), SaTokenError> { Ok(()) }

#[sa_check_permissions_and("user:add", "user:edit")]
async fn edit() -> Result<(), SaTokenError> { Ok(()) }

#[sa_check_permissions_or("user:add", "admin:all")]
async fn add_or_admin() -> Result<(), SaTokenError> { Ok(()) }

#[sa_check_roles_and("admin", "auditor")]
async fn dual_role() -> Result<(), SaTokenError> { Ok(()) }

#[sa_check_roles_or("admin", "ops")]
async fn admin_or_ops() -> Result<(), SaTokenError> { Ok(()) }
```

Other macros (see security / multi-account guides):

- `#[sa_check_or(...)]` — permission or role combinations
- `#[sa_check_safe]` / `#[sa_check_disable]`
- `#[sa_check_terminal("pc")]`
- `#[sa_check_http_basic("user:pass")]`
- `#[sa_check_same_token]`

## `#[sa_ignore]`: exempting a route

```rust
#[sa_ignore("/api/{id}/info", method = "GET")]
async fn public_info() -> Result<&'static str, SaTokenError> {
    Ok("ok")
}
```

- **The path must be complete**: middleware runs before the handler and cannot see its attributes, so give the full route path, prefixes of nested routers included.
- **Limit the method**: `method = "POST"` exempts that method only; without it every method is exempt.
- **Exact routes**: axum and actix compare the matched route, so `/user/{id}` does not exempt a separate `/user/admin` route. Other frameworks match by path and would exempt both; use `exclude` there.
- **Without a path** it only states that there are no checks, does not affect middleware, and the compiler warns.
- **Conflict**: it cannot be combined with `#[sa_check_*]`, in either order (compile error).
- **Audit**: `sa_token_core::ignored_routes()` lists every exempt route.

Conversely, `#[sa_check_*]` also runs on paths matched by `exclude`.

::: tip Return type in axum
The error type of a handler must implement `IntoResponse`: return `Result<T, SaTokenRejection>` rather than `SaTokenResult<T>`.
:::

## Related

- [Path auth](./path-auth.md)
- [StpUtil](./stp-util.md)
- [Security features](./security-features.md)
