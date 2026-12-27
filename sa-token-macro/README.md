# sa-token-macro

Procedural macros for sa-token-rust.

## Features

- 🎯 **Annotation Style**: Attribute-macro syntax
- ✅ **Compile-time Checking**: Catch errors before runtime
- 🔧 **Easy to Use**: Decorator-style authentication
- 📝 **Comprehensive**: All authentication scenarios covered

## Installation

```toml
[dependencies]
sa-token-macro = "0.2.0"
sa-token-core = "0.2.0"
```

## Macros

### Login Check

```rust
use sa_token_macro::sa_check_login;

#[sa_check_login]
async fn protected_route() -> SaTokenResult<&'static str> {
    Ok("This route requires login")
}
```

### Permission Check

```rust
use sa_token_macro::sa_check_permission;

#[sa_check_permission("user:list")]
async fn list_users() -> SaTokenResult<&'static str> {
    Ok("User list")
}
```

### Role Check

```rust
use sa_token_macro::sa_check_role;

#[sa_check_role("admin")]
async fn admin_panel() -> SaTokenResult<&'static str> {
    Ok("Admin panel")
}
```

### Multiple Permissions (AND)

```rust
use sa_token_macro::sa_check_permissions_and;

#[sa_check_permissions_and("user:list", "user:edit")]
async fn manage_users() -> SaTokenResult<&'static str> {
    Ok("Manage users")
}
```

### Multiple Permissions (OR)

```rust
use sa_token_macro::sa_check_permissions_or;

#[sa_check_permissions_or("user:view", "user:list")]
async fn view_users() -> SaTokenResult<&'static str> {
    Ok("View users")
}
```

### `#[sa_ignore]`

Exempts a route from the login required by `PathAuthConfig` rules. Give the full route path,
prefixes of nested routers included; without `method` every method is exempt.

让一个路由不受 `PathAuthConfig` 规则的登录要求限制。要写完整的路由路径，包括嵌套路由的前缀；不写
`method` 时所有方法都免登录。

```rust
use sa_token_macro::sa_ignore;

#[sa_ignore("/api/{id}/user/login", method = "POST")]
async fn login() -> &'static str {
    "ok"
}
```

See [doc/guide/permission-matching.md](../doc/guide/permission-matching.md) and
[doc/guide/path-auth.md](../doc/guide/path-auth.md).

## Permission Matching Rules

See [doc/guide/permission-matching.md](../doc/guide/permission-matching.md) for detailed rules.

## Author

**金书记**

## License

Licensed under either of Apache-2.0 or MIT.
