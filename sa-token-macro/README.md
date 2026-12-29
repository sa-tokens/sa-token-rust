# sa-token-macro

sa-token-rust 的过程宏：在处理函数上用注解声明登录、权限、角色等检查。
各 `sa-token-plugin-*` 已经重新导出这些宏，通常不需要单独依赖。

The procedural macros of sa-token-rust: declare login, permission, role and other checks as
attributes on handlers. Every `sa-token-plugin-*` re-exports them, so a separate dependency is
rarely needed.

## 安装 | Installation

```toml
[dependencies]
sa-token-macro = "0.2.2"
sa-token-core = "0.2.2"
```

## 使用 | Usage

检查宏用在返回 `Result<T, E>` 的 `async fn` 上，`E` 要实现 `From<SaTokenError>`。检查针对当前请求，
所以需要先注册框架插件的中间件。

The checks go on an `async fn` returning `Result<T, E>` where `E: From<SaTokenError>`. They look at
the current request, so register the middleware of the framework plugin first.

```rust
use sa_token_core::SaTokenError;
use sa_token_macro::{sa_check_login, sa_check_permission, sa_check_permissions_or, sa_check_role};

#[sa_check_login]
async fn profile() -> Result<&'static str, SaTokenError> {
    Ok("profile")
}

#[sa_check_permission("user:delete")]
async fn delete_user() -> Result<&'static str, SaTokenError> {
    Ok("deleted")
}

#[sa_check_permissions_or("user:view", "user:list")]
async fn view_users() -> Result<&'static str, SaTokenError> {
    Ok("users")
}

#[sa_check_role("admin")]
async fn admin_panel() -> Result<&'static str, SaTokenError> {
    Ok("admin")
}
```

| 宏 Macro | 检查 | Checks |
|---|---|---|
| `sa_check_login` | 已登录 | A login |
| `sa_check_permission` | 一个权限 | One permission |
| `sa_check_permissions_and` / `_or` | 全部 / 任一权限 | All / any of the permissions |
| `sa_check_role` | 一个角色 | One role |
| `sa_check_roles_and` / `_or` | 全部 / 任一角色 | All / any of the roles |
| `sa_check_or` | 多种条件满足其一 | Any of several kinds of conditions |
| `sa_check_safe` | 已完成二级认证 | An open second-factor window |
| `sa_check_disable` | 未被封禁 | No ban |
| `sa_check_terminal` | 设备类型 | The device type |
| `sa_check_http_basic` | HTTP Basic 账号 | HTTP Basic credentials |
| `sa_check_same_token` | 内部调用的 Same-Token | The Same-Token of internal calls |
| `sa_ignore` | 不检查，见下文 | Nothing, see below |

### `#[sa_ignore]`

让一个路由不受 `PathAuthConfig` 规则的登录要求限制。要写完整的路由路径，包括嵌套路由的前缀；不写
`method` 时所有方法都免登录。

Exempts a route from the login required by `PathAuthConfig` rules. Give the full route path,
prefixes of nested routers included; without `method` every method is exempt.

```rust
use sa_token_macro::sa_ignore;

#[sa_ignore("/api/{id}/user/login", method = "POST")]
async fn login() -> &'static str {
    "ok"
}
```

通配规则和更多用法见[权限匹配与宏](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/zh/guide/permission-matching.md)和
[路径鉴权](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/zh/guide/path-auth.md)。
See [permission matching and macros](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/guide/permission-matching.md) and
[path-based authentication](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/guide/path-auth.md) for wildcards and more.

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
