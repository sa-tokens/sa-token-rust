# 权限匹配与宏

[English](/guide/permission-matching.md) | 中文

权限串默认用 **Ant 分段通配**（`AntPermissionMatcher`）；角色默认 **精确匹配**（`ExactMatcher`）。可用 `role_wildcard(true)` 让角色也走 Ant。处理器侧用 `#[sa_check_*]` 宏插入 `StpUtil` 检查。

## Ant vs Exact

权限按 `:` 分段：

| 已持有模式 | 能覆盖 | 不能覆盖 |
|------------|--------|----------|
| `user:read` | `user:read` | 其他 |
| `*` / `**` | 任意权限 | — |
| `user:*` | `user:add` | `user`、`user:add:vip` |
| `user:**` | `user`、`user:add`、`user:add:vip` | `userx` |
| `user:*:read` | `user:add:read` | `user:read` |

角色默认必须字符串全等；开启通配：

```rust
SaTokenConfig::builder()
    .storage(storage)
    .role_wildcard(true) // 角色也用 AntPermissionMatcher
    .try_build()?;
```

也可在构建时用 `.permission_matcher(..)` / `.role_matcher(..)` 注入自定义 `PermissionMatcher`。

## has_* vs check_*

| 系列 | 返回值 | 典型用途 |
|------|--------|----------|
| `has_permission` / `has_role` / `has_all_*` / `has_any_*` | `bool`（未 init → `false`） | 分支、UI 开关 |
| `check_permission` / `check_role` / `check_all_*` / `check_any_*` | `SaTokenResult<()>` | 守卫；失败向上抛 |

```rust
StpUtil::set_permissions("10001", vec!["user:*".into()]).await?;

assert!(StpUtil::has_permission("10001", "user:add").await);
StpUtil::check_permission("10001", "user:delete").await?; // 无权限 → Err

StpUtil::has_all_permissions("10001", &["user:add", "user:list"]).await;
StpUtil::has_any_permission("10001", &["admin:all", "user:add"]).await;
```

旧别名 `has_permissions_and` / `has_permissions_or` 自 0.2.1 弃用。

## 宏 `sa_check_*`

目标函数必须是 `async fn`，且返回 `Result<T, E>`（`E: From<SaTokenError>`）。宏在函数入口插入对应 `StpUtil` 调用（依赖请求上下文 / 当前 login_id）。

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

其他常用宏（细节见安全 / 多账号指南）：

- `#[sa_check_or(...)]` — 权限或角色组合
- `#[sa_check_safe]` / `#[sa_check_disable]`
- `#[sa_check_terminal("pc")]`
- `#[sa_check_http_basic("user:pass")]`
- `#[sa_check_same_token]`

## `#[sa_ignore]`：路由免登录

```rust
#[sa_ignore("/api/{id}/info", method = "GET")]
async fn public_info() -> Result<&'static str, SaTokenError> {
    Ok("ok")
}
```

- **路径必须完整**：中间件在处理函数之前运行，看不到函数上的属性，所以要写出完整的路由路径，包括嵌套路由的前缀。
- **限定方法**：`method = "POST"` 只放行该方法；不写则所有方法都放行。
- **精确到路由**：axum、actix 按命中的路由比较，`/user/{id}` 不会连带放行另一条路由 `/user/admin`。其他框架按路径匹配，会一并放行，这种情况请改用 `exclude`。
- **不写路径**：只声明没有检查，不影响中间件，编译时有警告。
- **冲突**：不能与 `#[sa_check_*]` 叠用，无论先后顺序都会编译报错。
- **核对**：`sa_token_core::ignored_routes()` 列出全部免登录路由。

反过来，`#[sa_check_*]` 在 `exclude` 的路径上同样会检查。

::: tip axum 的返回类型
处理函数的错误类型要实现 `IntoResponse`，请返回 `Result<T, SaTokenRejection>`，不要直接返回 `SaTokenResult<T>`。
:::

## 相关链接

- [路径鉴权](./path-auth.md)
- [StpUtil](./stp-util.md)
- [安全特性](./security-features.md)
