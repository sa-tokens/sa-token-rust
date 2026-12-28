# Axum 完整示例 | Complete Axum example

用 sa-token-rust 实现登录、权限、角色和路径规则的 Axum 应用。

An Axum application with logins, permissions, roles and path rules built on sa-token-rust.

```bash
cd examples/axum-full-example
cargo run        # http://localhost:3000
./test.sh        # 在另一个终端运行，需要 jq | In another terminal; needs jq
```

测试账号 | Test accounts: `admin/admin123`, `user/user123`, `guest/guest123`

| 文件 File | 内容 | Shows |
|---|---|---|
| `src/main.rs` | 初始化、路径规则、`SaTokenLayer::protect`、`#[sa_check_*]` 宏 | Setup, path rules, `SaTokenLayer::protect`, the `#[sa_check_*]` macros |
| `src/auth.rs` | 登录接口；认证错误映射为 401、403、428 或 503 | The login endpoint; authentication errors become 401, 403, 428 or 503 |
| `src/context_demo.rs` | 读取当前请求的登录信息，错误类型为 `SaTokenRejection` | Reading the login of the current request, with `SaTokenRejection` as the error |
| `src/permission.rs` | 用 `StpInterface` 从自己的数据源读取权限 | Reading permissions from your own source with `StpInterface` |

| 环境变量 Variable | 作用 | Effect |
|---|---|---|
| `DEMO_STP_INTERFACE=1` | 权限改由 `src/permission.rs` 提供，此时添加、移除权限的接口不生效 | Permissions come from `src/permission.rs`; the endpoints that add or remove them have no effect |
| `DEMO_STP_UTIL=1`、`DEMO_LOGIN_ID=1` | 启动时运行演示 | Run a demonstration at startup |

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
