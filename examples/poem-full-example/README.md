# Poem 完整示例 | Complete Poem example

用 sa-token-rust 实现登录、权限、角色和路径规则的 Poem 应用，全部代码在 `src/main.rs`。

A Poem application with logins, permissions, roles and path rules built on sa-token-rust, all of it
in `src/main.rs`.

```bash
cd examples/poem-full-example
cargo run        # http://127.0.0.1:3000

curl -X POST http://127.0.0.1:3000/api/auth/login \
  -H 'Content-Type: application/json' -d '{"username":"admin","password":"admin123"}'
curl http://127.0.0.1:3000/api/user/info -H 'Authorization: Bearer <token>'
```

测试账号 | Test accounts: `admin/admin123`, `user/user123`, `guest/guest123`

检查宏写在 `#[handler]` 上方。The check macros go above `#[handler]`.

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
