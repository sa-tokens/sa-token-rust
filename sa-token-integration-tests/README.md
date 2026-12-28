# sa-token-integration-tests

sa-token-rust 的集成测试，只在本仓库内使用，不发布。它通过公开接口验证多个 crate 配合时的行为：登录与
下线、续期、权限、封禁、路径规则与宏、OAuth2、单点登录、在线用户、各框架插件，以及存储故障时的处理。

The integration tests of sa-token-rust, used inside this repository only and never published. They
check through the public API how the crates behave together: logins and logouts, renewal,
permissions, bans, path rules and macros, OAuth2, single sign-on, online users, the framework
plugins and storage failures.

```bash
cargo test -p sa-token-integration-tests
```

| 文件 File | 内容 | Covers |
|---|---|---|
| `tests/common/` | 共用的初始化代码与插件测试集 | Shared setup and the suite every plugin runs |
| `tests/plugin_*.rs` | 框架插件 | Framework plugins |
| `tests/session_consistency.rs` | 并发登录、续期与下线 | Concurrent logins, renewal and revocation |
| `tests/storage_faults.rs` | 存储故障 | Storage failures |
| `benches/auth_path.rs` | 鉴权路径的性能 | Performance of authentication |

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
