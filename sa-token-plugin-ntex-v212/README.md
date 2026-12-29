# sa-token-plugin-ntex-v212

> **已弃用 | Deprecated**：请改用 [sa-token-plugin-ntex](https://github.com/sa-tokens/sa-token-rust/tree/main/sa-token-plugin-ntex) | use
> [sa-token-plugin-ntex](https://github.com/sa-tokens/sa-token-rust/tree/main/sa-token-plugin-ntex) instead.

sa-token-rust 的 Ntex 集成的旧包名。本 crate 只转发 `sa-token-plugin-ntex`（启用 `ntex-2`）的全部内容，
保留它是为了让已有项目可以继续编译，不会再增加功能。

The former name of the Ntex integration for sa-token-rust. This crate only forwards everything in
`sa-token-plugin-ntex` (with `ntex-2` enabled). It stays so that existing projects keep compiling and
gets no new features.

迁移时替换依赖，并把代码中的 `sa_token_plugin_ntex_v212` 改为 `sa_token_plugin_ntex`：
To migrate, replace the dependency and rename `sa_token_plugin_ntex_v212` to
`sa_token_plugin_ntex` in the code:

```toml
[dependencies]
sa-token-plugin-ntex = "0.2.2"
```

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
