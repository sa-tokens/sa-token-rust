# sa-token-plugin-gotham-v074

> **已弃用 | Deprecated**：请改用 [sa-token-plugin-gotham](https://github.com/sa-tokens/sa-token-rust/tree/main/sa-token-plugin-gotham) | use
> [sa-token-plugin-gotham](https://github.com/sa-tokens/sa-token-rust/tree/main/sa-token-plugin-gotham) instead.

sa-token-rust 的 Gotham 集成的旧包名。本 crate 只转发 `sa-token-plugin-gotham`（启用 `gotham-07`）的全部内容，
保留它是为了让已有项目可以继续编译，不会再增加功能。

The former name of the Gotham integration for sa-token-rust. This crate only forwards everything in
`sa-token-plugin-gotham` (with `gotham-07` enabled). It stays so that existing projects keep compiling and
gets no new features.

迁移时替换依赖，并把代码中的 `sa_token_plugin_gotham_v074` 改为 `sa_token_plugin_gotham`：
To migrate, replace the dependency and rename `sa_token_plugin_gotham_v074` to
`sa_token_plugin_gotham` in the code:

```toml
[dependencies]
sa-token-plugin-gotham = "0.2.1"
```

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
