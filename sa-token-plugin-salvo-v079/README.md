# sa-token-plugin-salvo-v079

> **已弃用 | Deprecated**：请改用 [sa-token-plugin-salvo](https://github.com/sa-tokens/sa-token-rust/tree/main/sa-token-plugin-salvo) | use
> [sa-token-plugin-salvo](https://github.com/sa-tokens/sa-token-rust/tree/main/sa-token-plugin-salvo) instead.

sa-token-rust 的 Salvo 集成的旧包名。本 crate 只转发 `sa-token-plugin-salvo`（启用 `salvo-079`）的全部内容，
保留它是为了让已有项目可以继续编译，不会再增加功能。

The former name of the Salvo integration for sa-token-rust. This crate only forwards everything in
`sa-token-plugin-salvo` (with `salvo-079` enabled). It stays so that existing projects keep compiling and
gets no new features.

迁移时替换依赖，并把代码中的 `sa_token_plugin_salvo_v079` 改为 `sa_token_plugin_salvo`：
To migrate, replace the dependency and rename `sa_token_plugin_salvo_v079` to
`sa_token_plugin_salvo` in the code:

```toml
[dependencies]
sa-token-plugin-salvo = "0.2.2"
```

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
