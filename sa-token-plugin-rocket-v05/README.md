# sa-token-plugin-rocket-v05

> **已弃用 | Deprecated**：请改用 [sa-token-plugin-rocket](https://github.com/sa-tokens/sa-token-rust/tree/main/sa-token-plugin-rocket) | use
> [sa-token-plugin-rocket](https://github.com/sa-tokens/sa-token-rust/tree/main/sa-token-plugin-rocket) instead.

sa-token-rust 的 Rocket 集成的旧包名。本 crate 只转发 `sa-token-plugin-rocket`（启用 `rocket-05`）的全部内容，
保留它是为了让已有项目可以继续编译，不会再增加功能。

The former name of the Rocket integration for sa-token-rust. This crate only forwards everything in
`sa-token-plugin-rocket` (with `rocket-05` enabled). It stays so that existing projects keep compiling and
gets no new features.

迁移时替换依赖，并把代码中的 `sa_token_plugin_rocket_v05` 改为 `sa_token_plugin_rocket`：
To migrate, replace the dependency and rename `sa_token_plugin_rocket_v05` to
`sa_token_plugin_rocket` in the code:

```toml
[dependencies]
sa-token-plugin-rocket = "0.2.2"
```

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
