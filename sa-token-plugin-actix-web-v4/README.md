# sa-token-plugin-actix-web-v4

> **已弃用 | Deprecated**：请改用 [sa-token-plugin-actix-web](https://github.com/sa-tokens/sa-token-rust/tree/main/sa-token-plugin-actix-web) | use
> [sa-token-plugin-actix-web](https://github.com/sa-tokens/sa-token-rust/tree/main/sa-token-plugin-actix-web) instead.

sa-token-rust 的 Actix-web 集成的旧包名。本 crate 只转发 `sa-token-plugin-actix-web`（启用 `actix-4`）的全部内容，
保留它是为了让已有项目可以继续编译，不会再增加功能。

The former name of the Actix-web integration for sa-token-rust. This crate only forwards everything in
`sa-token-plugin-actix-web` (with `actix-4` enabled). It stays so that existing projects keep compiling and
gets no new features.

迁移时替换依赖，并把代码中的 `sa_token_plugin_actix_web_v4` 改为 `sa_token_plugin_actix_web`：
To migrate, replace the dependency and rename `sa_token_plugin_actix_web_v4` to
`sa_token_plugin_actix_web` in the code:

```toml
[dependencies]
sa-token-plugin-actix-web = "0.2.2"
```

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
