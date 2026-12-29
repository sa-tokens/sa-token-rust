# sa-token-storage-database

sa-token-rust 的 PostgreSQL 存储（基于 sqlx），**实验性，不能用来登录**。它只有基本的键值读写，不会再扩展。

The PostgreSQL storage of sa-token-rust, built on sqlx. **It is experimental and cannot keep
logins**: it only offers basic key-value access and will not be extended.

| 能力 | Capability | 支持 Supported |
|---|---|---|
| `get` / `set` / `delete` / `expire` / `ttl` | Basic access | ✅ |
| `take` / `swap`、`Expiry::Keep` | Atomic operations | ❌ |
| `list_*` / `scan` | Lists and scans | ❌ |

登录依赖 `take` 和 `swap`，因此构建 `SaTokenManager` 时会拒绝它。生产环境请用
[sa-token-storage-redis](https://github.com/sa-tokens/sa-token-rust/tree/main/sa-token-storage-redis)；需要其他数据库时可以实现 `SaStorage`，见
[存储指南](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/zh/guide/storage.md)和 [`examples/sqlite-storage`](https://github.com/sa-tokens/sa-token-rust/tree/main/examples/sqlite-storage)。

Logins rely on `take` and `swap`, so building a `SaTokenManager` refuses this backend. Use
[sa-token-storage-redis](https://github.com/sa-tokens/sa-token-rust/tree/main/sa-token-storage-redis) in production, or implement `SaStorage` for
another database: see the [storage guide](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/guide/storage.md) and
[`examples/sqlite-storage`](https://github.com/sa-tokens/sa-token-rust/tree/main/examples/sqlite-storage).

```toml
[dependencies]
sa-token-storage-database = "0.2.2"
```

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
