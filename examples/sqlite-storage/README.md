# 接入其他数据库 | Plugging in another database

以 SQLite 为例，演示如何为 sa-token-rust 实现自己的存储后端。它不是官方后端，可以照着改成 MySQL、
PostgreSQL 等数据库。

SQLite as an example of writing your own storage backend for sa-token-rust. It is not an official
backend; use it as a template for MySQL, PostgreSQL and others.

- `src/lib.rs`：7 个必需方法，每个都是一条语句 | The seven required methods, one statement each
- `tests/conformance.rs`：用 `sa-token-storage-testkit` 验证 | Verified with `sa-token-storage-testkit`

```bash
cargo test -p sqlite-storage-example
```

实现规则见 | The rules are in the
[存储指南](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/zh/guide/storage.md) /
[storage guide](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/guide/storage.md).

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
