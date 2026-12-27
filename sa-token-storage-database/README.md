# sa-token-storage-database

Database storage implementation for sa-token-rust (0.2.0).

## Status: experimental

**Login does not work on this backend**: it relies on the CAS and list operations listed below. This crate will not be extended; to use another database, see [Storage backends](../doc/guide/storage.md).

Basic KV (`get` / `set` / `delete` / …) is available. Advanced ops are **Unsupported** in this release:

- `take` / `swap` and everything derived from them, and `Expiry::Keep`
- `list_push` / `list_remove` / list helpers
- `scan`

Do not use this backend for nonce one-shot consume, online indexes, or multi-device lists. See [MIGRATION_0.2.md](../MIGRATION_0.2.md) §5.

## Install

```toml
[dependencies]
sa-token-storage-database = "0.2.0"
```

## License

MIT OR Apache-2.0
