# sa-token-adapter

Adapter layer for sa-token-rust framework integration.

## Features

- 🔌 **Storage Interface**: Abstract storage operations
- 🌐 **Request/Response Abstraction**: Framework-agnostic interfaces
- 🎯 **Trait-based Design**: Easy to implement custom adapters

## Installation

```toml
[dependencies]
sa-token-adapter = "0.2.0"
async-trait = "0.1"
```

## Traits

### SaStorage

Storage interface for tokens and sessions. Prefer calling through `SaTokenDao` in application code — do not bypass Dao in services.

```rust
#[async_trait]
pub trait SaStorage: Send + Sync {
    async fn get(&self, key: &str) -> StorageResult<Option<String>>;
    async fn set(&self, key: &str, value: &str, expiry: Expiry) -> StorageResult<()>;
    async fn delete(&self, key: &str) -> StorageResult<bool>;
    async fn take(&self, key: &str) -> StorageResult<Option<String>>;
    async fn swap(&self, key: &str, expected: Option<&str>, new: Option<&str>, expiry: Expiry)
        -> StorageResult<bool>;
    async fn expire(&self, key: &str, expiry: Expiry) -> StorageResult<bool>;
    async fn ttl(&self, key: &str) -> StorageResult<Option<Duration>>;
    // Everything else has a default; lists and scans are declared via `capabilities()`
}
```

### SaRequest / SaResponse

HTTP request/response abstraction:

```rust
pub trait SaRequest {
    fn get_header(&self, name: &str) -> Option<String>;
    fn get_cookie(&self, name: &str) -> Option<String>;
    fn get_param(&self, name: &str) -> Option<String>;
}

pub trait SaResponse {
    fn set_header(&mut self, name: &str, value: &str);
    fn set_cookie(&mut self, cookie: SaCookie);
    fn set_status(&mut self, status: u16);
}
```

## Implementing Custom Storage

Implement the seven required methods, declare optional features in `capabilities()`, and verify the result with [`sa-token-storage-testkit`](../sa-token-storage-testkit). The rules are in the `SaStorage` docs and the [storage guide](../doc/guide/storage.md).

## Author

**金书记**

## License

Licensed under either of:
- Apache License, Version 2.0
- MIT License
