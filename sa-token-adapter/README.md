# sa-token-adapter

sa-token-rust 的适配层：定义存储后端（`SaStorage`）、HTTP 请求与响应（`SaRequest`、`SaResponse`）和
序列化器（`SaSerializer`）的 trait。只有接入新的数据库或 Web 框架时才需要直接使用它。

The adapter layer of sa-token-rust. It defines the traits for storage backends (`SaStorage`), HTTP
requests and responses (`SaRequest`, `SaResponse`) and serializers (`SaSerializer`). You only need
it directly to plug in another database or web framework.

## 安装 | Installation

```toml
[dependencies]
sa-token-adapter = "0.2.2"
async-trait = "0.1"
```

## 接入存储 | Implementing a storage

必需的方法有 7 个，其余都有默认实现；列表和扫描能力通过 `capabilities()` 声明。

Seven methods are required and the rest have defaults. Declare lists and scans in `capabilities()`.

```rust,ignore
#[async_trait]
impl SaStorage for MyStorage {
    async fn get(&self, key: &str) -> StorageResult<Option<String>>;
    async fn set(&self, key: &str, value: &str, expiry: Expiry) -> StorageResult<()>;
    async fn delete(&self, key: &str) -> StorageResult<bool>;
    async fn take(&self, key: &str) -> StorageResult<Option<String>>;
    async fn swap(&self, key: &str, expected: Option<&str>, new: Option<&str>, expiry: Expiry)
        -> StorageResult<bool>;
    async fn expire(&self, key: &str, expiry: Expiry) -> StorageResult<bool>;
    async fn ttl(&self, key: &str) -> StorageResult<Option<Duration>>;
}
```

`take` 和 `swap` 必须是原子操作。完成后用
[`sa-token-storage-testkit`](https://github.com/sa-tokens/sa-token-rust/tree/main/sa-token-storage-testkit) 验证，规则见
[存储指南](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/zh/guide/storage.md)，完整示例见 [`examples/sqlite-storage`](https://github.com/sa-tokens/sa-token-rust/tree/main/examples/sqlite-storage)。

`take` and `swap` must be atomic. Verify the result with
[`sa-token-storage-testkit`](https://github.com/sa-tokens/sa-token-rust/tree/main/sa-token-storage-testkit); the rules are in the
[storage guide](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/guide/storage.md) and [`examples/sqlite-storage`](https://github.com/sa-tokens/sa-token-rust/tree/main/examples/sqlite-storage)
is a complete example.

## 接入 Web 框架 | Implementing a request

```rust
use std::collections::HashMap;
use sa_token_adapter::{context::SaRequest, utils::parse_cookies};

struct MyRequest {
    headers: HashMap<String, String>,
    path: String,
    method: String,
}

impl SaRequest for MyRequest {
    fn get_header(&self, name: &str) -> Option<String> {
        self.headers.get(name).cloned()
    }
    fn get_cookie(&self, name: &str) -> Option<String> {
        parse_cookies(&self.get_header("cookie")?).get(name).cloned()
    }
    fn get_param(&self, _name: &str) -> Option<String> {
        None
    }
    fn get_path(&self) -> String {
        self.path.clone()
    }
    fn get_method(&self) -> String {
        self.method.clone()
    }
}
```

详见[适配器指南](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/zh/guide/adapter.md)。
See the [adapter guide](https://github.com/sa-tokens/sa-token-rust/blob/main/doc/guide/adapter.md) for details.

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
