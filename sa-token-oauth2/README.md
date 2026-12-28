# sa-token-oauth2

sa-token-rust 的 OAuth2 授权服务端：授权码（含 PKCE）、刷新、密码和客户端凭证模式。

An OAuth2 authorization server for sa-token-rust: authorization code (with PKCE), refresh,
password and client credentials grants.

```rust
use std::sync::Arc;
use sa_token_oauth2::{OAuth2Client, OAuth2Manager};
use sa_token_storage_memory::MemoryStorage;

# #[tokio::main(flavor = "current_thread")]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
let oauth2 = OAuth2Manager::new(Arc::new(MemoryStorage::new()));
let client = OAuth2Client {
    client_id: "app".into(),
    client_secret_hash: String::new(),
    client_secret: String::new(),
    redirect_uris: vec!["https://app.example/callback".into()],
    grant_types: vec!["authorization_code".into(), "refresh_token".into()],
    scope: vec!["read".into()],
    public_client: false,
};
// 只保存 secret 的 Argon2 哈希 | Only an Argon2 hash of the secret is stored
oauth2.register_client_with_secret(client, "secret").await?;
assert!(oauth2.verify_client("app", "secret").await?);
# Ok(())
# }
```

- 已有 `SaTokenManager` 时用 `OAuth2Manager::from_manager`，共用存储和配置。
- 授权码只能使用一次，刷新后旧的 access token 失效。
- 密码模式需要提供 `PasswordVerifier`，否则一律拒绝。
- **封禁账号不会撤销它的 OAuth2 令牌**：令牌由本 crate 独立签发，需要时自行调用 `revoke_token`。

- With an existing `SaTokenManager`, `OAuth2Manager::from_manager` shares its storage and
  configuration.
- An authorization code works once, and refreshing invalidates the previous access token.
- The password grant needs a `PasswordVerifier` and is refused without one.
- **Banning an account does not revoke its OAuth2 tokens**: this crate issues them
  independently; call `revoke_token` where needed.

完整流程见 [`examples/oauth2_example.rs`](https://github.com/sa-tokens/sa-token-rust/blob/main/examples/oauth2_example.rs)。
See the example for the complete flow.

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
