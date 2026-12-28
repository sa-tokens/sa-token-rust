# sa-token-sso

sa-token-rust 的单点登录：一次性票据、SSO 会话和统一登出。

Single sign-on for sa-token-rust: one-time tickets, SSO sessions and single logout.

```rust
use std::sync::Arc;
use sa_token_core::SaTokenConfig;
use sa_token_sso::{SsoConfig, SsoServer};
use sa_token_storage_memory::MemoryStorage;

# #[tokio::main(flavor = "current_thread")]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
let manager = SaTokenConfig::builder()
    .storage(Arc::new(MemoryStorage::new()))
    .try_build_local()?;
let config = SsoConfig::builder()
    .server_url("https://sso.example")
    .allow_cross_domain(true)
    .allowed_origins(vec!["https://app.example".into()])
    .build();
let server = SsoServer::new(manager).with_config(&config);

let ticket = server.login("user_1".into(), "https://app.example".into()).await?;
let login_id = server.validate_ticket(&ticket.ticket_id, "https://app.example").await?;
assert_eq!(login_id, "user_1");
// 票据只能使用一次 | A ticket works once
assert!(server.validate_ticket(&ticket.ticket_id, "https://app.example").await.is_err());
# Ok(())
# }
```

| Feature | 作用 | Purpose |
|---|---|---|
| `http` | `HttpTicketChecker`、`HttpSloNotifier`，依赖 `reqwest` | Ticket checks and logout notices over HTTP, using `reqwest` |

完整流程见 [`examples/sso_example.rs`](https://github.com/sa-tokens/sa-token-rust/blob/main/examples/sso_example.rs)。
See the example for the complete flow.

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
