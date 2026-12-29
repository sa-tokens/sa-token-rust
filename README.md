# sa-token-rust

[中文文档](README_zh-CN.md) | English

A lightweight, high-performance authentication and authorization framework for Rust, inspired by [sa-token](https://github.com/dromara/sa-token).

## ✨ Features

- 🚀 **Multiple Web Framework Support**: Axum, Actix-web, Poem, Rocket, Warp, Salvo, Tide, Gotham, Ntex, and Tonic (gRPC)
- 🔐 **Complete Authentication**: Login, logout, token validation, session management
- 🛡️ **Fine-grained Authorization**: Permission and role-based access control
- 💾 **Flexible Storage**: Memory and Redis backends (PostgreSQL is experimental and cannot keep logins); pluggable `SaSerializer` (JSON default, optional `fory` binary)
- 🎯 **Easy to Use**: Procedural macros and utility classes for simple integration
- ⚡ **High Performance**: Zero-copy design, async/await support
- 🔧 **Highly Configurable**: Token timeout, cookie options, custom token names
- 🎧 **Event Listeners**: Monitor login, logout, kick-out, and other authentication events
- 🔑 **JWT Support**: Full JWT (JSON Web Token) implementation with multiple algorithms
- 🔒 **Security Features**: Nonce for replay attack prevention, refresh token mechanism
- 🌐 **OAuth2 Support**: Complete OAuth2 authorization code flow implementation
- 🌐 **WebSocket Authentication**: Secure WebSocket connection authentication with multiple token sources
- 👥 **Online User Management**: Real-time online status tracking and message push
- 🔄 **Distributed Session**: Cross-service session sharing for microservices architecture
- 🎫 **SSO Single Sign-On**: Complete SSO implementation with ticket-based authentication and unified logout
- 👤 **Multi-Account System**: Isolated multi-`login_type` account systems via `SaLogic` (e.g. `admin` + `user`)
- 📱 **Multi-Device Terminal**: Per-device terminal tracking with `SaTerminalInfo`, queryable by device type

## 📦 Architecture

```
sa-token-rust/
├── sa-token-core/              # Core library
│   ├── config/                 # Configuration (plain data, grouped by purpose)
│   ├── builder.rs              # Configuration builder
│   ├── manager.rs              # SaTokenManager
│   ├── util.rs                 # StpUtil
│   ├── stp_logic.rs            # SaLogic, bound to one login type
│   ├── session/                # Login state: account records, issue, renew, revoke
│   ├── context/                # Request context
│   ├── router.rs               # Path rules and the authentication flow
│   ├── token/                  # Token generation (UUID, random, JWT, hash, ...) and validation
│   ├── permission/             # Permission and role matching
│   ├── event/                  # Event bus and listeners
│   └── guard/                  # Nonce, request signing, temporary tokens, same-token, HTTP Basic
├── sa-token-oauth2/            # OAuth2 authorization server (optional)
├── sa-token-sso/               # Single sign-on (optional)
├── sa-token-online/            # Online users, WebSocket auth, distributed sessions (optional)
├── sa-token-adapter/           # Adapter interfaces (Storage, Request/Response)
├── sa-token-macro/             # Procedural macros (#[sa_check_login], etc.)
├── sa-token-storage-testkit/   # Conformance tests for storage backends
├── sa-token-storage-memory/    # Memory storage implementation
├── sa-token-storage-redis/     # Redis storage implementation
├── sa-token-storage-database/  # PostgreSQL storage (experimental, basic KV only)
├── sa-token-plugin-axum/       # Axum framework integration
├── sa-token-plugin-actix-web/  # Actix-web framework integration
├── sa-token-plugin-poem/       # Poem framework integration
├── sa-token-plugin-rocket/     # Rocket framework integration
├── sa-token-plugin-warp/       # Warp framework integration
├── sa-token-plugin-salvo/      # Salvo framework integration
├── sa-token-plugin-tide/       # Tide framework integration
├── sa-token-plugin-gotham/     # Gotham framework integration
├── sa-token-plugin-ntex/       # Ntex integration
├── sa-token-plugin-tonic/      # Tonic (gRPC) integration
├── sa-token-plugin-common/     # Shared by all plugins
├── examples/                   # Example projects
│   ├── event_listener_example.rs      # Event listener demo
│   ├── jwt_example.rs                 # JWT complete demo
│   ├── token_styles_example.rs        # Token styles demo
│   ├── security_features_example.rs   # Nonce & Refresh token demo
│   ├── oauth2_example.rs              # OAuth2 authorization flow demo
│   ├── websocket_online_example.rs    # WebSocket auth & online user demo
│   ├── distributed_session_example.rs # Distributed session demo
│   ├── sso_example.rs                 # SSO single sign-on demo
│   └── sqlite-storage/                # Plugging in another database
└── doc/                        # Documentation site (VitePress, English and Chinese)
```

Every framework has one plugin crate; a feature selects its major version (`axum-08`, `actix-4`, `rocket-05`, ...) and is on by default. The old `sa-token-plugin-*-vN` crates only forward and are deprecated.

## 🎯 Core Components

### 1. **sa-token-core**
Core authentication and authorization logic:
- `SaTokenManager`: Main manager for token and session operations
- `StpUtil`: Utility class providing simplified API ([Documentation](doc/guide/stp-util.md))
- Token generation, validation, and refresh
- Multiple token styles (UUID, Random, JWT, Hash, Timestamp, Tik)
- Session management
- Permission and role checking
- Event listening system ([Documentation](doc/guide/event-listener.md))
- JWT support with multiple algorithms ([JWT Guide](doc/guide/jwt.md))
- Security features: Nonce (replay attack prevention), Refresh Token
- OAuth2 authorization code flow ([OAuth2 Guide](doc/guide/oauth2.md))
- Path-based authentication ([Path Auth Guide](doc/guide/path-auth.md))
- WebSocket authentication ([WebSocket Guide](doc/guide/websocket-auth.md))
- Online user management and real-time push ([Online User Guide](doc/guide/online-user-management.md))
- Distributed session for microservices ([Distributed Session Guide](doc/guide/distributed-session.md))
- SSO single sign-on ([SSO Guide](doc/guide/sso.md))
- Multi-account system & multi-device terminal ([Guide](doc/guide/multi-account.md))

### 2. **sa-token-adapter**
Abstraction layer for framework integration:
- `SaStorage`: Storage interface for tokens and sessions
- `SaRequest` / `SaResponse`: Request/response abstraction

### 3. **sa-token-macro**
Procedural macros for annotation-style authentication:
- `#[sa_check_login]`: Require login
- `#[sa_check_permission("user:list")]`: Check permission ([Matching Rules](doc/guide/permission-matching.md))
- `#[sa_check_role("admin")]`: Check role
- `#[sa_check_permissions_and(...)]`: Check multiple permissions (AND)
- `#[sa_check_permissions_or(...)]`: Check multiple permissions (OR)
- `#[sa_ignore("/full/route/path")]`: Exempt the route from `PathAuthConfig` rules

### 4. **Web Framework Plugins**
Supported frameworks: Axum, Actix-web, Poem, Rocket, Warp, Salvo, Tide, Gotham, Ntex, and Tonic (gRPC)

All plugins provide:
- State management with Builder pattern
- Middleware that validates the token, applies path rules, or requires a login, permission or role
- Three extractors (required, optional, LoginId)
- Request/Response adapters
- Token extraction from Header/Cookie/Query
- Bearer token support
- Shared path rules and auth pipeline helpers in `sa_token_core::router` (`PathAuthConfig`, `run_auth_flow`, etc.) consumed by versioned layers/middlewares

## 🚀 Quick Start

### ⚡ Simplified Usage (Recommended)

**New!** Import everything you need with a single dependency:

```toml
[dependencies]
# All-in-one package - includes core, macros, and storage
sa-token-plugin-axum = "0.2.2"  # Default: memory storage
tokio = { version = "1", features = ["full"] }
axum = "0.8"
```

**One-line import:**
```rust
use sa_token_plugin_axum::*;  // ✨ Everything you need!

// Now you can use:
// - SaTokenManager, StpUtil
// - MemoryStorage, RedisStorage (with features)
// - All macros: #[sa_check_login], #[sa_check_permission]
// - JWT, nonce, refresh tokens, event listeners, etc.
// OAuth2, single sign-on and online users are separate crates, see "Optional extensions" below
```

**Choose your storage backend with features:**
```toml
# Redis storage
sa-token-plugin-axum = { version = "0.2.2", features = ["redis"] }

# Multiple storage backends
sa-token-plugin-axum = { version = "0.2.2", features = ["memory", "redis"] }

# All storage backends
sa-token-plugin-axum = { version = "0.2.2", features = ["full"] }
```

**Available features:**
- `memory` (default): In-memory storage
- `redis`: Redis storage  
- `database`: Database storage (experimental; basic key-value only, login does not work on it yet)
- `full`: All storage backends

**Available plugins:**
- `sa-token-plugin-axum` — Axum (`axum-08` default)
- `sa-token-plugin-actix-web` — Actix-web (`actix-4` default)
- `sa-token-plugin-poem` — Poem (`poem-03` default)
- `sa-token-plugin-rocket` — Rocket (`rocket-05` default)
- `sa-token-plugin-warp` — Warp (`warp-03` default)
- `sa-token-plugin-salvo` — Salvo (`salvo-079` default)
- `sa-token-plugin-tide` — Tide (`tide-017` default)
- `sa-token-plugin-gotham` — Gotham (`gotham-07` default)
- `sa-token-plugin-ntex` — Ntex (`ntex-2` default)
- `sa-token-plugin-tonic` — Tonic / gRPC (`tonic-012` default)

One plugin dependency is enough: the framework version feature is on by default, and `memory` / `redis` / `database` / `full` choose the storage.

**Optional extensions:** `sa-token-oauth2`, `sa-token-sso` and `sa-token-online`, also available as the `oauth2`, `sso` and `online` features of the root crate `sa-token-rust`.

**Example `Cargo.toml` (swap the plugin name):**

```toml
# Axum 0.8 + Redis
sa-token-plugin-axum = { version = "0.2.2", features = ["redis"] }

# Actix-web 4 + Redis
sa-token-plugin-actix-web = { version = "0.2.2", features = ["redis"] }

# Rocket 0.5 / Salvo / Ntex / Gotham — defaults match current supported lines
sa-token-plugin-rocket = "0.2.2"
sa-token-plugin-salvo = "0.2.2"
sa-token-plugin-ntex = "0.2.2"
sa-token-plugin-gotham = "0.2.2"
```

Then: `use sa_token_plugin_<crate_name_with_underscores>::*;`

---

### 📦 Traditional Usage (Advanced)

If you prefer fine-grained control, you can still import packages separately:

```toml
[dependencies]
sa-token-core = "0.2.2"
sa-token-storage-memory = "0.2.2"
sa-token-plugin-axum = "0.2.2"
tokio = { version = "1", features = ["full"] }
axum = "0.8"
```

---

### 2. Initialize sa-token

#### Option A: Using Memory Storage (Development)

**With simplified import:**
```rust
use sa_token_plugin_axum::*;  // ✨ One-line import
use std::sync::Arc;

#[tokio::main]
async fn main() {
    // Create state (StpUtil is automatically initialized)
    let state = SaTokenState::builder()
        .storage(Arc::new(MemoryStorage::new()))  // Already re-exported!
        .token_name("Authorization")
        .timeout(86400)  // 24 hours
        .build();
    
    // StpUtil is ready to use!
    // Your application code...
}
```

#### Option B: Using Redis Storage (Production)

**Add Redis feature to your dependency:**
```toml
[dependencies]
sa-token-plugin-axum = { version = "0.2.2", features = ["redis"] }
```

**With simplified import:**
```rust
use sa_token_plugin_axum::*;  // ✨ RedisStorage already included!
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Connect to Redis with password
    let storage = RedisStorage::new(
        "redis://:your-password@localhost:6379/0",
        "sa-token:"
    ).await?;
    
    let state = SaTokenState::builder()
        .storage(Arc::new(storage))
        .timeout(86400)
        .build();
    
    Ok(())
}
```

**Method 2: RedisConfig Structure (Recommended for configuration files)**

```rust
use sa_token_storage_redis::{RedisStorage, RedisConfig};
use sa_token_plugin_axum::SaTokenState;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = RedisConfig {
        host: "localhost".to_string(),
        port: 6379,
        password: Some("your-password".to_string()),
        database: 0,
        pool_size: 10,
    };
    
    let storage = RedisStorage::from_config(config, "sa-token:").await?;
    
    let state = SaTokenState::builder()
        .storage(Arc::new(storage))
        .timeout(86400)
        .build();
    
    Ok(())
}
```

**Method 3: Builder Pattern (Most flexible)**

```rust
use sa_token_storage_redis::RedisStorage;
use sa_token_plugin_axum::SaTokenState;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let storage = RedisStorage::builder()
        .host("localhost")
        .port(6379)
        .password("your-password")
        .database(0)
        .key_prefix("sa-token:")
        .build()
        .await?;
    
    let state = SaTokenState::builder()
        .storage(Arc::new(storage))
        .timeout(86400)
        .build();
    
    Ok(())
}
```

### 3. User Login

```rust
use sa_token_core::StpUtil;

// User login
let token = StpUtil::login("user_id_10001").await?;
println!("Token: {token}");

// Set permissions and roles
StpUtil::set_permissions(
    "user_id_10001",
    vec!["user:list".to_string(), "user:add".to_string()]
).await?;

StpUtil::set_roles(
    "user_id_10001",
    vec!["admin".to_string()]
).await?;
```

### 4. Check Authentication (Axum Example)

```rust
use axum::{Router, routing::get};
use sa_token_plugin_axum::*;

async fn user_info(LoginIdExtractor(login_id): LoginIdExtractor) -> String {
    format!("Current user: {login_id}")
}

async fn admin_panel(LoginIdExtractor(login_id): LoginIdExtractor) -> String {
    if !StpUtil::has_permission(&login_id, "admin:panel").await {
        return "No permission".to_string();
    }
    format!("Welcome admin: {login_id}")
}

// Reject anonymous requests by path; list public routes in `exclude`
let rules = PathAuthConfig::new()
    .include(vec!["/**".into()])
    .exclude(vec!["/login".into(), "/health".into()]);

let app: Router = Router::new()
    .route("/user/info", get(user_info))
    .route("/admin/panel", get(admin_panel))
    .layer(SaTokenLayer::with_path_auth(state, rules)); // after every route
```

See [path-based authentication](doc/guide/path-auth.md) for the rule syntax, nested routers and CORS.

### 5. Using Procedural Macros

The macros go on an `async fn` returning `Result<T, E>` where `E: From<SaTokenError>`. For axum use the ready-made `SaTokenRejection`:

```rust
use sa_token_plugin_axum::*;

#[sa_check_login]
async fn protected_route() -> Result<&'static str, SaTokenRejection> {
    Ok("This route requires login")
}

#[sa_check_permission("user:delete")]
async fn delete_user() -> Result<&'static str, SaTokenRejection> {
    Ok("User deleted")
}

#[sa_check_role("admin")]
async fn admin_only() -> Result<&'static str, SaTokenRejection> {
    Ok("Admin only content")
}

// Exempt from path rules. Give the full route path, prefixes of nested routers included
#[sa_ignore("/api/{id}/user/login", method = "POST")]
async fn login() -> &'static str {
    "ok"
}
```

### 6. Event Listeners

Monitor authentication events like login, logout, and kick-out:

```rust
use async_trait::async_trait;
use sa_token_core::SaTokenListener;
use std::sync::Arc;

// Create custom listener
struct MyListener;

#[async_trait]
impl SaTokenListener for MyListener {
    async fn on_login(&self, login_id: &str, token: &str, login_type: &str) {
        println!("User {} logged in", login_id);
        // Add your business logic here:
        // - Log to database
        // - Send notification
        // - Update statistics
    }

    async fn on_logout(&self, login_id: &str, token: &str, login_type: &str) {
        println!("User {} logged out", login_id);
    }

    async fn on_kick_out(&self, login_id: &str, token: &str, login_type: &str) {
        println!("User {} was kicked out", login_id);
    }
}

// Register listener
StpUtil::register_listener(Arc::new(MyListener));

// Or use built-in logging listener
use sa_token_core::LoggingListener;
StpUtil::register_listener(Arc::new(LoggingListener));

// Events are automatically triggered
let token = StpUtil::login("user_123").await?; // Triggers Login event
StpUtil::logout(&token).await?;                 // Triggers Logout event
StpUtil::kick_out("user_123").await?;          // Triggers KickOut event
```

For complete event listener documentation, see [Event Listener Guide](doc/guide/event-listener.md).

### 7. Token Styles

sa-token-rust supports multiple token generation styles to meet different scenarios:

```rust
use sa_token_core::SaTokenConfig;
use sa_token_core::config::TokenStyle;

let config = SaTokenConfig::builder()
    .token_style(TokenStyle::Tik)  // Choose your preferred style
    .build_config();
```

#### Available Token Styles

| Style | Length | Example | Use Case |
|-------|--------|---------|----------|
| **Uuid** | 36 chars | `550e8400-e29b-41d4-a716-446655440000` | Standard UUID format, universally recognized |
| **SimpleUuid** | 32 chars | `550e8400e29b41d4a716446655440000` | UUID without hyphens, more compact |
| **Random32** | 32 chars | `a3f5c9d8e2b7f4a6c1e8d3b9f2a7c5e1` | Random hex string, good security |
| **Random64** | 64 chars | `a3f5c9d8...` | Longer random string, higher security |
| **Random128** | 128 chars | `a3f5c9d8...` | Maximum random length, ultra-secure |
| **Jwt** | Variable | `eyJhbGc...` | Self-contained token with claims ([JWT Guide](doc/guide/jwt.md)) |
| **Hash** | 64 chars | `472c7dce...` | SHA256 hash with user info, traceable |
| **Timestamp** | ~30 chars | `1760404107094_a8f4f17d88fcddb8` | Includes timestamp, easy to track |
| **Tik** | 8 chars | `GIxYHHD5` | Short and shareable, perfect for URLs |

#### Token Style Examples

```rust
// Uuid style (default)
.token_style(TokenStyle::Uuid)
// Output: 550e8400-e29b-41d4-a716-446655440000

// Hash style - includes user information in hash
.token_style(TokenStyle::Hash)
// Output: 472c7dceee2b3079a1ae70746f43ba99b91636292ba7811b3bc8985a1148836f

// Timestamp style - includes millisecond timestamp
.token_style(TokenStyle::Timestamp)
// Output: 1760404107094_a8f4f17d88fcddb8

// Tik style - short 8-character token
.token_style(TokenStyle::Tik)
// Output: GIxYHHD5

// JWT style - self-contained token with claims
.token_style(TokenStyle::Jwt)
.jwt_secret_key("your-secret-key")
// Output: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

#### Choosing the Right Token Style

- **Uuid/SimpleUuid**: Standard choice, widely compatible
- **Random32/64/128**: When you need random tokens with specific length
- **JWT**: When you need self-contained tokens with embedded information
- **Hash**: When you need tokens that can be traced back to user info
- **Timestamp**: When you need to know when the token was created
- **Tik**: When you need short tokens for sharing (URLs, QR codes, etc.)

Run the example to see all token styles in action:
```bash
cargo run --example token_styles_example
```

### 8. Security Features

#### Nonce (Replay Attack Prevention)

```rust
use sa_token_core::NonceManager;

let nonce_manager = NonceManager::new(storage, 300); // 5 minutes TTL

// Generate nonce
let nonce = nonce_manager.generate();

// Validate and consume (one-time use)
nonce_manager.validate_and_consume(&nonce, "user_123").await?;

// Second use will fail (replay attack detected)
match nonce_manager.validate_and_consume(&nonce, "user_123").await {
    Err(_) => println!("Replay attack prevented!"),
    _ => {}
}
```

#### Refresh Token

```rust
// With .enable_refresh_token(true), every login also issues a refresh token
let info = manager.get_token_info(&access_token).await?;
let refresh_token = info.refresh_token.clone().expect("refresh token is enabled");

// Exchange it once the access token expired. Logout, kick-out and bans revoke it too
let refreshed = manager.refresh(&refresh_token).await?;
let new_access_token = refreshed.token();
```

Run security features example:
```bash
cargo run --example security_features_example
```

### 9. OAuth2 Authorization

Complete OAuth2 authorization code flow implementation:

```rust
use sa_token_oauth2::{OAuth2Client, OAuth2Manager};

let oauth2 = OAuth2Manager::new(storage);

// Register OAuth2 client
let client = OAuth2Client {
    client_id: "web_app_001".to_string(),
    client_secret: "secret_abc123xyz".to_string(),
    client_secret_hash: String::new(), // Argon2
    redirect_uris: vec!["http://localhost:3000/callback".to_string()],
    grant_types: vec!["authorization_code".to_string()],
    scope: vec!["read".to_string(), "write".to_string()],
    public_client: false,
};

oauth2.register_client(&client).await?;

// Generate authorization code
let auth_code = oauth2.generate_authorization_code(
    "web_app_001".to_string(),
    "user_123".to_string(),
    "http://localhost:3000/callback".to_string(),
    vec!["read".to_string()],
    None, // PKCE
    None, // state
);

oauth2.store_authorization_code(&auth_code).await?;

// Exchange code for token
let token = oauth2.exchange_code_for_token(
    &auth_code.code,
    "web_app_001",
    "secret_abc123xyz",
    "http://localhost:3000/callback",
    None, // PKCE verifier
).await?;

// Verify access token
let token_info = oauth2.verify_access_token(&token.access_token).await?;

// Refresh token
let new_token = oauth2.refresh_access_token(
    token.refresh_token.as_ref().unwrap(),
    "web_app_001",
    "secret_abc123xyz",
).await?;
```

📖 **[OAuth2 Complete Guide](doc/guide/oauth2.md)**

Run OAuth2 example:
```bash
cargo run --example oauth2_example
```

### 10. SSO Single Sign-On

Complete SSO implementation with ticket-based authentication:

```rust
use sa_token_sso::{SsoClient, SsoConfig, SsoServer};

// Configure SSO with cross-domain support
let config = SsoConfig::builder()
    .server_url("http://sso.example.com/auth")
    .ticket_timeout(300)
    .allow_cross_domain(true)
    .add_allowed_origin("http://app1.example.com".to_string())
    .build();

// Create SSO Server
let sso_server = SsoServer::new(manager.clone()).with_config(&config);

// Create SSO Client
let client = SsoClient::new(
    manager.clone(),
    "http://sso.example.com/auth".to_string(),
    "http://app1.example.com".to_string(),
);

// User login flow
let ticket = sso_server.login(
    "user_123".to_string(),
    "http://app1.example.com".to_string(),
).await?;

// Validate ticket
let login_id = sso_server.validate_ticket(
    &ticket.ticket_id,
    "http://app1.example.com",
).await?;

// Create local session
let token = client.login_by_ticket(login_id).await?;

// Unified logout (all applications)
let clients = sso_server.logout("user_123").await?;
for client_url in clients {
    // Notify each client to logout
}
```

📖 **[SSO Complete Guide](doc/guide/sso.md)**

Run SSO example:
```bash
cargo run --example sso_example
```

### 11. Multi-Account System & Multi-Device Terminal

Isolate multiple account systems by `login_type` and track per-device terminals:

```rust
use sa_token_core::StpUtil;

// Multi-account system: admin and user are fully isolated (Result-returning factory)
let admin = StpUtil::stp_logic("admin")?;
let user = StpUtil::stp_logic("user")?;

// Same login_id, different isolated tokens
let admin_token = admin.login("10001").await?;
let user_token = user.login("10001").await?;
assert_ne!(admin_token.as_str(), user_token.as_str());

// Permissions/roles are isolated per login_type
admin.set_permissions("10001", vec!["admin:read".to_string()]).await?;
user.set_permissions("10001", vec!["user:read".to_string()]).await?;

// Multi-device terminal: login with device type
let pc_token  = admin.login_with_device("10001", Some("PC".to_string()), None).await?;
let app_token = admin.login_with_device("10001", Some("APP".to_string()), None).await?;

// Query terminals (None = all, Some(dt) = filter by device type)
let all = admin.get_terminal_list("10001", None).await?;
let pcs = admin.get_terminal_list("10001", Some("PC")).await?;

// Reverse-lookup terminal by token
let terminal = admin.get_terminal_info_by_token(&app_token).await?;

// Logout removes the matching terminal
admin.logout(&pc_token).await?;
```

For the default account system, use the `StpUtil` facade directly:

```rust
let terminals = StpUtil::get_terminal_list("10001", None).await?;
let tokens = StpUtil::get_token_value_list_by_login_id("10001", None).await?;
let terminal = StpUtil::get_terminal_info_by_token(&token).await?;
```

📖 **[Multi-Account & Terminal Guide](doc/guide/multi-account.md)**

📖 **[Full Event Listener Documentation](doc/guide/event-listener.md)**

## 📚 Framework Integration Examples

Each program below is complete and runs as is. For Salvo, Tide, Gotham, Ntex and Tonic see the README of the plugin.

### Axum

```rust
use std::sync::Arc;

use axum::{Router, routing::get};
use sa_token_plugin_axum::*;

async fn login() -> String {
    StpUtil::login("user_1").await.map_or_else(|e| e.to_string(), |t| t.to_string())
}

async fn me(LoginIdExtractor(login_id): LoginIdExtractor) -> String {
    login_id
}

#[sa_check_permission("user:delete")]
async fn delete_user() -> Result<&'static str, SaTokenRejection> {
    Ok("deleted")
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let state = SaTokenState::builder()
        .storage(Arc::new(MemoryStorage::new()))
        .timeout(7200)
        .build();

    let app: Router = Router::new()
        .route("/login", get(login))
        .route("/me", get(me))
        .route("/user/delete", get(delete_user))
        .layer(SaTokenLayer::new(state.clone()))
        .with_state(state);
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### Actix-web

Create `state` outside the closure of `HttpServer::new`: the closure runs once per worker, so an in-memory storage created inside it is separate for each and valid tokens randomly get a 401.

```rust
use std::sync::Arc;

use actix_web::{App, HttpServer, web};
use sa_token_plugin_actix_web::*;

async fn login() -> actix_web::Result<String> {
    let token = StpUtil::login("user_1").await.map_err(|e| sa_token_error(&e))?;
    Ok(token.to_string())
}

async fn me(LoginIdExtractor(login_id): LoginIdExtractor) -> String {
    login_id
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let state = SaTokenState::builder()
        .storage(Arc::new(MemoryStorage::new()))
        .timeout(7200)
        .build();

    HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(state.clone()))
            .wrap(SaTokenMiddleware::new(state.clone()))
            .route("/login", web::get().to(login))
            .route("/me", web::get().to(me))
    })
    .bind("127.0.0.1:3000")?
    .run()
    .await
}
```

### Poem

```rust
use std::sync::Arc;

use poem::{EndpointExt, Route, Server, get, handler, listener::TcpListener};
use sa_token_plugin_poem::*;

#[handler]
async fn login() -> poem::Result<String> {
    let token = StpUtil::login("user_1").await.map_err(|e| sa_token_error(&e))?;
    Ok(token.to_string())
}

#[handler]
fn me(LoginIdExtractor(login_id): LoginIdExtractor) -> String {
    login_id
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let state = SaTokenState::builder()
        .storage(Arc::new(MemoryStorage::new()))
        .timeout(7200)
        .build();

    let app = Route::new()
        .at("/login", get(login))
        .at("/me", get(me))
        .with(SaTokenMiddleware::new(state));
    Server::new(TcpListener::bind("127.0.0.1:3000")).run(app).await
}
```

### Rocket

Mount routes with `with_sa_token` when their handlers use the macros or the `StpUtil` methods that read the current request.

```rust
use std::sync::Arc;

use rocket::{get, routes};
use sa_token_plugin_rocket::*;

#[get("/me")]
fn me(login_id: LoginIdGuard) -> String {
    login_id.0
}

#[get("/current")]
async fn current() -> Option<String> {
    StpUtil::get_login_id_as_string().await.ok()
}

#[rocket::main]
async fn main() -> Result<(), rocket::Error> {
    let state = SaTokenState::builder()
        .storage(Arc::new(MemoryStorage::new()))
        .timeout(7200)
        .build();

    rocket::build()
        .attach(SaTokenLayer::new(state.clone()))
        .mount("/", routes![me, current].with_sa_token(&state))
        .launch()
        .await?;
    Ok(())
}
```

### Warp

Handlers that use the macros or the `StpUtil` methods that read the current request must run inside `TokenData::scope`.

```rust
use std::convert::Infallible;
use std::sync::Arc;

use sa_token_plugin_warp::*;
use warp::Filter;

async fn me(token: TokenData) -> Result<String, Infallible> {
    // 读取当前请求的 `StpUtil` 方法和宏需要在 `scope` 中运行
    // Reading the current request through `StpUtil` or the macros needs to run inside `scope`
    let login_id = token.scope(StpUtil::get_login_id_as_string()).await;
    Ok(login_id.unwrap_or_default())
}

#[tokio::main]
async fn main() {
    let state = SaTokenState::builder()
        .storage(Arc::new(MemoryStorage::new()))
        .timeout(7200)
        .build();

    let me = warp::path("me").and(sa_token_filter(state, None)).and_then(me);
    warp::serve(me.recover(handle_sa_rejection)).run(([127, 0, 0, 1], 3000)).await;
}
```

## 📖 Documentation

### Core Documentation
- [StpUtil API Reference](doc/guide/stp-util.md) - Complete guide to StpUtil utility class
- [Permission Matching Rules](doc/guide/permission-matching.md) - How permission checking works
- [Path-Based Authentication](doc/guide/path-auth.md) - Configure path-based authentication
- [Quick Start Guide](doc/guide/quick-start.md) - Get started quickly

### Feature Guides
- **Authentication & Authorization**
  - [Event Listener Guide](doc/guide/event-listener.md) - Monitor authentication events (Login, Logout, KickOut)
  - [JWT Guide](doc/guide/jwt.md) - JSON Web Token implementation with 8 algorithms
  - [OAuth2 Guide](doc/guide/oauth2.md) - OAuth2 authorization code flow

- **Real-time & WebSocket**
  - [WebSocket Authentication](doc/guide/websocket-auth.md) - Secure WebSocket connection auth
  - [Online User Management](doc/guide/online-user-management.md) - Real-time status tracking and push

- **Distributed Systems**
  - [Distributed Session](doc/guide/distributed-session.md) - Cross-service session sharing
  - [SSO Single Sign-On](doc/guide/sso.md) - Ticket-based SSO with unified logout

- **Multi-Account & Devices**
  - [Multi-Account & Terminal Guide](doc/guide/multi-account.md) - Multi-`login_type` isolation and per-device terminal tracking

- **Error Handling**
  - [Error Reference](doc/reference/error-reference.md) - Complete error types documentation

### Examples
- [Examples Directory](examples/) - Working examples for all features
  - `event_listener_example.rs` - Event listener with WebSocket support
  - `jwt_example.rs` - JWT generation and validation
  - `token_styles_example.rs` - 9 token generation styles
  - `security_features_example.rs` - Nonce & Refresh Token
  - `oauth2_example.rs` - OAuth2 authorization flow
  - `websocket_online_example.rs` - WebSocket auth & online user management
  - `distributed_session_example.rs` - Distributed session management
  - `sso_example.rs` - SSO single sign-on with ticket validation
  - `axum-full-example/` - Complete Axum framework integration example
  - `actix-web-example/` - Complete Actix-web framework integration example
  - `poem-full-example/` - Complete Poem framework integration example
  - `tonic-full-example/` - Complete Tonic (gRPC) integration example
  - `path_auth_example.rs` - Path rules
  - `stp_util_example.rs` - Common StpUtil operations
  - `sqlite-storage/` - Plugging in another database

### Languages
The guides and the error reference are available in English and Chinese.

## 📋 Version History

### Version 0.2.2 (Current)

- **One writer for login state**: after a kick-out, logout or ban, access and refresh tokens stop working at once. Logins from older versions are migrated when read; nobody has to log in again.
- **At most one login read per request**: macros, extractors and `StpUtil` reuse the result of the middleware.
- **Several instances**: independent `SaTokenManager`s can run in one process without mixing identities.
- **Path rules**: patterns such as `/api/**/user/**`, `/user/{id}` and `/pl*` work, and nested routers match the full path as well as the one without the prefix. `#[sa_ignore("/full/route/path")]` exempts a route.
- **No more 401 for valid tokens**: with `auto_renew` on, the renewal window now adapts to the lifetime by default, edge cases of the idle limit and of reading the token are fixed, and debug logs state why a request was rejected.
- **Split up**: OAuth2, SSO and online users have their own crates, and each framework has a single plugin crate.
- **Storage**: a backend implements seven methods; a conformance suite, `sa-token-storage-testkit`, and a SQLite example are included.

Read the [migration guide](doc/guide/migration-0.2.md) before upgrading.

### Version 0.2.0

**PathAuth hardening (false 401 / storage blips):**
- 🛡️ **Single-load auth**: `process_auth` / `run_auth_flow` call `load_and_touch` once (no more `is_valid` + `get_token_info` double IO).
- 🚦 **401 vs 503**: storage failures map to `should_service_unavailable` (HTTP 503 / gRPC Unavailable); real auth failures stay 401.
- 🚪 **`check_token_on_exclude(false)`**: pure public routes skip storage even when a token header is present.
- 🔄 **Redis pool**: `RedisConfig.pool_size` creates N `ConnectionManager`s with round-robin + command retry.

### Version 0.1.18

**Authorization data is now persisted to `SaStorage`:**
- 🗄️ **Permissions & roles moved into `SaStorage`**: `StpUtil` permission/role APIs now delegate to `SaTokenManager`, which reads/writes the storage backend instead of an in-process `HashMap`. Data survives restarts and is shared across nodes when a distributed store (e.g. Redis) is used.
  - New manager APIs: `set_permissions` / `get_permissions` / `add_permission` / `remove_permission` / `clear_permissions` (and the matching `*_roles` methods)
  - `has_permission` keeps exact matching plus `xxx:*` wildcard matching
- 🔑 **Configurable storage key prefix**: new `SaTokenConfig::storage_key_prefix` (default `"sa:"`) plus the `SaTokenConfig::make_key(suffix, id)` / `key_prefix()` helpers. All built-in keys (`token:`, `login:token:`, `session:`, `permission:`, `role:`, distributed `dsession:` / `dservice:`) honor the prefix. Configure it via `SaTokenConfig::builder().storage_key_prefix("myapp:")`.
- 🌐 **Distributed session/credentials persistence**: `DistributedSessionStorage` gains `save_credential` / `get_credential`; new `SaStorageDistributedStorage` adapter persists distributed sessions, the login index, and service credentials to any `SaStorage`. `DistributedSessionManager::register_service` now returns `Result<(), SaTokenError>`.
- 🔐 **JWT crypto backend fixed**: `jsonwebtoken` now enables the `rust_crypto` feature, resolving the `CryptoProvider` runtime panic for JWT tokens.

**Breaking changes:**
- `DistributedSessionManager::register_service` returns `Result<(), SaTokenError>` (was `()`).
- Custom `DistributedSessionStorage` implementations must add `save_credential` / `get_credential`.

### Version 0.1.17

**New Features:**
- 👤 **Multi-Account System (`SaLogic`)**: Isolated multi-`login_type` account systems on a single manager
  - `StpUtil::stp_logic(login_type)` facade with a global registry (`put`/`remove`/`try_get`)
  - **Note (0.2):** the process-wide registry was removed; `SaLogic` is a cheap Clone façade and `put_stp_logic` / `remove_stp_logic` are deprecated no-ops. See [Multi-account](doc/guide/multi-account.md).
  - Per-`login_type` isolation of session, login token map, permissions, roles, and ban (disable)
  - `account_ns`-based key namespacing keeps the `default`/`login` account byte-identical to before
- 📱 **Multi-Device Terminal (`SaTerminalInfo`)**: Per-device login tracking on the Account-Session
  - Login writes a terminal entry; logout/kick-out/replace removes it
  - Query APIs: `get_terminal_list`, `get_token_value_list_by_login_id`, `get_terminal_info_by_token`
  - Monotonic `index` derived from `history_terminal_count`; device-type filtering
- 📖 New guide: [Multi-Account & Terminal Guide](doc/guide/multi-account.md)

**Compatibility:**
- `SaSession.terminal_list` / `history_terminal_count` use `#[serde(default)]` — legacy sessions deserialize cleanly
- All existing `default` account storage keys and tests are unchanged

### Version 0.1.10

**New Features:**
- 🎁 **Simplified Dependency Management**:
  - All plugins now support direct version-based dependencies (no workspace.dependencies needed)
  - One-line import: `use sa_token_plugin_axum::*;` includes everything you need
  - Plugins automatically re-export core types, macros, and storage implementations
  - Simplified examples with cleaner dependency structure
- 🛠️ **Code Quality Improvements**:
  - Fixed ambiguous glob re-exports warnings across all plugins
  - Removed unused variables in macro implementations
  - Improved code documentation with bilingual comments
  - Enhanced type safety in framework plugins
- 🔄 **Framework Plugin Enhancements**:
  - Added Layer pattern implementation for all web frameworks
  - Improved token extraction logic with better error handling
  - Enhanced middleware performance with optimized context management
  - Standardized naming conventions across all plugins
- 🔧 **Error Handling Refinements**:
  - Centralized error messages in `error.rs`
  - Improved error propagation in procedural macros
  - Better integration with framework-specific error types
  - Added detailed error context for debugging

**Improvements:**
- Reduced compile-time warnings by 95%
- Improved code readability and maintainability
- Enhanced developer experience with clearer API design
- Better integration with IDE tools and documentation
- Fixed all example projects to work with new dependency structure

### Version 0.1.5

**New Features:**
- 🎫 **SSO Single Sign-On**: Complete SSO implementation with ticket-based authentication
  - SSO Server for centralized authentication
  - SSO Client for application integration
  - Ticket generation, validation, and expiration
  - Unified logout across all applications
  - Cross-domain support with origin whitelist
  - Service URL matching for security
- 🔧 **Enhanced Universal Adapter**: Common utility functions for framework integration
  - `parse_cookies()`: Parse HTTP Cookie headers
  - `parse_query_string()`: Parse URL query parameters with auto URL decoding
  - `build_cookie_string()`: Build Set-Cookie header strings
  - `extract_bearer_token()`: Extract Bearer token from Authorization header
  - Complete unit tests and bilingual documentation
- 🚀 **4 New Framework Support**: Expanded framework ecosystem
  - **Salvo (v0.73)**: Modern web framework with Handler macros
    - Request/Response adapter
    - Authentication and permission middleware
  - **Tide (v0.16)**: async-std based framework
    - Request/Response adapter
    - Middleware with extension data support
  - **Gotham (v0.7)**: Type-safe routing framework
    - Simplified middleware (due to complex State system)
  - **Ntex (v2.8)**: High-performance framework
    - Complete middleware with Service trait

**Improvements:**
- Reduced code duplication by 70% with common utilities
- Unified interface design across all 9 frameworks
- Better type safety with TokenValue conversions
- Improved error handling for each framework
- Framework support expanded from 5 to 9 (+80%)

### Version 0.1.3

**New Features:**  
- 🌐 **WebSocket Authentication**: Secure WebSocket connection authentication
  - Multiple token sources (header, query, custom)
  - WsAuthManager for connection management
  - Integration with event system
- 👥 **Online User Management**: Real-time user status tracking
  - OnlineManager for tracking active users
  - Message push to online users
  - Custom message types support
- 🔄 **Distributed Session**: Cross-service session sharing
  - Service-to-service authentication
  - Distributed session storage
  - Service credential management
- 🎨 **Enhanced Event System**: Improved event listener registration
  - Builder pattern integration for event listeners
  - Synchronous registration (no `.await` needed)
  - Automatic StpUtil initialization
- 📚 **Documentation Improvements**:
  - 7-language support for major features
  - Multi-language merged documentation format
  - Comprehensive code comments (bilingual)
  - Code flow logic documentation

**Improvements:**
- Simplified import with plugin re-exports
- One-line initialization via builder pattern
- Better error handling with centralized error definitions
- Enhanced API documentation

### Version 0.1.2

**New Features:**
- 🔑 **JWT Support**: Full JWT implementation
  - 8 algorithms (HS256/384/512, RS256/384/512, ES256/384)
  - Custom claims support
  - Token refresh mechanism
- 🔒 **Security Features**:
  - Nonce manager for replay attack prevention
  - Refresh token mechanism
- 🌐 **OAuth2 Support**: Complete OAuth2 authorization code flow
  - Client registration and management
  - Authorization code generation and exchange
  - Access token and refresh token handling
  - Token revocation
- 🎨 **New Token Styles**: Hash, Timestamp, Tik styles
- 🎧 **Event Listener System**: Monitor authentication events
  - Login, Logout, KickOut events
  - Custom listener support
  - Built-in LoggingListener

**Improvements:**
- Error handling refactored to use centralized `SaTokenError`
- Multi-language error documentation
- Enhanced permission and role checking

### Version 0.1.1

**New Features:**
- 🚀 **Multi-framework Support**: Axum, Actix-web, Poem, Rocket, Warp
- 🔐 **Core Authentication**: Login, logout, token validation
- 🛡️ **Authorization**: Permission and role-based access control
- 💾 **Storage Backends**: Memory and Redis storage
- 🎯 **Procedural Macros**: `#[sa_check_login]`, `#[sa_check_permission]`, `#[sa_check_role]`
- 📦 **Flexible Architecture**: Core library with framework adapters

**Core Components:**
- `SaTokenManager`: Token and session management
- `StpUtil`: Simplified utility API
- Multiple token generation styles (UUID, Random32/64/128)
- Session management
- Storage abstraction layer

## 🔧 Advanced Usage

### Custom Storage

Implement the seven required methods of `SaStorage` and verify them with `sa-token-storage-testkit`. The rules are in the [storage guide](doc/guide/storage.md#using-another-database).

```rust
#[async_trait]
impl SaStorage for CustomStorage {
    async fn get(&self, key: &str) -> StorageResult<Option<String>> { /* … */ }
    async fn swap(&self, key: &str, expected: Option<&str>, new: Option<&str>, expiry: Expiry)
        -> StorageResult<bool> { /* … */ }
    // set, delete, take, expire, ttl
}
```

### Token Configuration

Most web-framework plugins expose a `SaTokenState::builder()` that forwards a subset of the
configuration. For the **full set of options** use `SaTokenConfig::builder()` (from
`sa-token-core`) and pass the resulting config into `SaTokenState::new(storage, config)` or
build a `SaTokenManager` directly.

**Quick example (plugin builder):**

```rust
let state = SaTokenState::builder()
    .storage(Arc::new(MemoryStorage::new()))
    .token_name("X-Token")           // Custom token name
    .timeout(7200)                    // Token timeout (seconds)
    .active_timeout(1800)             // Activity timeout (seconds)
    .build();
```

**Full configuration (`SaTokenConfig::builder()`):**

```rust
use std::sync::Arc;
use sa_token_core::{SaTokenConfig, SaTokenManager};
use sa_token_core::config::{TokenStyle, LogoutMode, ReplacedLoginExitMode, ReplacedRange, LogoutRange};
use sa_token_storage_memory::MemoryStorage;

let manager: SaTokenManager = SaTokenConfig::builder()
    // ── storage (required) ──────────────────────────────
    .storage(Arc::new(MemoryStorage::new()))
    // ── basics ──────────────────────────────────────────
    .token_name("sa-token")             // token name in header/cookie
    .timeout(2_592_000)                  // token validity (s); -1 = permanent
    .active_timeout(-1)                  // inactivity freeze (s); -1 = off
    .dynamic_active_timeout(false)       // per-token dynamic active_timeout
    .auto_renew(false)                   // renew on access; off by default
    .token_style(TokenStyle::Uuid)       // Uuid/SimpleUuid/Random32/64/128/Jwt/Hash/Timestamp/Tik
    // ── concurrency / multi-login ───────────────────────
    .is_concurrent(true)                 // allow concurrent logins
    .is_share(false)                     // share one token across logins
    .max_login_count(-1)                 // max logins per account; -1 = unlimited
    .overflow_logout_mode(LogoutMode::Logout)            // Logout/KickOut/Replaced
    .replaced_login_exit_mode(ReplacedLoginExitMode::OldDevice) // OldDevice/NewDevice
    .replaced_range(ReplacedRange::CurrDeviceType)       // CurrDeviceType/AllDeviceType
    .max_logins_per_account(256)         // hard cap on login records; the oldest is logged out
    // ── storage key prefix ──────────────────────────────
    .storage_key_prefix("sa:")           // prefix for ALL storage keys (default "sa:")
    // ── token-session behavior ──────────────────────────
    .right_now_create_token_session(false)
    .token_session_check_login(true)
    .logout_range(LogoutRange::Token)    // Token/Account
    .is_logout_keep_token_session(false)
    // ── JWT (when token_style = Jwt) ────────────────────
    .jwt_secret_key("your-secret-key")
    .jwt_algorithm("HS256")
    .jwt_issuer("my-app")
    .jwt_audience("my-clients")
    .jwt_fallback_on_error(false)        // fall back to UUID if JWT generation fails
    // ── replay protection / refresh token ───────────────
    .enable_nonce(false)
    .nonce_timeout(-1)
    .enable_refresh_token(false)
    .refresh_token_timeout(604_800)      // 7 days
    .build();                            // builds manager + auto-inits StpUtil
```

> Use `.build_config()` instead of `.build()` if you only want a `SaTokenConfig`
> (e.g. to pass into `SaTokenState::new(storage, config)`).

**Configurable storage key prefix**

`storage_key_prefix` (default `"sa:"`) is prepended to **every** storage key, which is handy for
multi-tenant deployments or sharing one Redis instance across apps. It is **not** the same as the
HTTP `Bearer ` header prefix.

| Data | Key pattern |
| --- | --- |
| Token | `{prefix}token:{token}` |
| Logins of an account | `{prefix}acct:{login_id}` |
| Refresh token | `{prefix}refresh:{refresh_token}` |
| Session | `{prefix}session:{login_id}` |
| Permissions | `{prefix}permission:{login_id}` |
| Roles | `{prefix}role:{login_id}` |
| Distributed session | `{prefix}dsession:{session_id}` |
| Distributed login index | `{prefix}dsession:index:{login_id}` |
| Service credential | `{prefix}dservice:{service_id}` |

```rust
// e.g. all keys become "myapp:token:...", "myapp:permission:..." etc.
let config = SaTokenConfig::builder()
    .storage_key_prefix("myapp:")
    .build_config();

// helpers
let key = config.make_key("token:", "abc123"); // "myapp:token:abc123"
let prefix = config.key_prefix();               // "myapp:"
```

**Permissions & roles are persisted to `SaStorage`** (since 0.1.18), so they survive restarts and
are shared across nodes with a distributed store:

```rust
// via StpUtil (delegates to the manager / storage)
StpUtil::set_permissions("10001", vec!["user:list".into(), "user:add".into()]).await?;
StpUtil::add_permission("10001", "user:delete").await?;
let perms = StpUtil::get_permissions("10001").await;      // Vec<String>
let ok = StpUtil::has_permission("10001", "user:list").await; // exact + "user:*" wildcard

StpUtil::set_roles("10001", vec!["admin".into()]).await?;
let is_admin = StpUtil::has_role("10001", "admin").await;
```

## 📦 Hosted Repositories

- Gitee: [https://gitee.com/sa-tokens/sa-token-rust](https://gitee.com/sa-tokens/sa-token-rust)
- AtomGit: [https://atomgit.com/sa-tokens/sa-token-rust](https://atomgit.com/sa-tokens/sa-token-rust)
- GitHub: [https://github.com/sa-tokens/sa-token-rust](https://github.com/sa-tokens/sa-token-rust)

## 🤝 Contributing

Contributions are welcome! Please feel free to submit issues and pull requests.

## 📄 License

This project is licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.

## 👨‍💻 Author

**金书记**

## 🙏 Acknowledgments

This project is inspired by [sa-token](https://github.com/dromara/sa-token) Java framework.

