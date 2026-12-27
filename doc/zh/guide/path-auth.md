# 路径鉴权

[English](/guide/path-auth.md) | 中文

HTTP / gRPC 中间件通过 `PathAuthConfig` 决定「哪些路径必须登录」。公开接口请用 `exclude`，**不要**指望 `#[sa_ignore]`（它只跳过宏检查）。

## 何时使用

- 整站默认鉴权，仅放行 `/login`、`/health` 等。
- 与 `#[sa_check_*]` 分工：中间件管「有没有登录」，宏管「有没有权限 / 角色」。

## PathAuthConfig

```rust
use sa_token_core::router::PathAuthConfig;

let config = PathAuthConfig::new()
    .include(vec!["/**".into()])           // 需要鉴权的路径（Ant 风格）
    .exclude(vec![
        "/api/login".into(),
        "/health".into(),
        "/public/**".into(),
    ])
    // 纯公开接口：即使带了 token 也不打存储
    .check_token_on_exclude(false)
    .validator(|login_id| {                 // 可选：额外校验 login_id
        !login_id.is_empty()
    });
```

`check_token_on_exclude` 默认 `true`（exclude 路径仍做软登录）。纯公开接口请设为 `false`，避免请求头里的无效 token 去打 Redis。

规则：`need_auth = 匹配 include 且不匹配 exclude`。

| 模式 | 含义 |
|------|------|
| `/**` | 全部路径 |
| `/api/**` | `/api` 本身及其下所有层级，**不**匹配 `/apixyz` |
| `/api/*` | `/api` 下仅一层（`/api/user` 命中，`/api/a/b` 不命中） |
| `*.html` | 以 `.html` 结尾 |
| `/exact` | 精确匹配 |

匹配前会规范化请求路径：解码百分号编码、合并重复斜杠、去掉末尾斜杠。规则有歧义时一律偏向鉴权：

- 原始路径与规范化路径**任一**命中 `include` 即需要鉴权；**两者都**命中 `exclude` 才放行。
- 编码无效、含 `.` / `..` 段、或把 `/`、`\` 藏在编码里的路径，只要配置了 `include` 就需要鉴权。

::: warning 0.2.2 行为变化
此前 `/api/**` 按字符串前缀匹配，会连带命中 `/apixyz`、`/api-admin`。如果你依赖这一点来保护这些路径，升级后它们**不再受保护**，请单独加入 `include`。反过来，`exclude("/public/**")` 也不再放行 `/public-admin`。
:::

## run_auth_flow

各框架 Layer / Middleware 内部调用同一流水线：

```text
PendingAuth::extract(&req, &manager, PathAuthConfig?)   同步：取凭证、判定路径规则，不访问存储
  → authenticate().await                                校验 token，最多读一次存储
  → AuthFlowResult::run(next)                           在请求上下文中执行后续处理
```

`run_auth_flow` 是前两步的合并。处理函数里的宏、提取器和 `StpUtil` 复用这次校验的结果，不再读存储；需要重新确认时调用 `StpUtil::recheck_login()`。

```rust
use sa_token_core::router::run_auth_flow;

// path_config = Some(...)：按 include/exclude 决定 401 或 503
// path_config = None：有 token 则校验并填上下文，不按路径拒绝
let flow = run_auth_flow(&adapter, &manager, Some(&config)).await;
if flow.should_service_unavailable() {
    // 绑定层返回 503 —— 存储抖动，不是「已登出」
}
if flow.should_reject() {
    // 绑定层返回 401 —— 缺 token / 无效 / 过期
}
```

| 结果 | HTTP | 含义 |
|------|------|------|
| `should_reject` | 401 | 真鉴权失败 |
| `should_service_unavailable` | 503 | 存储瞬时不可用 |
| 二者皆否 | 继续 | 已登录或公开路径 |

各框架绑定（Actix / Axum / Poem / Tide / Salvo / Ntex / Warp / Tonic）均先判 **503 再判 401**。

`AuthFlowResult::run(fut)` 会在 `SaTokenContext::scope` 中执行后续 handler，供 `StpUtil` 无参 API 使用。

## Layer：`with_path_auth` vs 宏

**Axum 示例：**

```rust
use sa_token_plugin_axum::{SaTokenLayer, SaTokenState};
use sa_token_core::PathAuthConfig;

let state = SaTokenState::builder()
    .storage(storage)
    .build();

let path = PathAuthConfig::new()
    .include(vec!["/**".into()])
    .exclude(vec!["/api/login".into()]);

let app = axum::Router::new()
    .route("/api/login", /* ... */)
    .route("/api/user", /* ... */)
    .layer(SaTokenLayer::with_path_auth(state.clone(), path));
```

**Actix 示例：**

```rust
use sa_token_plugin_actix_web::{PathAuthConfig, SaTokenMiddleware};

App::new().wrap(SaTokenMiddleware::with_path_auth(
    state.clone(),
    PathAuthConfig::new()
        .include(vec!["/**".into()])
        .exclude(vec!["/api/login".into()]),
))
```

| 机制 | 作用 | 不做什么 |
|------|------|----------|
| `SaTokenLayer::with_path_auth` / `SaTokenMiddleware::with_path_auth` | 路径级登录门禁；写上下文 | 不检查权限字符串 |
| `#[sa_check_login]` / `#[sa_check_permission]` | 处理器内细粒度检查 | **不**放行中间件 |
| `#[sa_ignore]` | 本函数不插入宏检查 | **不**跳过 Layer |

仅构造 `SaTokenLayer::new(state)`（无 path config）时：有 token 则填充上下文，匿名请求默认放行——适合「路由自己用宏保护」的模式。

## 陷阱

1. 忘记 `exclude` 登录接口 → 客户端永远 401。
2. 只加 `#[sa_ignore]` 却未 `exclude` → 中间件仍拒绝。
3. `include` 为空 → 任何路径都不会 `need_auth`（等于关掉路径强制登录）。
4. exclude 默认软登录仍会打存储；Redis 抖动时可能 HTTP 200 但 `login_id` 为空——公开接口请 `check_token_on_exclude(false)`，或业务把无 login_id 当匿名默认值。
5. 前端切勿把 503 当登出清会话；503 应静默重试，真 401 再清登录态。

## 相关链接

- 仓库示例：`cargo run --example path_auth_example`（[`examples/path_auth_example.rs`](https://github.com/sa-tokens/sa-token-rust/blob/main/examples/path_auth_example.rs)）
- [StpUtil](./stp-util.md)
- [权限匹配与宏](./permission-matching.md)
- [框架集成](./framework-integration.md)
