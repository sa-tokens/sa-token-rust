# 路径鉴权

[English](/guide/path-auth.md) | 中文

HTTP / gRPC 中间件通过 `PathAuthConfig` 决定「哪些路径必须登录」。公开接口写进 `exclude`，或在处理函数上写 `#[sa_ignore("/完整/路由/路径")]`。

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
| `/api/**/user/**` | 中间的 `**` 代表任意多段，也可以是零段：`/api/1/user/login`、`/api/user` 都命中 |
| `/user/{id}` | 恰好一段，也可写作 `:id`、`<id>`；`{*rest}` 匹配余下的全部 |
| `/pl*` | 段内通配，不跨越 `/` |
| `*.html` | 以 `.html` 结尾 |
| `/exact` | 精确匹配 |

漏写开头的 `/` 会自动补上。空规则、带 HTTP 方法、写成完整 URL 或花括号不成对的规则无法按预期匹配，构建时会打印警告日志。

匹配前会规范化请求路径：解码百分号编码、合并重复斜杠、去掉末尾斜杠。规则有歧义时一律偏向鉴权：

- 原始路径与规范化路径**任一**命中 `include` 即需要鉴权；**两者都**命中 `exclude` 才放行。
- 编码无效、含 `.` / `..` 段、或把 `/`、`\` 藏在编码里的路径，只要配置了 `include` 就需要鉴权。

::: warning 0.2.2 行为变化
此前 `/api/**` 按字符串前缀匹配，会连带命中 `/apixyz`、`/api-admin`。如果你依赖这一点来保护这些路径，升级后它们**不再受保护**，请单独加入 `include`。反过来，`exclude("/public/**")` 也不再放行 `/public-admin`。
:::

## 嵌套路由

Layer 放在 axum `nest`、poem `nest` 的内层时，规则写**完整路径**（`/api/user/**`）或**去掉前缀后的路径**（`/user/**`）都有效。Actix、Salvo、Ntex、Gotham、Rocket、Warp、Tonic 本来就使用完整路径。

::: warning Tide
Tide 的 `nest` 不保留完整路径，内层中间件只能看到去掉前缀后的路径。请把中间件放在最外层的应用上。
:::

## axum：先注册路由，再加 Layer

axum 的 `Router::layer` 只对**之前**注册的路由生效，之后添加的路由不经过鉴权，也没有提示。用 `protect` 包住整个应用可以避免遗漏，它的返回值不能再添加路由：

```rust
let app = Router::new().route("/api/me", get(me));
let app = SaTokenLayer::with_path_auth(state, rules).protect(app);
axum::serve(listener, app.into_make_service()).await?;
```

## CORS 预检请求

浏览器的预检请求（`OPTIONS`）从不携带 token。把 CORS 中间件放在鉴权中间件**外层**即可。只能放在内层时，用 `.allow_cors_preflight(true)` 放行预检；此时不要让接受所有方法的处理函数（如 axum 的 `any`）处理 `OPTIONS`，因为任何人都能伪造预检请求。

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
| `#[sa_check_login]` / `#[sa_check_permission]` | 处理器内细粒度检查，`exclude` 的路径上同样执行 | **不**放行中间件 |
| `#[sa_ignore("/完整/路由/路径")]` | 让这条路由不受路径规则限制 | 不影响 `SaCheckLogin…` 等单独的中间件 |

仅构造 `SaTokenLayer::new(state)`（无 path config）时：有 token 则填充上下文，匿名请求默认放行——适合「路由自己用宏保护」的模式。

## 陷阱

1. 忘记 `exclude` 登录接口 → 客户端永远 401。
2. `#[sa_ignore]` 不写路径 → 中间件仍拒绝，编译时有警告。
3. `include` 为空 → 任何路径都不会 `need_auth`（等于关掉路径强制登录）。
4. exclude 默认软登录仍会打存储；Redis 抖动时可能 HTTP 200 但 `login_id` 为空——公开接口请 `check_token_on_exclude(false)`，或业务把无 login_id 当匿名默认值。
5. 前端切勿把 503 当登出清会话；503 应静默重试，真 401 再清登录态。

## 有效 token 却返回 401

打开 debug 日志（`RUST_LOG=sa_token_core=debug`），每次拒绝都会记录请求和原因。常见原因：

| 现象 | 原因与处理 |
|------|------|
| 多个 worker 或多个实例，随机 401 | 用了 `MemoryStorage`，各自一份数据。Actix / Ntex 要在 `HttpServer::new` 的闭包**外**创建 state 再克隆；多实例部署用 Redis |
| 只有跨域的浏览器请求 401 | 预检请求被拦截，见上文 |
| 一段时间不操作后 401 | 超过 `active_timeout`；或固定的 `renew_threshold` 太小，改用默认值 `0` |
| 并行请求中有几个 401 | 某个请求刷新了 token，旧 token 立即失效。前端应等刷新完成后重发其余请求 |
| 换设备登录后 401 | `is_concurrent(false)` 会顶掉旧登录 |

## 相关链接

- 仓库示例：`cargo run --example path_auth_example`（[`examples/path_auth_example.rs`](https://github.com/sa-tokens/sa-token-rust/blob/main/examples/path_auth_example.rs)）
- [StpUtil](./stp-util.md)
- [权限匹配与宏](./permission-matching.md)
- [框架集成](./framework-integration.md)
