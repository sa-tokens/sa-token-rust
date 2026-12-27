# sa-token-rust 项目方案

[English](PROJECT_PLAN.md) | 中文

- 更新日期：2026-12-28
- 适用版本：0.2.1 之后的开发版本，计划以 0.3.0 发布
- 本文说明项目的目标、结构、关键规则和后续计划。登录态的详细设计和决策过程见[架构重构方案](ARCHITECTURE_REFACTOR_zh-CN.md)，用法见[使用指南](../doc/zh/index.md)，升级步骤见[迁移指南](../MIGRATION_0.2.md)

## 1. 项目定位

为 Rust 服务提供登录、鉴权和会话管理。设计参考 Java 的 Sa-Token，代码独立实现，许可证为 MIT 或 Apache-2.0。

**目标**

1. 同一套 API 覆盖常见 Web 框架和 gRPC。
2. 踢下线、登出、封禁后，相关凭证立即失效。
3. 状态不确定时拒绝访问。存储故障返回 503，不会当作未登录。
4. 配置错误尽量在编译或构建时暴露，不悄悄失效。

**不做的事**

- 不维护官方的关系库后端。提供最小接口和一致性测试，由使用者接入，示例见 `examples/sqlite-storage`。
- 不在进程内缓存 token 的有效性，否则撤销无法立即生效。
- 不依赖跨键事务，只依赖单键原子操作。

## 2. 总体结构

```text
sa-token-rust                    聚合入口，用 feature 选择存储和扩展
├─ sa-token-plugin-<框架>        中间件、提取器、请求适配
│    └─ sa-token-plugin-common   共用的 State、拒绝响应
├─ sa-token-oauth2 / -sso / -online
├─ sa-token-macro                #[sa_check_*]、#[sa_ignore]
└─ sa-token-core                 登录态、鉴权、路径规则、请求上下文
     └─ sa-token-adapter         SaStorage、SaRequest、SaResponse
          └─ sa-token-storage-*  memory、redis、database（实验性）
```

依赖只能向下。core 内部的分层由 `scripts/check_layers.sh` 检查。

| 类别 | crate |
|---|---|
| 核心 | `sa-token-core`、`sa-token-adapter`、`sa-token-macro` |
| 存储 | `sa-token-storage-memory`、`-redis`、`-database`（实验性，不能保存登录态）、`-testkit`（测试用） |
| 扩展 | `sa-token-oauth2`、`sa-token-sso`、`sa-token-online` |
| 框架 | axum、actix-web、poem、rocket、warp、salvo、tide、gotham、ntex、tonic |
| 已弃用 | `sa-token-plugin-*-vN`，只做转发 |

## 3. 一次请求的流程

```text
请求 → 中间件
        1. 提取 token：token 头 → Authorization → Cookie → 查询参数，取第一个可用的值
        2. 匹配路径规则，得出是否必须登录
        3. 有 token 时校验一次，得到登录信息
        4. 必须登录却没有有效登录 → 401，处理函数不会执行
     → 建立请求上下文
     → 处理函数：#[sa_check_*] 使用上下文中的结果，不再重复读登录态
```

| 状态码 | 含义 |
|---|---|
| 401 | 没有登录，或 token 无效 |
| 403 | 已登录，但缺少权限或角色，或账号被封禁 |
| 428 | 需要二级认证 |
| 503 | 存储故障，客户端应重试，不应清除登录状态 |

## 4. 路径规则与宏的分工

中间件和宏是两道独立的检查，任何一道不通过都会拒绝。

| 场景 | 结果 |
|---|---|
| 路径命中 `include`，未命中 `exclude` | 必须登录 |
| 同上，但路由写了 `#[sa_ignore("/完整/路由/路径")]` | 免登录 |
| 路径命中 `exclude`，处理函数没有检查宏 | 免登录 |
| 路径命中 `exclude`，处理函数有 `#[sa_check_*]` | 仍然检查 |
| 同一函数同时写 `#[sa_ignore]` 和 `#[sa_check_*]` | 编译报错 |

**为什么 `#[sa_ignore]` 要写路径**：中间件先于处理函数运行，这时看不到函数上的属性。宏把路径在链接时登记下来，中间件才能查到。不写路径的 `#[sa_ignore]` 不影响中间件，编译时有警告。

```rust
#[sa_ignore("/api/{id}/user/login", method = "POST")]
async fn login() -> &'static str { "ok" }
```

**规则写法**

| 写法 | 匹配 |
|---|---|
| `/**` | 全部 |
| `/api/**` | `/api` 及其下所有层级，不含 `/apixyz` |
| `/api/**/user/**` | 中间可以有任意多段，也可以没有 |
| `/api/*`、`/user/{id}`、`/user/:id` | 恰好一段 |
| `/pl*` | 段内通配 |
| `*.html` | 后缀 |

**有歧义时偏向要求登录**：原始路径和规范化路径任一命中 `include` 就要登录，两者都命中 `exclude` 才放行。

**各框架的差异**

| 框架 | 注意事项 |
|---|---|
| axum | `.layer()` 只覆盖之前注册的路由；用 `SaTokenLayer::protect(router)` 保护整个应用。`nest` 内层可写完整路径或去掉前缀的路径 |
| poem | `nest` 内层同样两种写法都可以 |
| tide | `nest` 内层只能看到去掉前缀的路径，请把中间件放在最外层 |
| actix-web、ntex | `HttpServer::new` 的闭包每个 worker 执行一次，state 要在闭包外创建 |
| rocket、warp | 处理函数需要包装才能使用上下文，见[框架集成](../doc/zh/guide/framework-integration.md) |

## 5. 登录态

- `TokenInfo` 决定一个 token 是否有效，`AccountRecord` 登记账号有哪些登录。只有 `SessionLifecycle` 能修改它们，其他模块只读。
- 撤销时把 token 改写为"墓碑"并保留至少 60 秒，防止并发的续期让它复活。
- 每个账号最多 256 个登录，可用 `max_logins_per_account` 修改。
- 0.2 的登录在读取时自动迁移。

**有效期**

| 配置 | 含义 | 默认 |
|---|---|---|
| `timeout` | token 的寿命 | 30 天 |
| `active_timeout` | 允许的最长闲置时间 | 不限制 |
| `auto_renew` | 使用时自动延长寿命 | 关闭 |
| `renew_threshold` | 剩余多少秒时续期；`0` 表示自动决定，保证活跃用户不掉线 | `0` |

活跃时间不是每次请求都写回，最多滞后闲置上限的十分之一，且不超过一分钟。判断闲置时会补上这段滞后，所以 token 不会提前失效，但可能多有效至多一分钟。

## 6. 有效 token 却返回 401 的排查

先打开 `RUST_LOG=sa_token_core=debug`。每次拒绝都会记录请求和原因，token 只以指纹出现。

| 原因 | 状态 |
|---|---|
| 活跃时间写回太慢，闲置未到上限就被冻结 | 已修复 |
| `renew_threshold` 默认 300 秒，只有最后五分钟内的请求才会续期 | 已修复，默认改为自动 |
| `Basic` 凭证、空 `Bearer`、`null` 挡住了有效的 Cookie | 已修复 |
| 小写 `bearer` 被拒绝；配置前缀后，框架自己写的 Cookie 被拒绝 | 已修复 |
| 每个 worker 各建一份内存存储 | 使用方式问题。日志会提示，文档已说明 |
| 多个实例使用内存存储 | 使用方式问题，改用 Redis |
| 跨域预检请求被拦截 | CORS 放在鉴权外层，或打开 `allow_cors_preflight` |
| 刷新后仍使用旧 token；`is_concurrent(false)` 时在别处登录 | 预期行为 |

## 7. 当前状态

**已完成**

- 架构重构的全部阶段：唯一写入口、请求上下文、存储契约、crate 拆分。
- 路由嵌套、路径写法、`#[sa_ignore]` 登记、axum `protect`。
- 第 6 节列出的 401 修复。
- 检查宏的参数校验：写错的参数编译报错，不再悄悄忽略。

**已知限制**

- 账号级撤销不是原子的。中途失败时调用方收到错误，需要重试。
- 已通过鉴权、正在执行的请求不受踢下线影响。
- axum、actix 以外的框架按路径而不是按路由判断 `#[sa_ignore]`：`/user/{id}` 会连带放行 `/user/admin`，这种情况请用 `exclude`。
- 实例之间的时钟偏差要小于 60 秒。

**尚未验证**

- PostgreSQL 实验性后端的实际运行。
- 0.2 与 0.3 实例混跑的滚动升级。

## 8. 后续计划

以下顺序是建议，不含日期；每项开始前先在 issue 中确认范围。

**0.3.0：发布重构成果**

1. 在 GitHub 上跑通 CI。
2. 用 0.2.2 和 0.3 的实例混跑，验证滚动升级。
3. 更新版本号和更新日志，按依赖顺序发布各 crate。

**0.3.x：易用性**

1. 收集 401 反馈，用拒绝日志核对第 6 节是否有遗漏。
2. 让 poem、salvo、ntex 也按命中的路由判断 `#[sa_ignore]`，前提是框架提供该信息。
3. 为每个框架补充可运行的示例。

**0.4.0：稳定接口**

1. 冻结持久化格式、存储接口和扩展点，之后只增不改。
2. refresh token 默认每次更换。
3. 移除已弃用的 `-vN` crate 和 `with_*` 方法。
4. 评估 `DistributedSession` 是否保留，它与账号记录功能重叠。

## 9. 质量要求

合并前必须通过，CI 执行同样的检查：

```bash
cargo fmt --all --check
```

```bash
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
```

```bash
cargo test --workspace --locked
```

```bash
scripts/check_layers.sh
```

- 改动登录态，还要通过 `lifecycle_interleavings` 和 Redis 测试。
- 新存储后端必须通过 `sa-token-storage-testkit`。
- 改动路径规则、宏或 token 提取，要在 `path_rules_and_macros` 中补测试。
- 禁止 `unsafe`。日志和 `Debug` 输出不得包含 token、密钥或密码。
- 公开接口的文档注释使用中英双语。修改行为时，同步更新中英文指南和迁移指南。

## 10. 参与贡献

1. 缺陷反馈请附上框架及版本、存储类型、实例和 worker 数量、相关配置、拒绝日志。请勿贴出真实 token。
2. 影响公开接口或持久化格式的改动，先开 issue 讨论。
3. 修复缺陷时，先写能复现问题的测试。
