# sa-token-rust 架构重构方案

- 状态：第 3 版，**全部阶段已实现**（2026-12-27，分支 `0.2.1`，未提交、未发布）。实施结果和与设计的差异见第 17 节；正文与第 17 节不一致时以第 17 节为准
- 基线：0.2.1（`dadb843`）
- 工具链：Rust 1.101.0，edition 2024
- 范围：登录态、请求管线、全局实例、存储契约、crate 边界、工程门禁

## 1. 目标、非目标、设计原则

**目标**

1. 登录态只有一个写入口。踢下线、登出、封禁后，任何凭证都不能继续使用或换新。
2. 一次请求最多读一次登录态。宏、提取器、`StpUtil` 复用中间件的校验结果。
3. 一个进程内可以运行多个互不影响的 `SaTokenManager`，请求之间不会串号。
4. 存储后端要么满足契约，要么在构建 Manager 时报错。
5. 这份方案落地后，持久化格式、存储接口、扩展点不再做破坏性修改（第 10 节）。

**非目标**

- 不改授权链路（`AuthzService`、`GrantCache`、`StpInterface`）。例外：`GrantRepo` 的追加、移除改用 CAS。
- 不维护官方的关系库后端。数据库种类太多，逐个适配和测试的成本过高；改为提供最小接口和一致性测试，由使用者自行接入（8.4）。
- 不引入跨键事务。只依赖单键原子操作，Redis Cluster 和关系库都适用。
- 不改常用 API 的形态，如 `StpUtil::login`、`#[sa_check_login]`。

**设计原则**

- **正确性先于性能**：不做进程内 token 缓存，撤销必须立即对新请求生效。
- **失败即拒绝**：状态不确定时拒绝访问，不放行。
- **热路径不写、不复制**：鉴权读一个键；请求头按需借用；校验结果用 `Arc` 共享。
- **性能花在存储往返上**：一次 Redis 往返远贵于一次堆分配，所以优先减少往返次数，不为省分配而把存储做成泛型。

## 2. 要解决的问题

依据一栏：**实测**＝在仓库外用探针程序对 `MemoryStorage` 复现；**模拟**＝用核心 API 模拟插件的调用方式复现，未在真实框架中运行；**读码**＝只从代码推断。

| 编号 | 问题 | 依据 | 位置 | 解决于 |
|---|---|---|---|---|
| P1 | 踢下线、登出、封禁后，refresh token 仍能换到有效 token | 实测 | `refresh.rs`、`auth_service.rs` | 阶段 0 |
| P2 | 非默认账号体系刷新后变成 `default` | 实测 | `refresh.rs` | 阶段 0 |
| P3 | 自动续签只延长 token 体，索引先过期，踢账号漏掉旧设备 | 实测 | `token_repo.rs` | 阶段 0 缓解，阶段 1 根治 |
| P4 | 登出与续签交错时 token 复活 | 实测 | `token_repo.rs` | 阶段 0 |
| P5 | 并发登录丢终端记录 | 实测 | `session_repo.rs` | 阶段 0 |
| P6 | `logout_range=Account` 时，一个 token 过期会登出整个账号 | 实测 | `auth_service.rs` | 阶段 0 |
| P7 | `/public/**` 匹配 `/public-admin/x` | 实测 | `router.rs` | 阶段 0 |
| P8 | `StpUtil` 与请求所属的 Manager 可能不是同一个 | 实测 | `util.rs`、宏、8 个框架插件 | 阶段 2 |
| P9 | Database 后端缺少 CAS、列表、扫描，无法完成登录 | 读码 | `sa-token-storage-database` | 阶段 0 标注；不再补全（D3） |
| P10 | `mysql` feature 编译失败 | 实测 | 同上 | 阶段 0 |
| P11 | 更新扩展数据或活跃超时时，TTL 被重置为默认值 | 读码 | `manager.rs` | 阶段 0 |
| P12 | Redis 把 TTL 截断到秒。不足 1 秒时，CAS 写成永不过期，普通写入发出 `EX 0` 被拒绝 | 读码 | `sa-token-storage-redis` | 阶段 0 |
| P13 | warp 的 `with_sa_token_scope` 先执行内层 filter，再建立上下文 | 读码 | `sa-token-plugin-warp` | 阶段 0 |
| P14 | **请求串号**：Rocket 插件把上下文写入线程局部变量，任务换线程后会读到别的请求的身份。模拟 2000 个并发请求，53 个读到他人身份，其余丢失身份 | 模拟 | `sa-token-plugin-rocket-v05/src/layer.rs`、`context/mod.rs` | 阶段 0 |
| P15 | Redis 后端对所有操作自动重试，包括 `incr`、非去重的列表追加。响应丢失时会重复执行 | 读码 | `sa-token-storage-redis` | 阶段 1 |
| P16 | Redis 的 `clear()` 在物理前缀为空时（`connect()` 的默认值）会删除整个库的键 | 读码 | 同上 | 阶段 0 |
| P17 | 未开自动续签时，活跃时间从不更新，`active_timeout` 变成登录后的绝对超时 | 读码 | `token_repo.rs` | 阶段 0 |
| P18 | 一次请求重复读登录态：中间件 2 次，`#[sa_check_login]` 再 2 次，`#[sa_check_permission]` 取账号再 2 次 | 读码 | `router.rs`、`util.rs` | 阶段 2 |
| P19 | 封禁账号后，已签发的 token 继续有效到过期 | 实测 | `disable.rs` | 阶段 0 |
| P20 | gotham、ntex 写 cookie 时忽略全部选项，`HttpOnly`、`Secure` 没有发出；axum、tonic 丢失 `SameSite` | 读码 | 各插件 `adapter.rs` | 阶段 0 |
| P21 | 分布式 Session 的内存存储以相反顺序加两把锁，写入与查询并发时死锁 | 实测 | `distributed.rs` | 阶段 0 |

P1–P6 的共同原因是，登录态有五处写入者，各自只维护一部分键：

| 写入者 | token 体 | 反向映射 | login 映射 | 设备索引 | 终端 | refresh |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| `AuthService::login` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `AuthService` 登出/踢下线 | ✓ | ✓ | 部分 | ✓ | ✓ | ✗ |
| `RefreshTokenManager` | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ |
| 续签（`TokenRepo`、`ws.rs`、`renew_timeout`） | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| `SaTokenManager` 更新字段 | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |

## 3. 备选方案与取舍

| 方案 | 做法 | 结论 |
|---|---|---|
| A. 在现有结构上逐个打补丁 | 保留 6 类键，每个写入者补齐自己漏掉的键 | 只用于阶段 0。写入者之间仍可交错，问题会再次出现 |
| B. 账号代际号 | 每个账号一个代际号，token 记下签发时的代际，踢人只需加一 | 不采用。每次鉴权要多读一个键；Redis Cluster 下两个键不同槽，无法合并成一次往返 |
| C. 以"登录"为主记录 | token 只存登录标识，有效性查登录记录 | 不采用。每次鉴权两次串行读取 |
| D. Lua 或事务保证多键原子 | 登录、登出各封装成一个脚本 | 不采用。绑定 Redis，Cluster 下多键受限，关系库和内存后端要各写一套 |
| **E. token 自包含 + 账号登记簿** | token 键自己决定是否有效；账号记录登记全部登录，用 CAS 更新 | **采用**。鉴权读一个键；账号级操作以登记簿为准；只需单键原子操作 |

不采用的性能手段：

- **存储做成泛型以去掉动态分发**：泛型会扩散到 Manager、`StpUtil`、所有插件，而全局实例无法是泛型。每次存储调用多一次堆分配，相对网络往返可以忽略。
- **存储值改为字节**：Redis 和关系库对文本的 CAS 最简单；自定义后端也要全部重写。
- **时间戳改成整数**：能省下约百纳秒的解析，但旧版本读不了新数据，滚动升级时用户会在两个实例间时好时坏。

## 4. 总体架构

```
sa-token-rust                    聚合导出，feature 选择存储、扩展、框架
├─ sa-token-plugin-<框架>        每个框架一个 crate，大版本用 feature 区分
│    └─ sa-token-plugin-common   State、拒绝响应、一致性测试
├─ sa-token-oauth2 / -sso / -online
├─ sa-token-macro
└─ sa-token-core
     ├─ facade      SaTokenManager、SaLogic、StpUtil、构建器
     ├─ web         请求上下文、凭证提取、路径匹配、鉴权流程
     ├─ session     SessionLifecycle（登录态唯一写入口）、生命周期钩子
     ├─ authz       AuthzService、GrantCache、匹配器、StpInterface
     ├─ guard       封禁、二级认证、nonce、签名、临时 token
     ├─ store       SaTokenDao 与各仓储（写方法仅 crate 内可见）
     └─ model       配置、键、TokenInfo、AccountRecord、SaSession、错误
          └─ sa-token-adapter    SaStorage、SaRequest / SaResponse、序列化
               └─ sa-token-storage-*   都通过 sa-token-storage-testkit
```

**依赖规则**：只能向下引用。`model`、`store`、`session`、`authz`、`guard` 不得引用 `StpUtil` 或 `SaTokenManager`，CI 用脚本检查。现有的 `config → manager → util → manager` 和 `context → util` 两个环随之消除。

模块在 crate 内移动时，根路径的导出保持不变，如 `sa_token_core::router::*`。

## 5. 登录态设计

### 5.1 数据模型

| 键 | 值 | 说明 |
|---|---|---|
| token 体（沿用现有键名） | `TokenInfo`，或墓碑 | 决定这个 token **是否有效** |
| `acct:{login_type}:{login_id}` | `AccountRecord` | 登记这个账号**有哪些登录** |
| `refresh:{refresh_token}` | `RefreshRecord` | 指向账号和登录 |
| `session:{账号}` | `SaSession` | 只存用户数据 |
| 其他键（封禁、二级认证等） | 不变 | — |

现有的反向映射、`login:token` 映射、设备索引、refresh 用户索引全部删除。

```rust
struct AccountRecord {
    v: u16,                     // 格式版本
    rev: u64,                   // 每次写入 +1
    seq: i32,                   // 终端序号计数
    logins: Vec<LoginEntry>,    // 旧的在前
}

struct LoginEntry {
    uid: String,                // 一次登录的稳定标识，刷新后不变
    state: EntryState,          // Active | Revoking(原因)
    access: String,             // 当前 access token
    refresh: Option<String>,
    refresh_until: Option<i64>, // refresh token 的过期时间
    index: i32,
    device_type: String,
    device_id: Option<String>,
    extra_data: Option<serde_json::Value>,
    created_at: i64,
    expires_at: Option<i64>,    // access token 的登记上限与 refresh_until 的较大者；None 表示永久
}

struct RefreshRecord { login_type: String, login_id: String, login_uid: String, state: RefreshState } // Live | Superseded
```

**token 键的两种值：**

- **有效**：沿用现有 `TokenInfo` 的 JSON，新增两个带默认值的字段 `login_uid` 和 `registered_until`。旧版本能读新数据，新版本能读旧数据。
- **墓碑**：固定前缀的短字符串 `"\u{1}REV:{原因}:{时间}"`，取代现在的 `-4`、`-5` 标记。读取时先比较前缀，不走反序列化。它不是合法 JSON，也不同于二进制序列化的前缀，旧版本读到会反序列化失败，按无效 token 拒绝。

`SaSession` 不再持久化 `terminal_list`。读取时由账号记录填充该字段，API 不变。

### 5.2 不变量

| 编号 | 不变量 |
|---|---|
| I1 | 每个有效 token 都是某个账号条目的 `access` |
| I2 | token 的过期时间 ≤ 它记录的 `registered_until` ≤ 条目的 `expires_at` ≤ 账号记录的 TTL |
| I3 | 墓碑在 60 秒保护期内不会变回有效。之后只有显式预设同名 token 的签发可以覆盖它 |
| I4 | `Revoking` 的条目不能刷新，也不能续期 |
| I5 | 每个账号的条目数有上限 |
| I6 | 移除条目之前，它的 access token 必须已是墓碑。唯一例外是 `expires_at` 加宽限已过 |

允许的残留只有一种：条目存在，但 token 体不存在或已是墓碑。它不授予任何权限，下次写账号记录时清理。

**读修复**：任何读到 `Revoking` 条目的写操作，都先把它的撤销做完。

### 5.3 唯一写入口

```rust
impl SessionLifecycle {
    async fn issue(&self, req: LoginRequest) -> SaTokenResult<IssuedLogin>;
    async fn renew(&self, token: &TokenValue, policy: RenewPolicy) -> SaTokenResult<Arc<TokenInfo>>;
    async fn rotate(&self, refresh_token: &str) -> SaTokenResult<IssuedLogin>;
    async fn revoke(&self, target: RevokeTarget, reason: RevokeReason) -> SaTokenResult<RevokeReport>;
    async fn patch(&self, token: &TokenValue, patch: TokenPatch) -> SaTokenResult<Arc<TokenInfo>>;
}

enum RevokeTarget { Token(TokenValue), Login(LoginUid), Account { login_type: String, login_id: String } }
enum RevokeReason { Logout, KickOut, Replaced, Rotated }
```

仓储的写方法是 `pub(crate)`，由编译器保证外部无法绕过。`manager.token_repo()` 等访问器只暴露读方法。数量超限时用哪种原因下线，仍由 `overflow_logout_mode` 决定。

### 5.4 流程

下文的"CAS"都指 8.1 的 `swap`，期望值是读到的原始字符串。

**读取校验（热路径，不在写入口内）**

1. `GET token:{t}`。不存在返回未登录；是墓碑则按原因返回被踢或被顶。
2. 反序列化，检查过期和闲置冻结。
3. 需要续期或更新活跃时间时调用 `renew`，否则结束。

过期的 token 只返回错误，不做任何清理写入，由存储的 TTL 回收。P6 因此不再存在。

**签发 `issue`**

1. 检查封禁；消费 nonce。nonce 一经消费不再恢复，登录失败后需换新的。
2. 读账号记录，在内存中算出新记录：
   - 清理 `expires_at` 已过（加时钟宽限）的条目；
   - 需要用到"现有登录"时（`is_share`、互斥登录、数量限制），先读这些条目的 token 键。token 体不存在或已是墓碑、且没有未过期 refresh 的条目视为已失效，标为 `Revoking`，不计入数量；
   - `is_share` 且已有可用登录：直接返回它的 token，不写入；
   - 按 `is_concurrent`、`replaced_range`、`max_login_count` 和硬上限，把要下线的旧登录标为 `Revoking`；`NewDevice` 模式下直接拒绝；
   - 追加新条目，`expires_at` 取 token 过期时间加一个 `timeout`。
3. CAS 账号记录。**这是提交点**，冲突则回到第 2 步。
4. 给所有 `Revoking` 条目的 access token 写墓碑。任何一个失败则返回错误。
5. 对新 token 键做"不存在才写入"。失败说明它已被撤销或被占用：给自己的条目走撤销流程，返回错误。
6. 写 refresh 记录。
7. 移除 `Revoking` 条目，删除它们的 refresh 记录和 token session，触发钩子和事件。

顶号、数量限制和新登录在同一次 CAS 中生效，不再需要 `LoginCompensator`。第 4 步排在第 5 步之前，所以新 token 生效时，被它顶掉的旧 token 一定已经失效。若第 4–6 步因存储故障失败，新登录不成立，被顶的旧登录仍会下线，用户需要重新登录。

失效条目也按 I6 先写墓碑再移除。这是必要的：没有 token 体的条目可能属于另一个刚提交、还没写 token 体的并发登录，写下墓碑后那次登录会在第 5 步失败。

**预设 token**（`preset_token`，SSO 等场景）：第 5 步遇到已过保护期的墓碑时，用 CAS 把墓碑换成新的 token 体；遇到有效 token 则拒绝。预设值的随机性由调用方负责。

**撤销 `revoke`**

1. 目标是单个 token 时，**先把它改成墓碑**。该 token 立即失效。
2. CAS 账号记录，把目标条目标为 `Revoking`。此后它不能刷新。目标是单个 token 时，只标记 `access` 等于该 token 的条目，找不到则到此结束。
3. 对每个 `Revoking` 条目的 `access` 写墓碑，删除 refresh 记录和 token session。
4. CAS 移除这些条目；记录为空则删除。触发钩子和事件。

写墓碑是**有条件的**：先读 token 键，只有它不存在、或它的 `login_uid` 等于该条目的 `uid` 时才用 CAS 写入；已是墓碑则跳过。这样不会误伤别的登录碰巧同名的 token。

任一步失败都返回错误，重试是幂等的。

**续期 `renew`**（同时负责更新活跃时间）

1. 读 token，保留原始字符串，算出新的过期时间。
2. 新过期时间超过 `registered_until` 时，先 CAS 账号记录，把条目的 `expires_at` 延长到"新过期时间 + 一个 `timeout`"，并相应延长记录的 TTL。条目不存在、`access` 不是这个 token、或为 `Revoking`：给 token 写墓碑，返回失败。
3. CAS token 键，写入新的过期时间和 `registered_until`。
4. CAS 失败则重读：仍有效说明别的请求已更新，直接使用；是墓碑则按原因报错。

第 2 步多留一个 `timeout` 的余量，即使配置成每次读取都续签，账号记录每个周期也只写一次。活跃时间按 `active_timeout / 4` 节流，只走第 3 步。

续期因 CAS 重试耗尽或存储故障而失败时，本次请求仍按 token 当前的有效期处理，下次请求再试。只有第 2 步确认条目无效时才拒绝。

`patch` 与第 3 步相同，并保留剩余 TTL。

**刷新 `rotate`**

1. 读 refresh 记录。状态是 `Superseded` 表示旧 refresh token 被重用：撤销该登录并报错。
2. 检查封禁，与登录用同一个函数。
3. 读账号记录：条目必须存在、为 `Active`、`refresh` 与传入值一致。
4. **先给旧 access token 写墓碑**（条件同上，已过期或已是墓碑也继续）。
5. 生成新 token。开启 refresh 轮换时，同时生成并写入新的 refresh 记录。
6. CAS 账号记录，替换条目的 `access`（和 `refresh`），并按新的过期时间更新 `expires_at`。冲突则回到第 3 步。
7. 对新 token 键做"不存在才写入"。失败说明期间被撤销，返回错误。
8. 开启轮换时，把旧 refresh 记录标为 `Superseded`。

旧 token 在被换下之前已经失效，所以任何时刻崩溃都不会留下未登记的有效 token。在第 4 步之后崩溃，客户端用同一个 refresh token 重试即可。

refresh 是否有效以账号记录为准。refresh 记录残留也换不到新 token。

**封禁 `disable`**

1. 写入封禁记录。
2. 封禁的是 `login` 服务、等级不低于 1、时长不为 0 时，对账号执行 `revoke(Account, KickOut)`。其他服务的封禁只限制该服务，不影响登录。

两步的顺序不能颠倒。对应地，`issue` 在第 5 步写完 token 体之后**再检查一次封禁**，查到则撤销自己的条目并返回 `AccountBanned`。这样并发登录要么看到封禁而失败，要么已经写完 token、被第 2 步撤销。`rotate` 不需要复查：它与撤销竞争同一条账号记录的 CAS。

不采用"每次鉴权都查封禁"：那会让热路径多读一个键，与目标 2 冲突。

解封不恢复旧登录，用户需要重新登录。第 2 步失败时返回错误，封禁记录已生效，重试是幂等的。

### 5.5 并发与崩溃核对

| 情况 | 结果 |
|---|---|
| 签发提交后、写 token 体前被踢 | 撤销先写入墓碑，签发的写入失败，登录报错 |
| 签发提交后崩溃 | 留下无 token 体的条目，属于允许的残留 |
| 续期读取后被登出 | CAS 期望值不符，续期失败，token 不复活 |
| 续期时条目已被移除 | token 被写成墓碑，失败关闭 |
| 刷新与踢下线同时发生 | 两者竞争账号记录的 CAS。踢下线先成功则刷新失败；刷新先成功则踢下线重读并撤销新 token |
| 刷新写完旧 token 墓碑后崩溃 | 旧 token 已失效；用同一个 refresh token 重试成功 |
| 同一个 refresh token 并发刷新两次 | 后提交的一方生效，先提交的一方的新 token 被换下 |
| 两个互斥登录同时提交 | 只有一个 CAS 成功，另一个重算后按规则顶号或拒绝 |
| 预设 token 与别的账号的 token 相同 | 签发第 5 步失败并撤销自己的条目；撤销因 `login_uid` 不符，不会动别人的 token |
| 登录提交后未写 token 体，另一个登录把它当成失效条目清理 | 清理方先写墓碑，前者写 token 体失败，登录报错，不会出现未登记的有效 token |
| 自然过期的旧登录占着名额 | 签发时读到它的 token 体已不存在，不计入数量，不会挡住新登录 |
| 登录检查封禁之后、写 token 体之前被封禁 | 登录写完后复查到封禁，撤销自己并报错 |
| 顶号时写旧 token 墓碑失败 | 签发返回错误，新 token 没有写入 |
| 撤销标记后崩溃 | refresh 已不可用；access token 在墓碑写入前仍有效，由下一次读修复完成 |

### 5.6 CAS 规则与墓碑有效期

- CAS 重试有上限并带随机退避，耗尽后返回 `StorageConflict`。
- CAS 返回失败时先重读：当前值就是自己要写的值则视为成功。这样可以容忍"已写入但响应丢失"。
- 墓碑的有效期取被替换 token 的剩余时间，下限 60 秒，永久 token 取 `timeout` 的默认值。墓碑过期后该 token 读到的是"不存在"，同样被拒绝。
- 下限 60 秒的前提是单次签发、刷新不会停顿超过这个时间。操作开始时记下时间，写 token 体之前超过 30 秒则放弃。

### 5.7 生命周期钩子

`AuthService` 目前直接持有 `OnlineManager` 和 `DistributedSessionManager`。改为：

```rust
#[async_trait]
pub trait LifecycleHook: Send + Sync {
    async fn on_issued(&self, login: &LoginSnapshot) -> SaTokenResult<()> { Ok(()) }
    async fn on_rotated(&self, old: &TokenValue, login: &LoginSnapshot) -> SaTokenResult<()> { Ok(()) }
    async fn on_revoked(&self, login: &LoginSnapshot, reason: RevokeReason) -> SaTokenResult<()> { Ok(()) }
}
```

钩子在提交后按注册顺序执行，失败只记日志。`LoginSnapshot` 带 `login_uid`，在线状态等扩展用它作键，刷新后不需要迁移数据。不复用事件总线，因为它可以配置成分离派发，不保证顺序。

## 6. 请求管线与性能

### 6.1 四步流程

```
① 同步   extract(&req, &cfg)            → Credentials      借用请求，不复制
② 异步   manager.authenticate(creds)    → Arc<RequestCtx>  读 1 个键
③ 作用域 SaTokenContext::scope(ctx, next.call(req))
④ 宏、提取器、StpUtil 只读 ctx                              不访问存储
```

- **第 ① 步是同步的**，在第一个 `.await` 之前完成。插件不再需要为了跨 `.await` 而复制整个请求头（现在 `AxumRequestSnapshot` 每个请求克隆一次 `HeaderMap`），各插件的 `*RequestSnapshot` 类型和 `CapturedRequest` 可以删除。
- 路径规则在第 ① 步判定。排除路径且关闭了软登录（`check_token_on_exclude(false)`）时，跳过第 ② 步，但凭证保留在上下文中。此后如果宏或提取器需要登录态，在第一次用到时再校验，结果同样只算一次。

### 6.2 请求上下文

```rust
struct RequestCtx {
    manager: SaTokenManager,            // 这次请求属于哪个实例
    creds: Option<TokenValue>,
    auth: OnceCell<AuthOutcome>,        // 校验结果：Ok(Arc<TokenInfo>) 或失败原因；写一次，之后无锁读取
    meta: RequestAuthMeta,
    cell: Mutex<Scratch>,               // 只放可变部分：switch_to 和授权快照
}
```

- 每个请求一次分配、一个 task-local。现在是两个 task-local、两把 `RwLock`，`TokenInfo` 还要整体克隆一次。
- **上下文只通过 `scope` 建立**。线程局部的回落路径从异步代码中移除（P14）。同步测试用 `SaTokenContext::sync_scope(ctx, || ...)`，闭包内不能 `.await`。
- 没有上下文时，`*_current` 系列方法返回未登录。

### 6.3 宏和 `StpUtil` 信任上下文

`#[sa_check_login]` 改为检查 `ctx.auth` 的结果；取当前账号直接读 `ctx.auth`。结果是存储故障时返回 503，不当作未登录。同一次请求内不再重复读存储。

这是一处**行为变化**：请求进行期间发生的踢下线，要到下一次请求才生效。授权快照已经是这个语义。长连接或长任务可以调用 `StpUtil::recheck_login()` 强制重读。

### 6.4 每次请求的存储读取次数

| 场景 | 重构前 | 现在 |
|---|:-:|:-:|
| 只经过中间件 | 2 | 1 |
| 加 `#[sa_check_login]` | 4 | 1 |
| 加 `#[sa_check_permission]` | 5 | 2（开启授权缓存后为 1） |
| 两个宏都加 | 7 | 2（开启授权缓存后为 1） |

"重构前"按代码路径数出，"现在"由 `sa-token-integration-tests/tests/acceptance.rs` 断言，并确认四种场景的写入次数都是 0。耗时见 17.4。

### 6.5 其他热路径改动

- `SaRequest` 增加借用式方法 `header(name) -> Option<Cow<'_, str>>`、`cookie`、`query`、`path`。新方法带默认实现，默认调用旧的 `get_*`；内置插件覆盖新方法以避免分配。不能让新旧方法互为默认实现，否则两者都不实现的类型会无限递归。
- 取单个 cookie 或查询参数时顺序扫描，不再先把全部键值建成 `HashMap`。
- `PathAuthConfig` 在构建时把规则编译成枚举（全部、前缀、后缀、单层、精确）。现在每个请求会为 include 和 exclude 各分配一个 `Vec`。
- 路径规范化：先解码百分号编码，再合并重复斜杠、去掉末尾斜杠。解码失败、含 `.` 或 `..` 段、或解码后多出斜杠的路径，一律按需要鉴权处理。各框架路由对编码路径的处理不同，这条规则宁可多拦。
- `/**` 按路径段匹配：`/api/**` 只匹配 `/api` 和 `/api/...`。
- 没有监听器时不构造事件。

## 7. 实例与门面

- **`SaTokenManager` 是一个句柄**：内部为 `Arc<ManagerInner>`，克隆只增加一次引用计数。现在它有十多个 `Arc` 字段，`SaLogic` 持有完整副本，插件还要再包一层 `Arc`。
- **构建后不可变**：数据源、匹配器、事件总线、钩子、序列化器都在构建器上设置。现有的 `with_*` 每调用一次就重建整条服务链，标为弃用。
- **构建器归属 facade**：`SaTokenConfig` 回到纯数据，不再引用 Manager。`SaTokenConfig::builder()` 保留为转发。
- **`StpUtil` 取实例的顺序**：先取请求上下文中的 Manager，没有上下文再取全局实例。宏无需改动即可生效。
- **全局实例的安装方式不变**：`build()` 仍然安装全局实例，先安装者生效。不需要全局实例时用 `build_local()`。多实例的正确性由"上下文优先"保证，不依赖用户改启动代码。
- **三层门面去重**：`SaLogic`（实例 + 账号体系）是实现主体，`StpUtil` 只做转发，`SaTokenManager` 上的 `*_with_type` 方法弃用。
- **插件通过上下文判定**，不直接调用 `StpUtil`：

  ```rust
  impl RequestCtx {
      pub fn require_login(&self) -> Result<&TokenInfo, AuthRejection>;
      pub async fn require_permission(&self, permission: &str) -> Result<(), AuthRejection>;
      pub async fn require_role(&self, role: &str) -> Result<(), AuthRejection>;
  }
  ```

  `AuthRejection` 统一映射为 401、403、503。账号体系取自 token，不会回落到 `default`。
- **宏的 crate 路径**：宏目前写死 `sa_token_core::`，只依赖 `sa-token-rust` 的用户可能无法编译（读码）。改为用 `proc-macro-crate` 查找实际依赖名。
- **Rocket 和 warp**：这两个框架没有包裹处理函数的中间件。Rocket 提供包装 `Route` 处理器的函数，在其中建立 `scope`；warp 提供 `TokenData::scope(fut)`，在 `and_then` 内使用。两者的可行性需要原型确认。

## 8. 存储契约

### 8.1 必需接口

```rust
pub enum Expiry { Keep, Never, In(Duration) }       // 毫秒精度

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

    fn capabilities(&self) -> Capabilities { Capabilities::NONE }   // LIST、SCAN
    // mget、列表、扫描：带默认实现的可选方法
}
```

- **`swap` 统一三种原子操作**：期望不存在 → 写入（原 `set_if_absent`）；期望旧值 → 新值（原 CAS）；期望旧值 → 删除（原比较删除）。后端只需把这一个操作做对。旧方法名保留为默认实现。
- **`Expiry::Keep`** 保留现有过期时间，`patch` 和墓碑都依赖它。现有接口做不到：Redis 的 CAS 在不传 TTL 时会清掉过期时间。键不存在时 `Keep` 等同 `Never`。Redis 上在脚本内用 `PTTL` 读出再写回，不依赖 `KEEPTTL`，没有版本要求。
- "不存在"与空字符串必须区分。现在的 Redis 脚本把两者当成一样。
- 登录态只依赖必需接口。列表和扫描是可选能力，仅在线用户等扩展使用；`try_build()` 发现已启用的功能缺少所需能力时直接报错。

### 8.2 后端规则

- **后端只能自动重试幂等操作**（读、写、删、设过期）。`swap`、`take`、自增、列表追加不在后端内重试，结果不确定时由上层按 5.6 重读判断（P15）。
- `clear()` 在物理前缀为空时拒绝执行（P16）。
- 自增、自减的默认实现改为基于 `swap` 的循环。

### 8.3 一致性测试

新增 `sa-token-storage-testkit`，所有正式支持的后端都必须通过：

- 过期、`swap` 的三种形态、并发"不存在才写入"只有一个成功；
- 不足 1 秒的过期时间、`Expiry::Keep`、空字符串与不存在的区分；
- 一个可在指定操作处暂停或失败的包装存储，用来确定性地复现 5.5 的每一行。

### 8.4 接入其他数据库

官方只维护 Memory 和 Redis。其他数据库由使用者实现 `SaStorage`，框架负责把门槛降到最低：

- 登录态只需要 8.1 的 7 个必需方法，不需要列表和扫描。
- 真正有难度的只有 `swap`。支持"按条件更新并返回影响行数"的数据库都能实现，不需要事务或存储过程。三种形态对应三条语句：

  | 形态 | 语句 | 成功条件 |
  |---|---|---|
  | 期望不存在 → 写入 | 插入；主键冲突时，仅当旧行已过期才覆盖 | 影响 1 行 |
  | 期望旧值 → 新值 | `UPDATE … WHERE key = ? AND value = ? AND 未过期` | 影响 1 行 |
  | 期望旧值 → 删除 | `DELETE … WHERE key = ? AND value = ? AND 未过期` | 影响 1 行 |

- 过期判断必须写在语句的条件里，不能先读再删，否则会误删刚写入的新值。键和值要按字节比较，注意 MySQL 默认的排序规则不区分大小写。
- 没有 TTL 的数据库需要定期删除过期行。
- 实现者用 `sa-token-storage-testkit` 验证；全部通过即视为兼容。
- `sa-token-storage-database` 保留为只有基本读写的实验性 crate，不再扩展，在 0.4 评估是否移除。它通过 `SaStorage::limitation()` 声明自己不能保存登录态，`try_build()` 会直接报错。
- 完整示例见 `examples/sqlite-storage`：用 SQLite 实现 7 个方法，通过全部 testkit 用例。

## 9. crate 调整

| 现在 | 调整后 |
|---|---|
| `core::oauth2` | `sa-token-oauth2`，带走 `argon2` |
| `core::sso` | `sa-token-sso`，带走 `reqwest` |
| `core::online`、`core::ws`、`core::distributed` | `sa-token-online` |
| `core::sign`、`nonce`、`temp_token`、`same_token`、`http_basic` | 留在 core 的 `guard` 模块 |
| 5 个 `plugin-X` + `plugin-X-vN` | 合并进 `plugin-X`，版本用 feature 区分，如 `actix-4` |
| `sa-token-plugin-actix-web-v5` | 删除空壳 |
| `SaTokenPlugin` trait | 删除，没有任何实现 |
| 插件里的 `pub use xxx::*` | 改为逐项导出（第 16 节） |

拆分前置工作：

- `http_basic::ct_eq` 被 oauth2、distributed、sign、same_token 共用，移到公开的 `core::crypto`。
- `SaKeys` 新增公开方法 `extension_key(category, id)`，扩展用它构造自己的键。
- `cleanup` 目前依赖 online，改为接受通用的清理任务。

旧的 `-vN` crate 再发布一个只做转发的版本，标注弃用。

## 10. 稳定性约定

以下内容在 0.4 发布后冻结，之后只增不改。

| 对象 | 约定 |
|---|---|
| 持久化格式 | 字段只增加、带默认值，不改名、不删除。`AccountRecord.v` 标明版本。5.1 的键表是唯一来源 |
| 存储接口 | 8.1 的 7 个必需方法不变。新能力只能是带默认实现的可选方法 |
| 扩展点 | `SaStorage`、`SaSerializer`、`StpInterface`、`PermissionMatcher`、`LifecycleHook`、`SaTokenListener`、`SaRequest`、`SaResponse`。新方法必须带默认实现 |
| 公开枚举与配置 | 标注 `#[non_exhaustive]`。配置只能通过构建器创建，新增选项不构成破坏 |
| 不变量 | 5.2 的六条由一致性测试和交错测试守住，改动登录态代码必须先过这些测试 |
| 分层 | 第 4 节的依赖规则由 CI 检查 |
| Rust 版本 | `rust-version` 跟随最新稳定版，提升它不算破坏性变更，但要写进更新日志 |

## 11. 实施计划

每个编号对应一个可单独合并的 PR。

### 阶段 0：修复缺陷（0.2.2）

不改键结构，不改公开签名。

| PR | 内容 | 依赖 |
|---|---|---|
| 0.1 | CI：`fmt`、`clippy`、`test`、feature 组合检查、Redis 集成测试 | — |
| 0.2 | P1、P2：refresh 记录增加 `login_type`；登出和踢下线撤销 refresh；刷新前检查封禁 | — |
| 0.3 | P4、P11、P17：token 体更新统一改为 CAS 并保留 TTL；`ws.rs` 与 `renew_timeout` 走同一函数；活跃时间按节流更新 | — |
| 0.4 | P3：续签时先延长索引、反向映射、login 映射和 Session，再写 token 体 | 0.3 |
| 0.5 | P5：终端增删改为 CAS；登录回滚只移除自己的终端 | — |
| 0.6 | P6：过期清理只处理该 token | — |
| 0.7 | P7：`/**` 按路径段匹配，并按 6.5 规范化路径 | — |
| 0.8 | P9、P10、P12、P16：Database 标为实验性并统一中英文说明，移除 `mysql` feature；修正 Redis 的 TTL 取整；`clear()` 拒绝空前缀 | — |
| 0.9 | P13、P14：Rocket 和 warp 不再写线程局部上下文，改为按 7 节的方式建立 `scope` | — |

注意：

- **0.2 的旧数据**：旧 refresh 记录没有 `login_type`。先从旧 access token 的记录推断；推断不出则拒绝刷新，不能默认成 `default`。
- **0.2 的撤销范围**：账号级操作按 refresh 索引撤销全部，因为 access token 可能早已过期。
- **0.3 的写入量**：P17 修复后，设置了 `active_timeout` 的部署每个 token 每 `active_timeout / 4` 多一次写入。
- **0.7 改变匹配结果**：若有人用 `/api/**` 保护 `/apixyz`，升级后该路径将**不再受保护**。必须写进更新日志的醒目位置。
- **0.9 的兜底**：若框架包装方案在 0.2.2 内做不完，这两个插件先停止写线程局部变量。此时宏在这两个框架下会返回未登录，属于失败关闭，需在更新日志中说明并给出守卫提取器的替代写法。

**实施状态**（阶段 0 完成时的记录，后续变化见第 17 节）：0.1–0.9 以及 P19–P21 已实现并有测试，P14 已在真实 Rocket 中复现并修复。同时提前完成了阶段 2 中不破坏公开签名的部分：P8（上下文携带 Manager，`StpUtil` 上下文优先）、P18（宏信任上下文，新增 `recheck_login`）和编译后的路径规则。与本文设计的差异：

- 校验结果与 Manager 放进现有的 `SaTokenContext`，没有新建 `RequestCtx`；线程局部回落仍保留给 `set_current` 的旧用户，内置插件已不再使用。
- `AuthFlowResult` 提供 `check_permission` / `check_role`，对应本文的 `require_*`；`AuthRejection` 统一映射留到阶段 2。
- 实施中另外发现并修复：Rocket 的 `SaCheck*Fairing` 只改写响应，被拒绝的请求仍会执行处理函数；登录数超限且 `logout_range` 为账号级时，会把刚登录的会话一起下线。
- P19 的修复按 5.4 的顺序实现在现有结构上。升级前已被封禁的账号不会自动下线，需要重新封禁一次。
- 登录与踢下线交错、`save_session` 覆盖终端列表等跨键问题只是缩小了窗口，仍需阶段 1 根治。

### 阶段 1：存储契约与登录态（0.3.0）

| PR | 内容 | 依赖 |
|---|---|---|
| 1.1 | 存储契约（`Expiry`、`swap`、能力声明）与 `sa-token-storage-testkit`；Memory、Redis 通过，含 P15 | 阶段 0 |
| 1.2 | 接入文档与示例：以一个 SQL 数据库演示 `swap` 的三条语句并通过 testkit，放在 `examples/`，不作为官方后端 | 1.1 |
| 1.3 | `AccountRecord`、墓碑、`RefreshRecord` 与对应仓储，不接入业务 | 1.1 |
| 1.4 | `SessionLifecycle` 五个操作及 5.5 的交错测试 | 1.3 |
| 1.5 | Manager 切换到新入口；加入旧数据迁移；删除 `LoginCompensator` 和旧写方法 | 1.4 |
| 1.6 | `LifecycleHook`，在线和分布式 Session 改用钩子 | 1.5 |

**PR 1.1 实施记录**：契约、testkit、Memory 和 Redis 已完成，P15 已用"执行后切断连接"的代理在真实 Redis 上复现并修复。补充和差异：

- 契约新增两条规则：已过期的键在所有方法中等同于不存在，不能被复活；标量键与列表键互不影响。
- 后端不再重试后，5.6 的"失败后重读"提前在 `SaTokenDao` 实现。一次性操作（nonce、ticket、refresh）结果不确定时返回错误，不猜测。`StorageConflict` 留到 PR 1.3。
- `SaTokenDao` 的公开签名没有变，仍使用 `Option<Duration>`。
- testkit 用 10 组故意写错的实现反向验证，都能检出。5.5 的交错测试随 PR 1.4 编写，暂停和失败注入工具已就绪。
- 实施中发现并修复：Redis 上账号全部离线后在线索引残留；键前缀含通配字符时 `clear()` 可能误删其他应用的键；内存存储的自增会丢掉过期时间。

### 阶段 2：请求管线与实例（0.3.0）

| PR | 内容 | 依赖 |
|---|---|---|
| 2.1 | Manager 改为句柄，构建后不可变，构建器移到 facade | 阶段 0 |
| 2.2 | `RequestCtx`：单次分配、携带 Manager、只走 `scope` | 2.1 |
| 2.3 | 同步凭证提取、`SaRequest` 借用式方法、编译后的路径规则 | 2.2 |
| 2.4 | 宏和 `StpUtil` 读上下文；`require_*`；`recheck_login` | 2.2 |
| 2.5 | 迁移全部插件，删除请求快照类型；插件一致性测试 | 2.3、2.4 |
| 2.6 | 宏解析实际 crate 名 | — |

阶段 1 和阶段 2 可以并行。1.5 与 2.1 都改 Manager，需要错开合并。

### 阶段 3：拆分与合并（0.4.0）

3.1 移动公共函数与键 → 3.2 拆 oauth2 → 3.3 拆 sso → 3.4 拆 online → 3.5 合并插件 crate → 3.6 更新发布脚本。

### 阶段 4：清理（0.4.x）

- 弃用重复的别名、`*_with_manager` 和 `*_with_type`。
- `SaTokenConfig` 按 token、会话、cookie、JWT 分组，旧的构建器方法保留。
- `docs/` 与 `doc/` 合并为一套。

## 12. 数据迁移（0.2 → 0.3）

采用**读取时迁移**，用户不需要重新登录（D2 已确认，旧登录必须继续可用）：

1. 读到没有 `login_uid` 的旧 token 时，先校验旧的下线标记，再登记到账号记录，然后用 CAS 补上新字段。对旧 token 写墓碑时，条件改为账号一致。
2. 踢账号时，除账号记录外还要清理旧索引，并扫描尚未迁移的旧 token。
3. 旧 refresh 记录在首次刷新时迁移。
4. 旧的封禁记录格式不变，继续生效。
5. 迁移代码保留到 0.4，之后删除。

兼容性要有测试保证：把 0.2.1 和 0.2.2 写出的 token、Session、refresh、索引、下线标记保存为固定样本，验证升级后旧 token 能通过鉴权、能续期、能刷新，也能被踢下线和封禁。

**滚动升级期间：**

- 必须先升级到 0.2.2，再升级到 0.3。0.2.1 的索引有 P3 的缺陷，第 2 条的扫描依赖它。
- 旧实例能读新 token：token 体的键名不变，多出的字段被忽略，旧代码在下线标记不存在时放行。读到墓碑会反序列化失败，按无效 token 返回 401（读码确认，未实测）。
- **落在旧实例上的踢账号、登出账号操作，不会影响新实例签发的 token**，因为旧实例只认旧索引。升级窗口内应避免这类操作，或在升级完成后重做一次。
- 旧实例签发的 token 没有登记。新实例首次读到时补登记；在此之前，账号级踢人依靠第 2 条的旧索引和扫描。
- 旧实例登出新 token 时不会清理账号记录，留下的是允许的残留。
- 不支持新旧版本长期混跑。升级应在一个 token 有效期内完成。

**其他限制：**

- 使用 `fory` 序列化时同样兼容，已由测试 `old_fory_logins_survive` 验证。
- 回滚到 0.2 会丢失升级后的登录。

## 13. 验收标准

- 第 2 节每个"实测""模拟"的问题都有回归测试，且在修复前会失败。
- 5.5 的每一行都有确定性测试，不依赖随机并发。
- 16 个并发登录同一账号，重复 50 轮，登记的登录数与有效 token 数始终一致。
- 4 个工作线程上并发 2000 个请求，每个请求读到的都是自己的身份。
- 同一进程内两个 Manager 使用不同权限数据，宏、中间件、`StpUtil` 在各自请求中结果正确。
- 6.4 的读取次数用 `CountingStorage` 断言。
- 所有框架插件通过同一组用例：未登录 401、无权限 403、存储故障 503、非默认账号体系、多 Manager。
- Memory、Redis 和示例中的 SQL 实现都通过 testkit。
- 封禁账号后，它的全部 token 和 refresh token 立即失效；与登录并发时也不会漏掉。
- 0.2 的数据样本按第 12 节的要求全部通过。
- `cargo clippy --workspace --all-targets -- -D warnings` 无警告。
- `cargo tree` 显示 core 不再依赖 `argon2` 和 `reqwest`。
- 提供基准测试，记录阶段 2 前后鉴权路径的耗时和分配次数。

## 14. 方案自查

### 14.1 第 1 版的缺陷（本版已修正）

| 缺陷 | 后果 | 修正 |
|---|---|---|
| 续期不更新条目的过期时间，而签发时按它清理 | 续期过的登录被移出登记，踢账号漏掉它，P3 重现 | 不变量 I2 和 `registered_until`（5.4 续期） |
| 墓碑无条件写入 | 预设 token 与别人的 token 相同时，踢一个账号会杀掉另一个账号的 token | 按 `login_uid` 条件写入 |
| 用 `prev_access_token` 追踪换下的旧 token | 开启 refresh 轮换后仍有未登记的窗口，流程也难以理解 | 先让旧 token 失效，再替换 |
| 单个 token 登出时先改账号记录 | 中途崩溃时该 token 仍然有效 | 先写墓碑 |
| 要求"保留 TTL"，但存储接口做不到 | 更新字段会清掉过期时间 | `Expiry::Keep` |
| 续期时无法得知账号记录的 TTL | 要么每次多读一次，要么判断不准 | token 自带 `registered_until` |
| 账号记录没有上限 | 反复登录会让记录无限增长，每次登录的 CAS 越来越慢 | 不变量 I5 和硬上限 |
| 没有处理 `is_share` | 共享 token 模式会被改成每次签发新 token | 签发第 2 步 |
| `Overflow` 作为撤销原因 | 与现有的 `overflow_logout_mode` 配置冲突 | 删除，沿用配置 |
| `build()` 不再安装全局实例 | 现有项目升级后在运行时才报未初始化 | 保留安装，改为上下文优先 |
| 没有处理线程局部上下文 | P14 的串号仍然存在 | 只通过 `scope` 建立上下文 |
| 没有处理宏重复读存储 | 鉴权读取次数没有下降 | 宏信任上下文（6.3） |
| 墓碑用枚举表示 | 旧版本可能把它读成有效 token，或新版本读不了旧数据 | 固定前缀字符串 |

### 14.2 本版写完后自查发现的问题（已修正）

| 问题 | 后果 | 修正 |
|---|---|---|
| 条目的过期时间留了续期余量，自然过期的登录仍被计数 | `NewDevice` 拒绝模式下，过期的旧登录会挡住新登录最长一个 `timeout` | 签发时读 token 键判断条目是否失效 |
| 直接移除"看起来失效"的条目 | 它可能属于刚提交、未写 token 体的并发登录，移除后那个 token 写入成功却没有登记 | 不变量 I6：先写墓碑再移除 |
| 顶号时先写新 token、后撤销旧 token | 撤销失败时新旧 token 同时有效 | 调整顺序：旧 token 的墓碑在前 |
| 排除路径跳过校验后，上下文里没有登录态 | 这些路径上的 `#[sa_check_login]` 会对已登录用户返回 401 | 上下文保留凭证，首次使用时再校验 |
| `SaRequest` 新旧方法互为默认实现 | 两者都没实现的类型在运行时无限递归 | 只让新方法默认调用旧方法 |
| 墓碑挡住同名预设 token | SSO 场景下同一个 token 值被撤销后无法再次登录 | 保护期过后允许预设签发覆盖墓碑 |
| 续期因冲突失败时没有说明如何处理 | 热点账号下，有效请求可能被当成存储故障拒绝 | 续期失败不影响本次请求 |
| 滚动升级时旧实例的踢人操作 | 漏掉新实例签发的 token | 无法在新版本内修复，列为升级限制（第 12 节） |

### 14.3 已知限制（接受）

- **撤销不是原子的**。账号级撤销在标记之后、墓碑写完之前失败时，access token 仍然有效，直到下一次读修复或自然过期。调用方收到的是错误，必须重试。
- **请求内信任上下文**。踢下线对已经通过鉴权、正在执行的请求不生效。
- **开启 refresh 轮换时**，如果刷新已提交但响应丢失，客户端手里的旧 refresh token 会失效，需要重新登录。以后可以增加宽限期，只需新增一个带默认值的字段。
- **依赖时钟**。实例之间的时钟偏差必须小于清理条目时的宽限（默认 60 秒）。
- **墓碑下限 60 秒**的前提见 5.6。进程停顿超过它、又恰好在签发中途，理论上能写出未登记的 token。
- **撤销残留的上限**。第一条的窗口最长到 token 的 `registered_until`，约两个 `timeout`。超过后续期会查到条目无效并写下墓碑。
- **预设 token 不能立即复用**。被撤销的预设 token 在 60 秒保护期内不能用同一个值重新登录。
- **账号记录的大小**约为条目数乘以单条大小，`extra_data` 也在其中。登录时附带大量数据的应用应调低 D6 的上限。
- **外部数据源的封禁不会自动踢下线**。通过 `StpInterface::is_disabled` 提供的封禁，框架不知道它何时变化，登录和刷新也不查询它，只有 `check_disable` 系列会用到。业务在自己的系统里封禁账号时，应同时调用 `StpUtil::disable` 或 `kick_out`。
- **OAuth2 令牌不受封禁影响**。它由 `OAuth2Manager` 独立签发，没有账号体系信息，需要业务自行撤销。
- **token 明文存在账号记录中**。暴露面与现在相同，token 本来就是存储的键名。

### 14.4 验证情况

| 原先未验证的内容 | 结果 |
|---|---|
| 5.5 的并发与崩溃核对 | 已用 testkit 的暂停和失败注入逐行测试（`lifecycle_interleavings.rs`） |
| Rocket 包装路由、warp 在 `and_then` 内建立 `scope` | 可行，已在真实框架中测试 |
| 各框架对百分号编码路径的处理 | 未逐一核对。规范化规则对有歧义的路径一律要求登录，不依赖框架行为 |
| 8.4 的三条语句 | 在 SQLite 上通过全部 testkit 用例；其他数据库未测试 |
| `fory` 的兼容性 | 已验证 |
| P15 | 已在真实 Redis 上复现并修复 |

仍未验证：PostgreSQL 实验性后端的实际运行、GitHub 上的 CI、新旧版本混跑的滚动升级。

## 15. 决策记录

标明"已确认"的不再变动，其余按建议执行，评审时可以否决。

| 编号 | 问题 | 决定 | 否决的影响 |
|---|---|---|---|
| D1 | 刷新时是否更换 refresh token | 数据格式同时支持两种。0.3 默认不更换，0.4 默认更换 | 只影响默认值，不影响格式 |
| D2 | 已有登录是否迁移 | **已确认**：读取时迁移，继续兼容旧登录 | — |
| D3 | Database 后端 | **已确认**：不补全 PostgreSQL，也不做其他官方关系库后端，改为提供接入方式（8.4） | — |
| D4 | `DistributedSession` 的去留 | 移入 `sa-token-online`，0.4 再评估 | 共享存储时账号记录本身已跨实例，两者功能重叠 |
| D5 | 封禁账号时是否同时踢下线 | **已确认并实现**：封禁 `login` 服务时撤销全部登录 | — |
| D6 | 每个账号的登录数硬上限 | **已确认**：默认 256，超出时按 `overflow_logout_mode` 下线最旧的 | 现在不限；不设上限则记录大小不可控 |
| D7 | 宏是否信任请求上下文 | 信任，另提供 `recheck_login` | 若要求每次强校验，6.4 的读取次数回到 2 起步 |

阶段 1 开始前需要的决定已全部确认。D7 已随阶段 0 提前实现。

## 16. 代码规范审计（2026-12-27）

依据 Microsoft Pragmatic Rust Guidelines，并在工作区启用 clippy 的 `pedantic` 和 `nursery`。

### 16.1 已处理

| 规则 | 处理 |
|---|---|
| M-PUBLIC-DEBUG | 配置、token、OAuth2、SSO、在线用户等 20 个类型的 `Debug` 输出不再包含 token、密钥和密码。新增字段若不归类会编译失败 |
| M-LOG-STRUCTURED | 日志中的 token 改为短指纹，可以关联日志，但不能用来登录 |
| M-STATIC-VERIFICATION | `pedantic`、`nursery` 设为警告，CI 用 `-D warnings`。关闭的规则都在 `Cargo.toml` 中写明原因 |
| M-LINT-OVERRIDE-EXPECT | 核心代码的 `#[allow]` 改为带原因的 `#[expect]` |
| M-MACRO-VERSION-PIN | `sa-token-macro` 用 `=` 精确锁定版本 |
| M-CARGO-WORKSPACE | 清除未使用的依赖和多余的包字段 |

### 16.2 原先留到后续阶段的项

| 规则 | 结果 |
|---|---|
| M-SERVICES-CLONE | 已完成：`SaTokenManager` 内部是一个 `Arc`，克隆只增加一次引用计数 |
| M-AVOID-STATICS | 已完成：上下文优先，全局实例仅作回落 |
| M-BALANCED-MODULES | 已完成：`util.rs` 减到 980 行，`distributed.rs` 随 `sa-token-online` 拆出。最大的文件是 `keys.rs`（约 1,130 行），内容单一，不再拆 |
| M-NO-GLOB-REEXPORTS | 已完成：只剩 5 个弃用的转发 crate 使用，它们的作用就是整体转发 |
| M-PUBLIC-DEBUG、M-CANONICAL-DOCS | 已完成：插件不再关闭检查 |
| M-ERRORS-CANONICAL-STRUCTS | `SaTokenError` 已标 `#[non_exhaustive]`，不拆分 |
| M-NO-PRELUDE | 已弃用 |

### 16.3 不采纳

- **M-MSRV** 建议比最新版落后几个版本。本项目决定跟随最新稳定版，代价是使用旧工具链的用户无法升级。
- **M-MACRO-MAIN-CRATE** 建议宏只支持主 crate。本项目有十多个插件都是入口，仍按第 7 节解析实际依赖名。
- **`missing_const_for_fn`**：公开函数标为 `const` 后不能撤回，会妨碍 PR 2.1 改动内部结构。

### 16.4 全部阶段完成后的审计（2026-12-27）

- **`cargo clippy -- -W clippy::pedantic -W clippy::nursery`**：命令行参数会重新打开 `Cargo.toml` 中写明原因关闭的规则，剩下的告警都属于这些规则。按工作区规则检查，全部 feature 和测试代码为零警告。
- **`cargo fix --edition`**：所有 crate 已是 edition 2024，没有可修改的内容。
- **发现并修复一处日志泄露**（M-LOG-STRUCTURED）：并发冲突次数过多时，警告日志会输出完整的存储键名，其中可能包含仍然有效的 token 或 refresh token。改为输出指纹，回归测试为 `sa-token-core/tests/log_redaction.rs`。
- **M-TEST-UTIL**：`CountingStorage` 从正式发布的 `sa-token-adapter` 移到 `sa-token-storage-testkit`。
- **M-LINT-OVERRIDE-EXPECT、M-MODULE-DOCS**：补齐剩余的原因说明和模块文档，修复失效的文档链接。

不处理：

- **M-SINGLE-ITEM-PATH**：常用类型同时能从模块和 crate 根导入。去掉任何一个都会破坏大量现有代码。
- **M-AVOID-WRAPPERS**：构建器仍接收 `Arc<dyn SaStorage>`。存储需要在多个组件间共享，由调用方决定是否复用同一个实例。

## 17. 实施结果

### 17.1 状态

阶段 0 到阶段 4 的全部 PR 都已实现，第 13 节的验收标准逐项满足。版本号没有修改，仍是 0.2.1；弃用标注统一写 `since = "0.3.0"`。对用户的影响和升级步骤见 `MIGRATION_0.2.md`。

### 17.2 与设计的差异

**登录态**

- 墓碑除原因、时间和 `login_uid` 外，还记录账号体系和账号 ID。重复登出时仍能找到所属账号。
- 踢账号时不扫描尚未迁移的旧 token，改为写入一个截止时间：在此之前签发、尚未登记的旧 token 一律失效。不依赖后端支持扫描，也没有遗漏窗口。
- `SaStorage` 新增带默认实现的 `limitation()`，后端用它说明自己为什么不能保存登录态，构建时直接报错。
- `RefreshTokenManager::store` 要求 access token 有效，账号取自该 token，不再信任调用方传入的账号。

**请求管线**

- `RequestCtx` 没有新建类型，而是重写了 `SaTokenContext`，字段与 6.2 一致。线程局部回落、`set_current`、`clear` 已删除。
- 没有 `AuthRejection` 类型。错误到状态码的映射由 `sa-token-plugin-common` 的 `http_rejection_for` 统一给出：401、403、428（需要二级认证）、503。
- 提取器拒绝带了无效 token 的请求；ntex、salvo、tide、axum 的权限和角色中间件，未登录时返回 401 而不是 403。

**crate 与配置**

- OAuth2、SSO、在线用户的键仍由 `SaKeys` 生成，保证所有键定义在一处；第三方扩展用 `extension_key`。
- core 不能反向依赖拆出的 crate，旧路径 `sa_token_core::{oauth2, sso, online, ws, distributed}` 无法保留转发。
- 配置分为 6 组，比计划多 `grants` 和 `guard`：`token`、`session`、`jwt`、`grants`、`guard`、`cookie`。序列化格式保持 0.2 的扁平字段名，配置文件和环境变量不受影响。
- 配置文件的读写用一个私有的扁平结构转换，没有用 `serde(flatten)`，因为它会让环境变量中的数字解析失败。
- `docs/` 只保留本文，其余文档合并到 `doc/`。

### 17.3 实施中另外发现并修复的问题

- 并发冲突的警告日志输出完整 token（见 16.4）。
- 配置中 `http_basic` 的密码会出现在 `Debug` 输出里。
- Gotham 已弃用的 `AuthMiddleware` 不会真正要求登录。

### 17.4 基准

同一台机器，内存存储，单线程，每次请求的耗时和分配次数。基准代码在 `sa-token-integration-tests/benches/auth_path.rs`；分配次数用仓库外的计数分配器测得，因为工作区禁止 `unsafe`。

| 场景 | 重构前 | 现在 |
|---|---|---|
| 匿名请求 | 80–117 ns，2 次 | 190–280 ns，1 次 |
| 只经过中间件 | 1,655 ns，26 次 | 1,550 ns，19 次 |
| 加路径规则 | 1,740 ns，29 次 | 1,600 ns，20 次 |
| 加 `#[sa_check_login]` | 3,185 ns，41 次 | 1,700 ns，20 次 |
| 加登录和权限两个宏 | 5,060 ns，67 次 | 2,300 ns，32 次 |

匿名请求变慢约 0.1–0.2 µs，因为现在也会建立完整的请求上下文。使用 Redis 时，减少的往返次数远大于这里的差异。
