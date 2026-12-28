//! 配置的各个分组 | The groups of the configuration

use serde::{Deserialize, Serialize};

use super::{
    GrantWritePolicy, LogoutMode, LogoutRange, ReplacedLoginExitMode, ReplacedRange, TokenStyle,
};

/// Token 的生成、读取与续期 | Issuing, reading and renewing tokens
#[derive(Clone, Debug)]
#[non_exhaustive]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent switches, each a public field"
)]
pub struct TokenConfig {
    /// Token 名称（header / cookie / body 中的键名）
    /// Token name (key used in header, cookie, or body)
    pub name: String,

    /// Token 有效期（秒），`-1` 表示永久有效
    /// Token lifetime in seconds; `-1` means never expires
    pub timeout: i64,

    /// Token 最低活跃频率（秒），`-1` 表示不限制。
    /// 超过该间隔未活跃则冻结（`TokenInactive`）；开启 `auto_renew` 时亦用于续签时长。
    ///
    /// Minimum activity interval in seconds; `-1` disables the check.
    /// Idle longer than this freezes the token (`TokenInactive`); also used as
    /// the renewal window when `auto_renew` is enabled.
    pub active_timeout: i64,

    /// Per-token activity window override.
    /// 是否启用逐 token 的活跃窗口覆盖。
    pub dynamic_active_timeout: bool,

    /// 是否开启自动续签（0.2.0 起默认 `false`，避免每次读 token 都写存储）
    /// Whether to enable auto-renewal (defaults to `false` since 0.2.0 to avoid
    /// a storage write on every token read)
    pub auto_renew: bool,

    /// 续签阈值（秒）：仅当 token 剩余有效时间低于该值时才真正触发续签写入。
    ///
    /// 语义（三段）：
    /// - `< 0`（如 `-1`）：不启用阈值，每次读取都续签 —— 兼容 0.1.x 旧行为
    /// - `== 0`（默认）：自动。剩余寿命少于一个完整窗口（`active_timeout`，否则 `timeout`）就
    ///   续签，写入至多每分钟一次；只要闲置不满一个窗口就不会掉线。没有闲置上限时，登录时指定
    ///   了较短有效期的 token 只按自己的时长顺延，不会放宽到 `timeout`
    /// - `> 0`：剩余时间 `<=` 阈值时才续签。只有恰好在到期前这段时间内有请求才会续上，
    ///   访问间隔大于阈值的用户会在活跃期间掉线
    ///
    /// 注意：本字段仅在 `auto_renew == true` 时生效。
    ///
    /// Renewal threshold in seconds: a renewal write happens only when the
    /// token's remaining lifetime drops below this value.
    /// - `< 0`: threshold disabled, renew on every read (0.1.x behaviour)
    /// - `== 0` (default): automatic. Renews once less than a full window is left
    ///   (`active_timeout`, else `timeout`), writing at most once a minute; a token idle for
    ///   less than a window stays valid. Without an idle limit, a token given a shorter
    ///   lifetime at login slides by that lifetime and is never widened to `timeout`
    /// - `> 0`: renew when remaining lifetime `<=` threshold. This needs a request in exactly
    ///   that last stretch; users who pause for longer than the threshold are logged out even
    ///   though they are active
    ///
    /// Only effective when `auto_renew == true`.
    pub renew_threshold: i64,

    /// Token 风格（uuid、simple-uuid、random-32、random-64、random-128 等）
    /// Token generation style (uuid, simple-uuid, random-32/64/128, etc.)
    pub style: TokenStyle,

    /// Optional token prefix. `None` = still strip a leading `Bearer `.
    /// 可选 token 前缀。`None` 时仍剥离开头的 `Bearer `。
    pub prefix: Option<String>,

    /// 是否从 header 中读取 token
    /// Whether to read the token from headers
    pub read_header: bool,

    /// 是否从 cookie 中读取 token
    /// Whether to read the token from cookies
    pub read_cookie: bool,

    /// 是否从请求体中读取 token
    /// Whether to read the token from the request body
    pub read_body: bool,

    /// Max attempts when allocating a unique login / temp token. `-1` = do not retry.
    /// 分配唯一登录/临时 token 的最大尝试次数。`-1` 表示不重试。
    pub max_try_times: i32,
}

impl Default for TokenConfig {
    fn default() -> Self {
        Self {
            name: "sa-token".to_string(),
            timeout: 2_592_000,
            active_timeout: -1,
            dynamic_active_timeout: false,
            auto_renew: false,
            renew_threshold: 0,
            style: TokenStyle::Uuid,
            prefix: None,
            read_header: true,
            read_cookie: true,
            read_body: true,
            max_try_times: 12,
        }
    }
}

/// 同一账号的多个登录、登出范围、Token-Session 与 refresh token
/// Several logins of one account, logout scope, token sessions and refresh tokens
#[derive(Clone, Debug)]
#[non_exhaustive]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent switches, each a public field"
)]
pub struct SessionConfig {
    /// 是否允许同一账号并发登录
    /// Whether the same account may log in concurrently
    pub concurrent: bool,

    /// Concurrent logins share one token when true (default `false`).
    /// 为 true 时同一账号并发登录共用一个 token（默认 `false`）。
    pub share_token: bool,

    /// 同一账号最大登录数量，`-1` 表示不限制
    /// Max concurrent logins per account; `-1` means unlimited
    pub max_login_count: i64,

    /// 每个账号登记的登录数硬上限（至少为 1），不受 `is_concurrent` 影响。
    /// 登录时附带大量 `extra_data` 的应用应调低它，因为它们都保存在同一条账号记录中。
    /// Hard cap on registered logins per account (at least 1), regardless of
    /// `is_concurrent`. Lower it when logins carry a large `extra_data`: all of them are
    /// kept in one account record.
    pub max_logins_per_account: usize,

    /// 超出 `max_login_count` 时的下线模式
    /// Logout mode used when `max_login_count` is exceeded
    pub overflow_logout_mode: LogoutMode,

    /// 非并发顶号时：踢旧设备还是拒绝新登录
    /// Non-concurrent replace policy: kick the old device or reject the new login
    pub replaced_login_exit_mode: ReplacedLoginExitMode,

    /// Replace scope on non-concurrent login (enforced when a login is issued).
    /// 非并发顶号范围（签发登录时执行）。
    pub replaced_range: ReplacedRange,

    /// Default logout range: current token or entire account.
    /// 默认 logout 范围：当前 token 或整个账号。
    pub logout_range: LogoutRange,

    /// 登录时是否立即创建 Token-Session
    /// Whether to create a Token-Session immediately on login
    pub create_token_session_on_login: bool,

    /// 获取 Token-Session 时是否校验 token 登录态
    /// Whether fetching a Token-Session requires a valid login
    pub token_session_check_login: bool,

    /// logout 时是否保留 Token-Session
    /// Whether to keep the Token-Session on logout
    pub keep_token_session_on_logout: bool,

    /// 是否启用 Refresh Token
    /// Whether to enable refresh tokens
    pub enable_refresh_token: bool,

    /// Refresh Token 有效期（秒），默认 7 天（`604800`）
    /// Refresh-token lifetime in seconds (default 7 days / `604800`)
    pub refresh_token_timeout: i64,

    /// 刷新时是否同时更换 refresh token。旧的 refresh token 再次使用会撤销该登录。
    /// Whether a refresh also replaces the refresh token. Using the old one again then
    /// revokes the login.
    pub rotate_refresh_token: bool,

    /// 是否识别旧版本写入的登录并在读取时迁移。全部迁移完成后可关闭，省去每次登录的
    /// 一次额外读取。
    /// Recognise logins written by older versions and migrate them on read. Once all have migrated,
    /// turning this off saves one read per login.
    pub migrate_legacy_logins: bool,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            concurrent: true,
            share_token: false,
            max_login_count: -1,
            max_logins_per_account: 256,
            overflow_logout_mode: LogoutMode::Logout,
            replaced_login_exit_mode: ReplacedLoginExitMode::OldDevice,
            replaced_range: ReplacedRange::CurrDeviceType,
            logout_range: LogoutRange::Token,
            create_token_session_on_login: false,
            token_session_check_login: true,
            keep_token_session_on_logout: false,
            enable_refresh_token: false,
            refresh_token_timeout: 604_800,
            rotate_refresh_token: false,
            migrate_legacy_logins: true,
        }
    }
}

/// JWT 风格 token 的签名 | Signing of JWT style tokens
#[derive(Clone)]
#[non_exhaustive]
pub struct JwtConfig {
    /// JWT 密钥（使用 JWT 风格时）
    /// JWT secret key (when using the JWT token style)
    pub secret_key: Option<String>,

    /// JWT 算法（默认 `HS256`）
    /// JWT algorithm (default `HS256`)
    pub algorithm: Option<String>,

    /// JWT 签发者（`iss`）
    /// JWT issuer (`iss`)
    pub issuer: Option<String>,

    /// JWT 受众（`aud`）
    /// JWT audience (`aud`)
    pub audience: Option<String>,

    /// JWT 生成失败时是否回退为 UUID（默认 `false`）；失败时始终记录日志
    /// Whether to fall back to UUID when JWT generation fails (default `false`); always log on failure
    pub fallback_on_error: bool,
}

impl Default for JwtConfig {
    fn default() -> Self {
        Self {
            secret_key: None,
            algorithm: Some("HS256".to_string()),
            issuer: None,
            audience: None,
            fallback_on_error: false,
        }
    }
}

crate::redact::redacted_debug!(JwtConfig { algorithm, issuer, audience, fallback_on_error } secret { secret_key });

/// 权限、角色的读取与匹配 | Reading and matching permissions and roles
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct GrantConfig {
    /// 权限/角色读缓存 TTL（秒）。`<= 0` 表示**关闭缓存**（默认），此时不分配任何缓存结构。
    ///
    /// 关闭是默认值的理由：多实例部署下缓存会带来「权限变更滞后」的安全窗口，
    /// 必须由使用者显式权衡后开启，而不是默认埋一个隐患。
    ///
    /// TTL in seconds for the permission/role read cache. `<= 0` disables the
    /// cache entirely (default) and allocates nothing. Disabled by default
    /// because a multi-instance deployment would otherwise silently inherit a
    /// staleness window for authorization decisions.
    pub cache_ttl: i64,

    /// 权限/角色缓存的**总条目上限**（跨全部分片）。达到上限时先清过期项，
    /// 仍超限则淘汰「最早过期」的一项，保证内存有界。
    ///
    /// Global upper bound on cached entries across all shards. On overflow the
    /// cache first drops expired entries, then evicts the soonest-to-expire
    /// one, keeping memory bounded.
    pub cache_max_entries: usize,

    /// 是否启用**单飞**（single-flight）：同一 key 并发未命中时只放行一次底层加载，
    /// 其余请求等待复用结果，避免缓存击穿打爆外部数据源。
    ///
    /// Enables single-flight: concurrent misses on the same key trigger only one
    /// underlying load, preventing a cache stampede against the data source.
    pub cache_single_flight: bool,

    /// 是否启用**请求级授权快照**：同一请求（`SaTokenContext::scope`）内多次鉴权
    /// 只读一次数据源。与 TTL 缓存不同，它随请求结束即销毁，**没有一致性窗口**，
    /// 因此默认开启。
    ///
    /// Enables a per-request authorization snapshot so repeated checks inside one
    /// `SaTokenContext::scope` hit the data source once. Unlike the TTL cache it
    /// dies with the request, so there is no staleness window — hence on by default.
    pub request_scope: bool,

    /// 注入只读 `StpInterface` 时的写策略，见 [`GrantWritePolicy`]。
    /// Write policy when a read-only `StpInterface` is injected.
    pub write_policy: GrantWritePolicy,

    /// When true, role checks honour `*` wildcards (default `false` = exact).
    /// 为 true 时角色校验识别 `*` 通配（默认 `false`，精确匹配）。
    ///
    /// Enabling routes roles through the same segment matcher used for permissions.
    pub role_wildcard: bool,
}

impl Default for GrantConfig {
    fn default() -> Self {
        Self {
            cache_ttl: 0,
            cache_max_entries: 4096,
            cache_single_flight: true,
            request_scope: true,
            write_policy: GrantWritePolicy::Warn,
            role_wildcard: false,
        }
    }
}

/// 防重放、HTTP Basic、Same-Token 与请求签名
/// Replay protection, HTTP Basic, Same-Token and request signing
#[derive(Clone)]
#[non_exhaustive]
pub struct GuardConfig {
    /// 是否启用防重放攻击（nonce 机制）
    /// Whether to enable anti-replay protection via nonce
    pub enable_nonce: bool,

    /// Nonce 有效期（秒），`-1` 表示沿用 token `timeout`
    /// Nonce lifetime in seconds; `-1` follows token `timeout`
    pub nonce_timeout: i64,

    /// HTTP Basic account in `user:password` form. Empty = caller must pass account.
    /// HTTP Basic 账号，格式 `user:password`。空表示调用方必须传入 account。
    pub http_basic: String,

    /// Same-Token TTL in seconds; `<= 0` means no TTL (storage-dependent).
    /// Same-Token 有效期（秒）；`<= 0` 表示不设 TTL。
    pub same_token_timeout: i64,

    /// Header name for Same-Token.
    /// Same-Token 请求头名。
    pub same_token_header: String,

    /// HMAC secret for `RequestSign` via `StpUtil` (independent from JWT).
    /// `StpUtil` 使用的 HMAC 密钥（与 JWT 密钥分离）。
    pub sign_secret_key: Option<String>,

    /// Timestamp window in seconds for `RequestSign` (default 300).
    /// `RequestSign` 的时间窗（秒），默认 300。
    pub sign_window_secs: i64,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            enable_nonce: false,
            nonce_timeout: -1,
            http_basic: String::new(),
            same_token_timeout: 86400,
            same_token_header: "SA-SAME-TOKEN".to_string(),
            sign_secret_key: None,
            sign_window_secs: 300,
        }
    }
}

crate::redact::redacted_debug!(GuardConfig { enable_nonce, nonce_timeout, same_token_timeout, same_token_header, sign_window_secs } secret { http_basic, sign_secret_key });

/// Cookie attributes used when a handler opts into writing the token cookie.
/// Handler 选择写入 token Cookie 时使用的属性。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct TokenCookieConfig {
    /// When false, `write_token_cookie` is a no-op (default).
    /// 为 false 时 `write_token_cookie` 为空操作（默认）。
    pub is_write_cookie: bool,
    /// Cookie 的 Domain 属性 | The Domain attribute
    pub domain: Option<String>,
    /// Cookie 的 Path 属性 | The Path attribute
    pub path: Option<String>,
    /// 禁止脚本读取 | Hide the cookie from scripts
    pub http_only: bool,
    /// 只通过 HTTPS 发送 | Send only over HTTPS
    pub secure: bool,
    /// 跨站发送策略 | Cross-site sending policy
    pub same_site: Option<sa_token_adapter::context::SameSite>,
}

impl Default for TokenCookieConfig {
    fn default() -> Self {
        Self {
            is_write_cookie: false,
            domain: None,
            path: Some("/".into()),
            http_only: true,
            secure: false,
            same_site: Some(sa_token_adapter::context::SameSite::Lax),
        }
    }
}
