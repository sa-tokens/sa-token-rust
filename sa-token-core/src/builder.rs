//! [`SaTokenManager`] 构建器。Manager 构建后不可变，所有依赖都在这里设置。
//!
//! Builder for [`SaTokenManager`]. A manager is immutable once built, so everything it
//! depends on is supplied here.

use std::sync::Arc;

use sa_token_adapter::serializer::SharedSerializer;
use sa_token_adapter::storage::SaStorage;

use crate::config::{
    GrantWritePolicy, LogoutMode, LogoutRange, ReplacedLoginExitMode, ReplacedRange, SaTokenConfig,
    TokenStyle,
};
use crate::error::{SaTokenError, SaTokenResult};
use crate::event::{SaTokenEventBus, SaTokenListener};
use crate::keys::SaKeyLayout;
use crate::manager::{ManagerParts, SaTokenManager};
use crate::permission::PermissionMatcher;
use crate::session::LifecycleHook;
use crate::stp_interface::StpInterface;
use crate::util::StpUtil;

/// Manager 构建器，由 [`SaTokenConfig::builder`] 创建。
/// Manager builder, created by [`SaTokenConfig::builder`].
#[derive(Default)]
#[must_use = "a builder does nothing until it is built"]
pub struct SaTokenConfigBuilder {
    config: SaTokenConfig,
    storage: Option<Arc<dyn SaStorage>>,
    listeners: Vec<Arc<dyn SaTokenListener>>,
    event_bus: Option<SaTokenEventBus>,
    stp_interface: Option<Arc<dyn StpInterface>>,
    perm_matcher: Option<Arc<dyn PermissionMatcher>>,
    role_matcher: Option<Arc<dyn PermissionMatcher>>,
    hooks: Vec<Arc<dyn LifecycleHook>>,
}

impl std::fmt::Debug for SaTokenConfigBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SaTokenConfigBuilder")
            .field("config", &self.config)
            .field("has_storage", &self.storage.is_some())
            .finish_non_exhaustive()
    }
}

impl From<SaTokenConfig> for SaTokenConfigBuilder {
    /// 从已有配置开始构建 | Start from an existing configuration
    fn from(config: SaTokenConfig) -> Self {
        Self {
            config,
            ..Self::default()
        }
    }
}

impl SaTokenConfigBuilder {
    /// 设置 Token 名称 | Set the token name
    pub fn token_name(mut self, name: impl Into<String>) -> Self {
        self.config.token.name = name.into();
        self
    }

    /// 设置 Token 有效期（秒）| Set token lifetime in seconds
    pub fn timeout(mut self, timeout: i64) -> Self {
        self.config.token.timeout = timeout;
        self
    }

    /// 设置最低活跃频率（秒）| Set the minimum activity interval in seconds
    pub fn active_timeout(mut self, timeout: i64) -> Self {
        self.config.token.active_timeout = timeout;
        self
    }

    /// 设置是否启用 per-token 动态 `active_timeout`
    /// Enable or disable per-token dynamic `active_timeout`
    pub fn dynamic_active_timeout(mut self, enabled: bool) -> Self {
        self.config.token.dynamic_active_timeout = enabled;
        self
    }

    /// 设置是否开启自动续签 | Enable or disable auto-renewal
    pub fn auto_renew(mut self, enabled: bool) -> Self {
        self.config.token.auto_renew = enabled;
        self
    }

    /// 设置续签阈值（秒）。传入负值等价于关闭阈值（每次读取都续签）。
    /// Set the renewal threshold in seconds. A negative value disables the
    /// threshold, restoring the legacy "renew on every read" behaviour.
    pub fn renew_threshold(mut self, seconds: i64) -> Self {
        self.config.token.renew_threshold = seconds;
        self
    }

    /// 设置是否允许并发登录 | Enable or disable concurrent logins
    pub fn is_concurrent(mut self, concurrent: bool) -> Self {
        self.config.session.concurrent = concurrent;
        self
    }

    /// 设置是否共享 token | Enable or disable shared tokens across concurrent logins
    pub fn is_share(mut self, share: bool) -> Self {
        self.config.session.share_token = share;
        self
    }

    /// 设置 Token 风格 | Set the token generation style
    pub fn token_style(mut self, style: TokenStyle) -> Self {
        self.config.token.style = style;
        self
    }

    /// Emit operation logs at info level when true.
    /// 为 true 时在 info 级别输出操作日志。
    pub fn is_log(mut self, enabled: bool) -> Self {
        self.config.is_log = enabled;
        self
    }

    /// Read token from headers (including Authorization fallback).
    /// 是否从请求头读取 token（含 Authorization 回退）。
    pub fn is_read_header(mut self, enabled: bool) -> Self {
        self.config.token.read_header = enabled;
        self
    }

    /// Read token from cookies.
    /// 是否从 Cookie 读取 token。
    pub fn is_read_cookie(mut self, enabled: bool) -> Self {
        self.config.token.read_cookie = enabled;
        self
    }

    /// Read token from query/param (`is_read_body` name kept for compatibility).
    /// 是否从 query/param 读取 token（字段名 `is_read_body` 保持兼容）。
    pub fn is_read_body(mut self, enabled: bool) -> Self {
        self.config.token.read_body = enabled;
        self
    }

    /// Custom token prefix; empty string is rejected at build time.
    /// 自定义 token 前缀；空字符串在构建时拒绝。
    pub fn token_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.config.token.prefix = Some(prefix.into());
        self
    }

    /// Opt-in cookie write for handlers using `write_token_cookie` (default false).
    /// Handler 调用 `write_token_cookie` 时是否真正写入 Cookie（默认 false）。
    pub fn is_write_cookie(mut self, write: bool) -> Self {
        self.config.cookie.is_write_cookie = write;
        self
    }

    /// Cookie Domain attribute.
    /// Cookie 的 Domain 属性。
    pub fn cookie_domain(mut self, domain: impl Into<String>) -> Self {
        self.config.cookie.domain = Some(domain.into());
        self
    }

    /// Cookie Path attribute.
    /// Cookie 的 Path 属性。
    pub fn cookie_path(mut self, path: impl Into<String>) -> Self {
        self.config.cookie.path = Some(path.into());
        self
    }

    /// Cookie `HttpOnly` flag.
    /// Cookie 的 `HttpOnly` 标志。
    pub fn cookie_http_only(mut self, http_only: bool) -> Self {
        self.config.cookie.http_only = http_only;
        self
    }

    /// Cookie Secure flag.
    /// Cookie 的 Secure 标志。
    pub fn cookie_secure(mut self, secure: bool) -> Self {
        self.config.cookie.secure = secure;
        self
    }

    /// Cookie `SameSite` attribute.
    /// Cookie 的 `SameSite` 属性。
    pub fn cookie_same_site(mut self, same_site: sa_token_adapter::context::SameSite) -> Self {
        self.config.cookie.same_site = Some(same_site);
        self
    }

    /// 设置存储键前缀（默认 `"sa:"`）。
    /// 此前缀用于 Redis / 数据库等存储后端的键命名。
    ///
    /// Set the storage key prefix (default `"sa:"`).
    /// Used when naming keys in Redis/DB backends.
    pub fn storage_key_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.config.storage_key_prefix = prefix.into();
        self
    }

    /// 设置存储键布局（A3-1）| Set the storage key layout (A3-1)
    pub fn key_layout(mut self, layout: SaKeyLayout) -> Self {
        self.config.key_layout = layout;
        self
    }

    /// 设置 JWT 密钥 | Set the JWT secret key
    pub fn jwt_secret_key(mut self, key: impl Into<String>) -> Self {
        self.config.jwt.secret_key = Some(key.into());
        self
    }

    /// 设置 JWT 算法 | Set the JWT algorithm
    pub fn jwt_algorithm(mut self, algorithm: impl Into<String>) -> Self {
        self.config.jwt.algorithm = Some(algorithm.into());
        self
    }

    /// 设置 JWT 签发者 | Set the JWT issuer
    pub fn jwt_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.config.jwt.issuer = Some(issuer.into());
        self
    }

    /// 设置 JWT 受众 | Set the JWT audience
    pub fn jwt_audience(mut self, audience: impl Into<String>) -> Self {
        self.config.jwt.audience = Some(audience.into());
        self
    }

    /// 设置 JWT 失败时是否回退 UUID | Enable or disable UUID fallback on JWT failure
    pub fn jwt_fallback_on_error(mut self, fallback: bool) -> Self {
        self.config.jwt.fallback_on_error = fallback;
        self
    }

    /// 启用防重放攻击（nonce 机制）| Enable anti-replay protection via nonce
    pub fn enable_nonce(mut self, enable: bool) -> Self {
        self.config.guard.enable_nonce = enable;
        self
    }

    /// 设置 Nonce 有效期（秒）| Set the nonce lifetime in seconds
    pub fn nonce_timeout(mut self, timeout: i64) -> Self {
        self.config.guard.nonce_timeout = timeout;
        self
    }

    /// 启用 Refresh Token | Enable refresh tokens
    pub fn enable_refresh_token(mut self, enable: bool) -> Self {
        self.config.session.enable_refresh_token = enable;
        self
    }

    /// 设置 Refresh Token 有效期（秒）| Set the refresh-token lifetime in seconds
    pub fn refresh_token_timeout(mut self, timeout: i64) -> Self {
        self.config.session.refresh_token_timeout = timeout;
        self
    }

    /// 设置同一账号最大登录数量 | Set max concurrent logins per account
    pub fn max_login_count(mut self, count: i64) -> Self {
        self.config.session.max_login_count = count;
        self
    }

    /// 设置每个账号登记的登录数硬上限（默认 256，最小 1）
    /// Set the hard cap on registered logins per account (256 by default, minimum 1)
    pub fn max_logins_per_account(mut self, count: usize) -> Self {
        self.config.session.max_logins_per_account = count.max(1);
        self
    }

    /// 设置刷新时是否更换 refresh token（默认不更换）
    /// Set whether a refresh replaces the refresh token (off by default)
    pub fn rotate_refresh_token(mut self, enabled: bool) -> Self {
        self.config.session.rotate_refresh_token = enabled;
        self
    }

    /// 设置是否识别并迁移旧版本写入的登录（默认开启）
    /// Set whether logins written by older versions are recognised and migrated (on by default)
    pub fn migrate_legacy_logins(mut self, enabled: bool) -> Self {
        self.config.session.migrate_legacy_logins = enabled;
        self
    }

    /// 设置超出最大登录数时的下线模式 | Set the overflow logout mode
    pub fn overflow_logout_mode(mut self, mode: LogoutMode) -> Self {
        self.config.session.overflow_logout_mode = mode;
        self
    }

    /// 设置非并发顶号退出策略 | Set the non-concurrent replace exit mode
    pub fn replaced_login_exit_mode(mut self, mode: ReplacedLoginExitMode) -> Self {
        self.config.session.replaced_login_exit_mode = mode;
        self
    }

    /// 设置顶号范围 | Set the replace scope
    pub fn replaced_range(mut self, range: ReplacedRange) -> Self {
        self.config.session.replaced_range = range;
        self
    }

    /// 设置登录时是否立即创建 Token-Session
    /// Enable or disable creating a Token-Session immediately on login
    pub fn right_now_create_token_session(mut self, enabled: bool) -> Self {
        self.config.session.create_token_session_on_login = enabled;
        self
    }

    /// 设置获取 Token-Session 时是否校验登录态
    /// Enable or disable login check when fetching a Token-Session
    pub fn token_session_check_login(mut self, enabled: bool) -> Self {
        self.config.session.token_session_check_login = enabled;
        self
    }

    /// 设置默认 logout 范围 | Set the default logout range
    pub fn logout_range(mut self, range: LogoutRange) -> Self {
        self.config.session.logout_range = range;
        self
    }

    /// 设置 logout 时是否保留 Token-Session
    /// Enable or disable keeping the Token-Session on logout
    pub fn is_logout_keep_token_session(mut self, keep: bool) -> Self {
        self.config.session.keep_token_session_on_logout = keep;
        self
    }

    /// 设置权限/角色缓存 TTL（秒）。`<= 0` 关闭缓存。
    /// Sets the permission/role cache TTL in seconds; `<= 0` disables it.
    pub fn grant_cache_ttl(mut self, seconds: i64) -> Self {
        self.config.grants.cache_ttl = seconds;
        self
    }

    /// 设置缓存条目上限（跨全部分片的总量）。
    /// Sets the total cache capacity across all shards.
    pub fn grant_cache_max_entries(mut self, max: usize) -> Self {
        self.config.grants.cache_max_entries = max;
        self
    }

    /// 开关单飞（并发未命中合并为一次底层加载）。
    /// Toggles single-flight loading for concurrent cache misses.
    pub fn grant_cache_single_flight(mut self, enabled: bool) -> Self {
        self.config.grants.cache_single_flight = enabled;
        self
    }

    /// 开关请求级授权快照。
    /// Toggles the per-request authorization snapshot.
    pub fn grant_request_scope(mut self, enabled: bool) -> Self {
        self.config.grants.request_scope = enabled;
        self
    }

    /// 设置只读 `StpInterface` 下的写策略。
    /// Sets the write policy used with a read-only `StpInterface`.
    pub fn grant_write_policy(mut self, policy: GrantWritePolicy) -> Self {
        self.config.grants.write_policy = policy;
        self
    }

    /// Toggle role wildcard matching (default: exact).
    /// 开关角色通配符匹配（默认精确匹配）。
    pub fn role_wildcard(mut self, enabled: bool) -> Self {
        self.config.grants.role_wildcard = enabled;
        self
    }

    /// 不再起作用：上下文只通过 `SaTokenContext::scope` 建立
    /// Has no effect: a context only comes from `SaTokenContext::scope`
    #[deprecated(
        since = "0.2.2",
        note = "has no effect; enter a context with `SaTokenContext::scope`"
    )]
    pub fn context_auto_create(self, _enable: bool) -> Self {
        self
    }

    /// HTTP Basic account (`user:password`)
    /// HTTP Basic 账号（`user:password`）
    pub fn http_basic(mut self, account: impl Into<String>) -> Self {
        self.config.guard.http_basic = account.into();
        self
    }

    /// Same-Token TTL in seconds
    /// Same-Token 有效期（秒）
    pub fn same_token_timeout(mut self, timeout: i64) -> Self {
        self.config.guard.same_token_timeout = timeout;
        self
    }

    /// Same-Token header name
    /// Same-Token 请求头名
    pub fn same_token_header(mut self, name: impl Into<String>) -> Self {
        self.config.guard.same_token_header = name.into();
        self
    }

    /// Max attempts when allocating a unique login / temp token (`-1` = no retry).
    /// 分配唯一登录/临时 token 的最大尝试次数（`-1` 表示不重试）。
    pub fn max_try_times(mut self, n: i32) -> Self {
        self.config.token.max_try_times = n;
        self
    }

    /// HMAC secret for `RequestSign` via `StpUtil` (independent from JWT).
    /// `StpUtil` 使用的 HMAC 密钥（与 JWT 密钥分离）。
    pub fn sign_secret_key(mut self, key: impl Into<String>) -> Self {
        self.config.guard.sign_secret_key = Some(key.into());
        self
    }

    /// Timestamp window in seconds for `RequestSign`.
    /// `RequestSign` 的时间窗（秒）。
    pub fn sign_window_secs(mut self, secs: i64) -> Self {
        self.config.guard.sign_window_secs = secs;
        self
    }

    /// 设置存储层序列化器（默认 JSON）
    /// Set the storage serializer (JSON by default)
    pub fn serializer(mut self, serializer: SharedSerializer) -> Self {
        self.config.serializer = serializer;
        self
    }

    /// 设置存储适配器 | Set the storage adapter
    pub fn storage(mut self, storage: Arc<dyn SaStorage>) -> Self {
        self.storage = Some(storage);
        self
    }

    /// 使用共享的事件总线；未设置时创建一个新的。
    /// Use a shared event bus; a new one is created if unset.
    pub fn event_bus(mut self, bus: SaTokenEventBus) -> Self {
        self.event_bus = Some(bus);
        self
    }

    /// 注册事件监听器，可多次调用 | Register an event listener, may be called repeatedly
    pub fn register_listener(mut self, listener: Arc<dyn SaTokenListener>) -> Self {
        self.listeners.push(listener);
        self
    }

    /// 设置权限、角色数据源；未设置时读写存储。
    /// Set the permission and role data source; storage is used if unset.
    pub fn stp_interface(mut self, iface: Arc<dyn StpInterface>) -> Self {
        self.stp_interface = Some(iface);
        self
    }

    /// 设置权限匹配策略 | Set the permission matching strategy
    pub fn permission_matcher(mut self, matcher: Arc<dyn PermissionMatcher>) -> Self {
        self.perm_matcher = Some(matcher);
        self
    }

    /// 设置角色匹配策略；未设置时由 `role_wildcard` 决定。
    /// Set the role matching strategy; `role_wildcard` decides if unset.
    pub fn role_matcher(mut self, matcher: Arc<dyn PermissionMatcher>) -> Self {
        self.role_matcher = Some(matcher);
        self
    }

    /// 注册登录生命周期钩子，可多次调用，按注册顺序执行。
    /// Register a login lifecycle hook. May be called repeatedly; hooks run in order.
    pub fn hook(mut self, hook: Arc<dyn LifecycleHook>) -> Self {
        self.hooks.push(hook);
        self
    }

    /// 构建 Manager 并安装为全局实例，供 `StpUtil` 在没有请求上下文时使用。
    /// 已有全局实例时保留原来的，只记录一条警告。
    ///
    /// Build the manager and install it as the global instance, which `StpUtil` uses outside
    /// a request. An instance installed earlier is kept and a warning is logged.
    ///
    /// # Panics
    ///
    /// 未设置 `storage` 或配置无效时 panic；不希望 panic 时用 [`try_build`](Self::try_build)。
    /// Panics without a `storage` or with an invalid configuration; see
    /// [`try_build`](Self::try_build) for the fallible version.
    ///
    /// # 示例 | Example
    ///
    /// ```rust,ignore
    /// let manager = SaTokenConfig::builder()
    ///     .storage(Arc::new(MemoryStorage::new()))
    ///     .timeout(7200)
    ///     .register_listener(Arc::new(MyListener))
    ///     .build();
    /// ```
    #[expect(
        clippy::panic,
        reason = "documented; `try_build` is the fallible version"
    )]
    #[expect(
        clippy::must_use_candidate,
        reason = "also installs the global instance"
    )]
    pub fn build(self) -> SaTokenManager {
        self.try_build()
            .unwrap_or_else(|e| panic!("SaTokenConfigBuilder::build failed: {e}"))
    }

    /// [`build`](Self::build) 的可失败版本 | Fallible version of [`build`](Self::build)
    pub fn try_build(self) -> SaTokenResult<SaTokenManager> {
        let manager = self.try_build_local()?;
        if StpUtil::try_init_manager(manager.clone()).is_err() {
            tracing::warn!(
                "a global SaTokenManager is already installed and stays in place. If this runs once \
                 per worker (for example inside the closure of actix `HttpServer::new`), an \
                 in-memory storage is not shared and valid tokens are randomly rejected with 401: \
                 build the state once outside and clone it. Use `build_local` for intentionally \
                 separate instances"
            );
        }
        Ok(manager)
    }

    /// 构建 Manager，但不安装为全局实例。同一进程需要多个实例时使用。
    /// Build a manager without installing it globally, for processes with several instances.
    ///
    /// # Panics
    ///
    /// 同 [`build`](Self::build) | Same as [`build`](Self::build)
    #[expect(
        clippy::panic,
        reason = "documented; `try_build_local` is the fallible version"
    )]
    #[must_use]
    pub fn build_local(self) -> SaTokenManager {
        self.try_build_local()
            .unwrap_or_else(|e| panic!("SaTokenConfigBuilder::build_local failed: {e}"))
    }

    /// [`build_local`](Self::build_local) 的可失败版本
    /// Fallible version of [`build_local`](Self::build_local)
    pub fn try_build_local(self) -> SaTokenResult<SaTokenManager> {
        self.config.validate_jwt()?;
        self.config.validate_token_io()?;
        let storage = self.storage.ok_or_else(|| {
            SaTokenError::ConfigError("Storage must be set before building SaTokenManager".into())
        })?;
        // 在启动阶段报错，而不是等到第一次登录 | Fail at start-up, not at the first login
        if let Some(limitation) = storage.limitation() {
            return Err(SaTokenError::ConfigError(format!(
                "this storage backend cannot keep logins: {limitation}"
            )));
        }
        let event_bus = self.event_bus.unwrap_or_default();
        for listener in self.listeners {
            event_bus.register(listener);
        }
        Ok(SaTokenManager::assemble(ManagerParts {
            storage,
            config: Arc::new(self.config),
            event_bus,
            stp_interface: self.stp_interface,
            perm_matcher: self.perm_matcher,
            role_matcher: self.role_matcher,
            hooks: self.hooks,
        }))
    }

    /// 同 [`build_local`](Self::build_local) | Same as [`build_local`](Self::build_local)
    #[deprecated(since = "0.2.2", note = "renamed to `build_local`")]
    #[must_use]
    pub fn build_manager_only(self) -> SaTokenManager {
        self.build_local()
    }

    /// 只构建配置 | Build only the configuration
    ///
    /// # Panics
    ///
    /// JWT 配置无效时 panic | Panics when the JWT settings are invalid
    #[expect(
        clippy::panic,
        reason = "documented; `try_build_config` is the fallible version"
    )]
    #[must_use]
    pub fn build_config(self) -> SaTokenConfig {
        self.try_build_config()
            .unwrap_or_else(|e| panic!("SaTokenConfigBuilder::build_config failed: {e}"))
    }

    /// [`build_config`](Self::build_config) 的可失败版本
    /// Fallible version of [`build_config`](Self::build_config)
    pub fn try_build_config(self) -> SaTokenResult<SaTokenConfig> {
        self.config.validate_jwt()?;
        Ok(self.config)
    }
}
