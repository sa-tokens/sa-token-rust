//! 各框架插件共享的应用状态 | Application state shared by every framework plugin

use std::sync::Arc;

use sa_token_adapter::serializer::SharedSerializer;
use sa_token_adapter::storage::SaStorage;
use sa_token_core::config::{
    GrantWritePolicy, LogoutMode, LogoutRange, ReplacedLoginExitMode, ReplacedRange, TokenStyle,
};
use sa_token_core::keys::SaKeyLayout;
use sa_token_core::{
    LifecycleHook, PermissionMatcher, SaTokenConfig, SaTokenConfigBuilder, SaTokenEventBus,
    SaTokenListener, SaTokenManager, SaTokenResult, StpInterface,
};

/// 插件的应用状态，克隆只增加一次引用计数。
/// Application state of a plugin. Cloning only bumps a reference count.
#[derive(Debug, Clone)]
pub struct SaTokenState {
    /// 处理请求的 Manager | The manager that serves the requests
    pub manager: SaTokenManager,
}

impl SaTokenState {
    /// 用存储和配置创建，不安装为全局实例。
    /// Create from a storage and a configuration, without installing it globally.
    pub fn new(storage: Arc<dyn SaStorage>, config: SaTokenConfig) -> Self {
        Self::from_manager(SaTokenManager::new(storage, config))
    }

    /// 使用已有的 Manager | Use an existing manager
    #[must_use]
    pub const fn from_manager(manager: SaTokenManager) -> Self {
        Self { manager }
    }

    /// 用构建器创建 | Create with a builder
    #[must_use]
    pub fn builder() -> SaTokenStateBuilder {
        SaTokenStateBuilder::default()
    }
}

impl From<SaTokenManager> for SaTokenState {
    fn from(manager: SaTokenManager) -> Self {
        Self::from_manager(manager)
    }
}

/// [`SaTokenState`] 的构建器，选项与 [`SaTokenConfigBuilder`] 相同。
/// Builder of [`SaTokenState`] with the options of [`SaTokenConfigBuilder`].
#[derive(Default)]
pub struct SaTokenStateBuilder {
    inner: SaTokenConfigBuilder,
}

impl std::fmt::Debug for SaTokenStateBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SaTokenStateBuilder")
            .finish_non_exhaustive()
    }
}

macro_rules! forward_options {
    ($($name:ident($arg:ident: $ty:ty);)*) => {
        $(
            #[doc = concat!("见 | See [`SaTokenConfigBuilder::", stringify!($name), "`]")]
            #[must_use]
            pub fn $name(self, $arg: $ty) -> Self {
                Self { inner: self.inner.$name($arg) }
            }
        )*
    };
}

impl SaTokenStateBuilder {
    forward_options! {
        token_name(name: impl Into<String>);
        timeout(timeout: i64);
        active_timeout(timeout: i64);
        dynamic_active_timeout(enabled: bool);
        auto_renew(enabled: bool);
        renew_threshold(seconds: i64);
        is_concurrent(concurrent: bool);
        is_share(share: bool);
        token_style(style: TokenStyle);
        is_log(enabled: bool);
        is_read_header(enabled: bool);
        is_read_cookie(enabled: bool);
        is_read_body(enabled: bool);
        token_prefix(prefix: impl Into<String>);
        is_write_cookie(write: bool);
        cookie_domain(domain: impl Into<String>);
        cookie_path(path: impl Into<String>);
        cookie_http_only(http_only: bool);
        cookie_secure(secure: bool);
        cookie_same_site(same_site: sa_token_adapter::context::SameSite);
        storage_key_prefix(prefix: impl Into<String>);
        key_layout(layout: SaKeyLayout);
        jwt_secret_key(key: impl Into<String>);
        jwt_algorithm(algorithm: impl Into<String>);
        jwt_issuer(issuer: impl Into<String>);
        jwt_audience(audience: impl Into<String>);
        jwt_fallback_on_error(fallback: bool);
        enable_nonce(enable: bool);
        nonce_timeout(timeout: i64);
        enable_refresh_token(enable: bool);
        refresh_token_timeout(timeout: i64);
        max_login_count(count: i64);
        max_logins_per_account(count: usize);
        rotate_refresh_token(enabled: bool);
        migrate_legacy_logins(enabled: bool);
        overflow_logout_mode(mode: LogoutMode);
        replaced_login_exit_mode(mode: ReplacedLoginExitMode);
        replaced_range(range: ReplacedRange);
        right_now_create_token_session(enabled: bool);
        token_session_check_login(enabled: bool);
        logout_range(range: LogoutRange);
        is_logout_keep_token_session(keep: bool);
        grant_cache_ttl(seconds: i64);
        grant_cache_max_entries(max: usize);
        grant_cache_single_flight(enabled: bool);
        grant_request_scope(enabled: bool);
        grant_write_policy(policy: GrantWritePolicy);
        role_wildcard(enabled: bool);
        http_basic(account: impl Into<String>);
        same_token_timeout(timeout: i64);
        same_token_header(name: impl Into<String>);
        max_try_times(n: i32);
        sign_secret_key(key: impl Into<String>);
        sign_window_secs(secs: i64);
        serializer(serializer: SharedSerializer);
        storage(storage: Arc<dyn SaStorage>);
        event_bus(bus: SaTokenEventBus);
        register_listener(listener: Arc<dyn SaTokenListener>);
        stp_interface(iface: Arc<dyn StpInterface>);
        permission_matcher(matcher: Arc<dyn PermissionMatcher>);
        role_matcher(matcher: Arc<dyn PermissionMatcher>);
        hook(hook: Arc<dyn LifecycleHook>);
    }

    /// 见 | See [`SaTokenConfigBuilder::context_auto_create`]
    #[deprecated(
        since = "0.3.0",
        note = "no effect; contexts are created by the middleware"
    )]
    #[must_use]
    pub fn context_auto_create(self, _enabled: bool) -> Self {
        self
    }

    /// 构建并安装为全局实例；已有全局实例时保留原来的。
    ///
    /// # Panics
    ///
    /// 配置无效或没有设置存储时。需要处理错误时用 [`try_build`](Self::try_build)。
    ///
    /// Build and install the manager globally, unless one is installed already. Panics when
    /// the configuration is invalid or the storage missing; [`try_build`](Self::try_build)
    /// returns the error instead.
    #[must_use]
    pub fn build(self) -> SaTokenState {
        self.inner.build().into()
    }

    /// 同 [`build`](Self::build)，但返回错误 | Like [`build`](Self::build), returning errors
    pub fn try_build(self) -> SaTokenResult<SaTokenState> {
        self.inner.try_build().map(SaTokenState::from)
    }

    /// 同 [`try_build`](Self::try_build)，但不安装为全局实例。
    /// Like [`try_build`](Self::try_build) without installing the manager globally.
    pub fn try_build_local(self) -> SaTokenResult<SaTokenState> {
        self.inner.try_build_local().map(SaTokenState::from)
    }
}
