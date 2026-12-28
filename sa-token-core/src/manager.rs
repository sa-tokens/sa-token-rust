//! [`SaTokenManager`]：一套登录体系的句柄。
//!
//! 只负责组装和按 token 操作；按账号操作在 [`SaLogic`]，登录态的写入在
//! [`SessionLifecycle`]，权限在 [`AuthzService`]。
//!
//! [`SaTokenManager`], the handle to one login system. It assembles the services and offers
//! the per-token operations. Per-account operations live in [`SaLogic`], login state changes
//! in [`SessionLifecycle`], permissions in [`AuthzService`].

use std::sync::Arc;

use chrono::{DateTime, Utc};
use sa_token_adapter::serializer::SharedSerializer;
use sa_token_adapter::storage::SaStorage;

use crate::config::{LogoutRange, SaTokenConfig, positive_secs};
use crate::context::SaTokenContext;
use crate::dao::SaTokenDao;
use crate::error::{SaTokenError, SaTokenResult};
use crate::event::{SaTokenEvent, SaTokenEventBus};
use crate::keys::{LOGIN_TYPE_DEFAULT, SaKeyLayout, SaKeys};
use crate::permission::PermissionMatcher;
use crate::repository::{GrantRepo, SessionRepo, TokenRepo};
use crate::safe;
use crate::service::{AuthzService, LoginRequest};
use crate::session::{
    IssuedLogin, LifecycleHook, RenewPolicy, RevokeReason, RevokeReport, RevokeTarget, SaSession,
    SaTerminalInfo, SessionLifecycle,
};
use crate::stp_interface::StpInterface;
use crate::stp_logic::SaLogic;
use crate::token::{TokenFingerprint, TokenInfo, TokenValue};

/// 组装 Manager 所需的全部依赖 | Everything a manager is assembled from
#[derive(Clone)]
pub(crate) struct ManagerParts {
    pub(crate) storage: Arc<dyn SaStorage>,
    pub(crate) config: Arc<SaTokenConfig>,
    pub(crate) event_bus: SaTokenEventBus,
    pub(crate) stp_interface: Option<Arc<dyn StpInterface>>,
    pub(crate) perm_matcher: Option<Arc<dyn PermissionMatcher>>,
    pub(crate) role_matcher: Option<Arc<dyn PermissionMatcher>>,
    pub(crate) hooks: Vec<Arc<dyn LifecycleHook>>,
}

struct ManagerInner {
    parts: ManagerParts,
    lifecycle: Arc<SessionLifecycle>,
    authz: AuthzService,
}

/// 一套登录体系的句柄。克隆只增加一次引用计数，构建后不可变。
///
/// 用 [`SaTokenConfig::builder`] 创建。
///
/// Handle to one login system, immutable once built. Cloning costs one reference count.
/// Create it with [`SaTokenConfig::builder`].
#[derive(Clone)]
pub struct SaTokenManager {
    inner: Arc<ManagerInner>,
}

impl std::fmt::Debug for SaTokenManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SaTokenManager")
            .field("token_name", &self.config().token.name)
            .finish_non_exhaustive()
    }
}

// ==================== 组装与访问器 | Assembly and accessors ====================

/// 兼容以 `Arc` 保存 Manager 的旧代码；Manager 自身克隆代价很小，无需再包 `Arc`。
/// For code that keeps the manager in an `Arc`, which it no longer needs: cloning is cheap.
impl From<Arc<Self>> for SaTokenManager {
    fn from(manager: Arc<Self>) -> Self {
        Self::clone(&manager)
    }
}

impl SaTokenManager {
    /// 用默认的事件总线和数据源创建实例；不检查配置，也不安装为全局实例。
    /// 需要检查或更多选项时用 [`SaTokenConfig::builder`]。
    ///
    /// Create an instance with the default event bus and data source. It neither validates
    /// the configuration nor installs the instance globally; use [`SaTokenConfig::builder`]
    /// for that and for further options.
    #[must_use]
    pub fn new(storage: Arc<dyn SaStorage>, config: SaTokenConfig) -> Self {
        Self::assemble(ManagerParts {
            storage,
            config: Arc::new(config),
            event_bus: SaTokenEventBus::new(),
            stp_interface: None,
            perm_matcher: None,
            role_matcher: None,
            hooks: Vec::new(),
        })
    }

    pub(crate) fn assemble(parts: ManagerParts) -> Self {
        let dao = Arc::new(SaTokenDao::new(parts.storage.clone(), parts.config.clone()));
        let mut authz = AuthzService::new(
            Arc::new(GrantRepo::new(dao.clone())),
            &parts.config,
            parts.event_bus.clone(),
            parts.stp_interface.clone(),
        );
        if let Some(matcher) = &parts.perm_matcher {
            authz = authz.with_permission_matcher(matcher.clone());
        }
        if let Some(matcher) = &parts.role_matcher {
            authz = authz.with_role_matcher(matcher.clone());
        }
        let lifecycle = Arc::new(SessionLifecycle::new(
            dao,
            parts.event_bus.clone(),
            parts.hooks.clone(),
        ));
        Self {
            inner: Arc::new(ManagerInner {
                parts,
                lifecycle,
                authz,
            }),
        }
    }

    fn reassemble(&self, change: impl FnOnce(&mut ManagerParts)) -> Self {
        let mut parts = self.inner.parts.clone();
        change(&mut parts);
        Self::assemble(parts)
    }

    /// 两个句柄是否指向同一个实例 | Whether two handles refer to the same instance
    #[must_use]
    pub fn is_same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// 配置 | Configuration
    #[must_use]
    pub fn config(&self) -> &Arc<SaTokenConfig> {
        &self.inner.parts.config
    }

    /// 底层存储 | Underlying storage
    #[must_use]
    pub fn storage(&self) -> &Arc<dyn SaStorage> {
        &self.inner.parts.storage
    }

    /// 事件总线 | Event bus
    #[must_use]
    pub fn event_bus(&self) -> &SaTokenEventBus {
        &self.inner.parts.event_bus
    }

    /// 存储访问层 | Storage access layer
    #[must_use]
    pub fn dao(&self) -> &Arc<SaTokenDao> {
        self.lifecycle().dao()
    }

    /// 存储键构造器 | Storage key builder
    #[must_use]
    pub fn keys(&self) -> &SaKeys {
        self.dao().keys()
    }

    /// 当前序列化器 | Current serializer
    #[must_use]
    pub fn serializer(&self) -> &SharedSerializer {
        &self.config().serializer
    }

    /// 登录态的唯一写入口 | The only writer of login state
    #[must_use]
    pub fn lifecycle(&self) -> &SessionLifecycle {
        &self.inner.lifecycle
    }

    pub(crate) fn shared_lifecycle(&self) -> Arc<SessionLifecycle> {
        self.inner.lifecycle.clone()
    }

    /// Token 仓储（只读）| Token repository, read-only
    #[must_use]
    pub fn token_repo(&self) -> &TokenRepo {
        self.lifecycle().tokens()
    }

    /// Session 仓储 | Session repository
    #[must_use]
    pub fn session_repo(&self) -> &SessionRepo {
        self.lifecycle().sessions()
    }

    /// 权限与角色的读写和校验 | Reads, writes and checks of permissions and roles
    #[must_use]
    pub fn authz_service(&self) -> &AuthzService {
        &self.inner.authz
    }

    /// 某个账号体系的操作门面 | Facade for the accounts of one login type
    #[must_use]
    pub fn stp_logic(&self, login_type: &str) -> SaLogic {
        SaLogic::new(login_type, self.clone())
    }

    fn default_logic(&self) -> SaLogic {
        self.stp_logic(LOGIN_TYPE_DEFAULT)
    }

    /// 启动后台清理；`config.enabled` 为 `false` 时不做任何事。
    /// Start background cleanup; does nothing unless `config.enabled`.
    #[must_use = "dropping the handle stops the cleanup"]
    pub fn start_background_cleanup(
        &self,
        config: crate::cleanup::CleanupConfig,
    ) -> crate::cleanup::BackgroundCleanupTask {
        let timeout = match self.config().guard.nonce_timeout {
            t if t > 0 => t,
            _ => 60,
        };
        let nonce = crate::nonce::NonceManager::from_dao(self.dao().clone(), timeout);
        crate::cleanup::BackgroundCleanupTask::spawn(config, nonce)
    }
}

// ==================== 登录与 token | Logins and tokens ====================

impl SaTokenManager {
    /// 登录：为默认体系的账号签发 token | Log in an account of the default login type
    pub async fn login(&self, login_id: impl Into<String> + Send) -> SaTokenResult<TokenValue> {
        let issued = self.issue(LoginRequest::new(login_id)).await?;
        Ok(issued.token().clone())
    }

    /// 按完整参数登录，返回 access token 与 refresh token。
    /// Log in with full options; returns the access and refresh tokens.
    pub async fn issue(&self, request: LoginRequest) -> SaTokenResult<IssuedLogin> {
        let issued = self.lifecycle().issue(request).await?;
        if self.config().is_log {
            tracing::info!(login_id = %issued.token_info.login_id, reused = issued.reused, "login success");
        }
        Ok(issued)
    }

    /// 登录（逐个传入可选参数）；新代码建议用 [`issue`](Self::issue)。
    /// Log in with positional options; prefer [`issue`](Self::issue) in new code.
    pub async fn login_with_options(
        &self,
        login_id: impl Into<String> + Send,
        login_type: Option<String>,
        device: Option<String>,
        extra_data: Option<serde_json::Value>,
        nonce: Option<String>,
        expire_time: Option<DateTime<Utc>>,
    ) -> SaTokenResult<TokenValue> {
        let mut request = LoginRequest::new(login_id);
        request.login_type = login_type.unwrap_or_default();
        request.device = device;
        request.extra_data = extra_data;
        request.nonce = nonce;
        request.expire_time = expire_time;
        Ok(self.issue(request).await?.token().clone())
    }

    /// 用给定的 token 值登录（SSO、自定义 token）| Log in with a preset token value
    pub async fn login_with_token_info(&self, token_info: TokenInfo) -> SaTokenResult<TokenValue> {
        let mut request = LoginRequest::new(token_info.login_id.as_ref())
            .login_type(token_info.login_type.as_ref());
        request.device = token_info.device;
        request.extra_data = token_info.extra_data;
        request.nonce = token_info.nonce;
        request.expire_time = token_info.expire_time;
        request.preset_token = Some(token_info.token.to_string()).filter(|t| !t.is_empty());
        Ok(self.issue(request).await?.token().clone())
    }

    /// 用 refresh token 换新的 access token，旧的随即失效。
    /// Exchange a refresh token for a new access token; the old one stops working.
    pub async fn refresh(&self, refresh_token: &str) -> SaTokenResult<IssuedLogin> {
        let issued = self.lifecycle().rotate(refresh_token).await?;
        SaTokenContext::distrust_login(|current| {
            current.login_uid.is_some() && current.login_uid == issued.token_info.login_uid
        });
        Ok(issued)
    }

    /// 撤销登录，并让当前请求不再信任已撤销的登录态。
    /// Revoke logins and make the current request stop trusting them.
    pub(crate) async fn revoke(
        &self,
        target: RevokeTarget,
        reason: RevokeReason,
    ) -> SaTokenResult<RevokeReport> {
        // 无论成功与否都不再信任：出错时撤销可能只完成了一部分。
        // Distrust regardless of the outcome: a failed revocation may be partial.
        SaTokenContext::distrust_login(|current| match &target {
            RevokeTarget::Token(token) => &current.token == token,
            RevokeTarget::Login { login_uid, .. } => {
                current.login_uid.as_deref() == Some(login_uid)
            }
            RevokeTarget::Account {
                login_type,
                login_id,
            } => {
                current.login_id.as_ref() == login_id
                    && crate::token::intern_login_type(&current.login_type)
                        == crate::token::intern_login_type(login_type)
            }
        });
        self.lifecycle().revoke(target, reason).await
    }

    /// 登出 token；`logout_range` 为 `Account` 时登出该账号的全部登录。
    /// Log out a token, or the whole account when `logout_range` is `Account`.
    pub async fn logout(&self, token: &TokenValue) -> SaTokenResult<()> {
        // 只有仍然有效的 token 才能登出整个账号，否则持有旧 token 的人也能踢掉新登录。
        // Only a live token may log out the whole account; a revoked one must not be able
        // to end logins made since.
        let owner = match self.config().session.logout_range {
            LogoutRange::Token => None,
            LogoutRange::Account => self.token_repo().get_token_info(token.as_str()).await?,
        };
        let target = owner.map_or_else(
            || RevokeTarget::Token(token.clone()),
            |info| RevokeTarget::Account {
                login_type: info.login_type.to_string(),
                login_id: info.login_id.to_string(),
            },
        );
        self.revoke(target, RevokeReason::Logout).await?;
        if self.config().is_log {
            tracing::info!(token = %TokenFingerprint(token.as_str()), "logout success");
        }
        Ok(())
    }

    /// 踢下线单个 token | Kick out a single token
    pub async fn kick_out_by_token(&self, token: &TokenValue) -> SaTokenResult<()> {
        self.revoke(RevokeTarget::Token(token.clone()), RevokeReason::KickOut)
            .await?;
        Ok(())
    }

    /// 顶下线单个 token | Replace a single token
    pub async fn replaced_by_token(&self, token: &TokenValue) -> SaTokenResult<()> {
        self.revoke(RevokeTarget::Token(token.clone()), RevokeReason::Replaced)
            .await?;
        Ok(())
    }

    /// 登出账号的全部登录 | Log out every login of an account
    pub async fn logout_by_login_id(&self, login_type: &str, login_id: &str) -> SaTokenResult<()> {
        self.stp_logic(login_type)
            .logout_by_login_id(login_id)
            .await
    }

    /// 踢下线账号的全部登录 | Kick out every login of an account
    pub async fn kick_out(&self, login_type: &str, login_id: &str) -> SaTokenResult<()> {
        self.stp_logic(login_type).kick_out(login_id).await
    }

    /// 校验 token，按配置续期或更新活跃时间 | Validate a token, renewing it as configured
    pub async fn authenticate(&self, token: &TokenValue) -> SaTokenResult<Arc<TokenInfo>> {
        let outcome = self.lifecycle().authenticate(token).await;
        if let Err(error) = &outcome {
            tracing::debug!(token = %TokenFingerprint(token.as_str()), %error, "token rejected");
        }
        outcome
    }

    /// 同 [`authenticate`](Self::authenticate)，返回副本
    /// Same as [`authenticate`](Self::authenticate), returning an owned value
    pub async fn get_token_info(&self, token: &TokenValue) -> SaTokenResult<TokenInfo> {
        self.authenticate(token).await.map(Arc::unwrap_or_clone)
    }

    /// 同 [`get_token_info`](Self::get_token_info) | Same as `get_token_info`
    #[deprecated(since = "0.2.1", note = "use `authenticate`")]
    pub async fn load_and_touch(&self, token: &TokenValue) -> SaTokenResult<TokenInfo> {
        self.get_token_info(token).await
    }

    /// token 是否有效；存储故障时视为无效。
    /// Whether the token is valid; a storage failure counts as invalid.
    pub async fn is_valid(&self, token: &TokenValue) -> bool {
        self.authenticate(token).await.is_ok()
    }

    /// 账号最近一次有效登录的 token | Token of the account's latest valid login
    pub async fn get_token_by_login_id(
        &self,
        login_type: &str,
        login_id: &str,
    ) -> SaTokenResult<TokenValue> {
        self.stp_logic(login_type)
            .get_token_by_login_id(login_id)
            .await
    }

    /// 账号当前有效的全部 token，旧的在前 | Valid tokens of an account, oldest first
    pub async fn get_all_tokens_by_login_id(
        &self,
        login_type: &str,
        login_id: &str,
    ) -> SaTokenResult<Vec<TokenValue>> {
        self.lifecycle().live_tokens(login_type, login_id).await
    }

    /// 把 token 的剩余寿命设为 `timeout_seconds` 秒，不大于 0 时为永久。
    /// Set a token's remaining lifetime in seconds; zero or less makes it permanent.
    pub async fn renew_timeout(
        &self,
        token: &TokenValue,
        timeout_seconds: i64,
    ) -> SaTokenResult<()> {
        self.lifecycle()
            .renew(token, RenewPolicy::Exact(positive_secs(timeout_seconds)))
            .await?;
        Ok(())
    }

    /// 替换 token 附带的数据 | Replace the data attached to a token
    pub async fn update_extra_data(
        &self,
        token: &TokenValue,
        extra_data: serde_json::Value,
    ) -> SaTokenResult<()> {
        self.lifecycle()
            .patch(token, |info| info.extra_data = Some(extra_data.clone()))
            .await?;
        Ok(())
    }

    /// 为单个 token 设置闲置超时；需要开启 `dynamic_active_timeout`。
    /// Set the idle timeout of one token; requires `dynamic_active_timeout`.
    pub async fn update_active_timeout(
        &self,
        token: &TokenValue,
        seconds: i64,
    ) -> SaTokenResult<()> {
        if !self.config().token.dynamic_active_timeout {
            return Err(SaTokenError::ConfigError(
                "dynamic_active_timeout is disabled".into(),
            ));
        }
        self.lifecycle()
            .patch(token, |info| info.active_timeout_override = Some(seconds))
            .await?;
        Ok(())
    }

    /// token 对应的终端；token 无效时返回 `None`。
    /// The terminal a token belongs to, `None` when the token is invalid.
    pub async fn get_terminal_info_by_token(
        &self,
        token: &TokenValue,
    ) -> SaTokenResult<Option<SaTerminalInfo>> {
        let info = match self.authenticate(token).await {
            Ok(info) => info,
            Err(e) if e.is_storage_error() => return Err(e),
            Err(_) => return Ok(None),
        };
        let terminals = self
            .lifecycle()
            .terminals(&info.login_type, &info.login_id)
            .await?;
        Ok(terminals
            .into_iter()
            .find(|t| t.token_value == token.as_str()))
    }

    /// 账号的终端列表，可按设备类型过滤 | Terminals of an account, optionally by device type
    pub async fn get_terminal_list(
        &self,
        login_type: &str,
        login_id: &str,
        device_type: Option<&str>,
    ) -> SaTokenResult<Vec<SaTerminalInfo>> {
        self.stp_logic(login_type)
            .get_terminal_list(login_id, device_type)
            .await
    }

    /// 账号终端的 token，可按设备类型过滤 | Tokens of an account's terminals
    pub async fn get_token_value_list_by_login_id(
        &self,
        login_type: &str,
        login_id: &str,
        device_type: Option<&str>,
    ) -> SaTokenResult<Vec<String>> {
        self.stp_logic(login_type)
            .get_token_value_list_by_login_id(login_id, device_type)
            .await
    }
}

// ==================== Token-Session ====================

impl SaTokenManager {
    fn new_token_session(token: &TokenValue) -> SaSession {
        SaSession::new(format!("token-session:{}", token.as_str()))
    }

    /// 读取 Token-Session：每个 token 一份，随 token 下线而删除。不存在时返回空的，
    /// 开启 `right_now_create_token_session` 时同时写入存储。
    ///
    /// Read the token session, private to one token and deleted with it. An empty one is
    /// returned when absent, and also stored if `right_now_create_token_session` is on.
    pub async fn get_token_session(&self, token: &TokenValue) -> SaTokenResult<SaSession> {
        if self.config().session.token_session_check_login {
            match self.authenticate(token).await {
                Ok(_) => {}
                Err(e) if e.is_storage_error() => return Err(e),
                Err(_) => return Err(SaTokenError::NotLogin),
            }
        }
        if let Some(session) = self.session_repo().get_token_session(token).await? {
            return Ok(session);
        }
        let session = Self::new_token_session(token);
        if self.config().session.create_token_session_on_login {
            self.save_token_session(token, &session).await?;
        }
        Ok(session)
    }

    /// 读取 Token-Session，不校验登录，也不写入存储。
    /// Read the token session without checking the login or writing anything.
    pub async fn get_anon_token_session(&self, token: &TokenValue) -> SaTokenResult<SaSession> {
        let session = self.session_repo().get_token_session(token).await?;
        Ok(session.unwrap_or_else(|| Self::new_token_session(token)))
    }

    /// 保存 Token-Session | Save the token session
    pub async fn save_token_session(
        &self,
        token: &TokenValue,
        session: &SaSession,
    ) -> SaTokenResult<()> {
        self.session_repo().save_token_session(token, session).await
    }

    /// 删除 Token-Session | Delete the token session
    pub async fn delete_token_session(&self, token: &TokenValue) -> SaTokenResult<()> {
        self.session_repo().delete_token_session(token).await
    }
}

// ==================== 二级认证 | Secondary authentication ====================

impl SaTokenManager {
    /// 为 token 开启某项业务的二级认证，`safe_time` 秒后失效；为 0 时不过期。
    /// Open secondary authentication of a token for one service. It lapses after `safe_time`
    /// seconds, or never when 0.
    pub async fn open_safe(
        &self,
        token: &TokenValue,
        service: &str,
        safe_time: i64,
    ) -> SaTokenResult<()> {
        safe::open(self.dao(), token.as_str(), service, safe_time).await?;
        self.publish(|| SaTokenEvent::open_safe(token.as_str(), service))
            .await;
        Ok(())
    }

    /// token 是否已通过二级认证 | Whether the token passed secondary authentication
    pub async fn is_safe(&self, token: &TokenValue, service: &str) -> SaTokenResult<bool> {
        match self.check_safe_silently(token, service).await {
            Ok(()) => Ok(true),
            Err(e) if e.is_storage_error() => Err(e),
            Err(_) => Ok(false),
        }
    }

    /// 校验二级认证，未通过时返回 [`SaTokenError::NotSafe`]。
    /// Require secondary authentication, failing with [`SaTokenError::NotSafe`].
    pub async fn check_safe(&self, token: &TokenValue, service: &str) -> SaTokenResult<()> {
        self.check_safe_silently(token, service).await?;
        self.publish(|| SaTokenEvent::safe_verify(token.as_str(), service))
            .await;
        Ok(())
    }

    async fn check_safe_silently(&self, token: &TokenValue, service: &str) -> SaTokenResult<()> {
        match self.authenticate(token).await {
            Ok(_) => {}
            Err(e) if e.is_storage_error() => return Err(e),
            Err(_) => return Err(SaTokenError::NotLogin),
        }
        if safe::is_open(self.dao(), token.as_str(), service).await? {
            Ok(())
        } else {
            Err(SaTokenError::NotSafe(service.to_string()))
        }
    }

    /// 关闭二级认证 | Close secondary authentication
    pub async fn close_safe(&self, token: &TokenValue, service: &str) -> SaTokenResult<()> {
        safe::close(self.dao(), token.as_str(), service).await?;
        self.publish(|| SaTokenEvent::close_safe(token.as_str(), service))
            .await;
        Ok(())
    }

    /// 二级认证的剩余秒数，未认证时为 `None` | Seconds left, `None` when not authenticated
    pub async fn get_safe_time(
        &self,
        token: &TokenValue,
        service: &str,
    ) -> SaTokenResult<Option<i64>> {
        safe::remaining_secs(self.dao(), token.as_str(), service).await
    }

    /// 有监听器时才构造并发布事件 | Build and publish an event only if anyone listens
    pub(crate) async fn publish(&self, event: impl FnOnce() -> SaTokenEvent + Send) {
        if self.event_bus().has_listeners() {
            self.event_bus().publish(event()).await;
        }
    }
}

// ==================== 默认账号体系 | Default login type ====================

/// 转发到默认体系的 [`SaLogic`] | Forward to the [`SaLogic`] of the default login type
macro_rules! forward_default {
    ($($(#[$meta:meta])* $name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        impl SaTokenManager {
            $($(#[$meta])*
            pub async fn $name(&self, login_id: &str $(, $arg: $ty)*) -> SaTokenResult<$ret> {
                self.default_logic().$name(login_id $(, $arg)*).await
            })*
        }
    };
}

forward_default! {
    /// 账号 Session，含当前终端列表 | Account session including the current terminals
    get_session() -> SaSession;
    /// 删除账号 Session | Delete the account session
    delete_session() -> ();
    /// 权限列表 | Permissions of the account
    get_permissions() -> Vec<String>;
    /// 覆盖权限列表 | Overwrite the permissions
    set_permissions(permissions: Vec<String>) -> ();
    /// 追加一个权限 | Add a permission
    add_permission(permission: String) -> ();
    /// 移除一个权限 | Remove a permission
    remove_permission(permission: &str) -> ();
    /// 清空权限 | Remove all permissions
    clear_permissions() -> ();
    /// 角色列表 | Roles of the account
    get_roles() -> Vec<String>;
    /// 覆盖角色列表 | Overwrite the roles
    set_roles(roles: Vec<String>) -> ();
    /// 追加一个角色 | Add a role
    add_role(role: String) -> ();
    /// 移除一个角色 | Remove a role
    remove_role(role: &str) -> ();
    /// 清空角色 | Remove all roles
    clear_roles() -> ();
    /// 封禁账号的登录，见 [`SaLogic::disable`] | Ban logins, see [`SaLogic::disable`]
    disable(time: i64) -> ();
    /// 按等级封禁某项服务 | Ban a service at a level
    disable_level(service: &str, level: i32, time: i64) -> ();
    /// 封禁等级 | Ban level
    get_disable_level(service: &str) -> i32;
    /// 封禁等级是否达到 `level` | Whether the ban level reaches `level`
    is_disable_level(service: &str, level: i32) -> bool;
    /// 封禁等级达到 `level` 时报错 | Fail when the ban level reaches `level`
    check_disable_level(service: &str, level: i32) -> ();
    /// 任一服务的封禁等级达到 `level` 时报错 | Fail when any service is banned at `level`
    check_disable_services(services: &[&str], level: i32) -> ();
    /// 解除封禁 | Lift a ban
    untie_disable(service: &str) -> ();
}

impl SaTokenManager {
    /// 保存账号 Session，按 Session 自身的 id 定位账号。
    /// Save an account session; the account is taken from the session's own id.
    pub async fn save_session(&self, session: &SaSession) -> SaTokenResult<()> {
        self.session_repo().save_session_object(session).await
    }
}

// ==================== 已弃用 | Deprecated ====================

macro_rules! deprecated_with_type {
    ($($name:ident => $target:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        #[doc(hidden)]
        impl SaTokenManager {
            $(#[deprecated(
                since = "0.2.1",
                note = "use the same method of `stp_logic(login_type)`"
            )]
            #[allow(missing_docs, reason = "the deprecation note is the documentation")]
            pub async fn $name(
                &self,
                login_type: &str,
                login_id: &str
                $(, $arg: $ty)*
            ) -> SaTokenResult<$ret> {
                self.stp_logic(login_type).$target(login_id $(, $arg)*).await
            })*
        }
    };
}

deprecated_with_type! {
    get_session_with_type => get_session() -> SaSession;
    save_session_with_type => save_session(session: &SaSession) -> ();
    delete_session_with_type => delete_session() -> ();
    get_permissions_with_type => get_permissions() -> Vec<String>;
    set_permissions_with_type => set_permissions(permissions: Vec<String>) -> ();
    add_permission_with_type => add_permission(permission: String) -> ();
    remove_permission_with_type => remove_permission(permission: &str) -> ();
    clear_permissions_with_type => clear_permissions() -> ();
    get_roles_with_type => get_roles() -> Vec<String>;
    set_roles_with_type => set_roles(roles: Vec<String>) -> ();
    add_role_with_type => add_role(role: String) -> ();
    remove_role_with_type => remove_role(role: &str) -> ();
    clear_roles_with_type => clear_roles() -> ();
    disable_with_type => disable(time: i64) -> ();
    disable_level_with_type => disable_level(service: &str, level: i32, time: i64) -> ();
    get_disable_level_with_type => get_disable_level(service: &str) -> i32;
    is_disable_level_with_type => is_disable_level(service: &str, level: i32) -> bool;
    check_disable_level_with_type => check_disable_level(service: &str, level: i32) -> ();
    check_disable_services_with_type => check_disable_services(services: &[&str], level: i32) -> ();
    untie_disable_with_type => untie_disable(service: &str) -> ();
}

/// 重新组装一个新实例。监听器和钩子会保留，权限缓存不会。
/// Assemble a new instance. Listeners and hooks are kept, the grant cache is not.
impl SaTokenManager {
    /// 替换存储键布局 | Replace the storage key layout
    #[deprecated(
        since = "0.2.1",
        note = "set it with `SaTokenConfig::builder().key_layout(..)`"
    )]
    #[must_use]
    pub fn with_key_layout(self, layout: SaKeyLayout) -> Self {
        self.reassemble(|p| Arc::make_mut(&mut p.config).key_layout = layout)
    }

    /// 替换序列化器 | Replace the serializer
    #[deprecated(
        since = "0.2.1",
        note = "set it with `SaTokenConfig::builder().serializer(..)`"
    )]
    #[must_use]
    pub fn with_serializer(self, serializer: SharedSerializer) -> Self {
        self.reassemble(|p| Arc::make_mut(&mut p.config).serializer = serializer)
    }

    /// 设置权限与角色数据源 | Set the permission and role data source
    #[deprecated(
        since = "0.2.1",
        note = "set it with `SaTokenConfig::builder().stp_interface(..)`"
    )]
    #[must_use]
    pub fn with_stp_interface(self, iface: Arc<dyn StpInterface>) -> Self {
        self.reassemble(|p| p.stp_interface = Some(iface))
    }

    /// 替换权限匹配策略 | Replace the permission matcher
    #[deprecated(
        since = "0.2.1",
        note = "set it with `SaTokenConfig::builder().permission_matcher(..)`"
    )]
    #[must_use]
    pub fn with_permission_matcher(self, matcher: Arc<dyn PermissionMatcher>) -> Self {
        self.reassemble(|p| p.perm_matcher = Some(matcher))
    }

    /// 替换角色匹配策略 | Replace the role matcher
    #[deprecated(
        since = "0.2.1",
        note = "set it with `SaTokenConfig::builder().role_matcher(..)`"
    )]
    #[must_use]
    pub fn with_role_matcher(self, matcher: Arc<dyn PermissionMatcher>) -> Self {
        self.reassemble(|p| p.role_matcher = Some(matcher))
    }

    /// 使用共享的事件总线 | Use a shared event bus
    #[deprecated(
        since = "0.2.1",
        note = "set it with `SaTokenConfig::builder().event_bus(..)`"
    )]
    #[must_use]
    pub fn with_event_bus(self, event_bus: SaTokenEventBus) -> Self {
        self.reassemble(|p| p.event_bus = event_bus)
    }
}

#[cfg(test)]
mod tests;
