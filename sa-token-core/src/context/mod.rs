//! 请求上下文。
//!
//! 一次请求对应一个 [`SaTokenContext`]：它属于哪个 Manager、带了什么凭证、校验结果是什么。
//! 校验结果只计算一次，之后宏、提取器和 `StpUtil` 都直接使用，不再读存储。
//!
//! 上下文只能通过 [`SaTokenContext::scope`] 建立，绑定在异步任务上，不会串到同一线程的
//! 其他请求。`tokio::spawn` 出去的任务不继承它，需要时用 [`SaTokenContext::try_current`]
//! 取出后在新任务里重新 `scope`。
//!
//! Request context. Each request has one [`SaTokenContext`] recording the manager it belongs
//! to, its credentials and the outcome of validating them. The outcome is computed once and
//! then used by macros, extractors and `StpUtil` without touching storage again.
//!
//! [`SaTokenContext::scope`] is the only way to establish a context. It is bound to the async
//! task, so it cannot leak into other requests on the same thread. Tasks started with
//! `tokio::spawn` do not inherit it; take it with [`SaTokenContext::try_current`] and `scope`
//! it again inside the new task.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sa_token_adapter::context::SaRequest;
use tokio::sync::OnceCell;

use crate::error::{SaTokenError, SaTokenResult};
use crate::keys::LOGIN_TYPE_DEFAULT;
use crate::manager::SaTokenManager;
use crate::token::{TokenInfo, TokenValue};
use crate::util::StpUtil;

tokio::task_local! {
    static CURRENT: SaTokenContext;
}

/// 鉴权失败的原因 | Why authentication failed
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthFailureKind {
    /// 请求没有带 token | The request carries no token
    MissingToken,
    /// token 无效、过期、冻结、已下线，或账号未通过自定义校验
    /// The token is invalid, expired, frozen or revoked, or a custom check rejected the account
    InvalidToken,
    /// 已被踢下线 | The login was kicked out
    KickedOut,
    /// 已在其他设备登录而被顶下线 | The login was replaced by one on another device
    Replaced,
    /// 存储暂时不可用 | Storage is temporarily unavailable
    StorageUnavailable(String),
}

impl From<SaTokenError> for AuthFailureKind {
    fn from(error: SaTokenError) -> Self {
        match error {
            SaTokenError::AccountKickedOut => Self::KickedOut,
            SaTokenError::AccountReplaced => Self::Replaced,
            e if e.is_storage_error() => Self::StorageUnavailable(e.to_string()),
            _ => Self::InvalidToken,
        }
    }
}

impl From<&AuthFailureKind> for SaTokenError {
    fn from(failure: &AuthFailureKind) -> Self {
        match failure {
            AuthFailureKind::MissingToken | AuthFailureKind::InvalidToken => Self::NotLogin,
            AuthFailureKind::KickedOut => Self::AccountKickedOut,
            AuthFailureKind::Replaced => Self::AccountReplaced,
            AuthFailureKind::StorageUnavailable(message) => Self::StorageError(message.clone()),
        }
    }
}

/// 校验结果 | Outcome of validating the credentials
pub(crate) type AuthOutcome = Result<Arc<TokenInfo>, AuthFailureKind>;

/// HTTP Basic 与 Same-Token 校验所需的请求头 | Headers used by HTTP Basic and Same-Token checks
#[derive(Clone, Default)]
pub struct RequestAuthMeta {
    /// `Authorization` 头原文 | Raw `Authorization` header
    pub authorization: Option<String>,
    /// Same-Token 头的值，头名来自配置 | Value of the configured Same-Token header
    pub same_token: Option<String>,
}

crate::redact::redacted_debug!(RequestAuthMeta {} secret { authorization, same_token });

impl RequestAuthMeta {
    /// 从请求中读取 | Read from a request
    pub fn from_request<R: SaRequest>(req: &R, same_token_header: &str) -> Self {
        Self {
            authorization: req.header("Authorization").map(Cow::into_owned),
            same_token: req.header(same_token_header).map(Cow::into_owned),
        }
    }
}

/// 可变部分 | The mutable part
#[derive(Default)]
struct Scratch {
    switched_to: Option<String>,
    /// 本请求内登录态已变化，之后每次都回到存储校验
    /// The login changed during this request; validate against storage from now on
    distrusted: bool,
    /// 授权快照，键的第一部分区分数据源 | Grant snapshot; the first key part is the data source
    grants: HashMap<(u64, String), Arc<[String]>>,
}

struct Inner {
    manager: Option<SaTokenManager>,
    token: Option<TokenValue>,
    login_id: Option<String>,
    auth: OnceCell<AuthOutcome>,
    meta: RequestAuthMeta,
    scratch: Mutex<Scratch>,
}

/// 一次请求的上下文，克隆共享同一份数据，见[模块说明](self)。
/// Context of one request. Clones share the same data; see the [module docs](self).
#[derive(Clone)]
pub struct SaTokenContext {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for SaTokenContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SaTokenContext")
            .field("token", &self.inner.token)
            .field("auth", &self.inner.auth.get())
            .finish_non_exhaustive()
    }
}

impl Default for SaTokenContext {
    fn default() -> Self {
        Self::builder().build()
    }
}

impl SaTokenContext {
    /// 空上下文 | An empty context
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 手工构造上下文，用于测试或自行编写的中间件
    /// Build a context by hand, for tests or custom middleware
    pub fn builder() -> SaTokenContextBuilder {
        SaTokenContextBuilder::default()
    }

    // ==================== 建立与获取 | Establishing and reading ====================

    /// 在上下文中运行 `fut`；跨 `await` 和工作线程都有效。
    /// Run `fut` inside the context, across awaits and worker threads.
    pub async fn scope<F: Future>(ctx: Self, fut: F) -> F::Output {
        CURRENT.scope(ctx, fut).await
    }

    /// 在上下文中运行同步代码，主要用于测试 | Run synchronous code inside the context, mainly in tests
    pub fn sync_scope<R>(ctx: Self, f: impl FnOnce() -> R) -> R {
        CURRENT.sync_scope(ctx, f)
    }

    /// 当前请求的上下文 | Context of the current request
    #[must_use]
    pub fn try_current() -> Option<Self> {
        CURRENT.try_with(Clone::clone).ok()
    }

    /// 同 [`try_current`](Self::try_current) | Same as [`try_current`](Self::try_current)
    #[must_use]
    pub fn get_current() -> Option<Self> {
        Self::try_current()
    }

    // ==================== 请求信息 | Request information ====================

    /// 这次请求所属的 Manager；手工构造且未指定时为 `None`。
    /// The manager this request belongs to; `None` for hand-built contexts without one.
    #[must_use]
    pub fn manager(&self) -> Option<&SaTokenManager> {
        self.inner.manager.as_ref()
    }

    /// 请求携带的 token，不代表它有效 | Token sent with the request, valid or not
    #[must_use]
    pub fn token(&self) -> Option<TokenValue> {
        self.inner.token.clone()
    }

    /// 已捕获的请求头 | The captured headers
    #[must_use]
    pub fn auth_meta(&self) -> &RequestAuthMeta {
        &self.inner.meta
    }

    // ==================== 登录态 | Login ====================

    /// 当前登录。首次调用时校验 token，结果在整个请求内复用。
    ///
    /// 未登录返回 `NotLogin`，存储故障返回存储错误，两者不会混淆。
    ///
    /// The current login. The token is validated on first use and the outcome reused for the
    /// rest of the request. Returns `NotLogin` when not logged in and a storage error when
    /// storage failed, never one for the other.
    pub async fn require_login(&self) -> SaTokenResult<Arc<TokenInfo>> {
        if self.scratch().distrusted {
            return self.revalidate().await;
        }
        let outcome = self.inner.auth.get_or_init(|| self.authenticate()).await;
        // 等待期间可能已在本请求内登出 | It may have been logged out while this was waiting
        if self.scratch().distrusted {
            return self.revalidate().await;
        }
        outcome.as_ref().map(Arc::clone).map_err(SaTokenError::from)
    }

    /// 重新读取存储校验，不使用已有结果 | Validate against storage, ignoring the known outcome
    pub async fn revalidate(&self) -> SaTokenResult<Arc<TokenInfo>> {
        self.authenticate()
            .await
            .map_err(|failure| SaTokenError::from(&failure))
    }

    async fn authenticate(&self) -> AuthOutcome {
        let Some(token) = &self.inner.token else {
            return Err(AuthFailureKind::MissingToken);
        };
        let manager = self.manager_or_global()?;
        Ok(manager.authenticate(token).await?)
    }

    fn manager_or_global(&self) -> SaTokenResult<SaTokenManager> {
        match self.manager() {
            Some(manager) => Ok(manager.clone()),
            None => StpUtil::try_get_manager().cloned(),
        }
    }

    /// 要求当前账号拥有权限；账号体系取自 token。
    /// Require a permission of the current account; the login type comes from the token.
    pub async fn require_permission(&self, permission: &str) -> SaTokenResult<()> {
        let login = self.require_login().await?;
        self.manager_or_global()?
            .stp_logic(&login.login_type)
            .check_permission(&login.login_id, permission)
            .await
    }

    /// 要求当前账号拥有角色；账号体系取自 token。
    /// Require a role of the current account; the login type comes from the token.
    pub async fn require_role(&self, role: &str) -> SaTokenResult<()> {
        let login = self.require_login().await?;
        self.manager_or_global()?
            .stp_logic(&login.login_type)
            .check_role(&login.login_id, role)
            .await
    }

    /// 已经得到的校验结果，不访问存储；尚未校验时为 `None`。供同步的提取器使用。
    /// The outcome already known, without touching storage; `None` before validation. Meant
    /// for synchronous extractors.
    #[must_use]
    pub fn known_login(&self) -> Option<SaTokenResult<Arc<TokenInfo>>> {
        if self.scratch().distrusted {
            return Some(Err(SaTokenError::NotLogin));
        }
        let outcome = self.inner.auth.get()?;
        Some(outcome.as_ref().map(Arc::clone).map_err(SaTokenError::from))
    }

    /// 已经得到的登录信息；尚未校验、未通过或已在本请求内失效时为 `None`。
    /// The login if already established; `None` before validation, after a failure, or once
    /// it ended within this request.
    #[must_use]
    pub fn token_info(&self) -> Option<Arc<TokenInfo>> {
        if self.scratch().distrusted {
            return None;
        }
        self.inner.auth.get()?.as_ref().ok().cloned()
    }

    /// 已经得到的账号 ID，不受身份切换影响 | The established login id, unaffected by switching
    #[must_use]
    pub fn login_id(&self) -> Option<String> {
        self.token_info()
            .map(|info| info.login_id.to_string())
            .or_else(|| self.inner.login_id.clone())
    }

    /// 已知没有登录，或登录已在本请求内结束 | Known not to be logged in (any more)
    pub(crate) fn is_known_logged_out(&self) -> bool {
        self.inner.token.is_none()
            || self.scratch().distrusted
            || matches!(self.inner.auth.get(), Some(Err(_)))
    }

    /// 当前请求的账号体系；没有登录时为默认体系。
    /// Login type of the current request, the default one when not logged in.
    pub(crate) async fn current_login_type() -> Cow<'static, str> {
        let Some(ctx) = Self::try_current() else {
            return Cow::Borrowed(LOGIN_TYPE_DEFAULT);
        };
        // 登出之后仍按原账号体系解析 | Keep the login type even after logging out
        let known = ctx.inner.auth.get_or_init(|| ctx.authenticate()).await;
        known
            .as_ref()
            .map_or(Cow::Borrowed(LOGIN_TYPE_DEFAULT), |info| {
                Cow::Owned(info.login_type.to_string())
            })
    }

    /// 当前登录满足条件时，不再信任已有的校验结果。
    /// Stop trusting the known outcome if the current login matches.
    pub(crate) fn distrust_login(affected: impl FnOnce(&TokenInfo) -> bool) {
        if let Some(ctx) = Self::try_current()
            && let Some(info) = ctx.token_info()
            && affected(&info)
        {
            ctx.scratch().distrusted = true;
        }
    }

    // ==================== 身份切换 | Identity switching ====================

    /// 临时切换到的账号 | The account switched to
    #[must_use]
    pub fn switch_login_id(&self) -> Option<String> {
        self.scratch().switched_to.clone()
    }

    pub(crate) fn set_switch(&self, login_id: Option<String>) {
        self.scratch().switched_to = login_id;
    }

    // ==================== 授权快照 | Grant snapshot ====================

    pub(crate) fn cached_grants(&self, source: u64, key: &str) -> Option<Arc<[String]>> {
        let key = (source, key.to_string());
        self.scratch().grants.get(&key).cloned()
    }

    pub(crate) fn cache_grants(&self, source: u64, key: String, value: Arc<[String]>) {
        self.scratch().grants.insert((source, key), value);
    }

    pub(crate) fn forget_grants(&self, source: u64, affected: impl Fn(&str) -> bool) {
        self.scratch()
            .grants
            .retain(|(owner, key), _| *owner != source || !affected(key));
    }

    /// 锁只在本模块的同步代码里短暂持有 | Only ever held briefly by synchronous code in here
    fn scratch(&self) -> MutexGuard<'_, Scratch> {
        self.inner
            .scratch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// [`SaTokenContext`] 构建器 | Builder for [`SaTokenContext`]
#[derive(Default)]
#[must_use = "a builder does nothing until it is built"]
pub struct SaTokenContextBuilder {
    manager: Option<SaTokenManager>,
    token: Option<TokenValue>,
    login_id: Option<String>,
    outcome: Option<AuthOutcome>,
    meta: RequestAuthMeta,
    switched_to: Option<String>,
}

impl std::fmt::Debug for SaTokenContextBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SaTokenContextBuilder")
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}

impl SaTokenContextBuilder {
    /// 请求所属的 Manager，未指定时使用全局实例
    /// The manager of this request; the global instance is used if unset
    pub fn manager(mut self, manager: SaTokenManager) -> Self {
        self.manager = Some(manager);
        self
    }

    /// 请求携带的 token；首次用到登录态时才校验
    /// Token sent with the request, validated when the login is first needed
    pub fn token(mut self, token: TokenValue) -> Self {
        self.token = Some(token);
        self
    }

    /// 已经校验过的登录。**会被直接信任**，只能传入 `authenticate` 的结果。
    /// An already validated login. It is **trusted as is**: only pass what `authenticate`
    /// returned.
    pub fn token_info(mut self, info: Arc<TokenInfo>) -> Self {
        self.token.get_or_insert_with(|| info.token.clone());
        self.outcome = Some(Ok(info));
        self
    }

    /// 账号 ID，仅供 [`SaTokenContext::login_id`] 显示，不代表已登录
    /// Login id reported by [`SaTokenContext::login_id`]; does not count as being logged in
    pub fn login_id(mut self, login_id: impl Into<String>) -> Self {
        self.login_id = Some(login_id.into());
        self
    }

    /// 初始的身份切换 | Initial identity switch
    pub fn switch_login_id(mut self, login_id: impl Into<String>) -> Self {
        self.switched_to = Some(login_id.into());
        self
    }

    /// 已捕获的请求头 | The captured headers
    pub fn auth_meta(mut self, meta: RequestAuthMeta) -> Self {
        self.meta = meta;
        self
    }

    pub(crate) fn outcome(mut self, outcome: Option<AuthOutcome>) -> Self {
        self.outcome = outcome;
        self
    }

    /// 完成构建 | Finish building
    #[must_use]
    pub fn build(self) -> SaTokenContext {
        SaTokenContext {
            inner: Arc::new(Inner {
                manager: self.manager,
                token: self.token,
                login_id: self.login_id,
                auth: OnceCell::new_with(self.outcome),
                meta: self.meta,
                scratch: Mutex::new(Scratch {
                    switched_to: self.switched_to,
                    ..Scratch::default()
                }),
            }),
        }
    }
}
