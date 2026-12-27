//! [`StpUtil`]：静态门面，只做转发。
//!
//! 每次调用先取请求上下文所属的 Manager，没有上下文才用全局实例；账号体系同样取自当前
//! 登录，没有登录时为默认体系。要操作其他账号体系，用 [`StpUtil::stp_logic`]。
//!
//! [`StpUtil`], a static facade that only forwards. Every call uses the manager of the current
//! request and falls back to the global one outside a request. The login type likewise comes
//! from the current login, else the default one; use [`StpUtil::stp_logic`] for another.
//!
//! ```rust,ignore
//! let token = StpUtil::login("user_123").await?;
//! StpUtil::stp_logic("admin")?.login("root").await?;
//! ```

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use sa_token_adapter::context::SaResponse;

use crate::context::SaTokenContext;
use crate::disable::{DEFAULT_DISABLE_SERVICE, MIN_DISABLE_LEVEL};
use crate::error::{SaTokenError, SaTokenResult};
use crate::event::{SaTokenEventBus, SaTokenListener};
use crate::manager::SaTokenManager;
use crate::same_token::SameTokenManager;
use crate::service::LoginRequest;
use crate::session::{IssuedLogin, SaSession, SaTerminalInfo};
use crate::sign::RequestSign;
use crate::stp_logic::SaLogic;
use crate::temp_token::{DEFAULT_NAMESPACE, TempTokenManager, TempTokenRecord};
use crate::token::{TokenInfo, TokenValue};

mod token_builder;

pub use token_builder::TokenBuilder;

static GLOBAL_MANAGER: OnceLock<SaTokenManager> = OnceLock::new();

/// 可以作为登录 ID 的类型：字符串和整数 | Types usable as a login id: strings and integers
pub trait LoginId {
    /// 登录 ID，字符串不复制 | The login id; strings are borrowed
    fn as_login_id(&self) -> Cow<'_, str>;

    /// 登录 ID 的副本 | The login id as an owned string
    fn to_login_id(&self) -> String {
        self.as_login_id().into_owned()
    }
}

impl LoginId for str {
    fn as_login_id(&self) -> Cow<'_, str> {
        Cow::Borrowed(self)
    }
}

impl LoginId for String {
    fn as_login_id(&self) -> Cow<'_, str> {
        Cow::Borrowed(self)
    }
}

impl<T: LoginId + ?Sized> LoginId for &T {
    fn as_login_id(&self) -> Cow<'_, str> {
        (**self).as_login_id()
    }
}

macro_rules! impl_login_id_display {
    ($($t:ty),*) => {$(
        impl LoginId for $t {
            fn as_login_id(&self) -> Cow<'_, str> {
                Cow::Owned(self.to_string())
            }
        }
    )*};
}
impl_login_id_display!(i32, i64, u32, u64, i16, u16, isize, usize);

/// 静态门面，见[模块说明](self) | Static facade, see the [module docs](self)
#[derive(Debug)]
pub struct StpUtil;

// ==================== 实例 | Instances ====================

impl StpUtil {
    /// 安装全局实例；已经安装过时返回 `AlreadyInitialized`。
    /// Install the global instance; fails with `AlreadyInitialized` if there is one.
    pub fn try_init_manager(manager: SaTokenManager) -> SaTokenResult<()> {
        GLOBAL_MANAGER
            .set(manager)
            .map_err(|_| SaTokenError::AlreadyInitialized)
    }

    /// 安装全局实例；已经安装过时 panic | Install the global instance; panics if there is one
    #[deprecated(since = "0.2.0", note = "use `try_init_manager`")]
    #[expect(clippy::panic, reason = "documented behaviour of a deprecated API")]
    pub fn init_manager(manager: SaTokenManager) {
        Self::try_init_manager(manager).unwrap_or_else(|e| panic!("{e}"));
    }

    /// 全局实例 | The global instance
    pub fn try_get_manager() -> SaTokenResult<&'static SaTokenManager> {
        GLOBAL_MANAGER.get().ok_or(SaTokenError::NotInitialized)
    }

    /// 当前请求所属的实例，没有请求上下文时为全局实例
    /// The instance of the current request, or the global one outside a request
    pub fn current_manager() -> SaTokenResult<SaTokenManager> {
        if let Some(manager) = SaTokenContext::try_current().and_then(|c| c.manager().cloned()) {
            return Ok(manager);
        }
        Self::try_get_manager().cloned()
    }

    /// 指定账号体系的门面 | Facade for a specific login type
    pub fn stp_logic(login_type: &str) -> SaTokenResult<SaLogic> {
        Ok(Self::current_manager()?.stp_logic(login_type))
    }

    /// 当前账号体系的门面 | Facade for the current login type
    async fn logic() -> SaTokenResult<SaLogic> {
        let manager = Self::current_manager()?;
        Ok(manager.stp_logic(&SaTokenContext::current_login_type().await))
    }

    /// 全局实例的事件总线，未安装时为 `None`
    /// Event bus of the global instance, `None` when not installed
    #[must_use]
    pub fn event_bus() -> Option<&'static SaTokenEventBus> {
        GLOBAL_MANAGER.get().map(SaTokenManager::event_bus)
    }

    /// 在全局实例上注册监听器；未安装时不做任何事。
    /// Register a listener on the global instance; does nothing when none is installed.
    pub fn register_listener(listener: Arc<dyn SaTokenListener>) {
        if let Some(bus) = Self::event_bus() {
            bus.register(listener);
        }
    }
}

// ==================== 登录与 token | Logins and tokens ====================

impl StpUtil {
    /// 登录默认账号体系；ID 可以是字符串或整数。
    /// Log in to the default login type; the id may be a string or an integer.
    pub async fn login(login_id: impl LoginId) -> SaTokenResult<TokenValue> {
        Self::current_manager()?.login(login_id.to_login_id()).await
    }

    /// 登录并附带数据 | Log in with extra data
    pub async fn login_with_extra(
        login_id: impl LoginId,
        extra_data: serde_json::Value,
    ) -> SaTokenResult<TokenValue> {
        let request = LoginRequest::new(login_id.to_login_id()).extra_data(extra_data);
        Ok(Self::issue(request).await?.token().clone())
    }

    /// 按完整参数登录，返回 access token 与 refresh token
    /// Log in with full options; returns the access and refresh tokens
    pub async fn issue(request: LoginRequest) -> SaTokenResult<IssuedLogin> {
        Self::current_manager()?.issue(request).await
    }

    /// 链式设置登录参数 | Set login options in a chain
    ///
    /// ```rust,ignore
    /// let token = StpUtil::builder("user_123")
    ///     .device("pc")
    ///     .login_type("admin")
    ///     .login::<&str>(None)
    ///     .await?;
    /// ```
    pub fn builder(login_id: impl LoginId) -> TokenBuilder {
        TokenBuilder::new(login_id.to_login_id())
    }

    /// 用 refresh token 换新的 access token，旧的随即失效。
    /// Exchange a refresh token for a new access token; the old one stops working.
    pub async fn refresh(refresh_token: &str) -> SaTokenResult<IssuedLogin> {
        Self::current_manager()?.refresh(refresh_token).await
    }

    /// 登出 token | Log out a token
    pub async fn logout(token: &TokenValue) -> SaTokenResult<()> {
        Self::current_manager()?.logout(token).await
    }

    /// 踢下线单个 token | Kick out a single token
    pub async fn kick_out_by_token(token: &TokenValue) -> SaTokenResult<()> {
        Self::current_manager()?.kick_out_by_token(token).await
    }

    /// 逐个踢下线，返回每个账号的结果 | Kick out several accounts, with one result each
    #[expect(clippy::future_not_send, reason = "Send whenever `T: Sync`")]
    pub async fn kick_out_batch<T: LoginId>(
        login_ids: &[T],
    ) -> SaTokenResult<Vec<Result<(), SaTokenError>>> {
        let logic = Self::logic().await?;
        let mut results = Vec::with_capacity(login_ids.len());
        for login_id in login_ids {
            results.push(logic.kick_out(&login_id.as_login_id()).await);
        }
        Ok(results)
    }

    /// token 是否有效；存储故障时视为无效 | Whether a token is valid; `false` on storage failure
    pub async fn is_login(token: &TokenValue) -> bool {
        match Self::current_manager() {
            Ok(manager) => manager.is_valid(token).await,
            Err(_) => false,
        }
    }

    /// 账号是否有有效登录 | Whether an account has a valid login
    pub async fn is_login_by_login_id(login_id: impl LoginId) -> bool {
        Self::get_token_by_login_id(login_id).await.is_ok()
    }

    /// token 无效时返回 `NotLogin`，存储故障原样返回。
    /// Fail with `NotLogin` when the token is invalid; storage failures are returned as such.
    pub async fn check_login(token: &TokenValue) -> SaTokenResult<()> {
        as_login_check(Self::current_manager()?.authenticate(token).await)
    }

    /// 校验并读取 token 信息 | Validate a token and read its info
    pub async fn get_token_info(token: &TokenValue) -> SaTokenResult<TokenInfo> {
        Self::current_manager()?.get_token_info(token).await
    }

    /// token 对应的账号 ID | Login id a token belongs to
    pub async fn get_login_id(token: &TokenValue) -> SaTokenResult<String> {
        let info = Self::current_manager()?.authenticate(token).await?;
        Ok(info.login_id.to_string())
    }

    /// token 对应的账号 ID，无效时返回 `default` | Login id of a token, `default` when invalid
    pub async fn get_login_id_or_default(token: &TokenValue, default: impl Into<String>) -> String {
        Self::get_login_id(token)
            .await
            .unwrap_or_else(|_| default.into())
    }

    /// token 的剩余秒数，永久时为 `None` | Seconds left, `None` when permanent
    pub async fn get_token_timeout(token: &TokenValue) -> SaTokenResult<Option<i64>> {
        let info = Self::current_manager()?.authenticate(token).await?;
        Ok(info
            .expire_time
            .map(|at| at.signed_duration_since(chrono::Utc::now()).num_seconds()))
    }

    /// 见 [`SaTokenManager::renew_timeout`] | See [`SaTokenManager::renew_timeout`]
    pub async fn renew_timeout(token: &TokenValue, timeout_seconds: i64) -> SaTokenResult<()> {
        Self::current_manager()?
            .renew_timeout(token, timeout_seconds)
            .await
    }

    /// 见 [`SaTokenManager::update_active_timeout`]
    /// See [`SaTokenManager::update_active_timeout`]
    pub async fn update_active_timeout(token: &TokenValue, seconds: i64) -> SaTokenResult<()> {
        Self::current_manager()?
            .update_active_timeout(token, seconds)
            .await
    }

    /// 替换 token 附带的数据 | Replace the data attached to a token
    pub async fn set_extra_data(
        token: &TokenValue,
        extra_data: serde_json::Value,
    ) -> SaTokenResult<()> {
        Self::current_manager()?
            .update_extra_data(token, extra_data)
            .await
    }

    /// token 附带的数据 | Data attached to a token
    pub async fn get_extra_data(token: &TokenValue) -> SaTokenResult<Option<serde_json::Value>> {
        Ok(Self::get_token_info(token).await?.extra_data)
    }

    /// token 对应的终端 | The terminal a token belongs to
    pub async fn get_terminal_info_by_token(
        token: &TokenValue,
    ) -> SaTokenResult<Option<SaTerminalInfo>> {
        Self::current_manager()?
            .get_terminal_info_by_token(token)
            .await
    }

    /// 把字符串包装为 token，不会登录 | Wrap a string as a token; does not log in
    pub fn create_token(token_value: impl Into<String>) -> TokenValue {
        TokenValue::new(token_value.into())
    }

    /// token 长度是否合格，不检查是否存在 | Whether a token is long enough; not whether it exists
    #[must_use]
    pub fn is_valid_token_format(token: &str) -> bool {
        token.len() >= 16
    }

    /// 开启 `is_write_cookie` 时写入 token Cookie
    /// Write the token cookie if `is_write_cookie` is on
    pub fn write_token_cookie<R: SaResponse>(res: &mut R, token: &TokenValue) -> SaTokenResult<()> {
        crate::token_io::write_token_cookie(res, token, Self::current_manager()?.config());
        Ok(())
    }

    /// 开启 `is_write_cookie` 时清除 token Cookie
    /// Clear the token cookie if `is_write_cookie` is on
    pub fn delete_token_cookie<R: SaResponse>(res: &mut R) -> SaTokenResult<()> {
        crate::token_io::delete_token_cookie(res, Self::current_manager()?.config());
        Ok(())
    }
}

/// 把“token 无效”统一为 `NotLogin`，保留存储故障
/// Report any invalid token as `NotLogin` while keeping storage failures
fn as_login_check(result: SaTokenResult<Arc<TokenInfo>>) -> SaTokenResult<()> {
    match result {
        Ok(_) => Ok(()),
        Err(e) if e.is_storage_error() => Err(e),
        Err(_) => Err(SaTokenError::NotLogin),
    }
}

// ==================== 当前请求 | The current request ====================

impl StpUtil {
    fn context() -> SaTokenResult<SaTokenContext> {
        SaTokenContext::try_current().ok_or(SaTokenError::NotLogin)
    }

    /// 当前请求的 token，不代表它有效 | Token of the current request, valid or not
    pub fn get_token_value() -> SaTokenResult<TokenValue> {
        Self::context()?.token().ok_or(SaTokenError::NotLogin)
    }

    /// 登出当前请求的 token | Log out the token of the current request
    pub async fn logout_current() -> SaTokenResult<()> {
        Self::logout(&Self::get_token_value()?).await
    }

    /// 同步判断，不访问存储：已知未登录时为 `false`；token 尚未校验时为 `true`。
    /// 需要确定结果时用 [`is_login_current_async`](Self::is_login_current_async)。
    ///
    /// Synchronous and without storage access: `false` when known not to be logged in, `true`
    /// for a token that has not been validated yet. Use
    /// [`is_login_current_async`](Self::is_login_current_async) for a definite answer.
    #[must_use]
    pub fn is_login_current() -> bool {
        Self::context().is_ok_and(|ctx| !ctx.is_known_logged_out())
    }

    /// [`is_login_current`](Self::is_login_current) 为 `false` 时返回 `NotLogin`
    /// Fail with `NotLogin` when [`is_login_current`](Self::is_login_current) is `false`
    pub fn check_login_current() -> SaTokenResult<()> {
        if Self::is_login_current() {
            Ok(())
        } else {
            Err(SaTokenError::NotLogin)
        }
    }

    /// 要求当前请求已登录。
    ///
    /// 每个请求只校验一次 token，之后复用结果。因此**其他请求**发起的踢下线要到下一次
    /// 请求才生效，本请求内的登出立即生效。长连接、长任务用
    /// [`recheck_login`](Self::recheck_login)。
    ///
    /// Require the current request to be logged in. The token is validated once per request
    /// and the outcome reused, so a kick issued by *another* request takes effect on the next
    /// request, while a logout within this one applies at once. Long-lived handlers should
    /// use [`recheck_login`](Self::recheck_login).
    pub async fn check_login_current_async() -> SaTokenResult<()> {
        as_login_check(Self::context()?.require_login().await)
    }

    /// 重新读取存储校验当前登录 | Validate the current login against storage again
    pub async fn recheck_login() -> SaTokenResult<()> {
        as_login_check(Self::context()?.revalidate().await)
    }

    /// 当前请求是否已登录；存储故障时为 `false`
    /// Whether the current request is logged in; `false` on storage failure
    pub async fn is_login_current_async() -> bool {
        Self::check_login_current_async().await.is_ok()
    }

    /// 当前账号 ID；身份切换期间为切换到的账号。
    /// Current login id; the account switched to while an identity switch is active.
    pub async fn get_login_id_as_string() -> SaTokenResult<String> {
        let ctx = Self::context()?;
        if let Some(switched) = ctx.switch_login_id() {
            return Ok(switched);
        }
        Ok(ctx.require_login().await?.login_id.to_string())
    }

    /// 当前账号 ID，解析为整数 | Current login id parsed as an integer
    pub async fn get_login_id_as_long() -> SaTokenResult<i64> {
        Self::get_login_id_as_string()
            .await?
            .parse()
            .map_err(|_| SaTokenError::LoginIdNotNumber)
    }

    /// 当前登录的 token 信息。同步方法，只返回已经校验过的结果；排除路径上关闭了软登录时，
    /// 先调用 [`check_login_current_async`](Self::check_login_current_async)。
    ///
    /// Token info of the current login. Synchronous, so it only returns an outcome that is
    /// already known; on excluded paths without soft login, call
    /// [`check_login_current_async`](Self::check_login_current_async) first.
    pub fn get_token_info_current() -> SaTokenResult<Arc<TokenInfo>> {
        Self::context()?.token_info().ok_or(SaTokenError::NotLogin)
    }

    /// 要求当前登录的设备类型等于 `expected`，区分大小写
    /// Require the current login's device type to equal `expected`, case-sensitively
    pub async fn check_current_terminal(expected: &str) -> SaTokenResult<()> {
        Self::check_login_current_async().await?;
        let terminal = Self::get_terminal_info_by_token(&Self::get_token_value()?).await?;
        let actual = terminal.map_or_default(|t| t.device_type);
        if actual == expected {
            Ok(())
        } else {
            Err(SaTokenError::TerminalDenied {
                expected: expected.to_string(),
                actual,
            })
        }
    }

    /// 在本请求内临时切换账号；没有请求上下文时不做任何事。
    /// Switch identity for the rest of this request; does nothing outside a request.
    pub fn switch_to(login_id: impl LoginId) {
        if let Some(ctx) = SaTokenContext::try_current() {
            ctx.set_switch(Some(login_id.to_login_id()));
        }
    }

    /// 结束身份切换 | End the identity switch
    pub fn end_switch() {
        if let Some(ctx) = SaTokenContext::try_current() {
            ctx.set_switch(None);
        }
    }

    /// 是否处于身份切换中 | Whether an identity switch is active
    #[must_use]
    pub fn is_switch() -> bool {
        Self::get_switch_login_id().is_some()
    }

    /// 切换到的账号 | The account switched to
    #[must_use]
    pub fn get_switch_login_id() -> Option<String> {
        SaTokenContext::try_current()?.switch_login_id()
    }

    /// 为当前 token 开启二级认证，见 [`SaTokenManager::open_safe`]
    /// Open secondary authentication, see [`SaTokenManager::open_safe`]
    pub async fn open_safe(service: &str, safe_time: i64) -> SaTokenResult<()> {
        Self::current_manager()?
            .open_safe(&Self::get_token_value()?, service, safe_time)
            .await
    }

    /// 当前 token 是否已通过二级认证 | Whether the current token passed secondary authentication
    pub async fn is_safe(service: &str) -> SaTokenResult<bool> {
        Self::current_manager()?
            .is_safe(&Self::get_token_value()?, service)
            .await
    }

    /// 要求当前 token 已通过二级认证 | Require secondary authentication of the current token
    pub async fn check_safe(service: &str) -> SaTokenResult<()> {
        Self::current_manager()?
            .check_safe(&Self::get_token_value()?, service)
            .await
    }

    /// 关闭当前 token 的二级认证 | Close secondary authentication of the current token
    pub async fn close_safe(service: &str) -> SaTokenResult<()> {
        Self::current_manager()?
            .close_safe(&Self::get_token_value()?, service)
            .await
    }

    /// 当前请求的 Token-Session | Token session of the current request
    pub async fn get_token_session_current() -> SaTokenResult<SaSession> {
        Self::get_token_session(&Self::get_token_value()?).await
    }

    /// 见 [`SaTokenManager::get_token_session`] | See [`SaTokenManager::get_token_session`]
    pub async fn get_token_session(token: &TokenValue) -> SaTokenResult<SaSession> {
        Self::current_manager()?.get_token_session(token).await
    }

    /// 保存 Token-Session | Save a token session
    pub async fn save_token_session(token: &TokenValue, session: &SaSession) -> SaTokenResult<()> {
        Self::current_manager()?
            .save_token_session(token, session)
            .await
    }

    /// 删除 Token-Session | Delete a token session
    pub async fn delete_token_session(token: &TokenValue) -> SaTokenResult<()> {
        Self::current_manager()?.delete_token_session(token).await
    }

    /// 校验当前请求的 HTTP Basic 凭据，`account` 格式为 `user:password`，为空时取配置
    /// `http_basic`。
    ///
    /// Check the HTTP Basic credentials of the current request. `account` is
    /// `user:password`; the `http_basic` setting is used when it is empty.
    pub fn check_http_basic(realm: &str, account: &str) -> SaTokenResult<()> {
        let ctx = SaTokenContext::try_current();
        let configured = Self::current_manager()
            .map_or_else(|_| String::new(), |m| m.config().guard.http_basic.clone());
        let expected = if account.is_empty() {
            &configured
        } else {
            account
        };
        let header = ctx
            .as_ref()
            .and_then(|c| c.auth_meta().authorization.as_deref());
        crate::http_basic::verify(header, realm, expected)
    }

    /// 校验当前请求带来的 Same-Token | Check the Same-Token sent with the current request
    pub async fn check_same_token_current() -> SaTokenResult<()> {
        let ctx = SaTokenContext::try_current();
        let token = ctx
            .as_ref()
            .and_then(|c| c.auth_meta().same_token.as_deref());
        Self::check_same_token(token.unwrap_or_default()).await
    }

    /// 在 `future` 期间，同一账号的权限和角色只读取一次。请求上下文中本来就如此，
    /// 此方法用于后台任务等没有上下文的场合。
    ///
    /// Read each account's permissions and roles only once while `future` runs. Requests
    /// already behave this way; use it in background jobs, which have no context.
    pub async fn with_grant_scope<F: Future>(future: F) -> F::Output {
        let ctx = SaTokenContext::try_current().unwrap_or_default();
        SaTokenContext::scope(ctx, future).await
    }
}

// ==================== 按账号操作 | Per-account operations ====================

/// 转发到当前账号体系的 [`SaLogic`] | Forward to the [`SaLogic`] of the current login type
macro_rules! forward {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        impl StpUtil {$(
            #[doc = concat!(
                "见 [`SaLogic::", stringify!($name), "`] | See [`SaLogic::", stringify!($name), "`]"
            )]
            pub async fn $name(login_id: impl LoginId $(, $arg: $ty)*) -> SaTokenResult<$ret> {
                Self::logic()
                    .await?
                    .$name(&login_id.as_login_id() $(, $arg)*)
                    .await
            }
        )*}
    };
}

forward! {
    kick_out() -> ();
    logout_by_login_id() -> ();
    get_token_by_login_id() -> TokenValue;
    get_all_tokens_by_login_id() -> Vec<TokenValue>;
    get_session() -> SaSession;
    delete_session() -> ();
    get_terminal_list(device_type: Option<&str>) -> Vec<SaTerminalInfo>;
    get_token_value_list_by_login_id(device_type: Option<&str>) -> Vec<String>;

    set_permissions(permissions: Vec<String>) -> ();
    add_permission(permission: impl Into<String> + Send) -> ();
    remove_permission(permission: &str) -> ();
    clear_permissions() -> ();
    check_permission(permission: &str) -> ();
    check_all_permissions(permissions: &[&str]) -> ();
    check_any_permission(permissions: &[&str]) -> ();

    set_roles(roles: Vec<String>) -> ();
    add_role(role: impl Into<String> + Send) -> ();
    remove_role(role: &str) -> ();
    clear_roles() -> ();
    check_role(role: &str) -> ();
    check_all_roles(roles: &[&str]) -> ();
    check_any_role(roles: &[&str]) -> ();
    check_permission_or_role(permissions: &[&str], roles: &[&str]) -> ();

    disable(time: i64) -> ();
    disable_level(service: &str, level: i32, time: i64) -> ();
    get_disable_level(service: &str) -> i32;
    check_disable() -> ();
    check_disable_level(service: &str, level: i32) -> ();
    untie_disable(service: &str) -> ();
}

/// 判断类方法：出错时记录日志并按“没有”处理
/// Predicates: errors are logged and count as "no"
macro_rules! forward_predicate {
    ($($name:ident($arg:ident: $ty:ty);)*) => {
        impl StpUtil {$(
            #[doc = concat!(
                "见 [`SaLogic::", stringify!($name), "`]；出错时返回 `false`。",
                "See [`SaLogic::", stringify!($name), "`]; `false` on errors."
            )]
            pub async fn $name(login_id: impl LoginId, $arg: $ty) -> bool {
                let login_id = login_id.as_login_id();
                let result = async { Self::logic().await?.$name(&login_id, $arg).await }.await;
                or_default(result, &login_id)
            }
        )*}
    };
}

forward_predicate! {
    has_permission(permission: &str);
    has_all_permissions(permissions: &[&str]);
    has_any_permission(permissions: &[&str]);
    has_role(role: &str);
    has_all_roles(roles: &[&str]);
    has_any_role(roles: &[&str]);
}

fn or_default<T: Default>(result: SaTokenResult<T>, login_id: &str) -> T {
    result.unwrap_or_else(|error| {
        tracing::warn!(%error, login_id, "failed to load grants, treating them as empty");
        T::default()
    })
}

impl StpUtil {
    /// 权限列表 | Permissions of an account
    pub async fn try_get_permissions(login_id: impl LoginId) -> SaTokenResult<Vec<String>> {
        Self::logic()
            .await?
            .get_permissions(&login_id.as_login_id())
            .await
    }

    /// 权限列表；出错时记录日志并返回空列表 | Permissions; errors are logged and yield an empty list
    pub async fn get_permissions(login_id: impl LoginId) -> Vec<String> {
        let login_id = login_id.as_login_id();
        or_default(Self::try_get_permissions(&*login_id).await, &login_id)
    }

    /// 角色列表 | Roles of an account
    pub async fn try_get_roles(login_id: impl LoginId) -> SaTokenResult<Vec<String>> {
        Self::logic()
            .await?
            .get_roles(&login_id.as_login_id())
            .await
    }

    /// 角色列表；出错时记录日志并返回空列表 | Roles; errors are logged and yield an empty list
    pub async fn get_roles(login_id: impl LoginId) -> Vec<String> {
        let login_id = login_id.as_login_id();
        or_default(Self::try_get_roles(&*login_id).await, &login_id)
    }

    /// 某项服务被封禁时报错 | Fail when a service is banned
    pub async fn check_disable_service(login_id: impl LoginId, service: &str) -> SaTokenResult<()> {
        Self::check_disable_level(login_id, service, MIN_DISABLE_LEVEL).await
    }

    /// 任一服务被封禁时报错 | Fail when any of the services is banned
    pub async fn check_disable_services(
        login_id: impl LoginId,
        services: &[&str],
    ) -> SaTokenResult<()> {
        Self::logic()
            .await?
            .check_disable_services(&login_id.as_login_id(), services, MIN_DISABLE_LEVEL)
            .await
    }

    /// 账号的登录是否被封禁 | Whether the account is banned from logging in
    pub async fn is_disable(login_id: impl LoginId) -> SaTokenResult<bool> {
        Self::logic()
            .await?
            .is_disable_level(
                &login_id.as_login_id(),
                DEFAULT_DISABLE_SERVICE,
                MIN_DISABLE_LEVEL,
            )
            .await
    }

    /// 保存账号 Session，按 Session 自身的 id 定位账号
    /// Save an account session; the account is taken from the session's own id
    pub async fn save_session(session: &SaSession) -> SaTokenResult<()> {
        Self::current_manager()?.save_session(session).await
    }

    /// 在账号 Session 中写入一个值 | Store one value in the account session
    pub async fn set_session_value<T: serde::Serialize + Send>(
        login_id: impl LoginId,
        key: &str,
        value: T,
    ) -> SaTokenResult<()> {
        let value = serde_json::to_value(value)?;
        let logic = Self::logic().await?;
        let login_id = login_id.as_login_id();
        let mut session = logic.get_session(&login_id).await?;
        session.set(key, value)?;
        logic.save_session(&login_id, &session).await
    }

    /// 从账号 Session 中读取一个值 | Read one value from the account session
    pub async fn get_session_value<T: serde::de::DeserializeOwned>(
        login_id: impl LoginId,
        key: &str,
    ) -> SaTokenResult<Option<T>> {
        Ok(Self::get_session(login_id).await?.get(key))
    }
}

// ==================== 签名与临时 token | Signing and temporary tokens ====================

impl StpUtil {
    /// 用配置的 `sign_secret_key` 创建签名器，未配置时报错
    /// Create a signer from `sign_secret_key`, failing when it is not configured
    pub fn request_sign() -> SaTokenResult<RequestSign> {
        let manager = Self::current_manager()?;
        let config = manager.config();
        let secret = config
            .guard
            .sign_secret_key
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SaTokenError::ConfigError("sign_secret_key is not configured".into()))?;
        Ok(RequestSign::new(secret, config.guard.sign_window_secs).with_dao(manager.dao().clone()))
    }

    /// 为参数加上 `timestamp`、`nonce` 和 `sign`
    /// Add `timestamp`, `nonce` and `sign` to the parameters
    #[expect(
        clippy::unused_async,
        reason = "public API, kept async for compatibility"
    )]
    pub async fn sign_params(
        params: BTreeMap<String, String>,
    ) -> SaTokenResult<BTreeMap<String, String>> {
        Self::request_sign()?.create_signed(params)
    }

    /// 校验参数中的 `sign` | Verify the `sign` among the parameters
    pub async fn check_sign(params: &BTreeMap<String, String>) -> SaTokenResult<()> {
        let sign = params.get("sign").ok_or(SaTokenError::SignInvalid)?;
        Self::request_sign()?.verify_params(params, sign).await
    }

    /// Same-Token 的读写入口 | Access to the Same-Token
    pub fn same_token() -> SaTokenResult<SameTokenManager> {
        Ok(SameTokenManager::new(
            Self::current_manager()?.dao().clone(),
        ))
    }

    /// 见 [`SameTokenManager::get`] | See [`SameTokenManager::get`]
    pub async fn get_same_token() -> SaTokenResult<String> {
        Self::same_token()?.get().await
    }

    /// 见 [`SameTokenManager::refresh`] | See [`SameTokenManager::refresh`]
    pub async fn refresh_same_token() -> SaTokenResult<String> {
        Self::same_token()?.refresh().await
    }

    /// 见 [`SameTokenManager::check`] | See [`SameTokenManager::check`]
    pub async fn check_same_token(token: &str) -> SaTokenResult<()> {
        Self::same_token()?.check(token).await
    }

    fn temp_tokens() -> SaTokenResult<TempTokenManager> {
        Ok(TempTokenManager::new(
            Self::current_manager()?.dao().clone(),
        ))
    }

    /// 在默认命名空间创建临时 token | Create a temporary token in the default namespace
    pub async fn create_temp_token(
        value: impl Into<String> + Send,
        timeout_secs: i64,
    ) -> SaTokenResult<String> {
        let value = serde_json::Value::String(value.into());
        Self::temp_tokens()?
            .create(DEFAULT_NAMESPACE, value, timeout_secs, false)
            .await
    }

    /// 解析默认命名空间的临时 token | Parse a temporary token of the default namespace
    pub async fn parse_temp_token(token: &str) -> SaTokenResult<TempTokenRecord> {
        Self::temp_tokens()?.parse(DEFAULT_NAMESPACE, token).await
    }

    /// 删除默认命名空间的临时 token | Delete a temporary token of the default namespace
    pub async fn delete_temp_token(token: &str) -> SaTokenResult<()> {
        Self::temp_tokens()?.delete(DEFAULT_NAMESPACE, token).await
    }
}

// ==================== 已弃用 | Deprecated ====================

macro_rules! deprecated_with_type {
    ($($name:ident => $target:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        #[allow(missing_docs, reason = "the deprecation note is the documentation")]
        impl StpUtil {$(
            #[deprecated(
                since = "0.3.0",
                note = "use the same method of `StpUtil::stp_logic(login_type)?`"
            )]
            pub async fn $name(
                login_type: &str,
                login_id: impl LoginId
                $(, $arg: $ty)*
            ) -> SaTokenResult<$ret> {
                Self::stp_logic(login_type)?
                    .$target(&login_id.as_login_id() $(, $arg)*)
                    .await
            }
        )*}
    };
}

deprecated_with_type! {
    kick_out_with_type => kick_out() -> ();
    logout_by_login_id_with_type => logout_by_login_id() -> ();
    get_token_by_login_id_with_type => get_token_by_login_id() -> TokenValue;
    get_all_tokens_by_login_id_with_type => get_all_tokens_by_login_id() -> Vec<TokenValue>;
    get_session_with_type => get_session() -> SaSession;
    delete_session_with_type => delete_session() -> ();
    set_permissions_with_type => set_permissions(permissions: Vec<String>) -> ();
    add_permission_with_type => add_permission(permission: impl Into<String> + Send) -> ();
    remove_permission_with_type => remove_permission(permission: &str) -> ();
    clear_permissions_with_type => clear_permissions() -> ();
    try_get_permissions_with_type => get_permissions() -> Vec<String>;
    check_permission_with_type => check_permission(permission: &str) -> ();
    set_roles_with_type => set_roles(roles: Vec<String>) -> ();
    add_role_with_type => add_role(role: impl Into<String> + Send) -> ();
    remove_role_with_type => remove_role(role: &str) -> ();
    clear_roles_with_type => clear_roles() -> ();
    try_get_roles_with_type => get_roles() -> Vec<String>;
    check_role_with_type => check_role(role: &str) -> ();
    disable_with_type => disable(time: i64) -> ();
    get_disable_level_with_type => get_disable_level(service: &str) -> i32;
}

macro_rules! deprecated_predicate_with_type {
    ($($name:ident => $target:ident($arg:ident: $ty:ty);)*) => {
        #[allow(missing_docs, reason = "the deprecation note is the documentation")]
        impl StpUtil {$(
            #[deprecated(
                since = "0.3.0",
                note = "use the same method of `StpUtil::stp_logic(login_type)?`"
            )]
            pub async fn $name(login_type: &str, login_id: impl LoginId, $arg: $ty) -> bool {
                let login_id = login_id.as_login_id();
                let result =
                    async { Self::stp_logic(login_type)?.$target(&login_id, $arg).await }.await;
                or_default(result, &login_id)
            }
        )*}
    };
}

deprecated_predicate_with_type! {
    has_permission_with_type => has_permission(permission: &str);
    has_all_permissions_with_type => has_all_permissions(permissions: &[&str]);
    has_any_permission_with_type => has_any_permission(permissions: &[&str]);
    has_role_with_type => has_role(role: &str);
    has_all_roles_with_type => has_all_roles(roles: &[&str]);
    has_any_role_with_type => has_any_role(roles: &[&str]);
}

#[allow(missing_docs, reason = "the deprecation note is the documentation")]
impl StpUtil {
    #[deprecated(
        since = "0.3.0",
        note = "use `StpUtil::stp_logic(login_type)?.login(..)`"
    )]
    pub async fn login_with_type(
        login_id: impl LoginId,
        login_type: impl Into<String> + Send,
    ) -> SaTokenResult<TokenValue> {
        Self::stp_logic(&login_type.into())?
            .login(login_id.to_login_id())
            .await
    }

    #[deprecated(since = "0.3.0", note = "use `SaTokenManager::login`")]
    pub async fn login_with_manager(
        manager: &SaTokenManager,
        login_id: impl Into<String> + Send,
    ) -> SaTokenResult<TokenValue> {
        manager.login(login_id).await
    }

    #[deprecated(since = "0.3.0", note = "use `SaTokenManager::logout`")]
    pub async fn logout_with_manager(
        manager: &SaTokenManager,
        token: &TokenValue,
    ) -> SaTokenResult<()> {
        manager.logout(token).await
    }

    #[deprecated(since = "0.3.0", note = "use `SaTokenManager::kick_out`")]
    pub async fn kick_out_with_manager(
        manager: &SaTokenManager,
        login_type: &str,
        login_id: impl LoginId,
    ) -> SaTokenResult<()> {
        manager.kick_out(login_type, &login_id.as_login_id()).await
    }

    #[deprecated(since = "0.3.0", note = "use `SaTokenManager::is_valid`")]
    pub async fn is_login_with_manager(manager: &SaTokenManager, token: &TokenValue) -> bool {
        manager.is_valid(token).await
    }

    #[deprecated(since = "0.3.0", note = "use `logout`")]
    pub async fn logout_by_token(token: &TokenValue) -> SaTokenResult<()> {
        Self::logout(token).await
    }

    #[deprecated(since = "0.3.0", note = "use `has_all_permissions`")]
    pub async fn has_permissions_and(login_id: impl LoginId, permissions: &[&str]) -> bool {
        Self::has_all_permissions(login_id, permissions).await
    }

    #[deprecated(since = "0.3.0", note = "use `has_any_permission`")]
    pub async fn has_permissions_or(login_id: impl LoginId, permissions: &[&str]) -> bool {
        Self::has_any_permission(login_id, permissions).await
    }

    #[deprecated(since = "0.3.0", note = "use `has_all_roles`")]
    pub async fn has_roles_and(login_id: impl LoginId, roles: &[&str]) -> bool {
        Self::has_all_roles(login_id, roles).await
    }

    #[deprecated(since = "0.3.0", note = "use `has_any_role`")]
    pub async fn has_roles_or(login_id: impl LoginId, roles: &[&str]) -> bool {
        Self::has_any_role(login_id, roles).await
    }

    #[deprecated(since = "0.2.0", note = "`SaLogic` needs no registration")]
    pub fn put_stp_logic(_logic: SaLogic) {}

    #[deprecated(since = "0.2.0", note = "`SaLogic` needs no registration")]
    pub fn remove_stp_logic(_login_type: &str) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_format_depends_on_length() {
        assert!(StpUtil::is_valid_token_format("1234567890abcdef"));
        assert!(!StpUtil::is_valid_token_format(""));
        assert!(!StpUtil::is_valid_token_format("short"));
    }

    #[test]
    fn login_ids_accept_strings_and_integers() {
        assert_eq!("u1".as_login_id(), "u1");
        assert_eq!(String::from("u1").as_login_id(), "u1");
        assert_eq!(10_001_i64.as_login_id(), "10001");
    }
}
