//! 某个账号体系的操作门面，按账号操作的唯一实现。
//!
//! `StpUtil` 和 [`SaTokenManager`] 上的同名方法都转发到这里。
//!
//! Facade for the accounts of one login type and the only implementation of the per-account
//! operations; the methods of the same name on `StpUtil` and [`SaTokenManager`] forward here.

use std::sync::Arc;

use crate::disable;
use crate::error::SaTokenResult;
use crate::event::SaTokenEvent;
use crate::keys::{LoginId, SaKeys};
use crate::manager::SaTokenManager;
use crate::service::LoginRequest;
use crate::session::{IssuedLogin, RevokeReason, RevokeTarget, SaSession, SaTerminalInfo};
use crate::token::{TokenInfo, TokenValue, intern_login_type};

/// 绑定某个账号体系的门面，克隆很便宜 | Facade bound to one login type, cheap to clone
#[derive(Clone)]
pub struct SaLogic {
    login_type: Arc<str>,
    manager: SaTokenManager,
}

impl std::fmt::Debug for SaLogic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SaLogic")
            .field("login_type", &self.login_type)
            .finish_non_exhaustive()
    }
}

impl SaLogic {
    /// 创建门面 | Create the facade
    #[must_use]
    pub fn new(login_type: impl AsRef<str>, manager: SaTokenManager) -> Self {
        Self {
            login_type: intern_login_type(login_type.as_ref()),
            manager,
        }
    }

    /// 账号体系 | Login type
    #[must_use]
    pub fn login_type(&self) -> &str {
        &self.login_type
    }

    /// 所属的 Manager | The manager behind this facade
    #[must_use]
    pub const fn manager(&self) -> &SaTokenManager {
        &self.manager
    }

    /// 存储键构造器 | Storage key builder
    #[must_use]
    pub fn keys(&self) -> &SaKeys {
        self.manager.keys()
    }

    // ==================== 登录 | Logins ====================

    /// 登录并签发 token | Log in and issue a token
    pub async fn login(&self, login_id: impl Into<String> + Send) -> SaTokenResult<TokenValue> {
        let issued = self.issue(LoginRequest::new(login_id)).await?;
        Ok(issued.token().clone())
    }

    /// 按完整参数登录；请求中的账号体系会被本门面的覆盖。
    /// Log in with full options; the request's login type is overridden by this facade's.
    pub async fn issue(&self, request: LoginRequest) -> SaTokenResult<IssuedLogin> {
        self.manager
            .issue(request.login_type(self.login_type.as_ref()))
            .await
    }

    /// 带设备类型和附加数据登录 | Log in with a device type and extra data
    pub async fn login_with_device(
        &self,
        login_id: impl Into<String> + Send,
        device: Option<String>,
        extra: Option<serde_json::Value>,
    ) -> SaTokenResult<TokenValue> {
        let mut request = LoginRequest::new(login_id);
        request.device = device;
        request.extra_data = extra;
        Ok(self.issue(request).await?.token().clone())
    }

    /// 登出 token | Log out a token
    pub async fn logout(&self, token: &TokenValue) -> SaTokenResult<()> {
        self.manager.logout(token).await
    }

    fn whole_account(&self, login_id: &str) -> RevokeTarget {
        RevokeTarget::Account {
            login_type: self.login_type.to_string(),
            login_id: login_id.to_string(),
        }
    }

    /// 登出账号的全部登录，refresh token 一并失效。
    /// Log out every login of an account, refresh tokens included.
    pub async fn logout_by_login_id(&self, login_id: &str) -> SaTokenResult<()> {
        self.manager
            .revoke(self.whole_account(login_id), RevokeReason::Logout)
            .await?;
        Ok(())
    }

    /// 踢下线账号的全部登录，并删除账号 Session。
    /// Kick out every login of an account and delete the account session.
    pub async fn kick_out(&self, login_id: &str) -> SaTokenResult<()> {
        self.manager
            .revoke(self.whole_account(login_id), RevokeReason::KickOut)
            .await?;
        // 账号没有登录时也要删除，例如登录都已自然过期。
        // Also when no login is left, e.g. because they all expired.
        self.delete_session(login_id).await
    }

    /// token 对应的账号 ID | Login id a token belongs to
    pub async fn get_login_id(&self, token: &TokenValue) -> SaTokenResult<String> {
        Ok(self.get_token_info(token).await?.login_id.to_string())
    }

    /// 校验并读取 token 信息 | Validate a token and read its info
    pub async fn get_token_info(&self, token: &TokenValue) -> SaTokenResult<Arc<TokenInfo>> {
        self.manager.authenticate(token).await
    }

    /// token 是否有效 | Whether the token is valid
    pub async fn is_valid(&self, token: &TokenValue) -> bool {
        self.manager.is_valid(token).await
    }

    /// 账号最近一次有效登录的 token，没有时返回 `NotLogin`。
    /// Token of the account's latest valid login, `NotLogin` when there is none.
    pub async fn get_token_by_login_id(&self, login_id: &str) -> SaTokenResult<TokenValue> {
        self.manager
            .lifecycle()
            .latest_token(&self.login_type, login_id)
            .await?
            .ok_or(crate::SaTokenError::NotLogin)
    }

    /// 账号当前有效的全部 token，旧的在前 | Valid tokens of the account, oldest first
    pub async fn get_all_tokens_by_login_id(
        &self,
        login_id: &str,
    ) -> SaTokenResult<Vec<TokenValue>> {
        self.manager
            .lifecycle()
            .live_tokens(&self.login_type, login_id)
            .await
    }

    // ==================== Session 与终端 | Session and terminals ====================

    /// 账号 Session，含当前终端列表；不存在时返回空的。
    /// Account session including the current terminals; an empty one when absent.
    pub async fn get_session(&self, login_id: &str) -> SaTokenResult<SaSession> {
        let mut session = self
            .manager
            .session_repo()
            .get_account_session(&self.login_type, login_id)
            .await?;
        session.terminal_list = self.get_terminal_list(login_id, None).await?;
        if let Some(latest) = session.terminal_list.iter().map(|t| t.index).max() {
            session.history_terminal_count = session.history_terminal_count.max(latest);
        }
        Ok(session)
    }

    /// 保存账号 Session；终端列表由登录记录维护，不会写入。
    /// Save the account session. The terminal list belongs to the login record and is not
    /// written.
    pub async fn save_session(&self, login_id: &str, session: &SaSession) -> SaTokenResult<()> {
        self.manager
            .session_repo()
            .save_account_session(&self.login_type, login_id, session)
            .await
    }

    /// 删除账号 Session，不影响登录 | Delete the account session; logins are unaffected
    pub async fn delete_session(&self, login_id: &str) -> SaTokenResult<()> {
        self.manager
            .session_repo()
            .delete_account_session(&self.login_type, login_id)
            .await
    }

    /// 账号的终端，旧的在前，可按设备类型过滤。
    /// Terminals of the account, oldest first, optionally by device type.
    pub async fn get_terminal_list(
        &self,
        login_id: &str,
        device_type: Option<&str>,
    ) -> SaTokenResult<Vec<SaTerminalInfo>> {
        let mut terminals = self
            .manager
            .lifecycle()
            .terminals(&self.login_type, login_id)
            .await?;
        if let Some(device_type) = device_type {
            terminals.retain(|t| t.device_type == device_type);
        }
        Ok(terminals)
    }

    /// 账号终端的 token，可按设备类型过滤 | Tokens of the terminals, optionally by device type
    pub async fn get_token_value_list_by_login_id(
        &self,
        login_id: &str,
        device_type: Option<&str>,
    ) -> SaTokenResult<Vec<String>> {
        let terminals = self.get_terminal_list(login_id, device_type).await?;
        Ok(terminals.into_iter().map(|t| t.token_value).collect())
    }

    /// token 对应的终端 | The terminal a token belongs to
    pub async fn get_terminal_info_by_token(
        &self,
        token: &TokenValue,
    ) -> SaTokenResult<Option<SaTerminalInfo>> {
        self.manager.get_terminal_info_by_token(token).await
    }

    // ==================== 封禁 | Bans ====================

    /// 封禁账号的登录 `time` 秒，负数为永久。已有的登录全部下线，解封后需要重新登录。
    /// Ban logins for `time` seconds, forever when negative. Existing logins are kicked out
    /// and do not come back when the ban is lifted.
    pub async fn disable(&self, login_id: &str, time: i64) -> SaTokenResult<()> {
        self.disable_level(
            login_id,
            disable::DEFAULT_DISABLE_SERVICE,
            disable::DEFAULT_DISABLE_LEVEL,
            time,
        )
        .await
    }

    /// 按等级封禁某项服务。只有封禁 `login` 服务才会让已有登录下线。
    ///
    /// 返回错误时封禁可能已写入但下线不完整，应重试；重试是幂等的。
    ///
    /// Ban a service at a level. Only a ban on the `login` service ends existing logins.
    /// After an error the ban may be stored while some logins are still live: retry, which
    /// is idempotent.
    pub async fn disable_level(
        &self,
        login_id: &str,
        service: &str,
        level: i32,
        time: i64,
    ) -> SaTokenResult<()> {
        disable::store(
            self.manager.dao(),
            &self.login_type,
            login_id,
            service,
            level,
            time,
        )
        .await?;
        self.manager
            .publish(|| {
                SaTokenEvent::banned(self.account_ns(login_id), service, level)
                    .with_login_type(self.login_type.as_ref())
            })
            .await;

        // 顺序不能颠倒：登录写完 token 后会复查封禁，所以并发登录要么看到封禁而放弃，
        // 要么已写完 token 而被这里踢下。时长为 0 的封禁不生效。
        // Must follow the write above: a login re-checks the ban after storing its token, so
        // a concurrent one either sees the ban and gives up, or has stored a token that is
        // revoked here. A zero-length ban has no effect.
        if service == disable::DEFAULT_DISABLE_SERVICE
            && level >= disable::MIN_DISABLE_LEVEL
            && time != 0
        {
            self.kick_out(login_id).await?;
        }
        Ok(())
    }

    fn account_ns(&self, login_id: &str) -> String {
        SaKeys::account_ns(&self.login_type, &LoginId::new(login_id)).into_inner()
    }

    /// 封禁等级；存储中没有时询问自定义数据源，都没有则返回 `NOT_DISABLE_LEVEL`。
    /// Ban level. A custom data source is asked when storage has none; `NOT_DISABLE_LEVEL`
    /// when neither knows a ban.
    pub async fn get_disable_level(&self, login_id: &str, service: &str) -> SaTokenResult<i32> {
        if let Some(level) =
            disable::load(self.manager.dao(), &self.login_type, login_id, service).await?
        {
            return Ok(level);
        }
        let external = self
            .manager
            .authz_service()
            .is_disabled(login_id, service)
            .await?;
        Ok(external.unwrap_or(disable::NOT_DISABLE_LEVEL))
    }

    /// 封禁等级是否达到 `level` | Whether the ban level reaches `level`
    pub async fn is_disable_level(
        &self,
        login_id: &str,
        service: &str,
        level: i32,
    ) -> SaTokenResult<bool> {
        let current = self.get_disable_level(login_id, service).await?;
        Ok(disable::ensure_below(service, current, level).is_err())
    }

    /// 封禁等级达到 `level` 时返回 `AccountBanned`
    /// Fail with `AccountBanned` when the ban level reaches `level`
    pub async fn check_disable_level(
        &self,
        login_id: &str,
        service: &str,
        level: i32,
    ) -> SaTokenResult<()> {
        let current = self.get_disable_level(login_id, service).await?;
        disable::ensure_below(service, current, level)
    }

    /// 任一服务的封禁等级达到 `level` 时报错 | Fail when any service is banned at `level`
    pub async fn check_disable_services(
        &self,
        login_id: &str,
        services: &[&str],
        level: i32,
    ) -> SaTokenResult<()> {
        for service in services {
            self.check_disable_level(login_id, service, level).await?;
        }
        Ok(())
    }

    /// 账号的登录被封禁时报错 | Fail when the account may not log in
    pub async fn check_disable(&self, login_id: &str) -> SaTokenResult<()> {
        self.check_disable_level(
            login_id,
            disable::DEFAULT_DISABLE_SERVICE,
            disable::MIN_DISABLE_LEVEL,
        )
        .await
    }

    /// 解除封禁 | Lift a ban
    pub async fn untie_disable(&self, login_id: &str, service: &str) -> SaTokenResult<()> {
        disable::clear(self.manager.dao(), &self.login_type, login_id, service).await?;
        self.manager
            .publish(|| {
                SaTokenEvent::unbanned(self.account_ns(login_id), service)
                    .with_login_type(self.login_type.as_ref())
            })
            .await;
        Ok(())
    }
}

/// 转发到 [`AuthzService`](crate::AuthzService) 并补上账号体系
/// Forward to [`AuthzService`](crate::AuthzService), supplying the login type
macro_rules! forward_authz {
    ($($(#[$meta:meta])* $name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        impl SaLogic {
            $($(#[$meta])*
            pub async fn $name(&self, login_id: &str $(, $arg: $ty)*) -> SaTokenResult<$ret> {
                self.manager
                    .authz_service()
                    .$name(&self.login_type, login_id $(, $arg)*)
                    .await
            })*
        }
    };
}

forward_authz! {
    /// 权限列表 | Permissions of the account
    get_permissions() -> Vec<String>;
    /// 清空权限 | Remove all permissions
    clear_permissions() -> ();
    /// 移除一个权限 | Remove a permission
    remove_permission(permission: &str) -> ();
    /// 是否拥有权限 | Whether the account has a permission
    has_permission(permission: &str) -> bool;
    /// 是否拥有全部权限 | Whether the account has all permissions
    has_all_permissions(permissions: &[&str]) -> bool;
    /// 是否拥有任一权限 | Whether the account has any of the permissions
    has_any_permission(permissions: &[&str]) -> bool;
    /// 要求拥有权限 | Require a permission
    check_permission(permission: &str) -> ();
    /// 要求拥有全部权限 | Require all permissions
    check_all_permissions(permissions: &[&str]) -> ();
    /// 要求拥有任一权限 | Require any of the permissions
    check_any_permission(permissions: &[&str]) -> ();
    /// 角色列表 | Roles of the account
    get_roles() -> Vec<String>;
    /// 清空角色 | Remove all roles
    clear_roles() -> ();
    /// 移除一个角色 | Remove a role
    remove_role(role: &str) -> ();
    /// 是否拥有角色 | Whether the account has a role
    has_role(role: &str) -> bool;
    /// 是否拥有全部角色 | Whether the account has all roles
    has_all_roles(roles: &[&str]) -> bool;
    /// 是否拥有任一角色 | Whether the account has any of the roles
    has_any_role(roles: &[&str]) -> bool;
    /// 要求拥有角色 | Require a role
    check_role(role: &str) -> ();
    /// 要求拥有全部角色 | Require all roles
    check_all_roles(roles: &[&str]) -> ();
    /// 要求拥有任一角色 | Require any of the roles
    check_any_role(roles: &[&str]) -> ();
}

impl SaLogic {
    /// 覆盖权限列表 | Overwrite the permissions
    pub async fn set_permissions(
        &self,
        login_id: &str,
        permissions: Vec<String>,
    ) -> SaTokenResult<()> {
        self.manager
            .authz_service()
            .set_permissions(&self.login_type, login_id, &permissions)
            .await
    }

    /// 追加一个权限 | Add a permission
    pub async fn add_permission(
        &self,
        login_id: &str,
        permission: impl Into<String> + Send,
    ) -> SaTokenResult<()> {
        self.manager
            .authz_service()
            .add_permission(&self.login_type, login_id, permission.into())
            .await
    }

    /// 覆盖角色列表 | Overwrite the roles
    pub async fn set_roles(&self, login_id: &str, roles: Vec<String>) -> SaTokenResult<()> {
        self.manager
            .authz_service()
            .set_roles(&self.login_type, login_id, &roles)
            .await
    }

    /// 追加一个角色 | Add a role
    pub async fn add_role(
        &self,
        login_id: &str,
        role: impl Into<String> + Send,
    ) -> SaTokenResult<()> {
        self.manager
            .authz_service()
            .add_role(&self.login_type, login_id, role.into())
            .await
    }

    /// 要求拥有任一权限或任一角色 | Require any of the permissions or any of the roles
    pub async fn check_permission_or_role(
        &self,
        login_id: &str,
        permissions: &[&str],
        roles: &[&str],
    ) -> SaTokenResult<()> {
        if (!permissions.is_empty() && self.has_any_permission(login_id, permissions).await?)
            || (!roles.is_empty() && self.has_any_role(login_id, roles).await?)
        {
            return Ok(());
        }
        Err(crate::SaTokenError::PermissionDeniedDetail(format!(
            "none of permissions [{}] or roles [{}] matched",
            permissions.join(", "),
            roles.join(", ")
        )))
    }

    // ==================== 二级认证与 Token-Session ====================

    /// 见 [`SaTokenManager::open_safe`] | See [`SaTokenManager::open_safe`]
    pub async fn open_safe(
        &self,
        token: &TokenValue,
        service: &str,
        safe_time: i64,
    ) -> SaTokenResult<()> {
        self.manager.open_safe(token, service, safe_time).await
    }

    /// 见 [`SaTokenManager::check_safe`] | See [`SaTokenManager::check_safe`]
    pub async fn check_safe(&self, token: &TokenValue, service: &str) -> SaTokenResult<()> {
        self.manager.check_safe(token, service).await
    }

    /// 见 [`SaTokenManager::is_safe`] | See [`SaTokenManager::is_safe`]
    pub async fn is_safe(&self, token: &TokenValue, service: &str) -> SaTokenResult<bool> {
        self.manager.is_safe(token, service).await
    }

    /// 见 [`SaTokenManager::close_safe`] | See [`SaTokenManager::close_safe`]
    pub async fn close_safe(&self, token: &TokenValue, service: &str) -> SaTokenResult<()> {
        self.manager.close_safe(token, service).await
    }

    /// 见 [`SaTokenManager::get_token_session`] | See [`SaTokenManager::get_token_session`]
    pub async fn get_token_session(&self, token: &TokenValue) -> SaTokenResult<SaSession> {
        self.manager.get_token_session(token).await
    }

    /// 见 [`SaTokenManager::get_anon_token_session`]
    /// See [`SaTokenManager::get_anon_token_session`]
    pub async fn get_anon_token_session(&self, token: &TokenValue) -> SaTokenResult<SaSession> {
        self.manager.get_anon_token_session(token).await
    }

    /// 见 [`SaTokenManager::save_token_session`] | See [`SaTokenManager::save_token_session`]
    pub async fn save_token_session(
        &self,
        token: &TokenValue,
        session: &SaSession,
    ) -> SaTokenResult<()> {
        self.manager.save_token_session(token, session).await
    }

    /// 见 [`SaTokenManager::delete_token_session`]
    /// See [`SaTokenManager::delete_token_session`]
    pub async fn delete_token_session(&self, token: &TokenValue) -> SaTokenResult<()> {
        self.manager.delete_token_session(token).await
    }

    // ---------- 身份临时切换 | Identity switch ----------

    /// 见 [`StpUtil::switch_to`](crate::StpUtil::switch_to)
    /// See [`StpUtil::switch_to`](crate::StpUtil::switch_to)
    pub fn switch_to(&self, login_id: impl Into<String>) {
        crate::StpUtil::switch_to(login_id.into());
    }

    /// 结束身份切换 | End the identity switch
    pub fn end_switch(&self) {
        crate::StpUtil::end_switch();
    }

    /// 是否处于身份切换中 | Whether an identity switch is active
    #[must_use]
    pub fn is_switch(&self) -> bool {
        crate::StpUtil::is_switch()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sa_token_storage_memory::MemoryStorage;

    fn make_manager() -> SaTokenManager {
        SaTokenManager::new(
            Arc::new(MemoryStorage::new()),
            crate::SaTokenConfig::default(),
        )
    }

    #[tokio::test]
    async fn test_sa_logic_permission_isolation() {
        let mgr = make_manager();
        let admin = SaLogic::new("admin", mgr.clone());
        let user = SaLogic::new("user", mgr);

        admin
            .set_permissions("10001", vec!["admin:read".to_string()])
            .await
            .unwrap();
        user.set_permissions("10001", vec!["user:read".to_string()])
            .await
            .unwrap();

        assert_eq!(
            admin.get_permissions("10001").await.unwrap(),
            vec!["admin:read".to_string()]
        );
        assert_eq!(
            user.get_permissions("10001").await.unwrap(),
            vec!["user:read".to_string()]
        );
    }

    #[tokio::test]
    async fn test_sa_logic_clone_is_independent_facade() {
        let mgr = make_manager();
        let a = SaLogic::new("shared", mgr.clone());
        let b = SaLogic::new("shared", mgr);
        assert_eq!(a.login_type(), b.login_type());
        assert_eq!(a.login_type(), "shared");
    }
}
