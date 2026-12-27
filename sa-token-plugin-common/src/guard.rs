//! 中间件的共同行为：取出凭证、校验、判断是否放行
//! What every middleware does: take the credentials, validate them, decide whether to pass

use std::borrow::Cow;
use std::sync::Arc;

use sa_token_adapter::context::SaRequest;
use sa_token_core::router::{PathAuthConfig, PendingAuth, extract_token_from};
use sa_token_core::{
    SaTokenContext, SaTokenError, SaTokenManager, SaTokenResult, StpUtil, TokenInfo, TokenValue,
};

use crate::SaTokenState;

#[derive(Debug, Clone)]
enum Need {
    Nothing,
    Login,
    Permission(Arc<str>),
    Role(Arc<str>),
}

/// 一个中间件的鉴权要求。
///
/// 分两步使用：[`begin`](Self::begin) 同步地从请求取出凭证，之后不再借用请求；
/// [`PendingRequest::finish`] 校验并返回请求上下文，不满足要求时返回错误。
///
/// The requirement of one middleware, applied in two steps: [`begin`](Self::begin) takes the
/// credentials synchronously and stops borrowing the request; [`PendingRequest::finish`]
/// validates them and returns the request context, or an error if the requirement is not met.
#[derive(Debug, Clone)]
pub struct RequestGuard {
    /// `None` 表示处理请求时的全局 Manager | `None` means the global manager at request time
    state: Option<SaTokenState>,
    rules: Option<PathAuthConfig>,
    need: Need,
}

/// 内部只有 `Arc` 共享的数据，修改都由锁或存储完成，处理函数 panic 不会让它处于中间状态。
/// Gotham 要求中间件满足这一点。
///
/// Everything inside is shared through `Arc` and changed under locks or in storage, so a
/// panicking handler cannot leave it half-updated. Gotham requires this of middleware.
impl std::panic::RefUnwindSafe for RequestGuard {}
impl std::panic::UnwindSafe for RequestGuard {}

impl RequestGuard {
    fn new(state: SaTokenState, need: Need) -> Self {
        Self {
            state: Some(state),
            rules: None,
            need,
        }
    }

    /// 只建立上下文，不拦截请求 | Establish the context without rejecting requests
    #[must_use]
    pub fn authenticate(state: SaTokenState) -> Self {
        Self::new(state, Need::Nothing)
    }

    /// 按路径规则要求登录 | Require a login where the path rules say so
    #[must_use]
    pub fn with_path_auth(state: SaTokenState, rules: PathAuthConfig) -> Self {
        Self {
            rules: Some(rules),
            ..Self::authenticate(state)
        }
    }

    /// 要求登录 | Require a login
    #[must_use]
    pub fn require_login(state: SaTokenState) -> Self {
        Self::new(state, Need::Login)
    }

    /// 要求权限 | Require a permission
    pub fn require_permission(state: SaTokenState, permission: impl Into<String>) -> Self {
        Self::new(state, Need::Permission(permission.into().into()))
    }

    /// 要求角色 | Require a role
    pub fn require_role(state: SaTokenState, role: impl Into<String>) -> Self {
        Self::new(state, Need::Role(role.into().into()))
    }

    /// 改用处理请求时的全局 Manager，供没有状态参数的旧中间件使用。
    /// Use the global manager at request time, for older middlewares without a state argument.
    fn global(need: Need) -> Self {
        Self {
            state: None,
            rules: None,
            need,
        }
    }

    /// 用全局 Manager 要求登录 | Require a login through the global manager
    #[must_use]
    pub fn global_login() -> Self {
        Self::global(Need::Login)
    }

    /// 用全局 Manager 要求权限 | Require a permission through the global manager
    pub fn global_permission(permission: impl Into<String>) -> Self {
        Self::global(Need::Permission(permission.into().into()))
    }

    /// 用全局 Manager 要求角色 | Require a role through the global manager
    pub fn global_role(role: impl Into<String>) -> Self {
        Self::global(Need::Role(role.into().into()))
    }

    /// 校验请求所用的 Manager | The manager requests are validated with
    pub fn manager(&self) -> SaTokenResult<&SaTokenManager> {
        match &self.state {
            Some(state) => Ok(&state.manager),
            None => StpUtil::try_get_manager(),
        }
    }

    /// 除登录外是否还要求权限或角色 | Whether a permission or role is required besides a login
    #[must_use]
    pub const fn needs_grant(&self) -> bool {
        matches!(self.need, Need::Permission(_) | Need::Role(_))
    }

    /// 取出凭证。外层中间件已为同一个 Manager 和 token 建立上下文时沿用它，叠加多个
    /// 中间件也只校验一次。
    ///
    /// Take the credentials. A context established by an outer middleware for the same
    /// manager and token is reused, so stacked middlewares validate only once.
    pub fn begin<R: SaRequest>(&self, request: &R) -> PendingRequest {
        let need = self.need.clone();
        let manager = match self.manager() {
            Ok(manager) => manager,
            Err(error) => {
                return PendingRequest {
                    source: Source::Failed(error),
                    need,
                };
            }
        };
        let established = SaTokenContext::try_current().filter(|ctx| {
            self.rules.is_none()
                && ctx.manager().is_some_and(|m| m.is_same(manager))
                && ctx.token().as_ref().map(TokenValue::as_str)
                    == extract_token_from(request, manager.config()).as_deref()
        });
        PendingRequest {
            source: established.map_or_else(
                || Source::Request(PendingAuth::extract(request, manager, self.rules.as_ref())),
                Source::Established,
            ),
            need,
        }
    }
}

#[derive(Debug)]
enum Source {
    Established(SaTokenContext),
    Request(PendingAuth),
    Failed(SaTokenError),
}

/// 已取出凭证、等待校验的请求 | A request whose credentials await validation
#[derive(Debug)]
#[must_use = "call `finish` to validate the request"]
pub struct PendingRequest {
    source: Source,
    need: Need,
}

impl PendingRequest {
    /// 校验并检查要求。错误用 [`http_rejection_for`](crate::http_rejection_for) 转为响应。
    /// Validate and check the requirement. Turn an error into a response with
    /// [`http_rejection_for`](crate::http_rejection_for).
    pub async fn finish(self) -> SaTokenResult<SaTokenContext> {
        let context = match self.source {
            Source::Established(context) => context,
            Source::Failed(error) => return Err(error),
            Source::Request(pending) => {
                let flow = pending.authenticate().await;
                if flow.auth.need_auth {
                    flow.context.require_login().await?;
                }
                flow.context
            }
        };
        match &self.need {
            Need::Nothing => {}
            Need::Login => {
                context.require_login().await?;
            }
            Need::Permission(permission) => context.require_permission(permission).await?,
            Need::Role(role) => context.require_role(role).await?,
        }
        Ok(context)
    }
}

/// 中间件存入请求的上下文，其次是当前作用域的上下文，都没有时为空上下文。
/// The context a middleware stored in the request, else the one in scope, else an empty one.
#[must_use]
pub fn stored_or_current(stored: Option<SaTokenContext>) -> SaTokenContext {
    stored
        .or_else(SaTokenContext::try_current)
        .unwrap_or_default()
}

/// 提取器读取的当前登录：优先用中间件存入请求的上下文，其次用当前作用域的上下文。
/// 携带了 token 但无效时返回错误。
///
/// The login an extractor reads: from the context the middleware stored in the request, else
/// the one in scope. A token that was sent but is not valid is an error.
pub async fn current_login(
    stored: Option<SaTokenContext>,
) -> SaTokenResult<(TokenValue, Arc<TokenInfo>)> {
    let info = stored_or_current(stored).require_login().await?;
    Ok((info.token.clone(), info))
}

/// [`current_login`] 的同步版本，只使用中间件已经得到的结果。
/// Synchronous [`current_login`], relying on what the middleware already established.
pub fn known_login(stored: Option<SaTokenContext>) -> SaTokenResult<(TokenValue, Arc<TokenInfo>)> {
    let info = stored_or_current(stored)
        .known_login()
        .unwrap_or(Err(SaTokenError::NotLogin))?;
    Ok((info.token.clone(), info))
}

/// 带有鉴权要求的中间件类型，由 [`guard_types!`](crate::guard_types) 生成实现。
/// A middleware type with a requirement; [`guard_types!`](crate::guard_types) implements it.
pub trait Guarded {
    /// 鉴权要求 | The requirement
    fn guard(&self) -> Cow<'_, RequestGuard>;
}

/// 在插件 crate 中定义标准中间件类型。类型必须属于插件 crate，才能为它们实现框架的 trait。
///
/// - `guard_types!()`：`SaTokenLayer`、`SaCheckLoginMiddleware`、
///   `SaCheckPermissionMiddleware`、`SaCheckRoleMiddleware`；
/// - `guard_types!(legacy)`：旧的 `AuthMiddleware`、`PermissionMiddleware`，使用全局 Manager。
///
/// Define the standard middleware types in a plugin crate, which has to own them in order to
/// implement traits of the framework. The `legacy` form defines the older types that rely on
/// the global manager.
#[macro_export]
macro_rules! guard_types {
    () => {
        $crate::guard_types! {
            /// 为每个请求建立上下文，可按路径规则要求登录。
            /// Establishes the context of each request and optionally requires a login by path.
            SaTokenLayer {
                /// 只建立上下文，不拦截 | Establish the context without rejecting
                new() => authenticate;
                /// 按路径规则要求登录 | Require a login where the rules say so
                with_path_auth(config: $crate::sa_token_core::PathAuthConfig) => with_path_auth;
            }
        }
        $crate::guard_types! {
            /// 要求登录，也会建立上下文 | Requires a login; establishes the context as well
            SaCheckLoginMiddleware {
                /// 创建 | Create
                new() => require_login;
            }
        }
        $crate::guard_types! {
            /// 要求权限，也会建立上下文。未登录返回 401，没有权限返回 403。
            /// Requires a permission; establishes the context as well. Answers 401 when not
            /// logged in and 403 without the permission.
            SaCheckPermissionMiddleware {
                /// 指定权限 | Name the permission
                new(permission: impl Into<String>) => require_permission;
            }
        }
        $crate::guard_types! {
            /// 要求角色，也会建立上下文。未登录返回 401，没有角色返回 403。
            /// Requires a role; establishes the context as well. Answers 401 when not logged
            /// in and 403 without the role.
            SaCheckRoleMiddleware {
                /// 指定角色 | Name the role
                new(role: impl Into<String>) => require_role;
            }
        }
    };
    (legacy) => {
        /// 用全局 Manager 要求登录 | Requires a login through the global manager
        #[deprecated(since = "0.2.0", note = "use `SaCheckLoginMiddleware`")]
        #[derive(Debug, Clone, Default)]
        pub struct AuthMiddleware;

        #[expect(deprecated, reason = "kept for existing users")]
        impl AuthMiddleware {
            /// 创建 | Create
            #[must_use]
            pub const fn new() -> Self {
                Self
            }
        }

        #[expect(deprecated, reason = "kept for existing users")]
        impl $crate::Guarded for AuthMiddleware {
            fn guard(&self) -> ::std::borrow::Cow<'_, $crate::RequestGuard> {
                ::std::borrow::Cow::Owned($crate::RequestGuard::global_login())
            }
        }

        /// 用全局 Manager 要求权限 | Requires a permission through the global manager
        #[deprecated(since = "0.2.0", note = "use `SaCheckPermissionMiddleware`")]
        #[derive(Debug, Clone)]
        pub struct PermissionMiddleware {
            guard: $crate::RequestGuard,
        }

        #[expect(deprecated, reason = "kept for existing users")]
        impl PermissionMiddleware {
            /// 指定权限 | Name the permission
            pub fn new(permission: impl Into<String>) -> Self {
                Self {
                    guard: $crate::RequestGuard::global_permission(permission),
                }
            }
        }

        #[expect(deprecated, reason = "kept for existing users")]
        impl $crate::Guarded for PermissionMiddleware {
            fn guard(&self) -> ::std::borrow::Cow<'_, $crate::RequestGuard> {
                ::std::borrow::Cow::Borrowed(&self.guard)
            }
        }
    };
    ($(#[$doc:meta])* $name:ident {
        $($(#[$ctor_doc:meta])* $ctor:ident($($arg:ident: $ty:ty),*) => $guard:ident;)+
    }) => {
        $(#[$doc])*
        #[derive(Debug, Clone)]
        pub struct $name {
            guard: $crate::RequestGuard,
        }

        impl $name {
            $(
                $(#[$ctor_doc])*
                #[must_use]
                pub fn $ctor(state: $crate::SaTokenState $(, $arg: $ty)*) -> Self {
                    Self {
                        guard: $crate::RequestGuard::$guard(state $(, $arg)*),
                    }
                }
            )+
        }

        impl $crate::Guarded for $name {
            fn guard(&self) -> ::std::borrow::Cow<'_, $crate::RequestGuard> {
                ::std::borrow::Cow::Borrowed(&self.guard)
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use sa_token_core::SaTokenConfig;
    use sa_token_storage_memory::MemoryStorage;
    use sa_token_storage_testkit::CountingStorage;

    use super::*;

    struct Fake(HashMap<&'static str, String>);

    impl SaRequest for Fake {
        fn get_header(&self, name: &str) -> Option<String> {
            self.0.get(name).cloned()
        }
        fn get_cookie(&self, _: &str) -> Option<String> {
            None
        }
        fn get_param(&self, _: &str) -> Option<String> {
            None
        }
        fn get_path(&self) -> String {
            "/x".into()
        }
        fn get_method(&self) -> String {
            "GET".into()
        }
    }

    fn request(token: &str) -> Fake {
        Fake(HashMap::from([("sa-token", token.to_string())]))
    }

    fn state() -> (Arc<CountingStorage>, SaTokenState) {
        let storage = Arc::new(CountingStorage::new(Arc::new(MemoryStorage::new())));
        let state = SaTokenState::new(storage.clone(), SaTokenConfig::default());
        (storage, state)
    }

    #[tokio::test]
    async fn stacked_guards_validate_once() {
        let (storage, state) = state();
        let token = state.manager.login("u1").await.unwrap();
        let request = request(token.as_str());
        storage.reset_counts();

        let outer = RequestGuard::authenticate(state.clone()).begin(&request);
        let context = outer.finish().await.unwrap();
        SaTokenContext::scope(context, async {
            let inner = RequestGuard::require_login(state.clone()).begin(&request);
            inner.finish().await.unwrap();
        })
        .await;
        assert_eq!(storage.get_count(), 1);
    }

    #[tokio::test]
    async fn a_context_of_another_manager_is_not_reused() {
        let (_, users) = state();
        let (_, admins) = state();
        let token = users.manager.login("u1").await.unwrap();
        let request = request(token.as_str());
        let context = RequestGuard::authenticate(users).begin(&request);
        let context = context.finish().await.unwrap();
        let error = SaTokenContext::scope(context, async {
            let inner = RequestGuard::require_login(admins).begin(&request);
            inner.finish().await.unwrap_err()
        })
        .await;
        assert!(matches!(error, SaTokenError::NotLogin));
    }

    #[tokio::test]
    async fn extractors_refuse_a_token_that_is_not_valid() {
        let (_, state) = state();
        let context = RequestGuard::authenticate(state).begin(&request("forged"));
        let context = context.finish().await.unwrap();
        assert!(context.token().is_some());
        assert!(current_login(Some(context)).await.is_err());
        assert!(current_login(None).await.is_err());
    }
}
