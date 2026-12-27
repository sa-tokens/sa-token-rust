//! gRPC 拦截器与读取请求的辅助函数 | The gRPC interceptor and helpers that read requests

use sa_token_core::{PathAuthConfig, SaTokenContext, StpUtil, TokenValue};
use sa_token_plugin_common::{RequestGuard, SaLoginId, SaTokenState, store_context};
use tonic::{Request, Status};

use crate::adapter::TonicRequestAdapter;
use crate::status::sa_token_status;

/// 请求携带的 token，不代表有效 | The token that was sent, valid or not
#[derive(Clone, Debug)]
pub struct SaTokenBearerToken(pub TokenValue);

/// gRPC 路径，由 [`SaTokenGrpcLayer`](crate::SaTokenGrpcLayer) 写入
/// The gRPC path, stored by [`SaTokenGrpcLayer`](crate::SaTokenGrpcLayer)
#[derive(Clone, Debug)]
pub struct SaTokenGrpcPath(pub String);

/// 拦截器形式的鉴权。拦截器是同步接口，这里用 `block_in_place` 等待存储。
///
/// 拦截器不能包裹处理函数，因此 `StpUtil::*_current` 和宏不可用；处理函数可以从请求扩展取出
/// [`SaTokenContext`]。
///
/// # Panics
///
/// 在单线程 tokio 运行时中 `block_in_place` 会 panic，请改用
/// [`SaTokenGrpcLayer`](crate::SaTokenGrpcLayer)。
///
/// Validation as an interceptor. Interceptors are synchronous, so this waits for storage with
/// `block_in_place`, which panics on a current-thread tokio runtime; use
/// [`SaTokenGrpcLayer`](crate::SaTokenGrpcLayer) there. An interceptor cannot wrap the handler,
/// so `StpUtil::*_current` and the macros are unavailable; handlers can take the
/// [`SaTokenContext`] from the request extensions.
#[derive(Debug, Clone)]
pub struct GrpcServerInterceptor {
    guard: RequestGuard,
}

impl GrpcServerInterceptor {
    /// 只建立上下文，不拦截 | Establish the context without rejecting
    #[must_use]
    pub fn new(state: SaTokenState) -> Self {
        RequestGuard::authenticate(state).into()
    }

    /// 按路径规则要求登录 | Require a login where the rules say so
    #[must_use]
    pub fn with_path_auth(state: SaTokenState, config: PathAuthConfig) -> Self {
        RequestGuard::with_path_auth(state, config).into()
    }

    /// 外层已用同一个 Manager 校验通过 | Already validated by an outer layer, same manager
    fn is_validated(&self, req: &Request<()>) -> bool {
        req.extensions()
            .get::<SaTokenContext>()
            .filter(|context| context.token_info().is_some())
            .and_then(SaTokenContext::manager)
            .is_some_and(|m| self.guard.manager().is_ok_and(|own| own.is_same(m)))
    }
}

impl From<RequestGuard> for GrpcServerInterceptor {
    fn from(guard: RequestGuard) -> Self {
        Self { guard }
    }
}

impl tonic::service::Interceptor for GrpcServerInterceptor {
    fn call(&mut self, mut req: Request<()>) -> Result<Request<()>, Status> {
        if self.is_validated(&req) && !self.guard.needs_grant() {
            return Ok(req);
        }
        let pending = self.guard.begin(&TonicRequestAdapter::from_request(&req));
        let context = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(pending.finish())
        })
        .map_err(|error| sa_token_status(&error))?;
        let extensions = req.extensions_mut();
        if let Some(token) = context.token() {
            extensions.insert(SaTokenBearerToken(token));
        }
        store_context(extensions, &context);
        Ok(req)
    }
}

/// 读取已校验的账号 ID | Read the validated login id
pub fn get_login_id_from_request<T>(request: &Request<T>) -> Option<String> {
    let login_id = request.extensions().get::<SaLoginId>()?;
    Some(login_id.0.clone())
}

/// 读取请求携带的 token | Read the token that was sent
pub fn get_bearer_token_from_request<T>(request: &Request<T>) -> Option<TokenValue> {
    let token = request.extensions().get::<SaTokenBearerToken>()?;
    Some(token.0.clone())
}

/// 要求登录并返回账号 ID；外层已校验时不再读取存储。
/// Require a login and return its id, without reading storage if an outer layer validated it.
#[expect(
    clippy::result_large_err,
    reason = "`Status` is the error type of tonic handlers"
)]
pub fn validate_token_from_request<T>(
    state: &SaTokenState,
    request: &Request<T>,
) -> impl Future<Output = Result<String, Status>> + Send + use<T> {
    let known = get_login_id_from_request(request);
    let pending = RequestGuard::require_login(state.clone())
        .begin(&TonicRequestAdapter::from_request(request));
    async move {
        if let Some(login_id) = known {
            return Ok(login_id);
        }
        let context = pending.finish().await.map_err(|e| sa_token_status(&e))?;
        context
            .login_id()
            .ok_or_else(|| Status::unauthenticated(""))
    }
}

/// 账号是否有权限（全局 Manager、默认账号体系）
/// Whether an account has a permission (global manager, default login type)
pub async fn check_permission(login_id: &str, permission: &str) -> bool {
    StpUtil::has_permission(login_id, permission).await
}

/// 账号是否有任意一个权限 | Whether an account has any of the permissions
pub async fn check_permissions(login_id: &str, permissions: &[&str]) -> bool {
    StpUtil::has_any_permission(login_id, permissions).await
}

/// 账号是否有角色 | Whether an account has a role
pub async fn check_role(login_id: &str, role: &str) -> bool {
    StpUtil::has_role(login_id, role).await
}

/// 账号是否有任意一个角色 | Whether an account has any of the roles
pub async fn check_roles(login_id: &str, roles: &[&str]) -> bool {
    StpUtil::has_any_role(login_id, roles).await
}
