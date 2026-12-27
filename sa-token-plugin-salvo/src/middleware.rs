//! 中间件 | Middleware

use sa_token_core::{SaTokenConfig, SaTokenContext, SaTokenError};
use sa_token_plugin_common::{Guarded, RequestGuard, http_response_for, store_context};
use salvo::{Depot, FlowCtrl, Handler, Request, Response};

use crate::adapter::SalvoRequestAdapter;

/// 把错误写入响应，见 [`http_rejection_for`](sa_token_plugin_common::http_rejection_for)。
/// Write an error to a response, see
/// [`http_rejection_for`](sa_token_plugin_common::http_rejection_for).
pub fn sa_token_error_response(res: &mut Response, err: &SaTokenError) {
    let (parts, body) = http_response_for::<Vec<u8>>(err).into_parts();
    res.status_code(parts.status);
    res.headers_mut().extend(parts.headers);
    res.replace_body(body.into());
}

/// 按配置取出请求携带的 token，不校验 | Take the token of a request as configured, unvalidated
#[must_use]
pub fn extract_token_from_request(req: &Request, config: &SaTokenConfig) -> Option<String> {
    sa_token_core::extract_token_from(&SalvoRequestAdapter::new(req), config)
}

/// 所有中间件的共同处理。除请求扩展外，还把 token 和账号 ID 写入 `Depot` 的 `sa_token`、
/// `sa_login_id`。
///
/// What every middleware does. Besides the request extensions, the token and login id go to
/// the `Depot` under `sa_token` and `sa_login_id`.
async fn handle(
    guard: &RequestGuard,
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    let pending = guard.begin(&SalvoRequestAdapter::new(req));
    let context = match pending.finish().await {
        Ok(context) => context,
        Err(error) => {
            sa_token_error_response(res, &error);
            ctrl.skip_rest();
            return;
        }
    };
    if let Some(token) = context.token() {
        depot.insert("sa_token", token);
    }
    if let Some(login_id) = context.login_id() {
        // 旧中间件使用 `login_id` | Older middlewares use `login_id`
        depot.insert("login_id", login_id.clone());
        depot.insert("sa_login_id", login_id);
    }
    store_context(req.extensions_mut(), &context);
    SaTokenContext::scope(context, async {
        ctrl.call_next(req, depot, res).await;
    })
    .await;
}

sa_token_plugin_common::guard_types!();

/// [`SaTokenLayer`] 的另一个名字 | Another name of [`SaTokenLayer`]
pub type SaTokenMiddleware = SaTokenLayer;

macro_rules! impl_handler {
    ($($name:ident),+) => {$(
        #[salvo::async_trait]
        impl Handler for $name {
            async fn handle(
                &self,
                req: &mut Request,
                depot: &mut Depot,
                res: &mut Response,
                ctrl: &mut FlowCtrl,
            ) {
                handle(&self.guard(), req, depot, res, ctrl).await;
            }
        }
    )+};
}

impl_handler!(
    SaTokenLayer,
    SaCheckLoginMiddleware,
    SaCheckPermissionMiddleware,
    SaCheckRoleMiddleware
);

/// 旧接口背后的处理器 | The handler behind the older functions
struct GlobalGuard(RequestGuard);

#[salvo::async_trait]
impl Handler for GlobalGuard {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        handle(&self.0, req, depot, res, ctrl).await;
    }
}

/// 用全局 Manager 要求登录；新代码请用 [`SaCheckLoginMiddleware`]。
/// Requires a login through the global manager; prefer [`SaCheckLoginMiddleware`].
#[must_use]
pub fn auth_middleware() -> impl Handler {
    GlobalGuard(RequestGuard::global_login())
}

/// 用全局 Manager 要求权限；新代码请用 [`SaCheckPermissionMiddleware`]。
/// Requires a permission through the global manager; prefer [`SaCheckPermissionMiddleware`].
#[must_use]
pub fn permission_middleware(permission: &'static str) -> impl Handler {
    GlobalGuard(RequestGuard::global_permission(permission))
}
