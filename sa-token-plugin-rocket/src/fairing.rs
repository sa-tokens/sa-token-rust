//! 在路由之前完成鉴权并拦截请求的 Fairing。
//!
//! Rocket 的 Fairing 不能终止请求，因此被拒绝的请求会改道到一个内部路由，由它返回错误响应，
//! 原处理函数不会执行。Fairing 按挂载顺序运行，以第一个拒绝结果为准。
//!
//! Fairings that authenticate requests and reject them before routing. A Rocket fairing cannot
//! end a request, so rejected ones are redirected to an internal route that produces the error
//! response and the matched handler never runs. Fairings run in attach order; the first
//! rejection wins.

use std::io::Cursor;

use rocket::fairing::{self, Fairing, Info, Kind};
use rocket::http::{Header, Method, Status};
use rocket::route::{Handler, Outcome, Route};
use rocket::{Build, Data, Request, Response, Rocket};
use sa_token_core::SaTokenError;
use sa_token_plugin_common::{
    CONTENT_TYPE_JSON, Guarded, RequestGuard, WWW_AUTHENTICATE, http_rejection_for,
};

use crate::request::check;

const DENIED_PATH: &str = "/__sa_token/denied";

const ALL_METHODS: [Method; 9] = [
    Method::Get,
    Method::Put,
    Method::Post,
    Method::Delete,
    Method::Options,
    Method::Head,
    Method::Trace,
    Method::Connect,
    Method::Patch,
];

/// 把错误转为响应，见 [`http_rejection_for`]。
/// Turn an error into a response, see [`http_rejection_for`].
#[must_use]
pub fn sa_token_error_response(err: &SaTokenError) -> Response<'static> {
    let (status, body, challenge) = http_rejection_for(err);
    let body = body.to_string();
    let mut response = Response::new();
    response.set_status(Status::new(status as u16));
    response.set_raw_header("content-type", CONTENT_TYPE_JSON);
    if let Some(challenge) = challenge {
        response.set_header(Header::new(WWW_AUTHENTICATE, challenge));
    }
    response.set_sized_body(body.len(), Cursor::new(body));
    response
}

/// 拒绝原因，存放在请求上 | The reason of a rejection, kept on the request
struct Denial(SaTokenError);

/// 应答被 [`deny`] 改道的请求；直接访问该路径的请求得到 401。
/// Answers requests redirected by [`deny`]; anything else reaching it gets a 401.
#[derive(Clone)]
struct DeniedHandler;

#[rocket::async_trait]
impl Handler for DeniedHandler {
    async fn handle<'r>(&self, request: &'r Request<'_>, _data: Data<'r>) -> Outcome<'r> {
        let Denial(error) = request.local_cache(|| Denial(SaTokenError::NotLogin));
        Outcome::Success(sa_token_error_response(error))
    }
}

fn deny(request: &mut Request<'_>, error: SaTokenError) {
    request.local_cache(|| Denial(error));
    request.set_uri(rocket::uri!("/__sa_token/denied"));
}

fn already_denied(request: &Request<'_>) -> bool {
    request.uri().path() == DENIED_PATH
}

/// 只挂载一次内部路由，优先级高于包括通配在内的所有用户路由。
/// Mount the internal route once, ahead of every user route including catch-alls.
fn mount_denied_route(rocket: Rocket<Build>) -> Rocket<Build> {
    if rocket.routes().any(|r| r.uri.path() == DENIED_PATH) {
        return rocket;
    }
    let routes: Vec<Route> = ALL_METHODS
        .into_iter()
        .map(|method| Route::ranked(isize::MIN, method, DENIED_PATH, DeniedHandler))
        .collect();
    rocket.mount("/", routes)
}

async fn on_request(request: &mut Request<'_>, guard: &RequestGuard) {
    if already_denied(request) {
        return;
    }
    if let Err(error) = check(request, guard).await {
        deny(request, error);
    }
}

sa_token_plugin_common::guard_types!();

/// [`SaTokenLayer`] 的另一个名字 | Another name of [`SaTokenLayer`]
pub type SaTokenFairing = SaTokenLayer;
/// [`SaCheckLoginMiddleware`] 的另一个名字 | Another name of [`SaCheckLoginMiddleware`]
pub type SaCheckLoginFairing = SaCheckLoginMiddleware;
/// [`SaCheckPermissionMiddleware`] 的另一个名字
/// Another name of [`SaCheckPermissionMiddleware`]
pub type SaCheckPermissionFairing = SaCheckPermissionMiddleware;
/// [`SaCheckRoleMiddleware`] 的另一个名字 | Another name of [`SaCheckRoleMiddleware`]
pub type SaCheckRoleFairing = SaCheckRoleMiddleware;

macro_rules! impl_fairing {
    ($($name:ident => $label:literal),+ $(,)?) => {$(
        #[rocket::async_trait]
        impl Fairing for $name {
            fn info(&self) -> Info {
                Info {
                    name: $label,
                    kind: Kind::Ignite | Kind::Request,
                }
            }

            async fn on_ignite(&self, rocket: Rocket<Build>) -> fairing::Result {
                Ok(mount_denied_route(rocket))
            }

            async fn on_request(&self, request: &mut Request<'_>, _data: &mut Data<'_>) {
                on_request(request, &self.guard()).await;
            }
        }
    )+};
}

impl_fairing!(
    SaTokenLayer => "Sa-Token Authentication",
    SaCheckLoginMiddleware => "Sa-Token Check Login",
    SaCheckPermissionMiddleware => "Sa-Token Check Permission",
    SaCheckRoleMiddleware => "Sa-Token Check Role",
);
