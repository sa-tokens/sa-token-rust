//! 拒绝与错误响应 | Rejections and error responses

use std::convert::Infallible;

use sa_token_core::SaTokenError;
use sa_token_plugin_common::{CONTENT_TYPE_JSON, http_rejection_for};
use serde_json::json;
use warp::http::{HeaderValue, StatusCode, header};
use warp::reject::{MethodNotAllowed, Reject};
use warp::reply::Response;
use warp::{Rejection, Reply};

/// 本 crate 全部过滤器使用的拒绝类型 | The rejection every filter of this crate uses
#[derive(Debug)]
pub struct SaTokenRejection(pub SaTokenError);

impl Reject for SaTokenRejection {}

impl From<SaTokenError> for SaTokenRejection {
    fn from(error: SaTokenError) -> Self {
        Self(error)
    }
}

pub(crate) fn reject(error: SaTokenError) -> Rejection {
    warp::reject::custom(SaTokenRejection(error))
}

fn json_response(status: StatusCode, body: &serde_json::Value) -> Response {
    let mut response = Response::new(body.to_string().into());
    *response.status_mut() = status;
    let content_type = HeaderValue::from_static(CONTENT_TYPE_JSON);
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, content_type);
    response
}

/// 把错误转为响应，见 [`http_rejection_for`]。
/// Turn an error into a response, see [`http_rejection_for`].
#[must_use]
pub fn sa_token_error_response(err: &SaTokenError) -> Response {
    let (status, body, challenge) = http_rejection_for(err);
    let status = StatusCode::from_u16(status as u16).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = json_response(status, &body);
    if let Some(Ok(challenge)) = challenge.map(HeaderValue::try_from) {
        let headers = response.headers_mut();
        headers.insert(header::WWW_AUTHENTICATE, challenge);
    }
    response
}

/// 供 `.recover` 使用：把 [`SaTokenRejection`] 转为响应，其他拒绝转为 404、405 或 500。
/// For `.recover`: turns a [`SaTokenRejection`] into a response, and other rejections into 404,
/// 405 or 500.
pub async fn handle_sa_rejection(err: Rejection) -> Result<impl Reply, Infallible> {
    if let Some(SaTokenRejection(error)) = err.find() {
        return Ok(sa_token_error_response(error));
    }
    let (status, message) = if err.is_not_found() {
        (StatusCode::NOT_FOUND, "not found")
    } else if err.find::<MethodNotAllowed>().is_some() {
        (StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
    } else {
        (StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    };
    let body = json!({"code": status.as_u16(), "message": message});
    Ok(json_response(status, &body))
}

/// 与 [`handle_sa_rejection`] 相同，保留旧名字。
/// Same as [`handle_sa_rejection`], under its older name.
pub async fn handle_rejection(err: Rejection) -> Result<impl Reply, Infallible> {
    handle_sa_rejection(err).await
}
