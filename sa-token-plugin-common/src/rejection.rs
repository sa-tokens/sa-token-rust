//
//! Unified 401 / 403 / 428 / 503 JSON rejection bodies.
//!
//! All framework bindings **must** use these helpers to construct error responses.

use sa_token_core::SaTokenError;
use sa_token_core::error::messages;
use serde_json::{Value, json};

/// Framework-agnostic HTTP status codes (mapped to `StatusCode` in each binding).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SaTokenHttpStatus {
    /// 401 — unauthenticated or invalid token.
    Unauthorized = 401,
    /// 403 — authenticated but insufficient permissions / roles.
    Forbidden = 403,
    /// 428 — safe (secondary) authentication required.
    PreconditionRequired = 428,
    /// 503 — storage temporarily unavailable (not a login failure).
    ServiceUnavailable = 503,
    /// 500 — unexpected / storage failure.
    InternalServerError = 500,
}

/// `{"code":401,"message":"Authentication error"}`
#[must_use]
pub fn unauthorized_json() -> Value {
    json!({
        "code": SaTokenHttpStatus::Unauthorized as u16,
        "message": messages::AUTH_ERROR,
    })
}

/// `{"code":503,"message":"Service temporarily unavailable"}`
#[must_use]
pub fn service_unavailable_json() -> Value {
    json!({
        "code": SaTokenHttpStatus::ServiceUnavailable as u16,
        "message": messages::SERVICE_UNAVAILABLE,
    })
}

/// `{"code":403,"message":"<reason or Permission required>"}`
#[must_use]
pub fn forbidden_json(reason: Option<&str>) -> Value {
    json!({
        "code": SaTokenHttpStatus::Forbidden as u16,
        "message": reason.unwrap_or(messages::PERMISSION_REQUIRED),
    })
}

/// `{"code":403,"message":"Role required"}`
#[must_use]
pub fn forbidden_role_json() -> Value {
    json!({
        "code": SaTokenHttpStatus::Forbidden as u16,
        "message": messages::ROLE_REQUIRED,
    })
}

/// `{"code":428,"message":"Safe authentication required for service: <svc>"}`
#[must_use]
pub fn safe_required_json(service: &str) -> Value {
    json!({
        "code": SaTokenHttpStatus::PreconditionRequired as u16,
        "message": format!("Safe authentication required for service: {service}"),
    })
}

/// Header name for Basic challenge responses.
pub const WWW_AUTHENTICATE: &str = "WWW-Authenticate";

/// Header value: `Basic realm="<realm>"`
#[must_use]
pub fn www_authenticate_basic(realm: &str) -> String {
    format!("Basic realm=\"{realm}\"")
}

/// JSON 401 body + `WWW-Authenticate` value for HTTP Basic failures.
#[must_use]
pub fn unauthorized_basic_json(realm: &str) -> (Value, String) {
    (
        json!({
            "code": SaTokenHttpStatus::Unauthorized as u16,
            "message": messages::BASIC_AUTH_FAILED,
        }),
        www_authenticate_basic(realm),
    )
}

/// 把错误映射为状态码、JSON 响应体和可选的 `WWW-Authenticate` 值。所有插件都用它，因此
/// 同一个错误在各框架得到相同的响应。
///
/// Map an error to a status, a JSON body and an optional `WWW-Authenticate` value. Every
/// plugin uses it, so an error produces the same response in each framework.
#[must_use]
pub fn http_rejection_for(err: &SaTokenError) -> (SaTokenHttpStatus, Value, Option<String>) {
    use SaTokenError as E;
    let (status, body) = match err {
        E::BasicAuthFailed { realm } => {
            let (body, challenge) = unauthorized_basic_json(realm);
            return (SaTokenHttpStatus::Unauthorized, body, Some(challenge));
        }
        E::NotLogin
        | E::InvalidToken(_)
        | E::TokenExpired
        | E::TokenNotFound
        | E::TokenInactive
        | E::TokenEmpty
        | E::TokenTooShort
        | E::AccountKickedOut
        | E::AccountReplaced
        | E::RefreshTokenNotFound
        | E::RefreshTokenReused
        | E::SameTokenInvalid => (SaTokenHttpStatus::Unauthorized, unauthorized_json()),
        E::RoleDenied(_) => (SaTokenHttpStatus::Forbidden, forbidden_role_json()),
        E::PermissionDenied
        | E::PermissionDeniedDetail(_)
        | E::AccountBanned(_)
        | E::DisableService { .. }
        | E::TerminalDenied { .. } => (
            SaTokenHttpStatus::Forbidden,
            forbidden_json(Some(&err.to_string())),
        ),
        E::NotSafe(service) => (
            SaTokenHttpStatus::PreconditionRequired,
            safe_required_json(service),
        ),
        E::StorageError(_) | E::StorageConflict => (
            SaTokenHttpStatus::ServiceUnavailable,
            service_unavailable_json(),
        ),
        _ => (
            SaTokenHttpStatus::InternalServerError,
            json!({"code": 500, "message": "internal error"}),
        ),
    };
    (status, body, None)
}

/// JSON `Content-Type` header value.
pub const CONTENT_TYPE_JSON: &str = "application/json; charset=utf-8";

/// Serialize a JSON `Value` to UTF-8 bytes for writing into a response body.
#[must_use]
pub fn write_json_body(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value)
        .unwrap_or_else(|_| br#"{"code":500,"message":"Internal error"}"#.to_vec())
}

/// 用 [`http_rejection_for`] 构造 `http` 1.x 响应，供基于它的框架使用。
/// Build an `http` 1.x response from [`http_rejection_for`], for frameworks based on it.
#[must_use]
pub fn http_response_for<B: From<Vec<u8>>>(err: &SaTokenError) -> http::Response<B> {
    let (status, body, challenge) = http_rejection_for(err);
    let mut response = http::Response::new(B::from(write_json_body(&body)));
    *response.status_mut() = http::StatusCode::from_u16(status as u16)
        .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
    let headers = response.headers_mut();
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static(CONTENT_TYPE_JSON),
    );
    if let Some(Ok(challenge)) = challenge.map(http::HeaderValue::try_from) {
        headers.insert(http::header::WWW_AUTHENTICATE, challenge);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_storage_failure_is_never_a_refusal() {
        let status = |e: SaTokenError| http_response_for::<Vec<u8>>(&e).status().as_u16();
        assert_eq!(status(SaTokenError::StorageError("down".into())), 503);
        assert_eq!(status(SaTokenError::StorageConflict), 503);
        assert_eq!(status(SaTokenError::NotLogin), 401);
        assert_eq!(status(SaTokenError::AccountKickedOut), 401);
        assert_eq!(status(SaTokenError::PermissionDenied), 403);
        assert_eq!(status(SaTokenError::NotSafe("pay".into())), 428);
    }

    #[test]
    fn storage_details_stay_out_of_the_response() {
        let error = SaTokenError::StorageError("redis://secret@host".into());
        let body = http_response_for::<Vec<u8>>(&error).into_body();
        assert!(!String::from_utf8(body).unwrap().contains("secret"));
    }

    #[test]
    fn basic_failures_carry_the_challenge() {
        let error = SaTokenError::BasicAuthFailed {
            realm: "Ops".into(),
        };
        let response = http_response_for::<Vec<u8>>(&error);
        assert_eq!(response.headers()[WWW_AUTHENTICATE], "Basic realm=\"Ops\"");
    }
}
