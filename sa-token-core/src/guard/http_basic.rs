//! HTTP Basic 凭据校验。校验当前请求用 [`StpUtil::check_http_basic`](crate::StpUtil)。
//! HTTP Basic credential checks. To check the current request use
//! [`StpUtil::check_http_basic`](crate::StpUtil).

use crate::crypto::ct_eq;
use crate::error::{SaTokenError, SaTokenResult};

/// Default realm string used in `WWW-Authenticate`.
/// `WWW-Authenticate` 使用的默认 realm。
pub const DEFAULT_REALM: &str = "sa-token";

/// Decode `Authorization: Basic <base64(user:pass)>` into `user:pass`.
/// 将 `Authorization: Basic <base64(user:pass)>` 解码为 `user:pass`。
#[must_use]
pub fn decode_basic_authorization(header: &str) -> Option<String> {
    let rest = header
        .strip_prefix("Basic ")
        .or_else(|| header.strip_prefix("basic "))?;
    let rest = rest.trim();
    if rest.is_empty() {
        return None;
    }
    let bytes =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, rest.as_bytes()).ok()?;
    String::from_utf8(bytes).ok()
}

/// 校验 `Authorization` 头是否为 `account`（格式 `user:password`）。
/// `account` 为空时一律拒绝。
///
/// Verify that an `Authorization` header carries `account`, given as `user:password`. An
/// empty `account` rejects everything.
pub fn verify(authorization: Option<&str>, realm: &str, account: &str) -> SaTokenResult<()> {
    let accepted = !account.is_empty()
        && authorization
            .and_then(decode_basic_authorization)
            .is_some_and(|given| ct_eq(given.as_bytes(), account.as_bytes()));
    if accepted {
        Ok(())
    } else {
        Err(SaTokenError::BasicAuthFailed {
            realm: realm.to_string(),
        })
    }
}
