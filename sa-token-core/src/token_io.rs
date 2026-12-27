// Author: 金书记 | Author: Jin Shuji
//! Unified token read/write helpers for HTTP adapters.
//! HTTP 适配器用的统一 token 读写助手。

use std::borrow::Cow;

use sa_token_adapter::context::{CookieOptions, SaRequest, SaResponse, SameSite};

use crate::config::{SaTokenConfig, TokenCookieConfig};
use crate::token::TokenValue;

/// Read a token using the manager config flags.
/// 按 Manager 配置开关读取 token。
///
/// When `is_read_body` is true, only `get_param` (query / mapped form fields) is
/// read — never consume the HTTP body in middleware.
/// `is_read_body` 为 true 时只读 `get_param`（query / 已映射表单字段），绝不在中间件里消耗 HTTP body。
///
/// 依次尝试 token 头、`Authorization` 头、Cookie、查询参数，取第一个**可用**的值。`Basic` 等其他
/// 认证方式的凭证、空的 `Bearer`，以及前端误传的 `null` / `undefined` 不算，不会挡住后面的来源。
///
/// Tries the token header, `Authorization`, the cookie and the query in turn and returns the
/// first *usable* value. Credentials of other schemes such as `Basic`, an empty `Bearer` and a
/// stray `null` / `undefined` from a front end do not count, so they cannot hide a later source.
pub fn read_token<R: SaRequest>(req: &R, config: &SaTokenConfig) -> Option<String> {
    let name = config.token.name.as_str();
    let prefix = config.token.prefix.as_deref();
    let usable = |value: Cow<'_, str>| usable_token(&value, prefix);

    let from_header = || {
        req.header(name).and_then(usable).or_else(|| {
            (!name.eq_ignore_ascii_case("authorization"))
                .then(|| req.header("Authorization"))
                .flatten()
                .and_then(usable)
        })
    };
    // 框架写入的 Cookie 不带前缀，所以读取时也不要求 | The cookie we write has no prefix
    let cookie_prefix = prefix.filter(|_| !config.cookie.is_write_cookie);
    let from_cookie = || {
        req.cookie(name)
            .and_then(|value| usable_token(&value, cookie_prefix))
    };

    let token = &config.token;
    token
        .read_header
        .then(from_header)
        .flatten()
        .or_else(|| token.read_cookie.then(from_cookie).flatten())
        // 只读 query，绝不在中间件里消耗 HTTP body | Query only; never consumes the body
        .or_else(|| token.read_body.then(|| req.query(name).and_then(usable))?)
}

/// 应用前缀规则，并排除不可能是 token 的值 | Apply the prefix and drop what cannot be a token
fn usable_token(raw: &str, prefix: Option<&str>) -> Option<String> {
    apply_token_prefix(raw.trim(), prefix).filter(|token| {
        !token.contains(char::is_whitespace)
            && !token.eq_ignore_ascii_case("bearer")
            && !token.eq_ignore_ascii_case("null")
            && !token.eq_ignore_ascii_case("undefined")
    })
}

/// Apply prefix rules; `None` keeps historical Bearer stripping.
/// 应用前缀规则；`None` 保持历史上的 Bearer 剥离。
///
/// The prefix is matched case-insensitively, as RFC 9110 requires of authentication schemes.
/// 前缀不区分大小写，与 RFC 9110 对认证方式的要求一致。
#[must_use]
pub fn apply_token_prefix(raw: &str, prefix: Option<&str>) -> Option<String> {
    let token = match prefix {
        None => strip_prefix_ignore_case(raw, "Bearer ").unwrap_or(raw),
        Some(prefix) => strip_prefix_ignore_case(raw, prefix)?,
    }
    .trim();
    (!token.is_empty()).then(|| token.to_string())
}

fn strip_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let (head, rest) = s.split_at_checked(prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then_some(rest)
}

/// Maps + config, for WebSocket extractors that are not `SaRequest`.
/// 给不是 `SaRequest` 的 WebSocket 提取器使用。
#[must_use]
#[expect(clippy::implicit_hasher, reason = "public API signature")]
pub fn read_token_from_maps(
    headers: &std::collections::HashMap<String, String>,
    query: &std::collections::HashMap<String, String>,
    config: &SaTokenConfig,
) -> Option<String> {
    let name = config.token.name.as_str();
    let usable = |value: &String| usable_token(value, config.token.prefix.as_deref());
    let header = |name: &str| headers.get(name).and_then(usable);
    let param = |name: &str| query.get(name).and_then(usable);

    let from_header = || {
        header(name)
            .or_else(|| {
                (!name.eq_ignore_ascii_case("authorization"))
                    .then(|| header("Authorization").or_else(|| header("authorization")))?
            })
            .or_else(|| header("Sec-WebSocket-Protocol"))
    };
    config
        .token
        .read_header
        .then(from_header)
        .flatten()
        .or_else(|| {
            config
                .token
                .read_body
                .then(|| param(name).or_else(|| param("token")))?
        })
}

/// Write the token cookie when `is_write_cookie` is true.
/// 仅当 `is_write_cookie` 为 true 时写入 token Cookie。
pub fn write_token_cookie<R: SaResponse>(res: &mut R, token: &TokenValue, config: &SaTokenConfig) {
    if !config.cookie.is_write_cookie {
        return;
    }
    let opts = cookie_options(&config.cookie, config.token.timeout);
    res.set_cookie(config.token.name.as_str(), token.as_str(), opts);
}

/// Clear the token cookie (same guard as write).
/// 清除 token Cookie（与写入同一开关）。
pub fn delete_token_cookie<R: SaResponse>(res: &mut R, config: &SaTokenConfig) {
    if !config.cookie.is_write_cookie {
        return;
    }
    let mut opts = cookie_options(&config.cookie, 0);
    opts.max_age = Some(0);
    res.set_cookie(config.token.name.as_str(), "", opts);
}

fn cookie_options(cookie: &TokenCookieConfig, max_age_secs: i64) -> CookieOptions {
    CookieOptions {
        domain: cookie.domain.clone(),
        path: cookie.path.clone().or_else(|| Some("/".into())),
        max_age: if max_age_secs < 0 {
            None
        } else {
            Some(max_age_secs)
        },
        http_only: cookie.http_only,
        secure: cookie.secure,
        same_site: cookie.same_site.or(Some(SameSite::Lax)),
    }
}
