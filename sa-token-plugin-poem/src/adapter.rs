//! 请求与响应的适配 | Request and response adapters

use std::borrow::Cow;

use poem::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use poem::{Request, Response};
use sa_token_adapter::context::{CookieOptions, SaResponse};
use sa_token_adapter::utils::build_cookie_string;
use sa_token_plugin_common::{RequestView, full_path, impl_sa_request};
use serde::Serialize;

/// 借用请求，实现 `SaRequest` | Borrows a request and implements `SaRequest`
#[derive(Debug)]
pub struct PoemRequestAdapter<'a> {
    request: &'a Request,
}

impl<'a> PoemRequestAdapter<'a> {
    /// 包装请求 | Wrap a request
    #[must_use]
    pub const fn new(request: &'a Request) -> Self {
        Self { request }
    }
}

impl RequestView for PoemRequestAdapter<'_> {
    fn header_values<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str> {
        self.request
            .headers()
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok())
    }

    fn raw_query(&self) -> Option<&str> {
        self.request.uri().query()
    }

    fn raw_path(&self) -> &str {
        // `nest` 会去掉前缀 | `nest` strips the prefix
        full_path(
            Some(self.request.original_uri().path()),
            self.request.uri().path(),
        )
    }

    fn raw_nested_path(&self) -> Option<&str> {
        let current = self.request.uri().path();
        (current != self.raw_path()).then_some(current)
    }

    fn method_name(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.request.method().as_str())
    }

    fn remote_ip(&self) -> Option<String> {
        let addr = self.request.remote_addr().as_socket_addr()?;
        Some(addr.ip().to_string())
    }
}

impl_sa_request!([] PoemRequestAdapter<'_>);

/// 收集响应内容，最后用 [`build`](Self::build) 生成响应。
/// Collects a response and produces it with [`build`](Self::build).
#[derive(Debug, Default)]
pub struct PoemResponseAdapter {
    status: StatusCode,
    headers: HeaderMap,
    body: Option<Vec<u8>>,
}

impl PoemResponseAdapter {
    /// 创建状态为 200 的空响应 | Create an empty response with status 200
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 生成响应 | Produce the response
    #[must_use]
    pub fn build(self) -> Response {
        let mut response = Response::default();
        response.set_status(self.status);
        *response.headers_mut() = self.headers;
        if let Some(body) = self.body {
            response.set_body(body);
        }
        response
    }
}

impl SaResponse for PoemResponseAdapter {
    fn set_header(&mut self, name: &str, value: &str) {
        if let Ok(name) = HeaderName::try_from(name)
            && let Ok(value) = HeaderValue::try_from(value)
        {
            self.headers.insert(name, value);
        }
    }

    fn set_cookie(&mut self, name: &str, value: &str, options: CookieOptions) {
        // 追加而不是替换，保留先前写入的 cookie | Append, keeping cookies set earlier
        if let Ok(cookie) = HeaderValue::try_from(build_cookie_string(name, value, options)) {
            self.headers.append(header::SET_COOKIE, cookie);
        }
    }

    fn set_status(&mut self, status: u16) {
        if let Ok(status) = StatusCode::from_u16(status) {
            self.status = status;
        }
    }

    fn set_json_body<U: Serialize>(&mut self, body: U) -> Result<(), serde_json::Error> {
        self.body = Some(serde_json::to_vec(&body)?);
        self.set_header("content-type", "application/json");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sa_token_adapter::context::SameSite;

    #[test]
    fn cookies_keep_every_attribute_and_do_not_replace_each_other() {
        let mut adapter = PoemResponseAdapter::new();
        adapter.set_cookie("other", "1", CookieOptions::default());
        let options = CookieOptions {
            path: Some("/".to_string()),
            http_only: true,
            secure: true,
            same_site: Some(SameSite::Strict),
            ..Default::default()
        };
        adapter.set_cookie("sa-token", "abc", options);
        let response = adapter.build();
        let cookies: Vec<_> = response.headers().get_all("set-cookie").iter().collect();
        assert_eq!(
            cookies,
            [
                "other=1",
                "sa-token=abc; Path=/; HttpOnly; Secure; SameSite=Strict"
            ]
        );
    }
}
