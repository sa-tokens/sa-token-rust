//! 请求与响应的适配 | Request and response adapters

use std::borrow::Cow;
use std::net::SocketAddr;

use sa_token_adapter::context::{CookieOptions, SaResponse};
use sa_token_adapter::utils::build_cookie_string;
use sa_token_plugin_common::{RequestView, impl_sa_request};
use serde::Serialize;
use warp::http::{HeaderMap, HeaderName, HeaderValue, Response, StatusCode, header};
use warp::hyper::body::Bytes;

/// 借用请求的各部分，实现 `SaRequest`。
/// Borrows the parts of a request and implements `SaRequest`.
#[derive(Clone, Copy)]
pub struct WarpRequestAdapter<'a> {
    headers: &'a HeaderMap,
    query: &'a str,
    path: &'a str,
    method: &'a str,
    remote: Option<SocketAddr>,
}

impl std::fmt::Debug for WarpRequestAdapter<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 请求头可能含有凭证 | Headers may carry credentials
        f.debug_struct("WarpRequestAdapter")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl<'a> WarpRequestAdapter<'a> {
    /// 由请求头和原始查询串构造；没有查询串时传空串。
    /// Build from headers and the raw query string, empty when there is none.
    #[must_use]
    pub const fn new(headers: &'a HeaderMap, query: &'a str) -> Self {
        Self {
            headers,
            query,
            path: "",
            method: "",
            remote: None,
        }
    }

    /// 设置请求路径，路径规则需要它 | Set the path, which path rules need
    #[must_use]
    pub const fn with_path(mut self, path: &'a str) -> Self {
        self.path = path;
        self
    }

    /// 设置 HTTP 方法 | Set the HTTP method
    #[must_use]
    pub const fn with_method(mut self, method: &'a str) -> Self {
        self.method = method;
        self
    }

    /// 设置对端地址 | Set the peer address
    #[must_use]
    pub const fn with_remote(mut self, remote: Option<SocketAddr>) -> Self {
        self.remote = remote;
        self
    }
}

impl RequestView for WarpRequestAdapter<'_> {
    fn header_values<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str> {
        self.headers
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok())
    }

    fn raw_query(&self) -> Option<&str> {
        Some(self.query)
    }

    fn raw_path(&self) -> &str {
        self.path
    }

    fn method_name(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.method)
    }

    fn remote_ip(&self) -> Option<String> {
        self.remote.map(|addr| addr.ip().to_string())
    }
}

impl_sa_request!([] WarpRequestAdapter<'_>);

/// 收集响应内容，最后用 [`build`](Self::build) 生成响应。
/// Collects a response and produces it with [`build`](Self::build).
#[derive(Debug, Default)]
pub struct WarpResponseAdapter {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl WarpResponseAdapter {
    /// 创建状态为 200 的空响应 | Create an empty response with status 200
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 生成响应 | Produce the response
    #[must_use]
    pub fn build(self) -> Response<Bytes> {
        let mut response = Response::new(self.body);
        *response.status_mut() = self.status;
        *response.headers_mut() = self.headers;
        response
    }
}

impl SaResponse for WarpResponseAdapter {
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

    fn set_json_body<T: Serialize>(&mut self, body: T) -> Result<(), serde_json::Error> {
        self.body = serde_json::to_vec(&body)?.into();
        self.set_header("content-type", "application/json");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_do_not_replace_each_other() {
        let mut adapter = WarpResponseAdapter::new();
        adapter.set_cookie("other", "1", CookieOptions::default());
        adapter.set_cookie("sa-token", "abc", CookieOptions::default());
        let response = adapter.build();
        let cookies: Vec<_> = response.headers().get_all("set-cookie").iter().collect();
        assert_eq!(cookies, ["other=1", "sa-token=abc"]);
    }
}
