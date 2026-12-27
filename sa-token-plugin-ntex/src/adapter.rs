//! 请求与响应的适配 | Request and response adapters

use std::borrow::Cow;
use std::net::SocketAddr;

use ntex::http::{RequestHead, StatusCode};
use ntex::router::Path;
use ntex::web::{HttpRequest, HttpResponse, WebRequest};
use sa_token_adapter::context::{CookieOptions, SaResponse};
use sa_token_adapter::utils::build_cookie_string;
use sa_token_plugin_common::{ExtensionStore, RequestView, impl_sa_request};
use serde::Serialize;

/// 借用请求，实现 `SaRequest` | Borrows a request and implements `SaRequest`
pub struct NtexRequestAdapter<'a> {
    head: &'a RequestHead,
    params: &'a Path<ntex::http::Uri>,
    peer: Option<SocketAddr>,
}

impl std::fmt::Debug for NtexRequestAdapter<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 请求头可能含有凭证 | Headers may carry credentials
        f.debug_struct("NtexRequestAdapter")
            .field("path", &self.head.uri.path())
            .finish_non_exhaustive()
    }
}

impl<'a> NtexRequestAdapter<'a> {
    /// 包装处理函数收到的请求 | Wrap the request a handler receives
    #[must_use]
    pub fn new(request: &'a HttpRequest) -> Self {
        Self {
            head: request.head(),
            params: request.match_info(),
            peer: request.peer_addr(),
        }
    }

    /// 包装中间件收到的请求 | Wrap the request a middleware receives
    #[must_use]
    pub fn from_web<Err>(request: &'a WebRequest<Err>) -> Self {
        Self {
            head: request.head(),
            params: request.match_info(),
            peer: request.peer_addr(),
        }
    }
}

impl RequestView for NtexRequestAdapter<'_> {
    fn header_values<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str> {
        self.head
            .headers
            .get_all(name)
            .filter_map(|value| value.to_str().ok())
    }

    fn raw_query(&self) -> Option<&str> {
        self.head.uri.query()
    }

    fn raw_path(&self) -> &str {
        self.head.uri.path()
    }

    fn method_name(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.head.method.as_str())
    }

    fn route_param(&self, name: &str) -> Option<&str> {
        self.params.get(name)
    }

    fn remote_ip(&self) -> Option<String> {
        self.peer.map(|addr| addr.ip().to_string())
    }
}

impl_sa_request!([] NtexRequestAdapter<'_>);

/// 写入 ntex 的请求扩展 | Writes to the request extensions of ntex
pub(crate) struct Extensions<'a>(pub(crate) &'a mut ntex::util::Extensions);

impl ExtensionStore for Extensions<'_> {
    fn put<T: Clone + Send + Sync + 'static>(&mut self, value: T) {
        self.0.insert(value);
    }
}

/// 收集响应内容，最后用 [`build`](Self::build) 生成响应。
/// Collects a response and produces it with [`build`](Self::build).
#[derive(Debug, Default)]
pub struct NtexResponseAdapter {
    status: StatusCode,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
}

impl NtexResponseAdapter {
    /// 创建状态为 200 的空响应 | Create an empty response with status 200
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 生成响应 | Produce the response
    #[must_use]
    pub fn build(self) -> HttpResponse {
        let mut builder = HttpResponse::build(self.status);
        for (name, value) in &self.headers {
            builder.header(name.as_str(), value.as_str());
        }
        match self.body {
            Some(body) => builder.body(body),
            None => builder.finish(),
        }
    }
}

impl SaResponse for NtexResponseAdapter {
    fn set_header(&mut self, name: &str, value: &str) {
        self.headers
            .retain(|(known, _)| !known.eq_ignore_ascii_case(name));
        self.headers.push((name.to_string(), value.to_string()));
    }

    fn set_cookie(&mut self, name: &str, value: &str, options: CookieOptions) {
        let cookie = build_cookie_string(name, value, options);
        self.headers.push(("set-cookie".to_string(), cookie));
    }

    fn set_status(&mut self, status: u16) {
        if let Ok(status) = StatusCode::from_u16(status) {
            self.status = status;
        }
    }

    fn set_json_body<T: Serialize>(&mut self, body: T) -> Result<(), serde_json::Error> {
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
    fn the_response_carries_status_and_every_cookie() {
        let mut adapter = NtexResponseAdapter::new();
        adapter.set_status(201);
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
        assert_eq!(response.status().as_u16(), 201);
        let cookies: Vec<_> = response
            .headers()
            .get_all("set-cookie")
            .filter_map(|value| value.to_str().ok())
            .collect();
        assert_eq!(
            cookies,
            [
                "other=1",
                "sa-token=abc; Path=/; HttpOnly; Secure; SameSite=Strict"
            ]
        );
    }
}
