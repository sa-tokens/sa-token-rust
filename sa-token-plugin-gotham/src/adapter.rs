//! 请求与响应的适配 | Request and response adapters

use std::borrow::Cow;
use std::net::SocketAddr;

use gotham::hyper::header::{HeaderName, HeaderValue, SET_COOKIE};
use gotham::hyper::{Body, HeaderMap, Method, Response, StatusCode, Uri};
use gotham::state::{State, client_addr};
use sa_token_adapter::context::{CookieOptions, SaResponse};
use sa_token_adapter::utils::build_cookie_string;
use sa_token_plugin_common::{RequestView, impl_sa_request};
use serde::Serialize;

/// 借用请求的各部分，实现 `SaRequest`。
/// Borrows the parts of a request and implements `SaRequest`.
pub struct GothamRequestAdapter<'a> {
    headers: Option<&'a HeaderMap>,
    uri: Option<&'a Uri>,
    method: Option<&'a Method>,
    client: Option<SocketAddr>,
}

impl std::fmt::Debug for GothamRequestAdapter<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 请求头可能含有凭证 | Headers may carry credentials
        f.debug_struct("GothamRequestAdapter")
            .field("path", &self.raw_path())
            .finish_non_exhaustive()
    }
}

impl<'a> GothamRequestAdapter<'a> {
    /// 由请求头和 URI 构造；没有方法和客户端地址。需要时用 [`from_state`](Self::from_state)。
    /// Build from headers and URI, without method or client address;
    /// [`from_state`](Self::from_state) has them.
    #[must_use]
    pub const fn new(headers: &'a HeaderMap, uri: &'a Uri) -> Self {
        Self {
            headers: Some(headers),
            uri: Some(uri),
            method: None,
            client: None,
        }
    }

    /// 由 `State` 构造 | Build from the `State`
    #[must_use]
    pub fn from_state(state: &'a State) -> Self {
        Self {
            headers: state.try_borrow(),
            uri: state.try_borrow(),
            method: state.try_borrow(),
            client: client_addr(state),
        }
    }
}

impl RequestView for GothamRequestAdapter<'_> {
    fn header_values<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str> {
        self.headers
            .into_iter()
            .flat_map(move |headers| headers.get_all(name).iter())
            .filter_map(|value| value.to_str().ok())
    }

    fn raw_query(&self) -> Option<&str> {
        self.uri?.query()
    }

    fn raw_path(&self) -> &str {
        self.uri.map_or("", Uri::path)
    }

    fn method_name(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.method.map_or("", Method::as_str))
    }

    fn remote_ip(&self) -> Option<String> {
        self.client.map(|addr| addr.ip().to_string())
    }
}

impl_sa_request!([] GothamRequestAdapter<'_>);

/// 收集响应内容，最后用 [`build`](Self::build) 生成响应。
/// Collects a response and produces it with [`build`](Self::build).
#[derive(Debug, Default)]
pub struct GothamResponseAdapter {
    status: StatusCode,
    headers: HeaderMap,
    body: Option<Vec<u8>>,
}

impl GothamResponseAdapter {
    /// 创建状态为 200 的空响应 | Create an empty response with status 200
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 生成响应 | Produce the response
    #[must_use]
    pub fn build(self) -> Response<Body> {
        let mut response = Response::new(self.body.map_or_else(Body::empty, Body::from));
        *response.status_mut() = self.status;
        *response.headers_mut() = self.headers;
        response
    }
}

impl SaResponse for GothamResponseAdapter {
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
            self.headers.append(SET_COOKIE, cookie);
        }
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

    #[test]
    fn the_response_carries_status_and_every_cookie() {
        let mut adapter = GothamResponseAdapter::new();
        adapter.set_status(201);
        adapter.set_cookie("other", "1", CookieOptions::default());
        adapter.set_cookie("sa-token", "abc", CookieOptions::default());
        let response = adapter.build();
        assert_eq!(response.status(), 201);
        let cookies: Vec<_> = response.headers().get_all("set-cookie").iter().collect();
        assert_eq!(cookies, ["other=1", "sa-token=abc"]);
    }
}
