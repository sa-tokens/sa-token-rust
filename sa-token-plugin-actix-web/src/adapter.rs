//! 请求与响应的适配 | Request and response adapters

use std::borrow::Cow;

use actix_web::cookie::{Cookie, SameSite as ActixSameSite, time::Duration};
use actix_web::http::StatusCode;
use actix_web::{HttpRequest, HttpResponse};
use sa_token_adapter::context::{CookieOptions, SaResponse, SameSite};
use sa_token_plugin_common::{ExtensionStore, RequestView, impl_sa_request};
use serde::Serialize;

/// 借用请求，实现 `SaRequest` | Borrows a request and implements `SaRequest`
#[derive(Debug)]
pub struct ActixRequestAdapter<'a> {
    request: &'a HttpRequest,
}

impl<'a> ActixRequestAdapter<'a> {
    /// 包装请求 | Wrap a request
    #[must_use]
    pub const fn new(request: &'a HttpRequest) -> Self {
        Self { request }
    }
}

impl RequestView for ActixRequestAdapter<'_> {
    fn header_values<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str> {
        self.request
            .headers()
            .get_all(name)
            .filter_map(|value| value.to_str().ok())
    }

    fn raw_query(&self) -> Option<&str> {
        Some(self.request.query_string())
    }

    fn raw_path(&self) -> &str {
        self.request.path()
    }

    fn matched_route(&self) -> Option<Cow<'_, str>> {
        self.request.match_pattern().map(Cow::Owned)
    }

    fn method_name(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.request.method().as_str())
    }

    fn route_param(&self, name: &str) -> Option<&str> {
        self.request.match_info().get(name)
    }

    fn remote_ip(&self) -> Option<String> {
        self.request.peer_addr().map(|addr| addr.ip().to_string())
    }
}

impl_sa_request!([] ActixRequestAdapter<'_>);

/// 写入 actix 的请求扩展 | Writes to the request extensions of actix
pub(crate) struct Extensions<'a>(pub(crate) &'a mut actix_web::dev::Extensions);

impl ExtensionStore for Extensions<'_> {
    fn put<T: Clone + Send + Sync + 'static>(&mut self, value: T) {
        self.0.insert(value);
    }
}

/// 收集响应内容，最后用 [`build`](Self::build) 生成响应。
/// Collects a response and produces it with [`build`](Self::build).
#[derive(Debug, Default)]
pub struct ActixResponseAdapter {
    status: StatusCode,
    headers: Vec<(String, String)>,
    cookies: Vec<Cookie<'static>>,
    body: Option<Vec<u8>>,
}

impl ActixResponseAdapter {
    /// 创建状态为 200 的空响应 | Create an empty response with status 200
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 生成响应 | Produce the response
    #[must_use]
    pub fn build(self) -> HttpResponse {
        let mut builder = HttpResponse::build(self.status);
        for header in self.headers {
            builder.insert_header(header);
        }
        for cookie in self.cookies {
            builder.cookie(cookie);
        }
        match self.body {
            Some(body) => builder.body(body),
            None => builder.finish(),
        }
    }
}

impl SaResponse for ActixResponseAdapter {
    fn set_header(&mut self, name: &str, value: &str) {
        self.headers.push((name.to_string(), value.to_string()));
    }

    fn set_cookie(&mut self, name: &str, value: &str, options: CookieOptions) {
        let mut cookie = Cookie::new(name.to_string(), value.to_string());
        if let Some(domain) = options.domain {
            cookie.set_domain(domain);
        }
        if let Some(path) = options.path {
            cookie.set_path(path);
        }
        if let Some(max_age) = options.max_age {
            cookie.set_max_age(Duration::seconds(max_age));
        }
        cookie.set_http_only(options.http_only);
        cookie.set_secure(options.secure);
        if let Some(same_site) = options.same_site {
            cookie.set_same_site(match same_site {
                SameSite::Strict => ActixSameSite::Strict,
                SameSite::Lax => ActixSameSite::Lax,
                SameSite::None => ActixSameSite::None,
            });
        }
        self.cookies.push(cookie);
    }

    fn set_status(&mut self, status: u16) {
        if let Ok(status) = StatusCode::from_u16(status) {
            self.status = status;
        }
    }

    fn set_json_body<T: Serialize>(&mut self, body: T) -> Result<(), serde_json::Error> {
        self.body = Some(serde_json::to_vec(&body)?);
        self.set_header("Content-Type", "application/json");
        Ok(())
    }
}
