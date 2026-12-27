//! 请求与响应的适配 | Request and response adapters

use std::borrow::Cow;

use http::{HeaderName, HeaderValue, header};
use sa_token_adapter::context::{CookieOptions, SaResponse};
use sa_token_adapter::utils::build_cookie_string;
use sa_token_plugin_common::{RequestView, impl_sa_request};
use salvo::http::StatusCode;
use salvo::{Request, Response};
use serde::Serialize;

/// 借用请求，实现 `SaRequest` | Borrows a request and implements `SaRequest`
#[derive(Debug)]
pub struct SalvoRequestAdapter<'a> {
    request: &'a Request,
}

impl<'a> SalvoRequestAdapter<'a> {
    /// 包装请求 | Wrap a request
    #[must_use]
    pub const fn new(request: &'a Request) -> Self {
        Self { request }
    }
}

impl RequestView for SalvoRequestAdapter<'_> {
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
        self.request.uri().path()
    }

    fn method_name(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.request.method().as_str())
    }

    fn remote_ip(&self) -> Option<String> {
        let addr = self.request.remote_addr();
        addr.as_ipv4()
            .map(|v4| v4.ip().to_string())
            .or_else(|| addr.as_ipv6().map(|v6| v6.ip().to_string()))
    }
}

impl_sa_request!([] SalvoRequestAdapter<'_>);

/// 响应的写入适配 | Writes to a response
#[derive(Debug)]
pub struct SalvoResponseAdapter<'a> {
    response: &'a mut Response,
}

impl<'a> SalvoResponseAdapter<'a> {
    /// 包装响应 | Wrap a response
    pub const fn new(response: &'a mut Response) -> Self {
        Self { response }
    }
}

impl SaResponse for SalvoResponseAdapter<'_> {
    fn set_header(&mut self, name: &str, value: &str) {
        if let Ok(name) = HeaderName::try_from(name)
            && let Ok(value) = HeaderValue::try_from(value)
        {
            self.response.headers_mut().insert(name, value);
        }
    }

    fn set_cookie(&mut self, name: &str, value: &str, options: CookieOptions) {
        // 追加而不是替换，保留先前写入的 cookie | Append, keeping cookies set earlier
        if let Ok(cookie) = HeaderValue::try_from(build_cookie_string(name, value, options)) {
            self.response
                .headers_mut()
                .append(header::SET_COOKIE, cookie);
        }
    }

    fn set_status(&mut self, status: u16) {
        if let Ok(status) = StatusCode::from_u16(status) {
            self.response.status_code(status);
        }
    }

    fn set_json_body<U: Serialize>(&mut self, body: U) -> Result<(), serde_json::Error> {
        self.response
            .replace_body(serde_json::to_vec(&body)?.into());
        self.set_header("content-type", "application/json");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_do_not_replace_each_other() {
        let mut response = Response::new();
        let mut adapter = SalvoResponseAdapter::new(&mut response);
        adapter.set_cookie("other", "1", CookieOptions::default());
        adapter.set_cookie("sa-token", "abc", CookieOptions::default());
        let cookies: Vec<_> = response.headers().get_all("set-cookie").iter().collect();
        assert_eq!(cookies, ["other=1", "sa-token=abc"]);
    }
}
