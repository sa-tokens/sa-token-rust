//! `http` 1.x 请求与响应的适配 | Adapters for `http` 1.x requests and responses

use std::borrow::Cow;

#[cfg(feature = "axum-08")]
use axum::extract::{MatchedPath, OriginalUri};
use http::{HeaderName, HeaderValue, Request, Response, StatusCode, header};
use sa_token_adapter::context::{CookieOptions, SaResponse};
use sa_token_adapter::utils::build_cookie_string;
#[cfg(feature = "axum-08")]
use sa_token_plugin_common::full_path;
use sa_token_plugin_common::{RequestView, impl_sa_request};
use serde::Serialize;

/// 借用请求，实现 `SaRequest` | Borrows a request and implements `SaRequest`
#[derive(Debug)]
pub struct AxumRequestAdapter<'a, T> {
    request: &'a Request<T>,
}

impl<'a, T> AxumRequestAdapter<'a, T> {
    /// 包装请求 | Wrap a request
    pub const fn new(request: &'a Request<T>) -> Self {
        Self { request }
    }
}

impl<T> RequestView for AxumRequestAdapter<'_, T> {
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
        let current = self.request.uri().path();
        #[cfg(feature = "axum-08")]
        {
            // `Router::nest` 会去掉前缀 | `Router::nest` strips the prefix
            let original = self.request.extensions().get::<OriginalUri>();
            full_path(original.map(|uri| uri.path()), current)
        }
        #[cfg(not(feature = "axum-08"))]
        current
    }

    fn raw_nested_path(&self) -> Option<&str> {
        let current = self.request.uri().path();
        (current != self.raw_path()).then_some(current)
    }

    #[cfg(feature = "axum-08")]
    fn matched_route(&self) -> Option<Cow<'_, str>> {
        let route = self.request.extensions().get::<MatchedPath>()?;
        Some(Cow::Borrowed(route.as_str()))
    }

    fn method_name(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.request.method().as_str())
    }
}

impl_sa_request!([T] AxumRequestAdapter<'_, T>);

/// 响应的写入适配 | Writes to a response
#[derive(Debug)]
pub struct AxumResponseAdapter<T> {
    response: Response<T>,
}

impl<T> AxumResponseAdapter<T> {
    /// 包装响应 | Wrap a response
    pub const fn new(response: Response<T>) -> Self {
        Self { response }
    }

    /// 取回响应 | Take the response back
    pub fn into_response(self) -> Response<T> {
        self.response
    }
}

impl<T: From<Vec<u8>>> SaResponse for AxumResponseAdapter<T> {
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
            *self.response.status_mut() = status;
        }
    }

    fn set_json_body<U: Serialize>(&mut self, body: U) -> Result<(), serde_json::Error> {
        *self.response.body_mut() = T::from(serde_json::to_vec(&body)?);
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
        let mut adapter = AxumResponseAdapter::new(Response::new(Vec::new()));
        adapter.set_cookie("other", "1", CookieOptions::default());
        let options = CookieOptions {
            path: Some("/".to_string()),
            http_only: true,
            secure: true,
            same_site: Some(SameSite::Strict),
            ..Default::default()
        };
        adapter.set_cookie("sa-token", "abc", options);
        let response = adapter.into_response();
        let cookies: Vec<_> = response.headers().get_all("set-cookie").iter().collect();
        assert_eq!(
            cookies,
            [
                "other=1",
                "sa-token=abc; Path=/; HttpOnly; Secure; SameSite=Strict"
            ]
        );
    }

    #[test]
    fn a_json_body_is_written() {
        let mut adapter = AxumResponseAdapter::new(Response::new(Vec::new()));
        adapter.set_json_body([1, 2]).unwrap();
        assert_eq!(adapter.into_response().into_body(), b"[1,2]");
    }
}
