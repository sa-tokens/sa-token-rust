//! 请求与响应的适配 | Request and response adapters

use std::borrow::Cow;

use sa_token_adapter::context::{CookieOptions, SaResponse};
use sa_token_adapter::utils::build_cookie_string;
use sa_token_plugin_common::{ExtensionStore, RequestView, impl_sa_request};
use serde::Serialize;
use tide::{Request, Response, StatusCode};

/// 借用请求，实现 `SaRequest` | Borrows a request and implements `SaRequest`
pub struct TideRequestAdapter<'a, State> {
    request: &'a Request<State>,
}

impl<State> std::fmt::Debug for TideRequestAdapter<'_, State> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 请求头可能含有凭证 | Headers may carry credentials
        f.debug_struct("TideRequestAdapter")
            .field("path", &self.request.url().path())
            .finish_non_exhaustive()
    }
}

impl<'a, State> TideRequestAdapter<'a, State> {
    /// 包装请求 | Wrap a request
    #[must_use]
    pub const fn new(request: &'a Request<State>) -> Self {
        Self { request }
    }
}

impl<State> RequestView for TideRequestAdapter<'_, State> {
    fn header_values<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str> {
        self.request
            .header(name)
            .into_iter()
            .flat_map(|values| values.iter())
            .map(tide::http::headers::HeaderValue::as_str)
    }

    fn raw_query(&self) -> Option<&str> {
        self.request.url().query()
    }

    fn raw_path(&self) -> &str {
        self.request.url().path()
    }

    fn method_name(&self) -> Cow<'_, str> {
        Cow::Owned(self.request.method().to_string())
    }

    fn remote_ip(&self) -> Option<String> {
        self.request.remote().map(str::to_string)
    }
}

impl_sa_request!([State] TideRequestAdapter<'_, State>);

/// 写入 tide 的请求扩展 | Writes to the request extensions of tide
pub(crate) struct Extensions<'a, State>(pub(crate) &'a mut Request<State>);

impl<State> ExtensionStore for Extensions<'_, State> {
    fn put<T: Clone + Send + Sync + 'static>(&mut self, value: T) {
        self.0.set_ext(value);
    }
}

/// 响应的写入适配 | Writes to a response
#[derive(Debug)]
pub struct TideResponseAdapter {
    response: Response,
}

impl TideResponseAdapter {
    /// 包装响应 | Wrap a response
    #[must_use]
    pub const fn new(response: Response) -> Self {
        Self { response }
    }

    /// 取回响应 | Take the response back
    #[must_use]
    pub fn into_response(self) -> Response {
        self.response
    }
}

impl SaResponse for TideResponseAdapter {
    fn set_header(&mut self, name: &str, value: &str) {
        self.response.insert_header(name, value);
    }

    fn set_cookie(&mut self, name: &str, value: &str, options: CookieOptions) {
        // 追加而不是替换，保留先前写入的 cookie | Append, keeping cookies set earlier
        let cookie = build_cookie_string(name, value, options);
        self.response.append_header("set-cookie", cookie);
    }

    fn set_status(&mut self, status: u16) {
        if let Ok(status) = StatusCode::try_from(status) {
            self.response.set_status(status);
        }
    }

    fn set_json_body<U: Serialize>(&mut self, body: U) -> Result<(), serde_json::Error> {
        self.response.set_body(serde_json::to_vec(&body)?);
        self.response.set_content_type("application/json");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_do_not_replace_each_other() {
        let mut adapter = TideResponseAdapter::new(Response::new(200));
        adapter.set_cookie("other", "1", CookieOptions::default());
        adapter.set_cookie("sa-token", "abc", CookieOptions::default());
        let response = adapter.into_response();
        let cookies = response.header("set-cookie").unwrap();
        assert_eq!(cookies.iter().count(), 2);
    }
}
