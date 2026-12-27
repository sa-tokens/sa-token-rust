//! 请求与响应的适配 | Request and response adapters

use std::borrow::Cow;
use std::io::Cursor;

use rocket::http::{ContentType, Cookie, Header, SameSite as RocketSameSite, Status};
use rocket::time::Duration;
use rocket::{Request, Response};
use sa_token_adapter::context::{CookieOptions, SaResponse, SameSite};
use sa_token_plugin_common::{RequestView, impl_sa_request};
use serde::Serialize;

/// 借用请求，实现 `SaRequest` | Borrows a request and implements `SaRequest`
#[derive(Debug)]
pub struct RocketRequestAdapter<'a, 'r> {
    request: &'a Request<'r>,
}

impl<'a, 'r> RocketRequestAdapter<'a, 'r> {
    /// 包装请求 | Wrap a request
    #[must_use]
    pub const fn new(request: &'a Request<'r>) -> Self {
        Self { request }
    }
}

impl RequestView for RocketRequestAdapter<'_, '_> {
    fn header_values<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str> {
        self.request.headers().get(name)
    }

    fn raw_query(&self) -> Option<&str> {
        self.request.uri().query().map(|query| query.as_str())
    }

    fn raw_path(&self) -> &str {
        self.request.uri().path().as_str()
    }

    fn method_name(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.request.method().as_str())
    }

    fn remote_ip(&self) -> Option<String> {
        self.request.client_ip().map(|ip| ip.to_string())
    }

    fn find_cookie<'a>(&'a self, name: &str) -> Option<&'a str> {
        // Rocket 已解析全部 `Cookie` 头 | Rocket has parsed every `Cookie` header already
        self.request.cookies().get(name).map(Cookie::value)
    }
}

impl_sa_request!([] RocketRequestAdapter<'_, '_>);

/// 响应的写入适配 | Writes to a response
#[derive(Debug)]
pub struct RocketResponseAdapter<'a, 'r> {
    response: &'a mut Response<'r>,
}

impl<'a, 'r> RocketResponseAdapter<'a, 'r> {
    /// 包装响应 | Wrap a response
    pub const fn new(response: &'a mut Response<'r>) -> Self {
        Self { response }
    }
}

impl SaResponse for RocketResponseAdapter<'_, '_> {
    fn set_header(&mut self, name: &str, value: &str) {
        self.response
            .set_header(Header::new(name.to_string(), value.to_string()));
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
                SameSite::Strict => RocketSameSite::Strict,
                SameSite::Lax => RocketSameSite::Lax,
                SameSite::None => RocketSameSite::None,
            });
        }
        self.response.adjoin_header(cookie);
    }

    fn set_status(&mut self, status: u16) {
        if let Some(status) = Status::from_code(status) {
            self.response.set_status(status);
        }
    }

    fn set_json_body<T: Serialize>(&mut self, body: T) -> Result<(), serde_json::Error> {
        let json = serde_json::to_vec(&body)?;
        self.response.set_header(ContentType::JSON);
        self.response.set_sized_body(json.len(), Cursor::new(json));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_do_not_replace_each_other() {
        let mut response = Response::new();
        let mut adapter = RocketResponseAdapter::new(&mut response);
        adapter.set_cookie("other", "1", CookieOptions::default());
        adapter.set_cookie("sa-token", "abc", CookieOptions::default());
        assert_eq!(response.headers().get("set-cookie").count(), 2);
    }
}
