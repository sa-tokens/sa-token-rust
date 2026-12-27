//! 请求与响应的适配 | Request and response adapters

use std::borrow::Cow;

use http::HeaderMap;
use sa_token_adapter::context::{CookieOptions, SaResponse};
use sa_token_adapter::utils::build_cookie_string;
use sa_token_plugin_common::{RequestView, impl_sa_request};
use serde::Serialize;
use tonic::metadata::MetadataMap;

use crate::interceptor::SaTokenGrpcPath;

#[derive(Clone, Copy)]
enum Headers<'a> {
    Http(&'a HeaderMap),
    Metadata(&'a MetadataMap),
}

/// 借用请求，实现 `SaRequest` | Borrows a request and implements `SaRequest`
pub struct TonicRequestAdapter<'a> {
    headers: Headers<'a>,
    path: Cow<'a, str>,
}

impl std::fmt::Debug for TonicRequestAdapter<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 请求头可能含有凭证 | Headers may carry credentials
        f.debug_struct("TonicRequestAdapter")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl<'a> TonicRequestAdapter<'a> {
    /// 包装 Tower 层收到的 HTTP 请求 | Wrap the HTTP request a Tower layer receives
    pub fn from_http<T>(request: &'a http::Request<T>) -> Self {
        Self {
            headers: Headers::Http(request.headers()),
            path: Cow::Borrowed(request.uri().path()),
        }
    }

    /// 包装拦截器或处理函数收到的请求。路径取自 [`SaTokenGrpcPath`] 或 `GrpcMethod` 扩展，
    /// 都没有时为空。
    ///
    /// Wrap the request an interceptor or handler receives. The path comes from the
    /// [`SaTokenGrpcPath`] or `GrpcMethod` extension and is empty without either.
    pub fn from_request<T>(request: &'a tonic::Request<T>) -> Self {
        let extensions = request.extensions();
        let path = if let Some(path) = extensions.get::<SaTokenGrpcPath>() {
            Cow::Borrowed(path.0.as_str())
        } else if let Some(method) = extensions.get::<tonic::GrpcMethod<'static>>() {
            Cow::Owned(format!("/{}/{}", method.service(), method.method()))
        } else {
            Cow::Borrowed("")
        };
        Self::from_metadata(request.metadata(), path)
    }

    /// 由 metadata 和 gRPC 路径构造 | Build from metadata and the gRPC path
    pub fn from_metadata(metadata: &'a MetadataMap, path: impl Into<Cow<'a, str>>) -> Self {
        Self {
            headers: Headers::Metadata(metadata),
            path: path.into(),
        }
    }
}

impl RequestView for TonicRequestAdapter<'_> {
    fn header_values<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str> {
        let (http, metadata) = match self.headers {
            Headers::Http(headers) => (Some(headers), None),
            Headers::Metadata(metadata) => (None, Some(metadata)),
        };
        let http = http
            .into_iter()
            .flat_map(move |headers| headers.get_all(name).iter())
            .filter_map(|value| value.to_str().ok());
        // metadata 只接受小写键 | Metadata accepts lower-case keys only
        let name = name.to_ascii_lowercase();
        let metadata = metadata
            .into_iter()
            .flat_map(move |metadata| metadata.get_all(name.as_str()).iter())
            .filter_map(|value| value.to_str().ok());
        http.chain(metadata)
    }

    fn raw_query(&self) -> Option<&str> {
        None
    }

    fn raw_path(&self) -> &str {
        &self.path
    }

    fn method_name(&self) -> Cow<'_, str> {
        // gRPC 请求都是 POST | Every gRPC request is a POST
        Cow::Borrowed("POST")
    }
}

impl_sa_request!([] TonicRequestAdapter<'_>);

/// 收集响应头，供处理函数写入 metadata。gRPC 响应没有 HTTP 状态码和 JSON 响应体，这两项只
/// 供读取。
///
/// Collects response headers for the handler to add to its metadata. A gRPC response has no
/// HTTP status or JSON body; those two are kept for reading only.
#[derive(Debug)]
pub struct TonicResponseAdapter {
    status: u16,
    headers: Vec<(String, String)>,
    body: Option<String>,
}

impl TonicResponseAdapter {
    /// 创建 | Create
    #[must_use]
    pub const fn new() -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body: None,
        }
    }

    /// 状态码 | Status code
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// 全部响应头 | Every header
    #[must_use]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// 响应体 | Body
    #[must_use]
    pub fn body(&self) -> Option<&str> {
        self.body.as_deref()
    }
}

impl Default for TonicResponseAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl SaResponse for TonicResponseAdapter {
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
        self.status = status;
    }

    fn set_json_body<U: Serialize>(&mut self, body: U) -> Result<(), serde_json::Error> {
        self.body = Some(serde_json::to_string(&body)?);
        self.set_header("content-type", "application/json");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use sa_token_adapter::SaRequest;

    use super::*;

    #[test]
    fn metadata_names_ignore_case() {
        let mut metadata = MetadataMap::new();
        metadata.insert("authorization", "Bearer abc".parse().unwrap());
        let adapter = TonicRequestAdapter::from_metadata(&metadata, "/s/m");
        for name in ["authorization", "Authorization", "AUTHORIZATION"] {
            assert_eq!(adapter.header(name).as_deref(), Some("Bearer abc"));
        }
        assert_eq!(adapter.path(), "/s/m");
    }

    #[test]
    fn cookies_do_not_replace_each_other() {
        let mut adapter = TonicResponseAdapter::new();
        adapter.set_cookie("other", "1", CookieOptions::default());
        adapter.set_cookie("sa-token", "abc", CookieOptions::default());
        assert_eq!(adapter.headers().len(), 2);
    }
}
