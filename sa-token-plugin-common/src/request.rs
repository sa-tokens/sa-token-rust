//! 把框架请求适配为 [`SaRequest`](sa_token_adapter::context::SaRequest)
//! Adapting framework requests to [`SaRequest`](sa_token_adapter::context::SaRequest)

use std::borrow::Cow;

/// 框架请求的借用视图。实现它之后用 [`impl_sa_request!`](crate::impl_sa_request) 得到
/// 不分配内存的 `SaRequest` 实现。
///
/// A borrowed view of a framework request. Implement it and derive an allocation-free
/// `SaRequest` with [`impl_sa_request!`](crate::impl_sa_request).
pub trait RequestView {
    /// 同名请求头的全部值，跳过不是文本的 | Every textual value of a header
    fn header_values<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str>;

    /// 原始查询串 | Raw query string
    fn raw_query(&self) -> Option<&str>;

    /// 未解码的完整路径 | The full path, still encoded
    fn raw_path(&self) -> &str;

    /// 嵌套路由去掉前缀后看到的路径，未解码 | The path a nested router sees, still encoded
    fn raw_nested_path(&self) -> Option<&str> {
        None
    }

    /// 已匹配的完整路由，如 `/user/{id}` | The full matched route, such as `/user/{id}`
    fn matched_route(&self) -> Option<Cow<'_, str>> {
        None
    }

    /// HTTP 方法 | HTTP method
    fn method_name(&self) -> Cow<'_, str>;

    /// 路由参数，优先于同名查询参数 | Route parameter, preferred over a query parameter
    fn route_param(&self, _name: &str) -> Option<&str> {
        None
    }

    /// 客户端 IP | Client IP
    fn remote_ip(&self) -> Option<String> {
        None
    }

    /// 在全部 `Cookie` 头中查找；HTTP/2 允许把 cookie 拆到多个头里。
    /// Look through every `Cookie` header, since HTTP/2 may split cookies across several.
    fn find_cookie<'a>(&'a self, name: &str) -> Option<&'a str> {
        self.header_values("cookie")
            .find_map(|header| sa_token_adapter::utils::find_cookie(header, name))
    }

    /// 路由参数或已解码的查询参数 | Route parameter or decoded query parameter
    fn find_param(&self, name: &str) -> Option<Cow<'_, str>> {
        self.route_param(name)
            .map(Cow::Borrowed)
            .or_else(|| sa_token_adapter::utils::find_query_param(self.raw_query()?, name))
    }
}

/// 从嵌套路由改写前后的路径中选出完整路径。`current` 不是 `original` 的结尾时说明路径被别的
/// 中间件改写过，此时以实际路由所用的 `current` 为准。
///
/// Pick the full path out of the ones before and after a nested router rewrote it. If
/// `current` is not the end of `original`, some other middleware rewrote the path, and the one
/// actually routed counts.
#[must_use]
pub fn full_path<'a>(original: Option<&'a str>, current: &'a str) -> &'a str {
    original
        .filter(|original| current == "/" || original.ends_with(current))
        .unwrap_or(current)
}

/// 为实现了 [`RequestView`] 的类型实现 `SaRequest`；方括号内是泛型参数。
/// Implement `SaRequest` for a type with a [`RequestView`]; generics go in the brackets.
#[macro_export]
macro_rules! impl_sa_request {
    ([$($generics:tt)*] $ty:ty) => {
        impl<$($generics)*> $crate::sa_token_adapter::context::SaRequest for $ty {
            fn get_header(&self, name: &str) -> Option<String> {
                $crate::sa_token_adapter::context::SaRequest::header(self, name)
                    .map(::std::borrow::Cow::into_owned)
            }
            fn get_cookie(&self, name: &str) -> Option<String> {
                $crate::sa_token_adapter::context::SaRequest::cookie(self, name)
                    .map(::std::borrow::Cow::into_owned)
            }
            fn get_param(&self, name: &str) -> Option<String> {
                $crate::sa_token_adapter::context::SaRequest::query(self, name)
                    .map(::std::borrow::Cow::into_owned)
            }
            fn get_path(&self) -> String {
                $crate::RequestView::raw_path(self).to_string()
            }
            fn get_method(&self) -> String {
                $crate::RequestView::method_name(self).into_owned()
            }
            fn get_client_ip(&self) -> Option<String> {
                $crate::RequestView::remote_ip(self)
            }
            fn header(&self, name: &str) -> Option<::std::borrow::Cow<'_, str>> {
                $crate::RequestView::header_values(self, name)
                    .next()
                    .map(::std::borrow::Cow::Borrowed)
            }
            fn cookie(&self, name: &str) -> Option<::std::borrow::Cow<'_, str>> {
                $crate::RequestView::find_cookie(self, name).map(::std::borrow::Cow::Borrowed)
            }
            fn query(&self, name: &str) -> Option<::std::borrow::Cow<'_, str>> {
                $crate::RequestView::find_param(self, name)
            }
            fn path(&self) -> ::std::borrow::Cow<'_, str> {
                ::std::borrow::Cow::Borrowed($crate::RequestView::raw_path(self))
            }
            fn nested_path(&self) -> Option<::std::borrow::Cow<'_, str>> {
                $crate::RequestView::raw_nested_path(self).map(::std::borrow::Cow::Borrowed)
            }
            fn route_template(&self) -> Option<::std::borrow::Cow<'_, str>> {
                $crate::RequestView::matched_route(self)
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use sa_token_adapter::context::SaRequest;

    struct Fake;

    impl RequestView for Fake {
        fn header_values<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str> {
            let values: &[&str] = match name {
                "cookie" => &["a=1; b=2", "token=split"],
                "x" => &["first", "second"],
                _ => &[],
            };
            values.iter().copied()
        }
        fn raw_query(&self) -> Option<&str> {
            Some("id=query&q=a%20b")
        }
        fn raw_path(&self) -> &'static str {
            "/p"
        }
        fn method_name(&self) -> Cow<'_, str> {
            Cow::Borrowed("GET")
        }
        fn route_param(&self, name: &str) -> Option<&str> {
            (name == "id").then_some("route")
        }
    }

    impl_sa_request!([] Fake);

    #[test]
    fn cookies_split_across_headers_are_found() {
        assert_eq!(Fake.cookie("token").as_deref(), Some("split"));
        assert_eq!(Fake.cookie("b").as_deref(), Some("2"));
        assert_eq!(Fake.cookie("c"), None);
    }

    #[test]
    fn lookups_follow_the_documented_order() {
        assert_eq!(Fake.header("x").as_deref(), Some("first"));
        assert_eq!(Fake.query("id").as_deref(), Some("route"));
        assert_eq!(Fake.get_param("q").as_deref(), Some("a b"));
    }
}
