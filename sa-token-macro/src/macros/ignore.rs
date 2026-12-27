// Author: 金书记 | Author: Jin Shuji
//! 让一个路由免登录 | Exempt a route from authentication
//!
//! 中间件在处理函数之前运行，看不到函数上的属性，所以要写上路由的完整路径：
//! Middleware runs before the handler and cannot see its attributes, hence the full route path:
//!
//! - `#[sa_ignore("/api/{id}/user/login")]`
//! - `#[sa_ignore("/api/{id}/user/login", method = "POST")]`
//! - `#[sa_ignore]`：只声明没有检查，不影响中间件，会产生编译警告
//!   only states that there are no checks, does not affect middleware and warns at compile time

use proc_macro::TokenStream;
use proc_macro2::{Span, TokenStream as TokenStream2};
use quote::quote;
use syn::{
    Ident, ImplItem, Item, ItemFn, LitStr, Token,
    parse::{Parse, ParseStream},
    parse_macro_input,
};

use crate::utils::{core_path, has_sa_check, ignore_conflict};

const METHODS: [&str; 9] = [
    "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT",
];

struct IgnoreAttr {
    path: LitStr,
    method: Option<LitStr>,
}

impl Parse for IgnoreAttr {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut path = None;
        let mut method = None;
        if input.peek(LitStr) {
            path = Some(input.parse()?);
            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }
        while !input.is_empty() {
            let key: Ident = input.parse()?;
            input.parse::<Token![=]>()?;
            if key == "path" {
                path = Some(input.parse()?);
            } else if key == "method" {
                method = Some(input.parse()?);
            } else {
                return Err(syn::Error::new_spanned(
                    key,
                    "unknown field, use path / method",
                ));
            }
            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }
        let path: LitStr = path.ok_or_else(|| input.error("missing the route path"))?;
        check_path(&path)?;
        if let Some(method) = &method {
            check_method(method)?;
        }
        Ok(Self { path, method })
    }
}

/// 只接受一条路由的路径。通配符会放行范围不明的一批路由，应当写在 `exclude` 里。
/// Accepts the path of a single route. A wildcard would exempt an open-ended set of routes and
/// belongs in `exclude`.
fn check_path(path: &LitStr) -> syn::Result<()> {
    let value = path.value();
    let outside_braces = {
        let mut depth = 0_i32;
        value
            .chars()
            .filter(|c| {
                match c {
                    '{' => depth += 1,
                    '}' => depth -= 1,
                    _ => {}
                }
                depth == 0
            })
            .collect::<String>()
    };
    let problem = if !value.starts_with('/') {
        "the route path must start with `/`"
    } else if value.contains(char::is_whitespace) {
        "the route path must not contain whitespace; give the method as `method = \"POST\"`"
    } else if outside_braces.contains('*') {
        "wildcards are not allowed here; use `PathAuthConfig::exclude` for groups of routes"
    } else {
        return Ok(());
    };
    Err(syn::Error::new_spanned(path, problem))
}

fn check_method(method: &LitStr) -> syn::Result<()> {
    let value = method.value();
    if METHODS.iter().any(|m| m.eq_ignore_ascii_case(&value)) {
        return Ok(());
    }
    Err(syn::Error::new_spanned(method, "unknown HTTP method"))
}

pub(crate) fn sa_ignore_impl(attr: TokenStream, item: TokenStream) -> TokenStream {
    let route = if attr.is_empty() {
        None
    } else {
        Some(parse_macro_input!(attr as IgnoreAttr))
    };
    match parse_macro_input!(item as Item) {
        Item::Fn(function) => ignore_fn(&function, route.as_ref()),
        _ if route.is_some() => syn::Error::new(
            Span::call_site(),
            "a route path is only accepted on a handler function",
        )
        .to_compile_error()
        .into(),
        Item::Impl(block) => {
            // `#[sa_ignore]` 管不到方法上的检查，必须指出来而不是悄悄不生效
            // It has no power over checks on the methods; say so instead of doing nothing
            let conflict = block.items.iter().find_map(|item| match item {
                ImplItem::Fn(method) if has_sa_check(&method.attrs) => Some(&method.sig.ident),
                _ => None,
            });
            conflict.map_or_else(
                || quote!(#block).into(),
                |method| ignore_conflict(method).to_compile_error().into(),
            )
        }
        other => quote!(#other).into(),
    }
}

fn ignore_fn(function: &ItemFn, route: Option<&IgnoreAttr>) -> TokenStream {
    if has_sa_check(&function.attrs) {
        return ignore_conflict(&function.sig.ident)
            .to_compile_error()
            .into();
    }
    let ItemFn {
        attrs,
        vis,
        sig,
        block,
    } = function;
    let note = route.map_or_else(missing_path_warning, register);
    let stmts = &block.stmts;
    // 放在函数体内，这样在 `impl` 块里的方法上也能用 | Inside the body, so methods work too
    quote! {
        #(#attrs)*
        #vis #sig {
            #note
            #(#stmts)*
        }
    }
    .into()
}

fn register(route: &IgnoreAttr) -> TokenStream2 {
    let core = core_path();
    let path = &route.path;
    let method = route
        .method
        .as_ref()
        .map_or_else(|| quote!(None), |method| quote!(Some(#method)));
    quote! {
        const _: () = {
            #core::__private::inventory::submit! {
                #core::router::IgnoredRoute::new(#path, #method)
            }
        };
    }
}

fn missing_path_warning() -> TokenStream2 {
    quote! {
        const _: () = {
            #[deprecated(
                note = "#[sa_ignore] without a path does not lift PathAuthConfig rules; \
                        write the full route path, e.g. #[sa_ignore(\"/api/user/login\")]"
            )]
            const SA_IGNORE_WITHOUT_PATH: () = ();
            SA_IGNORE_WITHOUT_PATH
        };
    }
}
