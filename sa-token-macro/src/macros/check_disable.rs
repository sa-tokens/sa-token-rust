// Author: 金书记 | Author: Jin Shuji
//! Disable-level check macro | 封禁等级检查宏

use proc_macro::TokenStream;
use proc_macro2::Span;
use quote::quote;
use syn::{
    Ident, ItemFn, LitInt, LitStr, Token,
    parse::{Parse, ParseStream},
    parse_macro_input,
};

use crate::utils::{expand_checked_fn, require_text, resolve_login_id_tokens};

struct DisableAttr {
    service: LitStr,
    level: LitInt,
}

impl Default for DisableAttr {
    fn default() -> Self {
        Self {
            service: LitStr::new("login", Span::call_site()),
            level: LitInt::new("1", Span::call_site()),
        }
    }
}

impl Parse for DisableAttr {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        if input.is_empty() {
            return Ok(Self::default());
        }
        let mut attr = Self::default();
        if input.peek(LitStr) {
            attr.service = input.parse()?;
            require_text(&attr.service, "service")?;
            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }
        while !input.is_empty() {
            let key: Ident = input.parse()?;
            input.parse::<Token![=]>()?;
            if key == "level" {
                attr.level = input.parse()?;
            } else if key == "service" {
                attr.service = input.parse()?;
                require_text(&attr.service, "service")?;
            } else {
                // 写错的字段名不能悄悄忽略，否则会按等级 1 检查
                // A misspelt field must not be ignored, or level 1 would be checked
                return Err(syn::Error::new_spanned(
                    key,
                    "unknown field, use service / level",
                ));
            }
            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }
        Ok(attr)
    }
}

pub(crate) fn sa_check_disable_impl(attr: TokenStream, item: TokenStream) -> TokenStream {
    let core = crate::utils::core_path();
    let disable_attr = parse_macro_input!(attr as DisableAttr);
    let input = parse_macro_input!(item as ItemFn);
    let service = &disable_attr.service;
    let level = &disable_attr.level;
    let login_id = resolve_login_id_tokens();
    expand_checked_fn(
        &input,
        quote! {
            #login_id
            #core::StpUtil::check_disable_level(&__sa_login_id, #service, #level).await?;
        },
    )
}
