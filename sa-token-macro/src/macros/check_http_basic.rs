// Author: 金书记 | Author: Jin Shuji
//! HTTP Basic check macro | HTTP Basic 检查宏
//!
//! Forms | 形式:
//! - `#[sa_check_http_basic]`
//! - `#[sa_check_http_basic("user:pass")]`
//! - `#[sa_check_http_basic(account = "user:pass", realm = "sa-token")]`

use proc_macro::TokenStream;
use quote::quote;
use syn::{
    Ident, ItemFn, LitStr, Token,
    parse::{Parse, ParseStream},
    parse_macro_input,
};

use crate::utils::expand_checked_fn;

struct BasicAttr {
    account: String,
    realm: String,
}

impl Parse for BasicAttr {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut account = String::new();
        let mut realm = "sa-token".to_string();
        if input.is_empty() {
            return Ok(Self { account, realm });
        }
        if input.peek(LitStr) {
            account = parse_account(input)?;
            return Ok(Self { account, realm });
        }
        while !input.is_empty() {
            let key: Ident = input.parse()?;
            input.parse::<Token![=]>()?;
            if key == "account" {
                account = parse_account(input)?;
            } else if key == "realm" {
                realm = input.parse::<LitStr>()?.value();
            } else {
                return Err(syn::Error::new_spanned(
                    key,
                    "unknown field, use account / realm",
                ));
            }
            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }
        Ok(Self { account, realm })
    }
}

/// 账号必须是 `user:pass`，否则任何请求都通不过；空字符串表示使用配置中的账号。
/// An account must read `user:pass` or no request could ever pass; an empty string selects the
/// configured account.
fn parse_account(input: ParseStream<'_>) -> syn::Result<String> {
    let lit: LitStr = input.parse()?;
    let account = lit.value();
    if !account.is_empty() && !account.contains(':') {
        return Err(syn::Error::new_spanned(
            lit,
            "the account must have the form \"user:pass\"",
        ));
    }
    Ok(account)
}

pub(crate) fn sa_check_http_basic_impl(attr: TokenStream, item: TokenStream) -> TokenStream {
    let core = crate::utils::core_path();
    let basic = if attr.is_empty() {
        BasicAttr {
            account: String::new(),
            realm: "sa-token".to_string(),
        }
    } else {
        parse_macro_input!(attr as BasicAttr)
    };
    let account = basic.account;
    let realm = basic.realm;
    let input = parse_macro_input!(item as ItemFn);
    expand_checked_fn(
        &input,
        quote! {
            #core::StpUtil::check_http_basic(#realm, #account)?;
        },
    )
}
