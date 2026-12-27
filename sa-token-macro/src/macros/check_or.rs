// Author: 金书记 | Author: Jin Shuji
//! Combined OR auth macro (any one check passing is enough).
//! 组合鉴权 OR 宏（任一子检查通过即可）。

use proc_macro::TokenStream;
use proc_macro2::{Span, TokenStream as TokenStream2};
use quote::quote;
use syn::{
    ItemFn, LitInt, LitStr, Token,
    parse::{Parse, ParseStream},
    parse_macro_input,
};

use crate::utils::{expand_checked_fn, require_text};

struct OrCheck {
    kind: syn::Ident,
    value: LitStr,
    level: Option<LitInt>,
}

struct OrAttr {
    checks: Vec<OrCheck>,
}

impl Parse for OrAttr {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut checks = Vec::new();
        while !input.is_empty() {
            let kind: syn::Ident = input.parse()?;
            if kind == "login" || kind == "same_token" {
                checks.push(OrCheck {
                    kind,
                    value: LitStr::new("", Span::call_site()),
                    level: None,
                });
            } else {
                input.parse::<Token![=]>()?;
                if kind == "disable" {
                    let service: LitStr = input.parse()?;
                    let mut level = None;
                    let fork = input.fork();
                    if fork.parse::<Token![,]>().is_ok()
                        && fork.parse::<syn::Ident>().is_ok_and(|key| key == "level")
                    {
                        input.parse::<Token![,]>()?;
                        input.parse::<syn::Ident>()?;
                        input.parse::<Token![=]>()?;
                        level = Some(input.parse()?);
                    }
                    checks.push(OrCheck {
                        kind,
                        value: service,
                        level,
                    });
                } else {
                    let value: LitStr = input.parse()?;
                    // `safe` 和 `basic` 的空字符串表示默认值 | Empty means the default for these
                    if kind != "safe" && kind != "basic" {
                        require_text(&value, &kind.to_string())?;
                    }
                    checks.push(OrCheck {
                        kind,
                        value,
                        level: None,
                    });
                }
            }
            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }
        if checks.is_empty() {
            return Err(syn::Error::new(
                Span::call_site(),
                "At least one check is required, e.g. permission = \"a\", role = \"admin\"",
            ));
        }
        Ok(Self { checks })
    }
}

pub(crate) fn sa_check_or_impl(attr: TokenStream, item: TokenStream) -> TokenStream {
    let core = crate::utils::core_path();
    let or_attr = parse_macro_input!(attr as OrAttr);
    let input = parse_macro_input!(item as ItemFn);

    let mut perm_lits: Vec<&LitStr> = Vec::new();
    let mut role_lits: Vec<&LitStr> = Vec::new();
    // Each check is an expression of type `SaTokenResult<_>`.
    // 每个检查都是类型为 `SaTokenResult<_>` 的表达式。
    let mut checks: Vec<TokenStream2> = Vec::new();

    for check in &or_attr.checks {
        let value = &check.value;
        checks.push(match check.kind.to_string().as_str() {
            "login" => quote! { #core::StpUtil::check_login_current_async().await },
            "permission" => {
                perm_lits.push(value);
                continue;
            }
            "role" => {
                role_lits.push(value);
                continue;
            }
            "safe" => quote! { #core::StpUtil::check_safe(#value).await },
            "disable" => {
                let level = check.level.as_ref().map_or_else(
                    || quote! { #core::MIN_DISABLE_LEVEL },
                    |level| quote! { #level },
                );
                quote! {
                    match #core::StpUtil::get_login_id_as_string().await {
                        Ok(__sa_login_id) => {
                            #core::StpUtil::check_disable_level(&__sa_login_id, #value, #level)
                                .await
                        }
                        Err(__sa_error) => Err(__sa_error),
                    }
                }
            }
            "terminal" => quote! { #core::StpUtil::check_current_terminal(#value).await },
            "basic" => quote! { #core::StpUtil::check_http_basic("sa-token", #value) },
            "same_token" => quote! { #core::StpUtil::check_same_token_current().await },
            other => {
                return syn::Error::new_spanned(
                    &check.kind,
                    format!(
                        "Unsupported check kind '{other}', use login|permission|role|safe|disable|terminal|basic|same_token"
                    ),
                )
                .to_compile_error()
                .into();
            }
        });
    }
    if !(perm_lits.is_empty() && role_lits.is_empty()) {
        checks.push(quote! {
            match #core::StpUtil::get_login_id_as_string().await {
                Ok(__sa_login_id) => {
                    #core::StpUtil::check_permission_or_role(
                        &__sa_login_id,
                        &[#(#perm_lits),*],
                        &[#(#role_lits),*],
                    )
                    .await
                }
                Err(__sa_error) => Err(__sa_error),
            }
        });
    }

    // A storage failure leaves the answer unknown, so it takes precedence over a refusal.
    // Otherwise the last refusal is reported.
    // 存储故障意味着结果未知，优先于拒绝；否则报告最后一个拒绝原因。
    let check_code = quote! {
        {
            let mut __sa_failure: Option<#core::SaTokenError> = None;
            let mut __sa_passed = false;
            #(
                if !__sa_passed {
                    match #checks {
                        Ok(_) => __sa_passed = true,
                        Err(__sa_error) => {
                            if !__sa_failure
                                .as_ref()
                                .is_some_and(#core::SaTokenError::is_storage_error)
                            {
                                __sa_failure = Some(__sa_error);
                            }
                        }
                    }
                }
            )*
            if !__sa_passed {
                return Err(__sa_failure
                    .unwrap_or(#core::SaTokenError::PermissionDenied)
                    .into());
            }
        }
    };

    expand_checked_fn(&input, check_code)
}
