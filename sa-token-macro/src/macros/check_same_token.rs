// Author: 金书记 | Author: Jin Shuji
//! Same-Token check macro | Same-Token 检查宏

use proc_macro::TokenStream;
use quote::quote;
use syn::{ItemFn, parse_macro_input};

use crate::utils::{expand_checked_fn, reject_arguments};

pub(crate) fn sa_check_same_token_impl(attr: &TokenStream, item: TokenStream) -> TokenStream {
    if let Some(error) = reject_arguments(attr, "sa_check_same_token") {
        return error;
    }
    let core = crate::utils::core_path();
    let input = parse_macro_input!(item as ItemFn);
    expand_checked_fn(
        &input,
        quote! {
            #core::StpUtil::check_same_token_current().await?;
        },
    )
}
