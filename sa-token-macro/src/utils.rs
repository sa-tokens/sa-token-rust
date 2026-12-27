// Author: 金书记 | Author: Jin Shuji
//
//! Shared helpers for sa-token procedural macros.
//! sa-token 过程宏的共享工具。

use proc_macro::TokenStream;
use proc_macro_crate::{FoundCrate, crate_name};
use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
use syn::{Attribute, ItemFn, LitStr, ReturnType, Token, parse::Parser, punctuated::Punctuated};

/// Every crate through which users reach `sa_token_core`, besides depending on it directly.
/// 用户除直接依赖外，可以间接用到 `sa_token_core` 的全部 crate。
const REEXPORTERS: [&str; 11] = [
    "sa-token-rust",
    "sa-token-plugin-axum",
    "sa-token-plugin-actix-web",
    "sa-token-plugin-poem",
    "sa-token-plugin-rocket",
    "sa-token-plugin-salvo",
    "sa-token-plugin-warp",
    "sa-token-plugin-tonic",
    "sa-token-plugin-ntex",
    "sa-token-plugin-gotham",
    "sa-token-plugin-tide",
];

/// The path by which the calling crate reaches `sa_token_core`, following renamed and
/// re-exporting dependencies. Falls back to `::sa_token_core`.
/// 调用方访问 `sa_token_core` 的路径，支持改名和经由其他 crate 重导出的依赖；找不到时用
/// `::sa_token_core`。
pub(crate) fn core_path() -> TokenStream2 {
    let extern_name = |package: &str| match crate_name(package).ok()? {
        // Tests and examples of the package refer to it by name.
        // 该包自己的测试和示例按名字引用它。
        FoundCrate::Itself => Some(format_ident!("{}", package.replace('-', "_"))),
        FoundCrate::Name(name) => Some(format_ident!("{}", name)),
    };
    if let Some(core) = extern_name("sa-token-core") {
        return quote!(::#core);
    }
    REEXPORTERS.into_iter().find_map(extern_name).map_or_else(
        || quote!(::sa_token_core),
        |via| quote!(::#via::sa_token_core),
    )
}

/// Compile-error if the function is not `async fn`.
/// 目标函数不是 `async fn` 时生成编译错误。
pub(crate) fn ensure_async_fn(input: &ItemFn) -> Option<TokenStream> {
    if input.sig.asyncness.is_none() {
        let msg = format!(
            "sa_check_* requires `{}` to be async (`async fn`)",
            input.sig.ident
        );
        return Some(
            syn::Error::new_spanned(&input.sig.ident, msg)
                .to_compile_error()
                .into(),
        );
    }
    None
}

/// Compile-error if the function has no return type (`?` needs `Result`).
/// 无返回类型时生成编译错误（`?` 需要 `Result`）。
pub(crate) fn ensure_result_fn(input: &ItemFn) -> Option<TokenStream> {
    if matches!(input.sig.output, ReturnType::Default) {
        let msg = format!(
            "sa_check_* requires `{}` to return `Result<T, E>` where `E: From<sa_token_core::SaTokenError>`",
            input.sig.ident
        );
        return Some(
            syn::Error::new_spanned(&input.sig.ident, msg)
                .to_compile_error()
                .into(),
        );
    }
    None
}

fn last_segment_is(attr: &Attribute, matches: impl Fn(&str) -> bool) -> bool {
    // 只看最后一段，`#[sa_token_macro::sa_ignore]` 这样的写法也能识别
    // Only the last segment counts, so `#[sa_token_macro::sa_ignore]` is recognised too
    attr.path()
        .segments
        .last()
        .is_some_and(|segment| matches(&segment.ident.to_string()))
}

/// True when attrs contain `#[sa_ignore]`.
/// 属性列表是否含 `#[sa_ignore]`。
pub(crate) fn has_sa_ignore(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| last_segment_is(a, |name| name == "sa_ignore"))
}

/// True when attrs contain any `#[sa_check_*]`.
/// 属性列表是否含任意 `#[sa_check_*]`。
pub(crate) fn has_sa_check(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| last_segment_is(a, |name| name.starts_with("sa_check_")))
}

/// `#[sa_ignore]` 与 `#[sa_check_*]` 叠用时的错误 | The error for stacking the two
pub(crate) fn ignore_conflict(at: &syn::Ident) -> syn::Error {
    syn::Error::new_spanned(
        at,
        "cannot combine #[sa_ignore] with #[sa_check_*]; pick one",
    )
}

/// `#[sa_ignore]` must not stack with `#[sa_check_*]`. Called while expanding a check, whose
/// own attribute the compiler has already removed, so a remaining `#[sa_ignore]` is enough.
/// `#[sa_ignore]` 不得与 `#[sa_check_*]` 叠用。展开检查宏时，它自己的属性已被编译器移除，
/// 因此只要还有 `#[sa_ignore]` 就是冲突。
pub(crate) fn reject_ignore_conflict(input: &ItemFn) -> Option<TokenStream> {
    has_sa_ignore(&input.attrs).then(|| ignore_conflict(&input.sig.ident).to_compile_error().into())
}

/// 不接受参数的宏收到参数时报错，而不是悄悄忽略。
/// Reject arguments to a macro that takes none instead of silently ignoring them.
pub(crate) fn reject_arguments(attr: &TokenStream, name: &str) -> Option<TokenStream> {
    (!attr.is_empty()).then(|| {
        syn::Error::new(
            proc_macro2::Span::call_site(),
            format!("#[{name}] takes no arguments"),
        )
        .to_compile_error()
        .into()
    })
}

/// 空白的权限名、角色名永远不会匹配，编译时就报错。
/// A blank permission or role never matches; report it at compile time.
pub(crate) fn require_text(lit: &LitStr, what: &str) -> syn::Result<()> {
    if lit.value().trim().is_empty() {
        return Err(syn::Error::new_spanned(
            lit,
            format!("{what} cannot be empty"),
        ));
    }
    Ok(())
}

/// Insert `check_code` at the start of an async `Result`-returning function.
/// 在 async + Result 函数体开头插入 `check_code`。
///
/// Preserves vis / generics / where-clause / original attrs.
/// 保留可见性、泛型、where 子句与原属性。
///
/// Does **not** add `#[doc(hidden)]` (handlers must stay in rustdoc).
/// **不**添加 `#[doc(hidden)]`（业务 handler 必须出现在 rustdoc 中）。
#[expect(
    clippy::needless_pass_by_value,
    reason = "callers hand over a freshly built `quote!`"
)]
pub(crate) fn expand_checked_fn(input: &ItemFn, check_code: TokenStream2) -> TokenStream {
    if let Some(err) = ensure_async_fn(input) {
        return err;
    }
    if let Some(err) = ensure_result_fn(input) {
        return err;
    }
    if let Some(err) = reject_ignore_conflict(input) {
        return err;
    }

    let fn_name = &input.sig.ident;
    let fn_inputs = &input.sig.inputs;
    let fn_output = &input.sig.output;
    // 函数体只有一个表达式时去掉外层花括号，否则编译器会对用户的代码报 `unused_braces`。
    // Drop the braces around a single expression, or the compiler reports `unused_braces` for
    // the user's code.
    let block = &input.block;
    let fn_body = if let [syn::Stmt::Expr(expr, None)] = block.stmts.as_slice() {
        quote!(#expr)
    } else {
        quote!(#block)
    };
    let fn_attrs = &input.attrs;
    let fn_vis = &input.vis;
    let fn_asyncness = &input.sig.asyncness;
    let fn_generics = &input.sig.generics;
    let fn_where_clause = &input.sig.generics.where_clause;

    quote! {
        #(#fn_attrs)*
        #fn_vis #fn_asyncness fn #fn_name #fn_generics(#fn_inputs) #fn_output #fn_where_clause {
            #check_code
            #fn_body
        }
    }
    .into()
}

/// Parse a comma-separated `"a", "b"` list; empty or syntax error → `compile_error`.
/// 解析逗号分隔的字符串列表；为空或语法错误时 `compile_error`。
pub(crate) fn parse_nonempty_str_list(
    attr: TokenStream,
    empty_msg: &str,
) -> Result<Vec<LitStr>, TokenStream> {
    let parser = Punctuated::<LitStr, Token![,]>::parse_terminated;
    match parser.parse(attr) {
        Ok(list) => {
            let lits: Vec<LitStr> = list.into_iter().collect();
            if let Some(error) = lits
                .iter()
                .find_map(|lit| require_text(lit, "permission or role").err())
            {
                return Err(error.to_compile_error().into());
            }
            if lits.is_empty() {
                Err(syn::Error::new(proc_macro2::Span::call_site(), empty_msg)
                    .to_compile_error()
                    .into())
            } else {
                Ok(lits)
            }
        }
        Err(e) => Err(e.to_compile_error().into()),
    }
}

/// Tokens: resolve current `login_id` from context + storage.
/// 生成：从上下文+存储解析当前 `login_id`。
pub(crate) fn resolve_login_id_tokens() -> TokenStream2 {
    let core = core_path();
    quote! {
        let __sa_login_id = #core::StpUtil::get_login_id_as_string().await?;
    }
}

/// Tokens: async login check (C2 strong path).
/// 生成：异步登录强校验（C2 路径）。
pub(crate) fn check_login_async_tokens() -> TokenStream2 {
    let core = core_path();
    quote! {
        #core::StpUtil::check_login_current_async().await?;
    }
}
