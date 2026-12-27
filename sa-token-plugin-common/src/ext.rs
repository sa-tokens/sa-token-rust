//! 写入请求扩展的类型 | Types stored in request extensions

use sa_token_core::{SaTokenContext, TokenValue};

/// 已登录的账号 ID。用专用类型，不会与业务自己存入的 `String` 冲突。
/// Id of the logged-in account; a dedicated type cannot clash with a `String` stored by the
/// application.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SaLoginId(pub String);

impl SaLoginId {
    /// 借用为 `&str` | Borrow as `&str`
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// 取出内部字符串 | Return the inner string
    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl From<String> for SaLoginId {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl std::fmt::Display for SaLoginId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// 可以存放任意类型的请求扩展 | Request extensions that hold values of any type
pub trait ExtensionStore {
    /// 存入一个值，替换同类型的旧值 | Store a value, replacing one of the same type
    fn put<T: Clone + Send + Sync + 'static>(&mut self, value: T);
}

impl ExtensionStore for http::Extensions {
    fn put<T: Clone + Send + Sync + 'static>(&mut self, value: T) {
        self.insert(value);
    }
}

/// 把请求上下文写入扩展：[`SaTokenContext`]、请求携带的 [`TokenValue`]（不代表有效），
/// 以及已登录时的 [`SaLoginId`]。
///
/// Store the request context: the [`SaTokenContext`], the [`TokenValue`] that was sent (valid
/// or not) and, when logged in, the [`SaLoginId`].
pub fn store_context(extensions: &mut impl ExtensionStore, context: &SaTokenContext) {
    if let Some(token) = context.token() {
        extensions.put::<TokenValue>(token);
    }
    if let Some(login_id) = context.login_id() {
        extensions.put(SaLoginId(login_id));
    }
    extensions.put(context.clone());
}
