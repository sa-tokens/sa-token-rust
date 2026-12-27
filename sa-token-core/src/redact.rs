//! 手写 `Debug` 的辅助工具：调试输出不得包含 token、密钥和密码。
//! Helpers for `Debug` output that never contains tokens, keys or passwords.

use std::fmt;

/// 可能保存敏感值的字段类型 | Field types that may hold a sensitive value
pub trait Secret {
    /// 是否有值 | Whether a value is present
    fn is_set(&self) -> bool;
}

impl Secret for String {
    fn is_set(&self) -> bool {
        !self.is_empty()
    }
}

impl<T: Secret> Secret for Option<T> {
    fn is_set(&self) -> bool {
        self.as_ref().is_some_and(Secret::is_set)
    }
}

/// 只显示有没有值，不显示内容 | Shows whether a value is set, never the value
pub struct Redacted<'a, T>(pub &'a T);

impl<T: Secret> fmt::Debug for Redacted<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_set() { "***" } else { "<unset>" })
    }
}

/// 为结构体实现 `Debug`，`secret` 中的字段脱敏。
/// 字段必须全部列出：新增字段而不归类会编译失败，不会悄悄泄露。
///
/// Implements `Debug` with the `secret` fields redacted. Every field must be listed:
/// adding one without classifying it fails to compile instead of leaking silently.
#[macro_export]
#[doc(hidden)]
macro_rules! __redacted_debug {
    ($name:ident { $($plain:ident),* $(,)? } secret { $($secret:ident),+ $(,)? }) => {
        impl ::std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let Self { $($plain,)* $($secret,)+ } = self;
                f.debug_struct(stringify!($name))
                    $(.field(stringify!($plain), $plain))*
                    $(.field(stringify!($secret), &$crate::redact::Redacted($secret)))+
                    .finish()
            }
        }
    };
}
pub use crate::__redacted_debug as redacted_debug;
