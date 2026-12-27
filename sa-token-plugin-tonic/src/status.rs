//! 错误到 gRPC 状态的转换 | Turning errors into gRPC statuses

use sa_token_core::SaTokenError;
use sa_token_core::error::messages;
use sa_token_plugin_common::{SaTokenHttpStatus, http_rejection_for};
use tonic::{Code, Status};

/// 把错误转为 gRPC 状态，分类与 HTTP 插件一致。
///
/// 401 → `Unauthenticated`，403 → `PermissionDenied`，428 → `FailedPrecondition`，
/// 503 → `Unavailable`，其他 → `Internal`。
///
/// Turn an error into a gRPC status, classified as in the HTTP plugins; see the table above.
#[must_use]
pub fn sa_token_status(err: &SaTokenError) -> Status {
    let (status, body, _) = http_rejection_for(err);
    let code = match status {
        SaTokenHttpStatus::Unauthorized => Code::Unauthenticated,
        SaTokenHttpStatus::Forbidden => Code::PermissionDenied,
        SaTokenHttpStatus::PreconditionRequired => Code::FailedPrecondition,
        SaTokenHttpStatus::ServiceUnavailable => Code::Unavailable,
        _ => Code::Internal,
    };
    let message = body.get("message").and_then(|message| message.as_str());
    Status::new(code, message.unwrap_or_default())
}

macro_rules! status_error {
    ($(#[$doc:meta])* $name:ident, $code:expr, $message:expr) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy)]
        pub struct $name {
            message: &'static str,
        }

        impl $name {
            /// 使用默认消息 | With the default message
            #[must_use]
            pub const fn new() -> Self {
                Self::with_message($message)
            }

            /// 使用自定义消息 | With a custom message
            #[must_use]
            pub const fn with_message(message: &'static str) -> Self {
                Self { message }
            }

            /// 转为 gRPC 状态 | Turn into a gRPC status
            #[must_use]
            pub fn into_status(self) -> Status {
                Status::new($code, self.message)
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.message)
            }
        }

        impl std::error::Error for $name {}

        impl From<$name> for Status {
            fn from(error: $name) -> Self {
                error.into_status()
            }
        }
    };
}

status_error!(
    /// 未登录 | Not logged in
    AuthError,
    Code::Unauthenticated,
    messages::AUTH_ERROR
);
status_error!(
    /// 没有权限 | Permission missing
    PermissionError,
    Code::PermissionDenied,
    messages::PERMISSION_REQUIRED
);
