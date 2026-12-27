//! 存入 Gotham `State` 的类型 | Types stored in the Gotham `State`

use gotham::state::StateData;
use sa_token_core::{SaTokenContext, TokenValue};

/// 请求上下文 | The request context
#[derive(Debug, Clone, StateData)]
pub struct ContextWrapper(pub SaTokenContext);

/// 请求携带的 token，不代表有效 | The token that was sent, valid or not
#[derive(Debug, Clone, StateData)]
pub struct TokenValueWrapper(pub TokenValue);

impl From<TokenValue> for TokenValueWrapper {
    fn from(token: TokenValue) -> Self {
        Self(token)
    }
}

/// 已登录的账号 ID | Id of the logged-in account
#[derive(Debug, Clone, StateData)]
pub struct LoginIdWrapper(pub String);

impl From<String> for LoginIdWrapper {
    fn from(login_id: String) -> Self {
        Self(login_id)
    }
}
