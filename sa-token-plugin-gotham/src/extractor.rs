//! 提取器。需要外层中间件已建立上下文 | Extractors; an outer middleware must provide the context

use std::sync::Arc;

use gotham::state::State;
use sa_token_core::{TokenInfo, TokenValue};
use sa_token_plugin_common::known_login;

use crate::wrapper::ContextWrapper;

fn login(state: &State) -> Option<(TokenValue, Arc<TokenInfo>)> {
    known_login(state.try_borrow::<ContextWrapper>().map(|c| c.0.clone())).ok()
}

/// 当前有效的 token；未登录时为 `None` | The valid token; `None` when not logged in
#[derive(Debug, Clone)]
pub struct SaTokenExtractor(pub Option<TokenValue>);

impl SaTokenExtractor {
    /// 从 `State` 读取 | Read from the `State`
    #[must_use]
    pub fn from_state(state: &State) -> Self {
        Self(login(state).map(|(token, _)| token))
    }
}

/// 与 [`SaTokenExtractor`] 相同，保留旧名字 | Same as [`SaTokenExtractor`], under its older name
pub type OptionalSaTokenExtractor = SaTokenExtractor;

/// 当前账号 ID；未登录时为 `None` | Id of the current account; `None` when not logged in
#[derive(Debug, Clone)]
pub struct LoginIdExtractor(pub Option<String>);

impl LoginIdExtractor {
    /// 从 `State` 读取 | Read from the `State`
    #[must_use]
    pub fn from_state(state: &State) -> Self {
        Self(login(state).map(|(_, info)| info.login_id.to_string()))
    }
}
