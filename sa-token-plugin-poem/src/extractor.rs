//! 提取器。需要外层中间件已建立上下文 | Extractors; an outer middleware must provide the context

use poem::{FromRequest, Request, RequestBody, Result};
use sa_token_core::{SaTokenContext, SaTokenResult, TokenValue};
use sa_token_plugin_common::current_login;

use crate::middleware::sa_token_error;

/// 当前登录；未登录时返回 401 | The current login; 401 when not logged in
#[derive(Debug, Clone)]
pub struct SaTokenExtractor {
    token: TokenValue,
    login_id: String,
}

impl SaTokenExtractor {
    async fn read(req: &Request) -> SaTokenResult<Self> {
        let stored = req.extensions().get::<SaTokenContext>().cloned();
        let (token, info) = current_login(stored).await?;
        Ok(Self {
            token,
            login_id: info.login_id.to_string(),
        })
    }

    /// 当前 token | The current token
    #[must_use]
    pub const fn token(&self) -> &TokenValue {
        &self.token
    }

    /// 当前账号 ID | Id of the current account
    #[must_use]
    pub fn login_id(&self) -> &str {
        &self.login_id
    }
}

impl<'a> FromRequest<'a> for SaTokenExtractor {
    async fn from_request(req: &'a Request, _body: &mut RequestBody) -> Result<Self> {
        Self::read(req).await.map_err(|e| sa_token_error(&e))
    }
}

/// 当前登录；未登录时为 `None`，从不拒绝请求。
/// The current login; `None` when not logged in, never a rejection.
#[derive(Debug, Clone)]
pub struct OptionalSaTokenExtractor(pub Option<SaTokenExtractor>);

impl<'a> FromRequest<'a> for OptionalSaTokenExtractor {
    async fn from_request(req: &'a Request, _body: &mut RequestBody) -> Result<Self> {
        Ok(Self(SaTokenExtractor::read(req).await.ok()))
    }
}

/// 当前账号 ID；未登录时返回 401 | Id of the current account; 401 when not logged in
#[derive(Debug, Clone)]
pub struct LoginIdExtractor(pub String);

impl<'a> FromRequest<'a> for LoginIdExtractor {
    async fn from_request(req: &'a Request, body: &mut RequestBody) -> Result<Self> {
        let login = SaTokenExtractor::from_request(req, body).await?;
        Ok(Self(login.login_id))
    }
}
