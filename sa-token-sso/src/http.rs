//! 通过 HTTP 校验票据和通知登出 | Checking tickets and announcing logouts over HTTP

use std::collections::BTreeMap;

use async_trait::async_trait;
use sa_token_core::{RequestSign, SaTokenError, SaTokenResult};
use serde::Deserialize;
use uuid::Uuid;

use crate::{SloNotifier, TicketChecker};

/// Signed HTTP remote ticket checker (requires the `http` feature).
/// 带签名的远程 HTTP 验票器，需要 `http` feature。
pub struct HttpTicketChecker {
    /// Remote check endpoint URL.
    /// 远程验票端点 URL。
    pub check_url: String,
    /// Shared request signer.
    /// 共享请求签名器。
    pub sign: RequestSign,
    /// Expected service URL.
    /// 期望的服务 URL。
    pub service: String,
    client: reqwest::Client,
}

impl std::fmt::Debug for HttpTicketChecker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpTicketChecker").finish_non_exhaustive()
    }
}

impl HttpTicketChecker {
    /// Create a remote checker.
    /// 创建远程验票器。
    pub fn new(
        check_url: impl Into<String>,
        sign: RequestSign,
        service: impl Into<String>,
    ) -> Self {
        Self {
            check_url: check_url.into(),
            sign,
            service: service.into(),
            client: reqwest::Client::new(),
        }
    }
}

#[derive(Deserialize)]
struct CheckTicketHttpBody {
    login_id: String,
    timestamp: String,
    nonce: String,
    sign: String,
}

#[async_trait]
impl TicketChecker for HttpTicketChecker {
    async fn check_and_consume(&self, ticket_id: &str, service: &str) -> SaTokenResult<String> {
        if service != self.service {
            return Err(SaTokenError::ServiceMismatch);
        }
        let mut params = BTreeMap::new();
        params.insert("ticket".into(), ticket_id.to_string());
        params.insert("service".into(), service.to_string());
        params.insert(
            "timestamp".into(),
            chrono::Utc::now().timestamp().to_string(),
        );
        params.insert("nonce".into(), Uuid::new_v4().simple().to_string());
        let sign = self.sign.sign_params(&params)?;
        params.insert("sign".into(), sign);
        let qs: String = params
            .iter()
            .map(|(k, v)| format!("{}={}", urlencoding::encode(k), urlencoding::encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let url = format!("{}?{}", self.check_url, qs);
        let body = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| SaTokenError::StorageError(e.to_string()))?
            .text()
            .await
            .map_err(|e| SaTokenError::StorageError(e.to_string()))?;
        let parsed: CheckTicketHttpBody =
            serde_json::from_str(&body).map_err(|_| SaTokenError::InvalidTicket)?;
        let mut verify = BTreeMap::new();
        verify.insert("login_id".into(), parsed.login_id.clone());
        verify.insert("timestamp".into(), parsed.timestamp.clone());
        verify.insert("nonce".into(), parsed.nonce.clone());
        self.sign
            .verify_params(&verify, &parsed.sign)
            .await
            .map_err(crate::map_sign_err_to_sso)?;
        Ok(parsed.login_id)
    }
}

/// HTTP POST form notifier (requires the `http` feature).
/// HTTP POST 表单通知器，需要 `http` feature。
pub struct HttpSloNotifier {
    client: reqwest::Client,
}

impl std::fmt::Debug for HttpSloNotifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpSloNotifier").finish_non_exhaustive()
    }
}

impl HttpSloNotifier {
    /// Create with a default HTTP client.
    /// 使用默认 HTTP 客户端创建。
    #[must_use]
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::new(),
        }
    }
}

impl Default for HttpSloNotifier {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SloNotifier for HttpSloNotifier {
    async fn notify_logout(&self, logout_url: &str, login_id: &str) -> SaTokenResult<()> {
        let resp = self
            .client
            .post(logout_url)
            .form(&[("loginId", login_id)])
            .send()
            .await
            .map_err(|e| SaTokenError::StorageError(format!("SLO notify failed: {e}")))?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(SaTokenError::StorageError(format!(
                "SLO notify HTTP {}",
                resp.status()
            )))
        }
    }
}
