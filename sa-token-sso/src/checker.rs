// Author: 金书记 | Author: Jin Shuji
//! Ticket consumption backends (local Dao or signed HTTP).
//! 票据消费后端（本地 Dao 或带签名的 HTTP）。

use async_trait::async_trait;

use crate::ticket_store::SsoTicketStore;
use sa_token_core::SaTokenResult;

/// Consumes an SSO ticket and returns `login_id`.
/// 消费 SSO 票据并返回 `login_id`。
#[async_trait]
pub trait TicketChecker: Send + Sync {
    /// Check and consume a ticket for the given service.
    /// 为给定服务校验并消费票据。
    async fn check_and_consume(&self, ticket_id: &str, service: &str) -> SaTokenResult<String>;
}

/// Same storage as the SSO server (recommended in one cluster).
/// 与 SSO 服务端共享存储（同集群推荐）。
pub struct LocalTicketChecker {
    /// Shared ticket store.
    /// 共享票据存储。
    pub store: SsoTicketStore,
}

impl std::fmt::Debug for LocalTicketChecker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalTicketChecker { .. }")
    }
}

#[async_trait]
impl TicketChecker for LocalTicketChecker {
    async fn check_and_consume(&self, ticket_id: &str, service: &str) -> SaTokenResult<String> {
        self.store.consume(ticket_id, service).await
    }
}
