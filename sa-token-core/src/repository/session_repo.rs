//! Session 仓储：Account-Session 与 Token-Session，只保存用户数据。
//!
//! 终端列表由账号登录记录提供，不在这里持久化。
//!
//! 键构造统一以 [`AccountNs`] 为入参，杜绝「把已命名空间化的 id 再当作
//! `login_id` 传一次」这类二次拼接错误（A3-2 反模式）。
//!
//! Session repository for account and token sessions, holding user data only: the terminal
//! list comes from the account's login record. Every key is built from an [`AccountNs`], which structurally prevents
//! the "namespaced id passed again as a login id" bug class.

use std::sync::Arc;
use std::time::Duration;

use crate::dao::{Mutation, SaTokenDao, TtlRule};
use crate::error::{SaTokenError, SaTokenResult};
use crate::keys::{AccountNs, LoginId, SaKeys};
use crate::session::SaSession;
use crate::token::TokenValue;

/// Session 读写与终端维护 | Session persistence and terminal bookkeeping
pub struct SessionRepo {
    dao: Arc<SaTokenDao>,
}

impl std::fmt::Debug for SessionRepo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionRepo { .. }")
    }
}

impl SessionRepo {
    /// 构造仓储 | Construct the repository
    #[must_use]
    pub fn new(dao: Arc<SaTokenDao>) -> Self {
        Self { dao }
    }

    /// 写入用户数据，不保存终端列表；只延长、不缩短剩余寿命。
    ///
    /// 登录在登记上限（最长两个 `timeout`）内续期时不会顺带延长 Session，
    /// 所以这里直接给足两个周期。
    ///
    /// Write user data without the terminal list, never shortening the lifetime. A login
    /// may renew for up to two `timeout`s before its companions are extended again, so the
    /// session gets both periods up front.
    async fn put(&self, key: &str, session: &SaSession) -> SaTokenResult<()> {
        let rule = TtlRule::AtLeast(self.dao.default_ttl().map(|d| d.saturating_mul(2)));
        let mut stored = session.clone();
        stored.terminal_list.clear();
        self.dao
            .mutate_object::<SaSession, _>(key, None, |slot| {
                *slot = Some(stored.clone());
                Ok(Mutation::Put(rule))
            })
            .await?;
        Ok(())
    }

    /// 让账号 Session 和 Token-Session 至少再存活 `ttl`（`None` 为永久）。
    /// Keep the account and token sessions alive for at least `ttl`, `None` = permanently.
    pub(crate) async fn extend(
        &self,
        login_type: &str,
        login_id: &str,
        token: &str,
        ttl: Option<Duration>,
    ) -> SaTokenResult<()> {
        let keys = self.dao.keys();
        for key in [
            keys.account_session(login_type, login_id),
            keys.token_session(token),
        ] {
            self.dao.extend_ttl(&key, ttl).await?;
        }
        Ok(())
    }

    pub(crate) async fn raw_account_session(
        &self,
        login_type: &str,
        login_id: &str,
    ) -> SaTokenResult<Option<String>> {
        self.dao
            .get_string(&self.dao.keys().account_session(login_type, login_id))
            .await
    }

    /// 内容仍为 `expected` 时删除账号 Session | Delete the account session if unchanged
    pub(crate) async fn delete_if_unchanged(
        &self,
        login_type: &str,
        login_id: &str,
        expected: &str,
    ) -> SaTokenResult<bool> {
        let key = self.dao.keys().account_session(login_type, login_id);
        self.dao.cas_delete(&key, expected).await
    }

    /// 由 (`login_type`, `login_id`) 构造账号命名空间。
    fn ns(login_type: &str, login_id: &str) -> SaTokenResult<AccountNs> {
        let id =
            LoginId::try_new(login_id).map_err(|e| SaTokenError::ConfigError(e.to_string()))?;
        Ok(SaKeys::account_ns(login_type, &id))
    }

    /// Account-Session 存储键 | Account session storage key
    fn account_session_key(&self, ns: &AccountNs) -> SaTokenResult<String> {
        self.dao
            .keys()
            .session_by_ns(ns)
            .map_err(|e| SaTokenError::ConfigError(e.to_string()))
    }

    // ==================== Account-Session ====================

    /// 按命名空间读取账号 Session，缺失时返回空 Session（不写入存储）。
    pub async fn get_by_ns(&self, ns: &AccountNs) -> SaTokenResult<SaSession> {
        let key = self.account_session_key(ns)?;
        if let Some(session) = self.dao.get_object::<SaSession>(&key).await? {
            return Ok(session);
        }
        Ok(SaSession::new(ns.as_str()))
    }

    /// 按 (`login_type`, `login_id`) 读取账号 Session。
    pub async fn get_account_session(
        &self,
        login_type: &str,
        login_id: &str,
    ) -> SaTokenResult<SaSession> {
        let ns = Self::ns(login_type, login_id)?;
        self.get_by_ns(&ns).await
    }

    /// 按命名空间写入账号 Session | Persist an account session by namespace
    pub async fn save_by_ns(&self, ns: &AccountNs, session: &SaSession) -> SaTokenResult<()> {
        let key = self.account_session_key(ns)?;
        self.put(&key, session).await
    }

    /// 按 (`login_type`, `login_id`) 写入账号 Session。
    pub async fn save_account_session(
        &self,
        login_type: &str,
        login_id: &str,
        session: &SaSession,
    ) -> SaTokenResult<()> {
        let ns = Self::ns(login_type, login_id)?;
        self.save_by_ns(&ns, session).await
    }

    /// 直接按 Session 自身的 id 回写（修 B1-9 的核心）。
    pub async fn save_session_object(&self, session: &SaSession) -> SaTokenResult<()> {
        let ns = AccountNs::from_trusted(session.id.clone());
        self.save_by_ns(&ns, session).await
    }

    /// 按命名空间删除账号 Session | Delete an account session by namespace
    pub async fn delete_by_ns(&self, ns: &AccountNs) -> SaTokenResult<()> {
        let key = self.account_session_key(ns)?;
        self.dao.delete(&key).await
    }

    /// 按 (`login_type`, `login_id`) 删除账号 Session。
    pub async fn delete_account_session(
        &self,
        login_type: &str,
        login_id: &str,
    ) -> SaTokenResult<()> {
        let ns = Self::ns(login_type, login_id)?;
        self.delete_by_ns(&ns).await
    }

    // ==================== Token-Session ====================

    /// 立即创建空的 Token-Session（`right_now_create_token_session`）。
    pub async fn create_token_session(&self, token: &TokenValue) -> SaTokenResult<()> {
        let session = SaSession::new(format!("token-session:{}", token.as_str()));
        self.save_token_session(token, &session).await
    }

    /// 写入 Token-Session | Persist a token session
    pub async fn save_token_session(
        &self,
        token: &TokenValue,
        session: &SaSession,
    ) -> SaTokenResult<()> {
        let key = self.dao.keys().token_session(token.as_str());
        self.put(&key, session).await
    }

    /// 读取 Token-Session | Read a token session
    pub async fn get_token_session(&self, token: &TokenValue) -> SaTokenResult<Option<SaSession>> {
        let key = self.dao.keys().token_session(token.as_str());
        self.dao.get_object(&key).await
    }

    /// 删除 Token-Session | Delete a token session
    pub async fn delete_token_session(&self, token: &TokenValue) -> SaTokenResult<()> {
        self.dao
            .delete(&self.dao.keys().token_session(token.as_str()))
            .await
    }
}
