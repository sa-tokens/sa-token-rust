//! Token 仓储：一个 token 键要么是有效的 `TokenInfo`，要么是墓碑。
//!
//! 写方法仅 crate 内可见：登录态只能经由
//! [`SessionLifecycle`](crate::session::SessionLifecycle) 修改。
//!
//! Token repository. A token key holds either a live `TokenInfo` or a tombstone. Writes are
//! crate-private: login state may only change through
//! [`SessionLifecycle`](crate::session::SessionLifecycle).

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};

use crate::dao::SaTokenDao;
use crate::error::SaTokenResult;
use crate::session::account::Tombstone;
use crate::token::TokenInfo;

/// 有效 token 及其原始值，原始值用于 CAS | A live token with the raw value for the CAS
pub(crate) struct LiveToken {
    pub(crate) info: TokenInfo,
    pub(crate) raw: String,
}

/// token 键的内容 | What a token key holds
pub(crate) enum TokenCell {
    Missing,
    /// 墓碑；内容损坏时为 `None`，同样视为已撤销 | `None` when malformed, still revoked
    Revoked(Option<Tombstone>),
    Live(Box<LiveToken>),
}

/// 到 `at` 为止的时长，至少 1 秒 | Time left until `at`, at least one second
pub(crate) fn ttl_until(at: DateTime<Utc>) -> Duration {
    (at - Utc::now())
        .to_std()
        .unwrap_or_default()
        .max(Duration::from_secs(1))
}

/// token 的只读访问 | Read-only access to tokens
pub struct TokenRepo {
    dao: Arc<SaTokenDao>,
}

impl std::fmt::Debug for TokenRepo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenRepo { .. }")
    }
}

impl TokenRepo {
    /// 构造仓储 | Construct the repository
    #[must_use]
    pub fn new(dao: Arc<SaTokenDao>) -> Self {
        Self { dao }
    }

    fn key(&self, token: &str) -> String {
        self.dao.keys().token_info(token)
    }

    pub(crate) async fn read(&self, token: &str) -> SaTokenResult<TokenCell> {
        let Some(raw) = self.dao.get_string(&self.key(token)).await? else {
            return Ok(TokenCell::Missing);
        };
        if Tombstone::is_tombstone(&raw) {
            return Ok(TokenCell::Revoked(Tombstone::parse(&raw)));
        }
        let info = self.dao.decode(&raw)?;
        Ok(TokenCell::Live(Box::new(LiveToken { info, raw })))
    }

    /// 读取 token 信息，不做过期等校验；不存在或已撤销时返回 `None`。
    /// Read a token without validating it; `None` when absent or revoked.
    pub async fn get_token_info(&self, token: &str) -> SaTokenResult<Option<TokenInfo>> {
        Ok(match self.read(token).await? {
            TokenCell::Live(live) => Some(live.info),
            TokenCell::Missing | TokenCell::Revoked(_) => None,
        })
    }

    /// 键不存在时写入新 token。每个 token 的内容都带唯一的 `login_uid`，所以响应丢失时
    /// 重读即可确认是否写入成功。
    /// Write a new token if its key is absent. The unique `login_uid` in it lets a lost reply
    /// be resolved by reading the key again.
    pub(crate) async fn insert(&self, info: &TokenInfo) -> SaTokenResult<bool> {
        let raw = self.dao.encode(info)?;
        self.dao
            .cas(
                &self.key(info.token.as_str()),
                None,
                &raw,
                info.expire_time.map(ttl_until),
            )
            .await
    }

    /// 键仍为 `expected` 时写入，并按 `expire_time` 设置寿命。
    /// Write if the key still holds `expected`; its lifetime follows `expire_time`.
    pub(crate) async fn replace(&self, expected: &str, info: &TokenInfo) -> SaTokenResult<bool> {
        let raw = self.dao.encode(info)?;
        self.dao
            .cas(
                &self.key(info.token.as_str()),
                Some(expected),
                &raw,
                info.expire_time.map(ttl_until),
            )
            .await
    }

    /// 同 [`replace`](Self::replace)，但保留剩余寿命 | Same, keeping the remaining lifetime
    pub(crate) async fn replace_keep_ttl(
        &self,
        expected: &str,
        info: &TokenInfo,
    ) -> SaTokenResult<bool> {
        let raw = self.dao.encode(info)?;
        self.dao
            .cas_keep_ttl(&self.key(info.token.as_str()), expected, &raw)
            .await
    }

    /// 键仍为 `expected`（`None` 为不存在）时写入墓碑。
    /// Write a tombstone if the key still holds `expected`, where `None` means absent.
    pub(crate) async fn bury(
        &self,
        token: &str,
        expected: Option<&str>,
        tombstone: &Tombstone,
        ttl: Duration,
    ) -> SaTokenResult<bool> {
        self.dao
            .cas(&self.key(token), expected, &tombstone.encode(), Some(ttl))
            .await
    }
}
