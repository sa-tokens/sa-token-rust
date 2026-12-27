//! refresh token 记录仓储。它只指明 refresh token 属于哪次登录，是否有效以账号记录为准。
//!
//! Refresh token repository. A record only says which login a refresh token belongs to;
//! whether it may still be used is decided by the account record.

use std::sync::Arc;

use crate::config::positive_secs;
use crate::dao::{Mutation, SaTokenDao, TtlRule};
use crate::error::SaTokenResult;
use crate::session::account::{RefreshRecord, RefreshState};

pub(crate) struct RefreshRepo {
    dao: Arc<SaTokenDao>,
}

impl RefreshRepo {
    pub(crate) fn new(dao: Arc<SaTokenDao>) -> Self {
        Self { dao }
    }

    fn key(&self, refresh_token: &str) -> String {
        self.dao.keys().refresh(refresh_token)
    }

    /// 读取记录及其原始值 | Read a record along with its raw value
    pub(crate) async fn load(
        &self,
        refresh_token: &str,
    ) -> SaTokenResult<Option<(RefreshRecord, String)>> {
        match self.dao.get_string(&self.key(refresh_token)).await? {
            Some(raw) => Ok(Some((self.dao.decode(&raw)?, raw))),
            None => Ok(None),
        }
    }

    pub(crate) async fn save(
        &self,
        refresh_token: &str,
        record: &RefreshRecord,
    ) -> SaTokenResult<()> {
        let ttl = positive_secs(self.dao.config().session.refresh_token_timeout);
        self.dao
            .set_object(&self.key(refresh_token), record, ttl)
            .await
    }

    /// 原子替换记录，保留剩余寿命 | Atomically replace a record, keeping its lifetime
    pub(crate) async fn replace(
        &self,
        refresh_token: &str,
        expected: &str,
        record: &RefreshRecord,
    ) -> SaTokenResult<bool> {
        let key = self.key(refresh_token);
        let raw = self.dao.encode(record)?;
        self.dao.cas_keep_ttl(&key, expected, &raw).await
    }

    /// 标记为已被替换，之后再使用会被识别为重用。
    /// Mark as superseded so that a later use is recognised as reuse.
    pub(crate) async fn supersede(&self, refresh_token: &str) -> SaTokenResult<()> {
        self.dao
            .mutate_object::<RefreshRecord, _>(&self.key(refresh_token), None, |slot| {
                Ok(match slot {
                    Some(record) => {
                        record.state = RefreshState::Superseded;
                        Mutation::Put(TtlRule::Keep)
                    }
                    None => Mutation::Skip,
                })
            })
            .await?;
        Ok(())
    }

    pub(crate) async fn delete(&self, refresh_token: &str) -> SaTokenResult<()> {
        self.dao.delete(&self.key(refresh_token)).await
    }
}
