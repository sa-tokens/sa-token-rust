//! 账号登录记录仓储 | Account login record repository

use std::sync::Arc;

use chrono::Utc;

use crate::dao::{MAX_CAS_ATTEMPTS, SaTokenDao, cas_backoff};
use crate::error::{SaTokenError, SaTokenResult};
use crate::session::account::{Account, AccountRecord, CLOCK_GRACE_MS};

/// 读到的记录及其原始值，原始值用于 CAS | A record with the raw value needed for the CAS
pub(crate) struct AccountCell {
    pub(crate) record: AccountRecord,
    pub(crate) raw: Option<String>,
}

/// 所有写入都是 CAS；没有登录的账号不留记录。
/// Every write is a CAS; an account without logins keeps no record.
pub(crate) struct AccountRepo {
    dao: Arc<SaTokenDao>,
}

impl AccountRepo {
    pub(crate) fn new(dao: Arc<SaTokenDao>) -> Self {
        Self { dao }
    }

    fn key(&self, account: &Account) -> String {
        self.dao
            .keys()
            .account_record(&account.login_type, &account.login_id)
    }

    pub(crate) async fn load(&self, account: &Account) -> SaTokenResult<AccountCell> {
        let raw = self.dao.get_string(&self.key(account)).await?;
        let record = match raw.as_deref() {
            Some(raw) => self.dao.decode(raw)?,
            None => AccountRecord::default(),
        };
        Ok(AccountCell { record, raw })
    }

    /// 提交修改；`false` 表示期间被别人改过，需要重读重算。
    /// Commit a change; `false` means someone else wrote first, so reload and recompute.
    pub(crate) async fn commit(
        &self,
        account: &Account,
        expected: Option<&str>,
        record: &mut AccountRecord,
    ) -> SaTokenResult<bool> {
        let key = self.key(account);
        if record.logins.is_empty() {
            return match expected {
                Some(raw) => self.dao.cas_delete(&key, raw).await,
                None => Ok(true),
            };
        }
        record.rev += 1;
        let raw = self.dao.encode(record)?;
        let ttl = record.expires_at().map(|t| {
            let left = t
                .saturating_add(CLOCK_GRACE_MS)
                .saturating_sub(Utc::now().timestamp_millis());
            std::time::Duration::from_millis(u64::try_from(left).unwrap_or(0).max(1_000))
        });
        self.dao.cas(&key, expected, &raw, ttl).await
    }

    /// 读取 → 修改 → 提交，冲突时重试。`change` 返回 `false` 表示无需写入；
    /// 它可能被调用多次，不能有副作用。返回最终的记录。
    ///
    /// Load, change, commit, retrying on conflict. `change` returns `false` when nothing
    /// needs writing; it may run several times. Returns the resulting record.
    pub(crate) async fn update<F>(
        &self,
        account: &Account,
        mut change: F,
    ) -> SaTokenResult<AccountRecord>
    where
        F: FnMut(&mut AccountRecord) -> bool + Send,
    {
        for attempt in 0..MAX_CAS_ATTEMPTS {
            let AccountCell { mut record, raw } = self.load(account).await?;
            if !change(&mut record) || self.commit(account, raw.as_deref(), &mut record).await? {
                return Ok(record);
            }
            cas_backoff(attempt).await;
        }
        Err(SaTokenError::StorageConflict)
    }
}
