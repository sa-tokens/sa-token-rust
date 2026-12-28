//! 识别旧版本写入的登录，并在读取时迁移。
//!
//! 踢账号的顺序是「写截止时间 → 登记旧索引中的登录 → 标记账号记录」；迁移单个登录的
//! 顺序是「登记 → 检查截止时间 → CAS 补上新字段」。无论怎样交错，旧登录要么被截止时间
//! 拦下，要么已登记而被标记，不会漏掉。截止时间也覆盖了旧索引里已经丢失的 token，因此
//! 不需要扫描全库。
//!
//! Recognises logins written by older versions and migrates them on read.
//! An account-wide revocation writes a cut-off, registers what the old index lists, then
//! marks the account record; migrating one login registers it, checks the cut-off, then
//! CASes in the new fields. In every interleaving a legacy login is stopped by the cut-off
//! or already registered and thus marked. The cut-off also covers tokens the old index
//! lost, so no key scan is needed.

use std::time::Duration;

use chrono::{DateTime, Utc};
use sa_token_adapter::storage::Capabilities;

use super::{SessionLifecycle, later, millis, now_ms};
use crate::config::positive_secs;
use crate::error::{SaTokenError, SaTokenResult};
use crate::keys::LOGIN_TYPE_DEFAULT;
use crate::repository::token_repo::{LiveToken, TokenCell};
use crate::session::account::{
    Account, AccountRecord, EntryState, LoginEntry, RefreshRecord, RevokeReason,
};
use crate::token::map::{is_kick_out_marker, is_replaced_marker};

/// 旧版反向映射中账号体系与账号 ID 的分隔符 | Separator in the old reverse mapping
const MAPPING_SEP: char = '\u{1}';

impl SessionLifecycle {
    fn reads_legacy_index(&self) -> bool {
        self.config.session.migrate_legacy_logins
            && self
                .dao
                .storage()
                .capabilities()
                .contains(Capabilities::LIST)
    }

    /// 旧版本踢人或顶号后删除 token，只在反向映射里留下标记；据此报告原因。
    /// Older versions delete a kicked or replaced token and leave a marker in the reverse mapping;
    /// report the reason from it.
    pub(super) async fn check_offline_marker(&self, token: &str) -> SaTokenResult<()> {
        if !self.config.session.migrate_legacy_logins {
            return Ok(());
        }
        let mapping = self.dao.keys().token_id_mapping(token);
        match self.dao.get_string(&mapping).await?.as_deref() {
            Some(v) if is_kick_out_marker(v) => Err(SaTokenError::AccountKickedOut),
            Some(v) if is_replaced_marker(v) => Err(SaTokenError::AccountReplaced),
            _ => Ok(()),
        }
    }

    /// 登记一个旧版本写入的 token，并补上新字段 | Register a token written by an older version
    pub(super) async fn adopt(&self, live: LiveToken) -> SaTokenResult<LiveToken> {
        if !self.config.session.migrate_legacy_logins {
            return Err(SaTokenError::TokenNotFound);
        }
        let LiveToken { mut info, mut raw } = live;
        let account = Account::new(&info.login_type, &info.login_id);
        let token = info.token.clone();

        self.check_offline_marker(token.as_str()).await?;

        loop {
            let limit = self.registration_limit(info.expire_time);
            let refresh = info.refresh_token.clone();
            let refresh_until = millis(info.refresh_token_expire_time);
            let registered = millis(limit);
            let template = LoginEntry {
                uid: uuid::Uuid::new_v4().simple().to_string(),
                state: EntryState::Active,
                access: token.to_string(),
                expires_at: if refresh.is_some() {
                    later(registered, refresh_until)
                } else {
                    registered
                },
                refresh,
                refresh_until,
                index: 0,
                device_type: info.device.clone().unwrap_or_default(),
                device_id: None,
                extra_data: info.extra_data.clone(),
                created_at: info.create_time.timestamp_millis(),
            };
            let uid = self
                .register(&account, template, |e| e.access == token.as_str())
                .await?;
            if self.is_cut_off(&account, info.create_time).await? {
                self.discard(&account, &uid).await?;
                return Err(SaTokenError::AccountKickedOut);
            }

            info.login_uid = Some(uid.clone());
            info.registered_until = limit;
            if self.tokens.replace_keep_ttl(&raw, &info).await? {
                self.forget_token(&account, token.as_str()).await;
                let raw = self.dao.encode(&info)?;
                return Ok(LiveToken { info, raw });
            }
            // 期间被撤销，或被别的请求修改 | Revoked or modified meanwhile
            match self.reload(&token).await {
                Ok(current) if current.info.login_uid.is_some() => return Ok(current),
                Ok(current) => LiveToken { info, raw } = current,
                Err(error) => {
                    if !error.is_storage_error() {
                        self.discard(&account, &uid).await?;
                    }
                    return Err(error);
                }
            }
        }
    }

    /// 登记一条旧版本写入的 refresh 记录，返回它所属的账号和登录标识。
    /// Register a refresh record written by an older version and return its account and login id.
    pub(super) async fn adopt_refresh(
        &self,
        refresh_token: &str,
        mut record: RefreshRecord,
        raw: String,
    ) -> SaTokenResult<(Account, String)> {
        if !self.config.session.migrate_legacy_logins {
            return Err(SaTokenError::RefreshTokenNotFound);
        }
        let parse = |text: &Option<String>| {
            text.as_deref()
                .map(DateTime::parse_from_rfc3339)
                .transpose()
                .map_err(|_| SaTokenError::RefreshTokenInvalidExpireTime)
        };
        let refresh_until = parse(&record.expire_time)?.map(|t| t.timestamp_millis());
        if refresh_until.is_some_and(|t| t <= now_ms()) {
            self.refreshes.delete(refresh_token).await?;
            return Err(SaTokenError::TokenExpired);
        }
        let access = record.access_token.clone().unwrap_or_default();
        let login_type = self
            .legacy_login_type(refresh_token, &record, &access)
            .await?;
        let account = Self::account(&login_type, &record.login_id)?;

        // access token 仍有效时先登记它，两者归入同一个条目。
        // Register a live access token first, so that both end up in one entry.
        if let TokenCell::Live(live) = self.tokens.read(&access).await?
            && live.info.login_uid.is_none()
        {
            self.adopt(*live).await?;
        }
        let created = parse(&record.created_at)?.map_or(0, |t| t.timestamp_millis());
        let uid = self
            .register(
                &account,
                LoginEntry {
                    uid: uuid::Uuid::new_v4().simple().to_string(),
                    state: EntryState::Active,
                    access,
                    refresh: Some(refresh_token.to_string()),
                    refresh_until,
                    index: 0,
                    device_type: record.device.clone().unwrap_or_default(),
                    device_id: None,
                    extra_data: record.extra_data.clone(),
                    created_at: created,
                    expires_at: refresh_until,
                },
                |e| e.refresh.as_deref() == Some(refresh_token),
            )
            .await?;
        let cut = DateTime::from_timestamp_millis(created).unwrap_or_default();
        if self.is_cut_off(&account, cut).await? {
            self.discard(&account, &uid).await?;
            return Err(SaTokenError::RefreshTokenNotFound);
        }

        record.login_type = Some(account.login_type.clone());
        record.login_uid = Some(uid.clone());
        if self.refreshes.replace(refresh_token, &raw, &record).await? {
            self.forget_refresh(&account, refresh_token).await;
            return Ok((account, uid));
        }
        // 另一个请求抢先迁移了它，或它已被删除 | Migrated by someone else, or deleted
        if let Some((current, _)) = self.refreshes.load(refresh_token).await?
            && let Some(uid) = current.login_uid
        {
            return Ok((account, uid));
        }
        self.discard(&account, &uid).await?;
        Err(SaTokenError::RefreshTokenNotFound)
    }

    /// 旧记录可能没有 `login_type`，依次从 access token、反向映射、默认体系的索引推断。
    /// 推断不出就拒绝：猜成 `default` 会把用户换到另一个账号体系。
    ///
    /// Old records may lack `login_type`; infer it from the access token, the reverse mapping
    /// or the default index. Refuse otherwise: guessing would switch account systems.
    async fn legacy_login_type(
        &self,
        refresh_token: &str,
        record: &RefreshRecord,
        access: &str,
    ) -> SaTokenResult<String> {
        if let Some(login_type) = &record.login_type {
            return Ok(login_type.clone());
        }
        if let Some(info) = self.tokens.get_token_info(access).await? {
            return Ok(info.login_type.to_string());
        }
        let keys = self.dao.keys();
        if let Some(value) = self.dao.get_string(&keys.token_id_mapping(access)).await?
            && let Some((login_type, _)) = value.split_once(MAPPING_SEP)
        {
            return Ok(login_type.to_string());
        }
        let index = keys.refresh_user_index(LOGIN_TYPE_DEFAULT, &record.login_id);
        if self.reads_legacy_index()
            && self
                .dao
                .list_range(&index, 0, None)
                .await?
                .iter()
                .any(|t| t == refresh_token)
        {
            return Ok(LOGIN_TYPE_DEFAULT.to_string());
        }
        tracing::warn!("a legacy refresh token has no resolvable login type, refusing it");
        Err(SaTokenError::RefreshTokenNotFound)
    }

    /// 登记条目；已有匹配的条目时沿用它，因此迁移可以重复执行。
    /// Register an entry, reusing a matching one, which makes migration repeatable.
    async fn register(
        &self,
        account: &Account,
        template: LoginEntry,
        same: impl Fn(&LoginEntry) -> bool + Send + Sync,
    ) -> SaTokenResult<String> {
        let mut outcome: Option<(String, bool)> = None;
        let record: AccountRecord = self
            .accounts
            .update(account, |record| {
                if let Some(existing) = record.logins.iter().find(|e| same(e)) {
                    outcome = Some((existing.uid.clone(), existing.is_active()));
                    return false;
                }
                self.evict_overflow(record, self.config.session.max_logins_per_account.max(1));
                let mut entry = template.clone();
                entry.index = record.next_index();
                outcome = Some((entry.uid.clone(), true));
                // 按登录时间插入，保证最旧的在前 | Keep the list ordered by login time
                let at = record
                    .logins
                    .partition_point(|e| e.created_at <= entry.created_at);
                record.logins.insert(at, entry);
                true
            })
            .await?;
        // 已有的撤销、以及为腾出名额而撤销的登录 | Pending and overflow revocations
        self.finish(account, &record, None).await?;
        match outcome {
            Some((uid, true)) => Ok(uid),
            _ => Err(SaTokenError::AccountKickedOut),
        }
    }

    async fn discard(&self, account: &Account, uid: &str) -> SaTokenResult<()> {
        self.revoke_by_uid(account, uid, RevokeReason::KickOut)
            .await?;
        Ok(())
    }

    async fn is_cut_off(&self, account: &Account, created: DateTime<Utc>) -> SaTokenResult<bool> {
        let key = self
            .dao
            .keys()
            .legacy_cutoff(&account.login_type, &account.login_id);
        let cutoff = self.dao.get_string(&key).await?;
        Ok(cutoff.is_some_and(|v| v.parse().unwrap_or(i64::MAX) >= created.timestamp_millis()))
    }

    /// 让此刻之前签发、尚未登记的旧登录全部作废。
    /// Void every legacy login issued before now that has not been registered yet.
    pub(super) async fn cut_off_legacy(&self, account: &Account) -> SaTokenResult<()> {
        if !self.config.session.migrate_legacy_logins {
            return Ok(());
        }
        // 未登记的旧登录不会再续期，寿命不超过签发时的配置，留一倍余量。
        // An unregistered login is no longer renewed, so it cannot outlive the configured
        // lifetimes; double them for margin.
        let refresh = positive_secs(self.config.session.refresh_token_timeout);
        let ttl: Option<Duration> = self
            .dao
            .default_ttl()
            .zip(refresh)
            .map(|(a, r)| a.max(r).saturating_mul(2));
        let key = self
            .dao
            .keys()
            .legacy_cutoff(&account.login_type, &account.login_id);
        self.dao.set_string(&key, &now_ms().to_string(), ttl).await
    }

    /// 登记旧索引中列出的全部登录，并清空旧索引。没有旧数据时只读一个键。
    /// Register every login the old index lists, emptying it. Reads one key when there is
    /// no legacy data.
    pub(super) async fn import_legacy(&self, account: &Account) -> SaTokenResult<()> {
        if !self.reads_legacy_index() {
            return Ok(());
        }
        let (login_type, login_id) = (account.login_type.as_str(), account.login_id.as_str());
        let keys = self.dao.keys();
        let index = keys.login_token_index(login_type, login_id);
        for token in self.dao.list_range(&index, 0, None).await? {
            if let TokenCell::Live(live) = self.tokens.read(&token).await?
                && live.info.login_uid.is_none()
                && let Err(error) = self.adopt(*live).await
                && error.is_storage_error()
            {
                return Err(error);
            }
            self.dao.list_remove(&index, &token).await?;
        }

        if !self.config.session.enable_refresh_token {
            return Ok(());
        }
        let index = keys.refresh_user_index(login_type, login_id);
        for refresh in self.dao.list_range(&index, 0, None).await? {
            if let Some((record, raw)) = self.refreshes.load(&refresh).await?
                && record.login_uid.is_none()
                && let Err(error) = self.adopt_refresh(&refresh, record, raw).await
                && error.is_storage_error()
            {
                return Err(error);
            }
            self.dao.list_remove(&index, &refresh).await?;
        }
        Ok(())
    }

    /// 从旧索引移除已迁移的 token。失败无害：下次登记时会跳过它。
    /// Drop a migrated token from the old index. Failure is harmless, it will be skipped.
    async fn forget_token(&self, account: &Account, token: &str) {
        if self.reads_legacy_index() {
            let index = self
                .dao
                .keys()
                .login_token_index(&account.login_type, &account.login_id);
            let _ = self.dao.list_remove(&index, token).await;
        }
    }

    async fn forget_refresh(&self, account: &Account, refresh_token: &str) {
        if self.reads_legacy_index() {
            let index = self
                .dao
                .keys()
                .refresh_user_index(&account.login_type, &account.login_id);
            let _ = self.dao.list_remove(&index, refresh_token).await;
        }
    }
}
