//! 账号登录记录、refresh 记录与 token 墓碑的持久化格式。
//!
//! 这些格式保存在用户的存储中，保持冻结：字段只增加、带默认值，不改名、不删除。
//!
//! Persisted formats of the account login record, the refresh record and token tombstones.
//! They live in users' storage and are frozen: fields may only be added, always with a default.

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::config::LogoutMode;
use crate::error::SaTokenError;
use crate::session::SaTerminalInfo;
use crate::token::intern_login_type;

/// 当前记录格式版本 | Current record format version
const RECORD_VERSION: u16 = 1;

/// 实例之间允许的时钟偏差（毫秒）| Tolerated clock skew between instances, in milliseconds
pub(crate) const CLOCK_GRACE_MS: i64 = 60_000;

/// 登录被撤销的原因 | Why a login was revoked
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RevokeReason {
    /// 主动登出 | Logged out
    Logout,
    /// 被踢下线 | Kicked out
    KickOut,
    /// 被新登录顶替 | Replaced by a newer login
    Replaced,
    /// token 被刷新换下，登录本身仍有效 | Token superseded by a refresh; the login lives on
    Rotated,
}

impl RevokeReason {
    const fn tag(self) -> &'static str {
        match self {
            Self::Logout => "logout",
            Self::KickOut => "kickout",
            Self::Replaced => "replaced",
            Self::Rotated => "rotated",
        }
    }

    /// 读到该原因的墓碑时应返回的错误 | Error reported for a tombstone with this reason
    pub(crate) const fn as_error(self) -> SaTokenError {
        match self {
            Self::KickOut => SaTokenError::AccountKickedOut,
            Self::Replaced => SaTokenError::AccountReplaced,
            Self::Logout | Self::Rotated => SaTokenError::TokenNotFound,
        }
    }
}

impl From<LogoutMode> for RevokeReason {
    fn from(mode: LogoutMode) -> Self {
        match mode {
            LogoutMode::Logout => Self::Logout,
            LogoutMode::KickOut => Self::KickOut,
            LogoutMode::Replaced => Self::Replaced,
        }
    }
}

/// 账号的唯一定位；默认体系的各种写法会归一 | Identifies an account, login type normalised
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Account {
    pub(crate) login_type: String,
    pub(crate) login_id: String,
}

impl Account {
    pub(crate) fn new(login_type: &str, login_id: &str) -> Self {
        Self {
            login_type: intern_login_type(login_type).to_string(),
            login_id: login_id.to_string(),
        }
    }
}

/// 条目状态 | State of a login entry
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum EntryState {
    Active,
    /// 正在撤销：不能刷新或续期，等墓碑写完后移除
    /// Being revoked: cannot be refreshed or renewed, removed once its tombstone is written
    Revoking(RevokeReason),
}

/// 账号的一次登录 | One login of an account
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct LoginEntry {
    pub(crate) uid: String,
    pub(crate) state: EntryState,
    /// 当前 access token | Current access token
    pub(crate) access: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) refresh: Option<String>,
    /// refresh token 的过期时间（毫秒），`None` 为永久 | Refresh expiry in ms, `None` = never
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) refresh_until: Option<i64>,
    pub(crate) index: i32,
    pub(crate) device_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) extra_data: Option<serde_json::Value>,
    pub(crate) created_at: i64,
    /// access token 登记上限与 refresh 过期时间的较大者（毫秒），`None` 为永久
    /// Later of the access token's registration limit and the refresh expiry
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) expires_at: Option<i64>,
}

crate::redact::redacted_debug!(LoginEntry {
    uid, state, refresh_until, index, device_type, device_id, extra_data, created_at, expires_at
} secret { access, refresh });

impl LoginEntry {
    pub(crate) fn is_active(&self) -> bool {
        self.state == EntryState::Active
    }

    /// 标记为撤销中；已在撤销的保留最初的原因 | Mark as revoking, keeping the first reason
    pub(crate) fn revoke(&mut self, reason: RevokeReason) {
        if self.is_active() {
            self.state = EntryState::Revoking(reason);
        }
    }

    pub(crate) const fn revoking(&self) -> Option<RevokeReason> {
        match self.state {
            EntryState::Active => None,
            EntryState::Revoking(reason) => Some(reason),
        }
    }

    pub(crate) fn is_past_grace(&self, now: i64) -> bool {
        self.expires_at
            .is_some_and(|t| t.saturating_add(CLOCK_GRACE_MS) < now)
    }

    /// 是否持有未过期的 refresh token | Whether it holds an unexpired refresh token
    pub(crate) fn has_live_refresh(&self, now: i64) -> bool {
        self.refresh.is_some() && self.refresh_until.is_none_or(|t| t > now)
    }

    pub(crate) fn terminal(&self) -> SaTerminalInfo {
        SaTerminalInfo {
            index: self.index,
            token_value: self.access.clone(),
            device_type: self.device_type.clone(),
            device_id: self.device_id.clone(),
            extra_data: self.extra_data.clone(),
            create_time: self.created_at,
        }
    }
}

/// 一个账号的全部登录，旧的在前 | Every login of an account, oldest first
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct AccountRecord {
    pub(crate) v: u16,
    /// 每次写入加一，保证两次写入的内容不同，CAS 不受 ABA 影响
    /// Bumped on every write, so no two writes are equal and the CAS is free of ABA
    pub(crate) rev: u64,
    /// 终端序号计数 | Terminal index counter
    pub(crate) seq: i32,
    pub(crate) logins: Vec<LoginEntry>,
}

impl Default for AccountRecord {
    fn default() -> Self {
        Self {
            v: RECORD_VERSION,
            rev: 0,
            seq: 0,
            logins: Vec::new(),
        }
    }
}

impl AccountRecord {
    pub(crate) fn active(&self) -> impl DoubleEndedIterator<Item = &LoginEntry> {
        self.logins.iter().filter(|e| e.is_active())
    }

    pub(crate) fn active_count(&self) -> usize {
        self.active().count()
    }

    pub(crate) fn revoking(&self) -> Vec<LoginEntry> {
        self.logins
            .iter()
            .filter(|e| !e.is_active())
            .cloned()
            .collect()
    }

    pub(crate) fn find(&self, uid: &str) -> Option<&LoginEntry> {
        self.logins.iter().find(|e| e.uid == uid)
    }

    pub(crate) fn find_mut(&mut self, uid: &str) -> Option<&mut LoginEntry> {
        self.logins.iter_mut().find(|e| e.uid == uid)
    }

    pub(crate) fn next_index(&mut self) -> i32 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    /// 记录应存活到的时间（毫秒）；`None` 为永久 | How long the record must live, `None` = ever
    pub(crate) fn expires_at(&self) -> Option<i64> {
        self.logins
            .iter()
            .map(|e| e.expires_at)
            .try_fold(i64::MIN, |latest, t| t.map(|t| latest.max(t)))
    }
}

/// refresh token 的状态 | State of a refresh token
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum RefreshState {
    #[default]
    Live,
    /// 已被新的 refresh token 替换 | Replaced by a newer refresh token
    Superseded,
}

/// refresh token 指向的登录。后面几个字段只在旧版本写入的记录中出现。
/// The login a refresh token belongs to. The trailing fields occur only in records of older versions.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct RefreshRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) login_type: Option<String>,
    #[serde(default)]
    pub(crate) login_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) login_uid: Option<String>,
    #[serde(default)]
    pub(crate) state: RefreshState,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) expire_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) extra_data: Option<serde_json::Value>,
}

crate::redact::redacted_debug!(RefreshRecord {
    login_type, login_id, login_uid, state, device, created_at, expire_time, extra_data
} secret { access_token });

impl RefreshRecord {
    pub(crate) fn live(account: &Account, uid: &str) -> Self {
        Self {
            login_type: Some(account.login_type.clone()),
            login_id: account.login_id.clone(),
            login_uid: Some(uid.to_string()),
            ..Self::default()
        }
    }
}

/// 墓碑前缀。不是合法 JSON，旧版本读到会反序列化失败，按无效 token 拒绝。
/// Tombstone prefix. Not valid JSON, so older versions fail to decode it and reject the token.
const TOMBSTONE_PREFIX: &str = "\u{1}REV:";
const TOMBSTONE_SEP: char = '\u{1}';

/// 已撤销 token 的墓碑：`\u{1}REV:{原因}:{毫秒}:{uid}\u{1}{login_type}\u{1}{login_id}`。
///
/// 带上登录身份，撤销在写完墓碑后中断时，重试才能找到账号并继续完成。
///
/// Tombstone of a revoked token. It names the login so that a revocation interrupted right
/// after the tombstone was written can still find the account and finish on retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Tombstone {
    pub(crate) reason: RevokeReason,
    pub(crate) at: i64,
    pub(crate) uid: String,
    pub(crate) account: Account,
}

impl Tombstone {
    pub(crate) fn new(reason: RevokeReason, uid: &str, account: &Account) -> Self {
        Self {
            reason,
            at: Utc::now().timestamp_millis(),
            uid: uid.to_string(),
            account: account.clone(),
        }
    }

    pub(crate) fn encode(&self) -> String {
        format!(
            "{TOMBSTONE_PREFIX}{}:{}:{}{TOMBSTONE_SEP}{}{TOMBSTONE_SEP}{}",
            self.reason.tag(),
            self.at,
            self.uid,
            self.account.login_type,
            self.account.login_id
        )
    }

    pub(crate) fn is_tombstone(raw: &str) -> bool {
        raw.starts_with(TOMBSTONE_PREFIX)
    }

    /// 解析失败的墓碑仍是墓碑，调用方必须按已撤销处理。
    /// A malformed tombstone still is one: callers must treat the token as revoked.
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.strip_prefix(TOMBSTONE_PREFIX)?.splitn(3, ':');
        let reason = match parts.next()? {
            "logout" => RevokeReason::Logout,
            "kickout" => RevokeReason::KickOut,
            "replaced" => RevokeReason::Replaced,
            "rotated" => RevokeReason::Rotated,
            _ => return None,
        };
        let at = parts.next()?.parse().ok()?;
        let mut identity = parts.next()?.splitn(3, TOMBSTONE_SEP);
        Some(Self {
            reason,
            at,
            uid: identity.next()?.to_string(),
            account: Account {
                login_type: identity.next()?.to_string(),
                login_id: identity.next()?.to_string(),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tombstones_round_trip_with_awkward_login_ids() {
        for id in ["u1", "a:b:c", "含\u{1}分隔符", ""] {
            let t = Tombstone::new(RevokeReason::KickOut, "uid-1", &Account::new("admin", id));
            let raw = t.encode();
            assert!(Tombstone::is_tombstone(&raw));
            assert_eq!(Tombstone::parse(&raw), Some(t));
            assert!(serde_json::from_str::<crate::TokenInfo>(&raw).is_err());
        }
    }

    #[test]
    fn a_record_with_any_permanent_login_is_permanent() {
        let entry = |expires_at| LoginEntry {
            uid: "u".into(),
            state: EntryState::Active,
            access: "t".into(),
            refresh: None,
            refresh_until: None,
            index: 1,
            device_type: String::new(),
            device_id: None,
            extra_data: None,
            created_at: 0,
            expires_at,
        };
        let mut record = AccountRecord {
            logins: vec![entry(Some(5)), entry(Some(9))],
            ..AccountRecord::default()
        };
        assert_eq!(record.expires_at(), Some(9));
        record.logins.push(entry(None));
        assert_eq!(record.expires_at(), None);
    }
}
