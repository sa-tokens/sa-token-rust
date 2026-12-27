//! 登录态的唯一写入口。
//!
//! token 键决定一个 token **是否有效**，账号记录登记一个账号**有哪些登录**。所有修改都
//! 维持以下不变量，因此任意时刻崩溃都不会留下未登记的有效 token：
//!
//! 1. 每个有效 token 都是某个账号条目的 `access`；
//! 2. token 过期时间 ≤ 它的 `registered_until` ≤ 条目的 `expires_at` ≤ 账号记录的 TTL；
//! 3. 墓碑在 60 秒内不会变回有效，之后也只有预设同名 token 的签发能覆盖它；
//! 4. 撤销中的条目不能刷新或续期；
//! 5. 每个账号的条目数有上限；
//! 6. 移除条目之前，它的 access token 必须已是墓碑。
//!
//! The only writer of login state. The token key decides whether a token is *valid*; the
//! account record lists which logins an account *has*. Every change keeps the invariants
//! above, so a crash at any point never leaves a live token that no record knows about.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};

use crate::config::SaTokenConfig;
use crate::dao::SaTokenDao;
use crate::error::{SaTokenError, SaTokenResult};
use crate::event::{SaTokenEvent, SaTokenEventBus};
use crate::keys::LoginId;
use crate::repository::account_repo::AccountRepo;
use crate::repository::refresh_repo::RefreshRepo;
use crate::repository::token_repo::{LiveToken, TokenCell};
use crate::repository::{SessionRepo, TokenRepo};
use crate::session::SaTerminalInfo;
use crate::session::account::{Account, LoginEntry, RevokeReason};
use crate::session::hook::{LifecycleHook, LoginSnapshot};
use crate::token::{TokenInfo, TokenValue};

mod attach;
mod issue;
mod legacy;
mod renew;
mod revoke;
mod rotate;

pub(crate) use issue::new_refresh_token;
pub use renew::RenewPolicy;
pub use revoke::{RevokeReport, RevokeTarget};

/// 墓碑的最短寿命，同时是预设 token 的保护期 | Shortest tombstone life and preset guard
const MIN_TOMBSTONE_TTL: Duration = Duration::from_secs(60);

/// 永久 token 且未配置 `timeout` 时的墓碑寿命 | Tombstone life when nothing else applies
const PERMANENT_TOMBSTONE_TTL: Duration = Duration::from_hours(24 * 30);

/// 签发、刷新从开始到写入新 token 的时限。必须明显小于墓碑的最短寿命，
/// 否则墓碑可能在写入前就已过期。
/// Time limit from the start of an issue or refresh until the new token is written. It has
/// to stay well below the shortest tombstone life, or the tombstone could be gone by then.
const WRITE_DEADLINE: Duration = Duration::from_secs(30);

/// 签发或刷新的结果 | Result of an issue or refresh
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct IssuedLogin {
    /// 新 token 的信息 | The token that was issued
    pub token_info: Arc<TokenInfo>,
    /// `is_share` 下复用了已有登录，没有签发新 token | An existing login was reused
    pub reused: bool,
}

impl IssuedLogin {
    /// access token
    #[must_use]
    pub fn token(&self) -> &TokenValue {
        &self.token_info.token
    }

    /// 与该登录关联的 refresh token；开启轮换时，刷新后会变化。
    /// The login's refresh token; with rotation on, a refresh changes it.
    #[must_use]
    pub fn refresh_token(&self) -> Option<&str> {
        self.token_info.refresh_token.as_deref()
    }
}

/// 登录态的唯一写入口 | The only writer of login state
pub struct SessionLifecycle {
    dao: Arc<SaTokenDao>,
    config: Arc<SaTokenConfig>,
    tokens: Arc<TokenRepo>,
    sessions: Arc<SessionRepo>,
    accounts: AccountRepo,
    refreshes: RefreshRepo,
    events: SaTokenEventBus,
    hooks: Vec<Arc<dyn LifecycleHook>>,
}

impl std::fmt::Debug for SessionLifecycle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionLifecycle")
            .field("hooks", &self.hooks.len())
            .finish_non_exhaustive()
    }
}

/// 两个期限中较晚的一个，`None` 为永久 | The later deadline, `None` = never
fn later(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    Some(a?.max(b?))
}

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

fn millis(at: Option<DateTime<Utc>>) -> Option<i64> {
    at.map(|t| t.timestamp_millis())
}

fn from_millis(at: Option<i64>) -> Option<DateTime<Utc>> {
    at.and_then(DateTime::from_timestamp_millis)
}

/// `now + ttl`，超出可表示范围时视为永久 | `now + ttl`; permanent when out of range
fn deadline(ttl: Option<Duration>) -> Option<DateTime<Utc>> {
    Utc::now().checked_add_signed(chrono::Duration::from_std(ttl?).ok()?)
}

impl SessionLifecycle {
    /// 构造写入口 | Construct the lifecycle
    #[must_use]
    pub fn new(
        dao: Arc<SaTokenDao>,
        events: SaTokenEventBus,
        hooks: Vec<Arc<dyn LifecycleHook>>,
    ) -> Self {
        Self {
            config: dao.config().clone(),
            tokens: Arc::new(TokenRepo::new(dao.clone())),
            sessions: Arc::new(SessionRepo::new(dao.clone())),
            accounts: AccountRepo::new(dao.clone()),
            refreshes: RefreshRepo::new(dao.clone()),
            dao,
            events,
            hooks,
        }
    }

    /// token 的只读访问 | Read-only access to tokens
    #[must_use]
    pub const fn tokens(&self) -> &Arc<TokenRepo> {
        &self.tokens
    }

    /// Session 仓储 | Session repository
    #[must_use]
    pub const fn sessions(&self) -> &Arc<SessionRepo> {
        &self.sessions
    }

    pub(crate) const fn dao(&self) -> &Arc<SaTokenDao> {
        &self.dao
    }

    fn account(login_type: &str, login_id: &str) -> SaTokenResult<Account> {
        LoginId::try_new(login_id).map_err(|e| SaTokenError::ConfigError(e.to_string()))?;
        Ok(Account::new(login_type, login_id))
    }

    // ==================== 读取 | Reads ====================

    /// 校验 token，按配置续期或更新活跃时间。热路径上只读一个键。
    ///
    /// 过期的 token 只返回错误，不写存储，由存储的 TTL 回收。
    ///
    /// Validate a token, renewing it or refreshing its activity time as configured. The hot
    /// path reads a single key. An expired token only yields an error; nothing is written,
    /// the storage TTL reclaims it.
    pub async fn authenticate(&self, token: &TokenValue) -> SaTokenResult<Arc<TokenInfo>> {
        let live = self.load_valid(token).await?;
        if self.should_auto_renew(&live.info) {
            return self.renew_live(live, RenewPolicy::Auto).await;
        }
        if self.should_touch(&live.info) {
            return self.touch(live).await;
        }
        Ok(Arc::new(live.info))
    }

    /// 校验 token，不续期 | Validate a token without renewing it
    pub async fn inspect(&self, token: &TokenValue) -> SaTokenResult<Arc<TokenInfo>> {
        Ok(Arc::new(self.load_valid(token).await?.info))
    }

    async fn load_valid(&self, token: &TokenValue) -> SaTokenResult<LiveToken> {
        let live = match self.tokens.read(token.as_str()).await? {
            TokenCell::Missing => {
                self.check_offline_marker(token.as_str()).await?;
                return Err(SaTokenError::TokenNotFound);
            }
            TokenCell::Revoked(tombstone) => {
                return Err(tombstone.map_or(SaTokenError::TokenNotFound, |t| t.reason.as_error()));
            }
            TokenCell::Live(live) => *live,
        };
        self.check_usable(&live.info)?;
        if live.info.login_uid.is_none() {
            return self.adopt(live).await;
        }
        Ok(live)
    }

    fn check_usable(&self, info: &TokenInfo) -> SaTokenResult<()> {
        if info.is_expired() {
            return Err(SaTokenError::TokenExpired);
        }
        if info.is_idle_beyond(info.effective_active_timeout(&self.config)) {
            return Err(SaTokenError::TokenInactive);
        }
        Ok(())
    }

    /// 账号当前的登录终端，旧的在前 | Terminals of an account, oldest first
    pub async fn terminals(
        &self,
        login_type: &str,
        login_id: &str,
    ) -> SaTokenResult<Vec<SaTerminalInfo>> {
        let account = Self::account(login_type, login_id)?;
        self.import_legacy(&account).await?;
        let record = self.accounts.load(&account).await?.record;
        Ok(record.active().map(LoginEntry::terminal).collect())
    }

    /// 账号当前有效的 token，旧的在前。会逐个读取 token 键。
    /// Valid tokens of an account, oldest first. Reads each token key.
    pub async fn live_tokens(
        &self,
        login_type: &str,
        login_id: &str,
    ) -> SaTokenResult<Vec<TokenValue>> {
        let mut tokens = Vec::new();
        for terminal in self.terminals(login_type, login_id).await? {
            if self.is_live(&terminal.token_value).await? {
                tokens.push(TokenValue::new(terminal.token_value));
            }
        }
        Ok(tokens)
    }

    /// 账号最近一次仍有效的登录的 token | Token of the account's latest valid login
    pub async fn latest_token(
        &self,
        login_type: &str,
        login_id: &str,
    ) -> SaTokenResult<Option<TokenValue>> {
        for terminal in self
            .terminals(login_type, login_id)
            .await?
            .into_iter()
            .rev()
        {
            if self.is_live(&terminal.token_value).await? {
                return Ok(Some(TokenValue::new(terminal.token_value)));
            }
        }
        Ok(None)
    }

    async fn is_live(&self, token: &str) -> SaTokenResult<bool> {
        Ok(match self.tokens.read(token).await? {
            TokenCell::Live(live) => !live.info.is_expired(),
            TokenCell::Missing | TokenCell::Revoked(_) => false,
        })
    }

    // ==================== 共用 | Shared ====================

    /// token 过期时间之上再留一个 `timeout` 的余量，每次读取都续期时，账号记录每个
    /// 周期也只写一次。未配置 `timeout` 时用 `ttl` 本身作余量。
    ///
    /// The expiry plus one `timeout` of slack, so that even renewing on every read writes
    /// the account record once per period. Without a `timeout`, `ttl` itself is the slack.
    fn registration_limit(&self, expires: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
        let expires = expires?;
        let slack = self
            .dao
            .default_ttl()
            .and_then(|d| chrono::Duration::from_std(d).ok())
            .unwrap_or_else(|| (expires - Utc::now()).max(chrono::Duration::zero()));
        expires.checked_add_signed(slack)
    }

    fn check_deadline(started: tokio::time::Instant) -> SaTokenResult<()> {
        if started.elapsed() > WRITE_DEADLINE {
            return Err(SaTokenError::StorageError(
                "storage was too slow to complete the login safely".into(),
            ));
        }
        Ok(())
    }

    async fn notify_issued(&self, login: &LoginSnapshot) {
        for hook in &self.hooks {
            if let Err(error) = hook.on_issued(login).await {
                tracing::warn!(%error, login_id = %login.login_id, "login hook failed");
            }
        }
        self.publish(login, SaTokenEvent::login).await;
    }

    async fn notify_rotated(&self, old: &TokenValue, login: &LoginSnapshot) {
        for hook in &self.hooks {
            if let Err(error) = hook.on_rotated(old, login).await {
                tracing::warn!(%error, login_id = %login.login_id, "refresh hook failed");
            }
        }
    }

    async fn notify_revoked(&self, login: &LoginSnapshot, reason: RevokeReason) {
        for hook in &self.hooks {
            if let Err(error) = hook.on_revoked(login, reason).await {
                tracing::warn!(%error, login_id = %login.login_id, "revocation hook failed");
            }
        }
        let event = match reason {
            RevokeReason::Logout | RevokeReason::Rotated => SaTokenEvent::logout,
            RevokeReason::KickOut => SaTokenEvent::kick_out,
            RevokeReason::Replaced => SaTokenEvent::replaced,
        };
        self.publish(login, event).await;
    }

    async fn publish(&self, login: &LoginSnapshot, event: fn(String, String) -> SaTokenEvent) {
        if self.events.has_listeners() {
            let event = event(login.login_id.clone(), login.token.to_string())
                .with_login_type(&login.login_type);
            self.events.publish(event).await;
        }
    }
}
