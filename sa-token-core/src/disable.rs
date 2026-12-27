//! 账号与服务封禁的记录。操作入口在 [`SaLogic`](crate::SaLogic)。
//! Ban records for accounts and services. The operations are on [`SaLogic`](crate::SaLogic).

use crate::config::non_negative_secs;
use crate::dao::SaTokenDao;
use crate::error::{SaTokenError, SaTokenResult};

/// 默认封禁的服务，即登录 | The service banned by default: logging in
pub const DEFAULT_DISABLE_SERVICE: &str = "login";

/// 最低封禁等级 | Lowest ban level
pub const MIN_DISABLE_LEVEL: i32 = 1;

/// 未被封禁时返回的等级 | Level reported when not banned
pub const NOT_DISABLE_LEVEL: i32 = -2;

/// 默认封禁等级 | Default ban level
pub const DEFAULT_DISABLE_LEVEL: i32 = 1;

fn banned(service: &str, level: i32) -> SaTokenError {
    SaTokenError::AccountBanned(format!("service={service} level={level}"))
}

/// 账号被封禁时返回 `AccountBanned`。登录与刷新共用，保证两条签发路径规则一致。
/// Fails with `AccountBanned` when the account is banned. Shared by login and refresh, so
/// that both ways of issuing a token follow the same rule.
pub(crate) async fn ensure_not_disabled(
    dao: &SaTokenDao,
    login_type: &str,
    login_id: &str,
) -> SaTokenResult<()> {
    let key = dao
        .keys()
        .disable(login_type, login_id, DEFAULT_DISABLE_SERVICE);
    match dao.get_string(&key).await? {
        // 记录损坏时按封禁处理 | A malformed record counts as a ban
        Some(raw) => ensure_below(
            DEFAULT_DISABLE_SERVICE,
            raw.parse().unwrap_or(MIN_DISABLE_LEVEL),
            MIN_DISABLE_LEVEL,
        ),
        None => Ok(()),
    }
}

/// 封禁等级达到 `limit` 时报错 | Fail when the ban level reaches `limit`
pub(crate) fn ensure_below(service: &str, level: i32, limit: i32) -> SaTokenResult<()> {
    if level != NOT_DISABLE_LEVEL && level >= limit {
        return Err(banned(service, level));
    }
    Ok(())
}

/// 写入封禁记录；`time` 为负表示永久 | Store a ban; a negative `time` means forever
pub(crate) async fn store(
    dao: &SaTokenDao,
    login_type: &str,
    login_id: &str,
    service: &str,
    level: i32,
    time: i64,
) -> SaTokenResult<()> {
    let invalid = |msg: String| Err(SaTokenError::ConfigError(msg));
    if login_id.trim().is_empty() {
        return invalid("login_id is required for disable".into());
    }
    if service.trim().is_empty() {
        return invalid("service is required for disable".into());
    }
    if level < MIN_DISABLE_LEVEL && level != 0 {
        return invalid(format!(
            "disable level must be >= {MIN_DISABLE_LEVEL} (0 allowed)"
        ));
    }
    let key = dao.keys().disable(login_type, login_id, service);
    dao.set_string(&key, &level.to_string(), non_negative_secs(time))
        .await
}

/// 读取存储中的封禁等级 | Read the stored ban level
pub(crate) async fn load(
    dao: &SaTokenDao,
    login_type: &str,
    login_id: &str,
    service: &str,
) -> SaTokenResult<Option<i32>> {
    let key = dao.keys().disable(login_type, login_id, service);
    dao.get_string(&key)
        .await?
        .map(|raw| {
            raw.parse().map_err(|_| {
                SaTokenError::StorageError(format!("invalid disable level for key {key}"))
            })
        })
        .transpose()
}

pub(crate) async fn clear(
    dao: &SaTokenDao,
    login_type: &str,
    login_id: &str,
    service: &str,
) -> SaTokenResult<()> {
    dao.delete(&dao.keys().disable(login_type, login_id, service))
        .await
}
