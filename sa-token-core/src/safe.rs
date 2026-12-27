//! 二级认证的存储记录。操作入口在 [`SaTokenManager`](crate::SaTokenManager)。
//! Secondary authentication records. The operations are on
//! [`SaTokenManager`](crate::SaTokenManager).

use crate::config::positive_secs;
use crate::dao::SaTokenDao;
use crate::error::{SaTokenError, SaTokenResult};

/// 默认的二级认证业务标识 | Default service id
pub const DEFAULT_SAFE_SERVICE: &str = "";

/// 已认证时存储的值 | Value stored while authenticated
pub const SAFE_AUTH_VALUE: &str = "ok";

pub(crate) async fn open(
    dao: &SaTokenDao,
    token: &str,
    service: &str,
    seconds: i64,
) -> SaTokenResult<()> {
    if seconds < 0 {
        return Err(SaTokenError::ConfigError("safe_time must be >= 0".into()));
    }
    dao.set_string(
        &dao.keys().safe(token, service),
        SAFE_AUTH_VALUE,
        positive_secs(seconds),
    )
    .await
}

pub(crate) async fn is_open(dao: &SaTokenDao, token: &str, service: &str) -> SaTokenResult<bool> {
    let value = dao.get_string(&dao.keys().safe(token, service)).await?;
    Ok(value.as_deref() == Some(SAFE_AUTH_VALUE))
}

pub(crate) async fn close(dao: &SaTokenDao, token: &str, service: &str) -> SaTokenResult<()> {
    dao.delete(&dao.keys().safe(token, service)).await
}

pub(crate) async fn remaining_secs(
    dao: &SaTokenDao,
    token: &str,
    service: &str,
) -> SaTokenResult<Option<i64>> {
    let left = dao.ttl(&dao.keys().safe(token, service)).await?;
    Ok(left.map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX)))
}
