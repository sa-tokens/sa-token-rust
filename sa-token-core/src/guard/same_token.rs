//! Same-Token：内部服务共享的口令，用于确认请求来自可信的调用方。
//!
//! 刷新后旧值在一个有效期内仍被接受，便于各服务平滑切换。
//!
//! Same-Token, a secret shared by internal services that proves a request comes from a
//! trusted caller. After a refresh the previous value stays valid for one lifetime.

use std::sync::Arc;
use std::time::Duration;

use crate::config::positive_secs;
use crate::crypto::ct_eq;
use crate::dao::SaTokenDao;
use crate::error::{SaTokenError, SaTokenResult};

/// 默认请求头名 | Default header name
pub const DEFAULT_HEADER: &str = "SA-SAME-TOKEN";

/// 读写 Same-Token，克隆很便宜 | Reads and writes the Same-Token, cheap to clone
#[derive(Debug, Clone)]
pub struct SameTokenManager {
    dao: Arc<SaTokenDao>,
}

impl SameTokenManager {
    /// 用存储访问层创建 | Create from a storage access layer
    #[must_use]
    pub const fn new(dao: Arc<SaTokenDao>) -> Self {
        Self { dao }
    }

    fn ttl(&self) -> Option<Duration> {
        positive_secs(self.dao.config().guard.same_token_timeout)
    }

    /// 当前值，不存在时不会创建 | The current value; none is created when absent
    pub async fn current(&self) -> SaTokenResult<Option<String>> {
        let value = self.dao.get_string(&self.dao.keys().same_token()).await?;
        Ok(value.filter(|v| !v.is_empty()))
    }

    /// 上一个值，仍在宽限期内时有效 | The previous value while its grace period lasts
    pub async fn past(&self) -> SaTokenResult<Option<String>> {
        self.dao
            .get_string(&self.dao.keys().same_token_past())
            .await
    }

    /// 当前值，不存在时创建 | The current value, created when absent
    pub async fn get(&self) -> SaTokenResult<String> {
        match self.current().await? {
            Some(token) => Ok(token),
            None => self.refresh().await,
        }
    }

    /// 换成新值，原值进入宽限期。多个实例同时刷新时都返回最终生效的值。
    /// Replace the value; the old one enters its grace period. Instances refreshing at the
    /// same time all return the value that took effect.
    pub async fn refresh(&self) -> SaTokenResult<String> {
        let keys = self.dao.keys();
        let current = self.current().await?;
        if let Some(current) = &current {
            self.dao
                .set_string(&keys.same_token_past(), current, self.ttl())
                .await?;
        }
        let next = crate::token::random_hex(32)?;
        if self
            .dao
            .cas(&keys.same_token(), current.as_deref(), &next, self.ttl())
            .await?
        {
            return Ok(next);
        }
        self.current().await?.ok_or(SaTokenError::SameTokenInvalid)
    }

    /// 是否等于当前值或宽限期内的上一个值 | Whether it equals the current or previous value
    pub async fn is_valid(&self, token: &str) -> SaTokenResult<bool> {
        let matches = |v: Option<String>| v.is_some_and(|v| ct_eq(v.as_bytes(), token.as_bytes()));
        Ok(!token.is_empty() && (matches(self.current().await?) || matches(self.past().await?)))
    }

    /// 要求 token 有效 | Require the token to be valid
    pub async fn check(&self, token: &str) -> SaTokenResult<()> {
        if self.is_valid(token).await? {
            Ok(())
        } else {
            Err(SaTokenError::SameTokenInvalid)
        }
    }
}
