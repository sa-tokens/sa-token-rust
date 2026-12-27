// Author: 金书记
//
//! # sa-token-storage-database
//!
//! **实验性**：基于 sqlx 的 PostgreSQL KV 存储。
//! **Experimental**: a PostgreSQL key-value store built on sqlx.
//!
//! 只实现了基本 KV。登录依赖的 CAS、列表和扫描操作会返回
//! [`StorageError::Unsupported`]，因此**不能用它完成登录**，也不会再扩展；请使用 Memory 或 Redis，或自行实现 [`SaStorage`]。
//!
//! Only basic key-value operations are implemented. The CAS, list and scan operations
//! that login relies on return [`StorageError::Unsupported`], so **login does not work on
//! this backend**, and it will not be extended. Use Memory or Redis, or implement
//! [`SaStorage`] yourself.
//!
//! ## DDL
//!
//! 见 `migrations/001_sa_token_storage.sql`。

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sa_token_adapter::storage::{Expiry, SaStorage, StorageError, StorageResult};
use sqlx::{Pool, Postgres};

/// PostgreSQL 存储实现
#[derive(Clone)]
pub struct DatabaseStorage {
    pool: Pool<Postgres>,
}

impl std::fmt::Debug for DatabaseStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DatabaseStorage { .. }")
    }
}

impl DatabaseStorage {
    /// 连接数据库并确保表结构存在
    pub async fn new(database_url: &str) -> StorageResult<Self> {
        let pool = Pool::<Postgres>::connect(database_url)
            .await
            .map_err(|e| StorageError::ConnectionError(e.to_string()))?;

        let storage = Self { pool };
        storage.migrate().await?;
        Ok(storage)
    }

    /// 使用已有连接池
    #[must_use]
    pub fn from_pool(pool: Pool<Postgres>) -> Self {
        Self { pool }
    }

    /// 执行内嵌 DDL（幂等）
    pub async fn migrate(&self) -> StorageResult<()> {
        let ddl = include_str!("../migrations/001_sa_token_storage.sql");
        for statement in ddl.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            sqlx::query(statement)
                .execute(&self.pool)
                .await
                .map_err(|e| StorageError::OperationFailed(e.to_string()))?;
        }
        Ok(())
    }

    /// 带上过期条件删除，避免误删读取之后刚写入的新值。
    /// Re-checks expiry in the statement so a value written since the read survives.
    async fn delete_expired(&self, key: &str) -> StorageResult<()> {
        sqlx::query("DELETE FROM sa_token_storage WHERE key = $1 AND expire_at < $2")
            .bind(key)
            .bind(Utc::now())
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::OperationFailed(e.to_string()))?;
        Ok(())
    }

    fn is_expired(expire_at: Option<DateTime<Utc>>) -> bool {
        expire_at.is_some_and(|t| Utc::now() > t)
    }
}

/// 到期时刻；`Keep` 返回 `None`，内层 `None` 表示永久。
/// The deadline: `None` for `Keep`, an inner `None` for "never".
#[expect(
    clippy::option_option,
    reason = "private, and each level has one meaning"
)]
fn deadline(expiry: Expiry) -> Option<Option<DateTime<Utc>>> {
    match expiry {
        Expiry::Keep => None,
        Expiry::Never => Some(None),
        Expiry::In(ttl) => Some(
            chrono::Duration::from_std(ttl)
                .ok()
                .and_then(|delta| Utc::now().checked_add_signed(delta)),
        ),
    }
}

/// 将 `*` 通配符转为 SQL LIKE 模式，并转义 `%` / `_`
#[must_use]
pub fn pattern_to_like(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    for ch in pattern.chars() {
        match ch {
            '*' => out.push('%'),
            '%' | '_' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

#[async_trait]
impl SaStorage for DatabaseStorage {
    async fn get(&self, key: &str) -> StorageResult<Option<String>> {
        let row: Option<(String, Option<DateTime<Utc>>)> =
            sqlx::query_as("SELECT value, expire_at FROM sa_token_storage WHERE key = $1")
                .bind(key)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| StorageError::OperationFailed(e.to_string()))?;

        match row {
            Some((_value, expire_at)) if Self::is_expired(expire_at) => {
                self.delete_expired(key).await?;
                Ok(None)
            }
            Some((value, _)) => Ok(Some(value)),
            None => Ok(None),
        }
    }

    async fn set(&self, key: &str, value: &str, expiry: Expiry) -> StorageResult<()> {
        let expire_at = deadline(expiry).ok_or(StorageError::Unsupported("Expiry::Keep"))?;

        sqlx::query(
            r"
            INSERT INTO sa_token_storage (key, value, expire_at, updated_at)
            VALUES ($1, $2, $3, NOW())
            ON CONFLICT (key) DO UPDATE
            SET value = EXCLUDED.value,
                expire_at = EXCLUDED.expire_at,
                updated_at = NOW()
            ",
        )
        .bind(key)
        .bind(value)
        .bind(expire_at)
        .execute(&self.pool)
        .await
        .map_err(|e| StorageError::OperationFailed(e.to_string()))?;

        Ok(())
    }

    async fn delete(&self, key: &str) -> StorageResult<bool> {
        let deleted = sqlx::query("DELETE FROM sa_token_storage WHERE key = $1")
            .bind(key)
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::OperationFailed(e.to_string()))?
            .rows_affected();
        Ok(deleted > 0)
    }

    async fn take(&self, _key: &str) -> StorageResult<Option<String>> {
        Err(StorageError::Unsupported("take"))
    }

    fn limitation(&self) -> Option<&'static str> {
        Some(
            "DatabaseStorage does not implement `take` and `swap`; use Memory, Redis or your own `SaStorage`",
        )
    }

    async fn swap(
        &self,
        _key: &str,
        _expected: Option<&str>,
        _new: Option<&str>,
        _expiry: Expiry,
    ) -> StorageResult<bool> {
        Err(StorageError::Unsupported("swap"))
    }

    async fn expire(&self, key: &str, expiry: Expiry) -> StorageResult<bool> {
        let Some(expire_at) = deadline(expiry) else {
            return self.exists(key).await;
        };
        let updated = sqlx::query(
            "UPDATE sa_token_storage SET expire_at = $1, updated_at = NOW() \
             WHERE key = $2 AND (expire_at IS NULL OR expire_at > $3)",
        )
        .bind(expire_at)
        .bind(key)
        .bind(Utc::now())
        .execute(&self.pool)
        .await
        .map_err(|e| StorageError::OperationFailed(e.to_string()))?
        .rows_affected();
        Ok(updated > 0)
    }

    async fn ttl(&self, key: &str) -> StorageResult<Option<Duration>> {
        let row: Option<Option<DateTime<Utc>>> =
            sqlx::query_scalar("SELECT expire_at FROM sa_token_storage WHERE key = $1")
                .bind(key)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| StorageError::OperationFailed(e.to_string()))?;

        match row {
            None | Some(None) => Ok(None),
            Some(Some(expire_at)) if Self::is_expired(Some(expire_at)) => {
                self.delete_expired(key).await?;
                Ok(None)
            }
            Some(Some(expire_at)) => {
                let remaining = expire_at.signed_duration_since(Utc::now());
                if remaining.num_milliseconds() <= 0 {
                    Ok(Some(Duration::ZERO))
                } else {
                    Ok(Some(remaining.to_std().unwrap_or(Duration::ZERO)))
                }
            }
        }
    }

    async fn clear(&self) -> StorageResult<()> {
        sqlx::query("TRUNCATE TABLE sa_token_storage")
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::OperationFailed(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn like_pattern_escapes_wildcards() {
        assert_eq!(pattern_to_like("sa:token:*"), "sa:token:%");
        assert_eq!(pattern_to_like("a%b_c"), "a\\%b\\_c");
    }
}

#[cfg(all(test, feature = "postgres"))]
mod postgres_tests {
    use super::*;

    fn database_url() -> Option<String> {
        std::env::var("DATABASE_URL").ok()
    }

    #[tokio::test]
    #[ignore = "requires PostgreSQL (set DATABASE_URL)"]
    async fn database_storage_roundtrip() {
        let Some(url) = database_url() else {
            return;
        };
        let storage = DatabaseStorage::new(&url).await.expect("connect");
        storage
            .set("sa:test:1", "v1", Expiry::In(Duration::from_secs(60)))
            .await
            .unwrap();
        assert_eq!(storage.get("sa:test:1").await.unwrap(), Some("v1".into()));
        assert!(storage.exists("sa:test:1").await.unwrap());
        let ttl = storage.ttl("sa:test:1").await.unwrap();
        assert!(ttl.is_some());
        storage.delete("sa:test:1").await.unwrap();
        assert!(!storage.exists("sa:test:1").await.unwrap());

        let err = storage.scan("sa:test:*", 0, 100).await.unwrap_err();
        assert!(matches!(err, StorageError::Unsupported(_)));
    }
}
