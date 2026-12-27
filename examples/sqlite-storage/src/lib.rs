//! 用关系库实现 `SaStorage` 的示例，以 SQLite 为例，**不是**官方后端。
//!
//! 只实现 7 个必需方法，登录、刷新、踢下线、封禁就都能工作。每个方法都是一条语句，不需要
//! 事务。移植到其他数据库时注意：
//!
//! - 过期判断必须写在语句的条件里。先读再删会误删刚写入的新值。
//! - 键和值按字节比较。MySQL 默认的排序规则不区分大小写，需要改用 `BINARY` 或 `_bin` 规则。
//! - 数据库不会自动删除过期行，需要定期调用 [`SqliteStorage::purge_expired`]。
//! - 用 `sa-token-storage-testkit` 验证，见 `tests/conformance.rs`。
//!
//! An example of implementing `SaStorage` on a relational database, here SQLite. It is **not**
//! an official backend.
//!
//! The seven required methods are enough for login, refresh, kick-out and bans. Each one is a
//! single statement, so no transactions are needed. When porting this to another database:
//!
//! - Check the expiry inside the statement. Reading first and deleting later can delete a value
//!   that was written in between.
//! - Compare keys and values byte by byte. MySQL's default collation ignores case; use `BINARY`
//!   or a `_bin` collation.
//! - The database does not remove expired rows; call [`SqliteStorage::purge_expired`] regularly.
//! - Verify the result with `sa-token-storage-testkit`, see `tests/conformance.rs`.

use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use sa_token_adapter::storage::{Expiry, SaStorage, StorageError, StorageResult};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Sqlite, SqlitePool};

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS sa_token (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL,
    expires_at INTEGER -- 毫秒时间戳，NULL 为永久 | Unix milliseconds, NULL for never
) WITHOUT ROWID";

/// 未过期的条件，`?1` 为当前时间 | The condition for "not expired"; `?1` is the current time
macro_rules! live {
    () => {
        "(expires_at IS NULL OR expires_at > ?1)"
    };
}

/// SQLite 上的 `SaStorage` | `SaStorage` on SQLite
#[derive(Debug, Clone)]
pub struct SqliteStorage {
    pool: SqlitePool,
}

#[expect(clippy::needless_pass_by_value, reason = "the shape `map_err` expects")]
fn failed(error: sqlx::Error) -> StorageError {
    StorageError::OperationFailed(error.to_string())
}

fn now() -> i64 {
    Utc::now().timestamp_millis()
}

/// 过期时刻；`Keep` 由各语句单独处理 | The expiry instant; statements handle `Keep` themselves
fn expires_at(now: i64, expiry: Expiry) -> Option<i64> {
    match expiry {
        Expiry::Keep | Expiry::Never => None,
        Expiry::In(ttl) => {
            let ttl = i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX);
            Some(now.saturating_add(ttl.max(1)))
        }
    }
}

impl SqliteStorage {
    /// 打开数据库文件，不存在则创建 | Open a database file, creating it if necessary
    ///
    /// # Errors
    ///
    /// 无法打开文件或建表时返回错误。
    /// Fails when the file cannot be opened or the table cannot be created.
    pub async fn open(path: impl AsRef<std::path::Path>) -> StorageResult<Self> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            // 读写可以并行；写之间由 SQLite 排队 | Readers do not block writers
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await
            .map_err(|e| StorageError::ConnectionError(e.to_string()))?;
        sqlx::query(SCHEMA).execute(&pool).await.map_err(failed)?;
        Ok(Self { pool })
    }

    /// 删除全部过期行，返回删除数量 | Delete every expired row and return how many
    ///
    /// # Errors
    ///
    /// 语句执行失败时返回错误 | Fails when the statement fails
    pub async fn purge_expired(&self) -> StorageResult<u64> {
        self.affected(sqlx::query("DELETE FROM sa_token WHERE expires_at <= ?1").bind(now()))
            .await
    }

    async fn affected<'a>(
        &self,
        query: sqlx::query::Query<'a, Sqlite, sqlx::sqlite::SqliteArguments<'a>>,
    ) -> StorageResult<u64> {
        let result = query.execute(&self.pool).await.map_err(failed)?;
        Ok(result.rows_affected())
    }
}

#[async_trait]
impl SaStorage for SqliteStorage {
    async fn get(&self, key: &str) -> StorageResult<Option<String>> {
        sqlx::query_scalar(concat!(
            "SELECT value FROM sa_token WHERE key = ?2 AND ",
            live!()
        ))
        .bind(now())
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(failed)
    }

    async fn set(&self, key: &str, value: &str, expiry: Expiry) -> StorageResult<()> {
        let now = now();
        // `Keep` 只保留仍有效的旧行的过期时间 | `Keep` only applies to a row that is still live
        let query = sqlx::query(
            "INSERT INTO sa_token (key, value, expires_at) VALUES (?2, ?3, ?4)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value, expires_at = CASE
                 WHEN ?5 AND expires_at > ?1 THEN expires_at
                 ELSE excluded.expires_at
             END",
        );
        self.affected(
            query
                .bind(now)
                .bind(key)
                .bind(value)
                .bind(expires_at(now, expiry))
                .bind(expiry == Expiry::Keep),
        )
        .await?;
        Ok(())
    }

    async fn delete(&self, key: &str) -> StorageResult<bool> {
        Ok(self.take(key).await?.is_some())
    }

    async fn take(&self, key: &str) -> StorageResult<Option<String>> {
        sqlx::query_scalar(concat!(
            "DELETE FROM sa_token WHERE key = ?2 AND ",
            live!(),
            " RETURNING value"
        ))
        .bind(now())
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(failed)
    }

    async fn swap(
        &self,
        key: &str,
        expected: Option<&str>,
        new: Option<&str>,
        expiry: Expiry,
    ) -> StorageResult<bool> {
        let now = now();
        let expires_at = expires_at(now, expiry);
        let query = match (expected, new) {
            (None, None) => return Ok(self.get(key).await?.is_none()),
            // 主键冲突时，仅当旧行已过期才覆盖 | On conflict, overwrite only an expired row
            (None, Some(new)) => sqlx::query(
                "INSERT INTO sa_token (key, value, expires_at) VALUES (?2, ?3, ?4)
                 ON CONFLICT (key) DO UPDATE
                 SET value = excluded.value, expires_at = excluded.expires_at
                 WHERE expires_at <= ?1",
            )
            .bind(now)
            .bind(key)
            .bind(new)
            .bind(expires_at),
            (Some(expected), Some(new)) => sqlx::query(concat!(
                "UPDATE sa_token SET value = ?4,
                     expires_at = CASE WHEN ?6 THEN expires_at ELSE ?5 END
                 WHERE key = ?2 AND value = ?3 AND ",
                live!()
            ))
            .bind(now)
            .bind(key)
            .bind(expected)
            .bind(new)
            .bind(expires_at)
            .bind(expiry == Expiry::Keep),
            (Some(expected), None) => sqlx::query(concat!(
                "DELETE FROM sa_token WHERE key = ?2 AND value = ?3 AND ",
                live!()
            ))
            .bind(now)
            .bind(key)
            .bind(expected),
        };
        // 影响 1 行即成功 | Success means exactly one row changed
        Ok(self.affected(query).await? == 1)
    }

    async fn expire(&self, key: &str, expiry: Expiry) -> StorageResult<bool> {
        let now = now();
        let query = sqlx::query(concat!(
            "UPDATE sa_token SET expires_at = CASE WHEN ?4 THEN expires_at ELSE ?3 END
             WHERE key = ?2 AND ",
            live!()
        ));
        let query = query
            .bind(now)
            .bind(key)
            .bind(expires_at(now, expiry))
            .bind(expiry == Expiry::Keep);
        Ok(self.affected(query).await? == 1)
    }

    async fn ttl(&self, key: &str) -> StorageResult<Option<Duration>> {
        let now = now();
        let expires_at: Option<i64> = sqlx::query_scalar(
            "SELECT expires_at FROM sa_token WHERE key = ?2 AND expires_at > ?1",
        )
        .bind(now)
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(failed)?;
        Ok(expires_at.and_then(|at| u64::try_from(at - now).ok().map(Duration::from_millis)))
    }
}
