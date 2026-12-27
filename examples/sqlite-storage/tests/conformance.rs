//! 通过 testkit 验证，并在其上跑通登录流程
//! Verified with the testkit, and used for a complete login flow

#![allow(clippy::unwrap_used, reason = "test helpers fail by panicking")]

use std::sync::Arc;
use std::time::Duration;

use sa_token_adapter::storage::{Expiry, SaStorage};
use sa_token_core::SaTokenConfig;
use sqlite_storage_example::SqliteStorage;

async fn storage() -> SqliteStorage {
    let name = format!("sa-token-{}.db", uuid::Uuid::new_v4());
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    SqliteStorage::open(dir.join(name)).await.unwrap()
}

sa_token_storage_testkit::storage_conformance_tests!(storage);

#[tokio::test]
async fn login_refresh_ban() {
    let manager = SaTokenConfig::builder()
        .storage(Arc::new(storage().await))
        .enable_refresh_token(true)
        .build_local();
    let first = manager.login("u1").await.unwrap();
    let info = manager.get_token_info(&first).await.unwrap();
    let refresh_token = info.refresh_token.unwrap();
    let second = manager.refresh(&refresh_token).await.unwrap();
    assert!(!manager.is_valid(&first).await);
    assert!(manager.is_valid(second.token()).await);

    manager.disable("u1", 3600).await.unwrap();
    assert!(!manager.is_valid(second.token()).await);
    assert!(manager.refresh(&refresh_token).await.is_err());
    assert!(manager.login("u1").await.is_err());
}

#[tokio::test]
async fn purging_removes_only_expired_rows() {
    let storage = storage().await;
    let short = Expiry::In(Duration::from_millis(1));
    storage.set("gone", "1", short).await.unwrap();
    storage.set("kept", "1", Expiry::Never).await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert_eq!(storage.purge_expired().await.unwrap(), 1);
    assert_eq!(storage.get("kept").await.unwrap().as_deref(), Some("1"));
}
