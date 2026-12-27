//! 存储响应丢失或短暂失败时，框架不能把“结果不确定”误报为成功或失败。
//! When storage loses a reply or briefly fails, an unknown outcome must not be
//! reported as a definite success or failure.

#![allow(clippy::unwrap_used, reason = "test helpers fail by panicking")]

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sa_token_adapter::storage::{Capabilities, Expiry, SaStorage, StorageResult};
use sa_token_core::{SaTokenConfig, SaTokenDao, SaTokenError, SaTokenManager};
use sa_token_storage_memory::MemoryStorage;
use sa_token_storage_testkit::{FaultStorage, Op};

fn faulty_dao() -> (Arc<FaultStorage>, SaTokenDao) {
    let storage = Arc::new(FaultStorage::new(Arc::new(MemoryStorage::new())));
    let dao = SaTokenDao::new(storage.clone(), Arc::new(SaTokenConfig::default()));
    (storage, dao)
}

#[tokio::test]
async fn swap_reads_back_after_an_error() {
    let (storage, dao) = faulty_dao();
    storage.lose_reply(Op::Swap, "k");
    assert!(dao.cas("k", None, "a", None).await.unwrap(), "reply lost");

    storage.fail_before(Op::Swap, "k");
    assert!(dao.cas("k", Some("a"), "b", None).await.unwrap(), "retried");
    assert_eq!(dao.get_string("k").await.unwrap().as_deref(), Some("b"));

    storage.lose_reply(Op::Swap, "k");
    assert!(dao.cas_delete("k", "b").await.unwrap());
    assert_eq!(dao.get_string("k").await.unwrap(), None);
    assert_eq!(storage.pending(), 0);
}

#[tokio::test]
async fn swap_does_not_claim_a_competitors_write() {
    let (storage, dao) = faulty_dao();
    dao.set_string("k", "old", None).await.unwrap();
    storage.fail_before(Op::Swap, "k");
    let read_back = storage.pause_before(Op::Get, "k");
    let swap = tokio::spawn({
        let dao = dao.clone();
        async move { dao.cas("k", Some("old"), "mine", None).await }
    });
    read_back.reached().await;
    dao.set_string("k", "theirs", None).await.unwrap();
    read_back.release();

    assert!(!swap.await.unwrap().unwrap());
    assert_eq!(
        dao.get_string("k").await.unwrap().as_deref(),
        Some("theirs")
    );
}

#[tokio::test]
async fn one_shot_operations_report_an_unknown_outcome() {
    let (storage, dao) = faulty_dao();

    // 占位已写入但响应丢失：不能报告“已被占用”，也不能报告成功
    // The placeholder landed but the reply was lost: neither "taken" nor success
    storage.lose_reply(Op::Swap, "nonce");
    assert!(matches!(
        dao.set_if_absent("nonce", "1", None).await,
        Err(SaTokenError::StorageError(_))
    ));

    storage.lose_reply(Op::Take, "nonce");
    assert!(matches!(
        dao.take_string("nonce").await,
        Err(SaTokenError::StorageError(_))
    ));
    assert_eq!(dao.get_string("nonce").await.unwrap(), None);

    // 确定没有执行时可以安全重试 | Safe to retry when it never ran
    storage.fail_before(Op::Swap, "nonce");
    assert!(dao.set_if_absent("nonce", "2", None).await.unwrap());
    storage.fail_before(Op::Take, "nonce");
    assert_eq!(
        dao.take_string("nonce").await.unwrap().as_deref(),
        Some("2")
    );
    assert_eq!(storage.pending(), 0);
}

#[tokio::test]
async fn login_survives_a_lost_reply() {
    let storage = Arc::new(FaultStorage::new(Arc::new(MemoryStorage::new())));
    let mgr = SaTokenManager::new(storage.clone(), SaTokenConfig::default());
    storage.lose_reply(Op::Swap, "");
    let token = mgr.login("u1").await.unwrap();
    assert_eq!(storage.pending(), 0, "login performed no swap");
    assert!(mgr.is_valid(&token).await);
    assert_eq!(
        mgr.get_all_tokens_by_login_id("default", "u1")
            .await
            .unwrap()
            .len(),
        1
    );
}

/// 只实现必需方法的后端 | A backend with nothing but the required methods
struct Minimal(MemoryStorage);

#[async_trait]
impl SaStorage for Minimal {
    async fn get(&self, key: &str) -> StorageResult<Option<String>> {
        self.0.get(key).await
    }
    async fn set(&self, key: &str, value: &str, expiry: Expiry) -> StorageResult<()> {
        self.0.set(key, value, expiry).await
    }
    async fn delete(&self, key: &str) -> StorageResult<bool> {
        self.0.delete(key).await
    }
    async fn take(&self, key: &str) -> StorageResult<Option<String>> {
        self.0.take(key).await
    }
    async fn swap(
        &self,
        key: &str,
        expected: Option<&str>,
        new: Option<&str>,
        expiry: Expiry,
    ) -> StorageResult<bool> {
        self.0.swap(key, expected, new, expiry).await
    }
    async fn expire(&self, key: &str, expiry: Expiry) -> StorageResult<bool> {
        self.0.expire(key, expiry).await
    }
    async fn ttl(&self, key: &str) -> StorageResult<Option<Duration>> {
        self.0.ttl(key).await
    }
}

sa_token_storage_testkit::storage_conformance_tests!(|| async { Minimal(MemoryStorage::new()) });

/// 核心只依赖必需方法 | The core relies on nothing but the required methods
#[tokio::test]
async fn the_core_needs_no_optional_capability() {
    let storage = Minimal(MemoryStorage::new());
    assert_eq!(storage.capabilities(), Capabilities::NONE);
    let mgr = SaTokenConfig::builder()
        .enable_refresh_token(true)
        .storage(Arc::new(storage))
        .build_local();
    let old = mgr.login("u1").await.unwrap();
    let refresh_token = mgr.get_token_info(&old).await.unwrap().refresh_token;
    let refreshed = mgr.refresh(&refresh_token.unwrap()).await.unwrap();
    let new = refreshed.token();
    assert!(!mgr.is_valid(&old).await);
    assert!(mgr.is_valid(new).await);
    mgr.kick_out("default", "u1").await.unwrap();
    assert!(!mgr.is_valid(new).await);
}
