//! 封禁账号必须使已签发的 token 立即失效。
//! Banning an account must invalidate the tokens it already holds.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test helpers fail by panicking"
)]

use std::sync::Arc;

use sa_token_adapter::storage::{Expiry, SaStorage};
use sa_token_core::{RefreshTokenManager, SaTokenConfig, SaTokenError, SaTokenManager, TokenValue};
use sa_token_storage_memory::MemoryStorage;
use sa_token_storage_redis::RedisStorage;
use sa_token_storage_testkit::{FaultStorage, Op};

const ADMIN: &str = "admin";
const USER: &str = "u1";

fn config() -> SaTokenConfig {
    SaTokenConfig::builder()
        .enable_refresh_token(true)
        .refresh_token_timeout(3600)
        .build_config()
}

async fn storage(name: &str) -> Arc<dyn SaStorage> {
    match std::env::var("REDIS_URL") {
        Ok(url) => {
            let prefix = format!("sa-ban:{}:{name}:", std::process::id());
            Arc::new(RedisStorage::new(&url, prefix).await.expect("redis"))
        }
        Err(_) => Arc::new(MemoryStorage::new()),
    }
}

async fn login(mgr: &SaTokenManager, login_type: &str, device: &str) -> TokenValue {
    mgr.login_with_options(
        USER,
        Some(login_type.to_string()),
        Some(device.to_string()),
        None,
        None,
        None,
    )
    .await
    .expect("login")
}

#[tokio::test]
async fn ban_revokes_every_login_and_refresh_token() {
    let mgr = SaTokenManager::new(storage("all").await, config());
    let pc = login(&mgr, ADMIN, "PC").await;
    let app = login(&mgr, ADMIN, "APP").await;
    let other_system = login(&mgr, "user", "PC").await;
    let refresh = mgr
        .get_token_info(&pc)
        .await
        .unwrap()
        .refresh_token
        .unwrap();

    mgr.stp_logic(ADMIN).disable(USER, 3600).await.unwrap();

    for token in [&pc, &app] {
        assert!(matches!(
            mgr.get_token_info(token).await,
            Err(SaTokenError::AccountKickedOut)
        ));
    }
    assert!(
        mgr.is_valid(&other_system).await,
        "a ban is scoped to its login type"
    );

    // 解封不会让旧登录复活 | Lifting the ban does not revive old logins
    mgr.stp_logic(ADMIN)
        .untie_disable(USER, "login")
        .await
        .unwrap();
    assert!(!mgr.is_valid(&pc).await);
    assert!(
        RefreshTokenManager::from_dao(mgr.dao().clone())
            .refresh_access_token(&refresh)
            .await
            .is_err()
    );
    let again = login(&mgr, ADMIN, "PC").await;
    assert!(mgr.is_valid(&again).await);
}

#[tokio::test]
async fn bans_that_do_not_block_login_keep_tokens() {
    let mgr = SaTokenManager::new(storage("partial").await, config());
    let token = login(&mgr, ADMIN, "PC").await;

    mgr.stp_logic(ADMIN)
        .disable_level(USER, "comment", 3, 3600)
        .await
        .unwrap();
    mgr.stp_logic(ADMIN)
        .disable_level(USER, "login", 0, 3600)
        .await
        .unwrap();

    assert!(mgr.is_valid(&token).await);
}

/// 在登录首次读取封禁状态之后写入封禁，确定性地重现检查与写入之间的竞争。
/// Stores a ban right after login first reads the ban state, reproducing the gap
/// between check and write deterministically.
#[tokio::test]
async fn login_racing_with_a_ban_fails_and_leaves_nothing() {
    let inner: Arc<dyn SaStorage> = Arc::new(MemoryStorage::new());
    let storage = Arc::new(FaultStorage::new(inner.clone()));
    let mgr = SaTokenManager::new(storage.clone(), config());
    let ban_key = mgr.keys().disable(ADMIN, USER, "login");

    let checked = storage.pause_after(Op::Get, "disable");
    let login = tokio::spawn({
        let mgr = mgr.clone();
        async move {
            mgr.login_with_options(USER, Some(ADMIN.to_string()), None, None, None, None)
                .await
        }
    });
    checked.reached().await;
    inner.set(&ban_key, "1", Expiry::Never).await.unwrap();
    checked.release();
    let result = login.await.unwrap();

    assert!(
        matches!(result, Err(SaTokenError::AccountBanned(_))),
        "{result:?}"
    );
    assert!(
        mgr.get_all_tokens_by_login_id(ADMIN, USER)
            .await
            .unwrap()
            .is_empty()
    );
    // 除封禁本身外，只剩下撤销标记 | Besides the ban itself, only a revocation marker remains
    for key in inner.scan("*", 0, 100).await.unwrap().keys {
        let value = inner.get(&key).await.unwrap().unwrap();
        assert!(key == ban_key || value.contains("REV:"), "{key} = {value}");
    }
}
