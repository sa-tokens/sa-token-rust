//! 登录态一致性回归测试：撤销、续签、刷新、并发登录。
//! Regression tests for login-state consistency: revocation, renewal, refresh
//! and concurrent logins.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test helpers fail by panicking"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use sa_token_adapter::storage::{Expiry, SaStorage};
use sa_token_core::config::{LogoutMode, LogoutRange, ReplacedRange};
use sa_token_core::{
    RefreshTokenManager, SaTokenConfig, SaTokenConfigBuilder, SaTokenError, SaTokenManager,
    TokenValue,
};
use sa_token_storage_memory::MemoryStorage;
use sa_token_storage_redis::RedisStorage;
use sa_token_storage_testkit::{FaultStorage, Op};

const ADMIN: &str = "admin";
const USER: &str = "u1";

/// 默认使用内存后端；设置 `REDIS_URL` 时改用 Redis，每个 Manager 独占一个键前缀。
/// In-memory by default; with `REDIS_URL` set, runs on Redis under a prefix unique to
/// each manager.
async fn manager(config: SaTokenConfig) -> SaTokenManager {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let storage: Arc<dyn SaStorage> = match std::env::var("REDIS_URL") {
        Ok(url) => {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let prefix = format!("sa-it:{}:{n}:", std::process::id());
            Arc::new(RedisStorage::new(&url, prefix).await.expect("redis"))
        }
        Err(_) => Arc::new(MemoryStorage::new()),
    };
    SaTokenManager::new(storage, config)
}

fn refresh_config() -> SaTokenConfig {
    SaTokenConfig::builder()
        .enable_refresh_token(true)
        .refresh_token_timeout(3600)
        .build_config()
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

async fn refresh_token_of(mgr: &SaTokenManager, token: &TokenValue) -> String {
    mgr.get_token_info(token)
        .await
        .expect("token info")
        .refresh_token
        .expect("refresh token")
}

fn refresher(mgr: &SaTokenManager) -> RefreshTokenManager {
    RefreshTokenManager::from_dao(mgr.dao().clone())
}

/// 模拟 access token 自然过期后被存储回收
/// The storage reclaims an access token that expired naturally
async fn drop_access_token(mgr: &SaTokenManager, token: &TokenValue) {
    let key = mgr.keys().token_info(token.as_str());
    assert!(mgr.storage().delete(&key).await.unwrap());
}

// ── 撤销后 refresh token 不可用 | Revocation covers refresh tokens ──

#[tokio::test]
async fn revoked_login_cannot_be_refreshed() {
    for action in [
        "logout",
        "kick_token",
        "replaced",
        "logout_account",
        "kick_account",
    ] {
        let mgr = manager(refresh_config()).await;
        let token = login(&mgr, ADMIN, "PC").await;
        let refresh = refresh_token_of(&mgr, &token).await;

        match action {
            "logout" => mgr.logout(&token).await,
            "kick_token" => mgr.kick_out_by_token(&token).await,
            "replaced" => mgr.replaced_by_token(&token).await,
            "logout_account" => mgr.logout_by_login_id(ADMIN, USER).await,
            _ => mgr.kick_out(ADMIN, USER).await,
        }
        .expect(action);

        assert!(
            refresher(&mgr)
                .refresh_access_token(&refresh)
                .await
                .is_err(),
            "{action}: refresh token must be revoked"
        );
    }
}

#[tokio::test]
async fn kick_account_revokes_refresh_token_of_expired_access_token() {
    let mgr = manager(refresh_config()).await;
    let token = login(&mgr, ADMIN, "PC").await;
    let refresh = refresh_token_of(&mgr, &token).await;

    drop_access_token(&mgr, &token).await;

    mgr.kick_out(ADMIN, USER).await.unwrap();
    assert!(
        refresher(&mgr)
            .refresh_access_token(&refresh)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn banned_account_cannot_refresh() {
    let mgr = manager(refresh_config()).await;
    let token = login(&mgr, ADMIN, "PC").await;
    let refresh = refresh_token_of(&mgr, &token).await;

    // 只写封禁记录、不踢下线，单独验证刷新前的封禁检查
    // Store the ban alone, without its kick-out, to exercise the check in refresh
    let key = mgr.dao().keys().disable(ADMIN, USER, "login");
    mgr.dao().set_string(&key, "1", None).await.unwrap();
    assert!(matches!(
        refresher(&mgr).refresh_access_token(&refresh).await,
        Err(SaTokenError::AccountBanned(_))
    ));
}

#[tokio::test]
async fn refresh_keeps_login_type_device_and_registration() {
    let mgr = manager(refresh_config()).await;
    let old = login(&mgr, ADMIN, "PC").await;
    let refresh = refresh_token_of(&mgr, &old).await;

    let (new, _) = refresher(&mgr)
        .refresh_access_token(&refresh)
        .await
        .unwrap();

    assert!(!mgr.is_valid(&old).await);
    let info = mgr.get_token_info(&new).await.unwrap();
    assert_eq!(info.login_type.as_ref(), ADMIN);
    assert_eq!(info.device.as_deref(), Some("PC"));

    let terminals = mgr.get_terminal_list(ADMIN, USER, None).await.unwrap();
    assert_eq!(terminals.len(), 1);
    assert_eq!(terminals[0].token_value, new.as_str());
    assert_eq!(terminals[0].device_type, "PC");

    mgr.kick_out(ADMIN, USER).await.unwrap();
    assert!(!mgr.is_valid(&new).await);
}

#[tokio::test]
async fn legacy_refresh_record_never_falls_back_to_the_default_login_type() {
    let mgr = manager(refresh_config()).await;
    let key = mgr.keys().refresh("legacy");
    let record = r#"{"access_token":"gone","login_id":"u1","created_at":"2026-01-01T00:00:00Z"}"#;
    mgr.storage()
        .set(&key, record, Expiry::Never)
        .await
        .unwrap();

    // 无从得知账号体系：拒绝 | Unknown account system: refuse
    let refresher = refresher(&mgr);
    assert!(refresher.refresh_access_token("legacy").await.is_err());

    // 默认体系的用户索引里有它：可以刷新 | Listed in the default index: allowed
    let index = mgr.keys().refresh_user_index("default", USER);
    mgr.storage()
        .list_push(&index, "legacy", true, None)
        .await
        .unwrap();
    let (new, _) = refresher.refresh_access_token("legacy").await.unwrap();
    assert_eq!(
        mgr.get_token_info(&new).await.unwrap().login_type.as_ref(),
        "default"
    );
}

#[tokio::test]
async fn natural_expiry_keeps_the_refresh_token_usable() {
    let mgr = manager(
        SaTokenConfigBuilder::from(refresh_config())
            .timeout(1)
            .build_config(),
    )
    .await;
    let token = login(&mgr, ADMIN, "PC").await;
    let refresh = refresh_token_of(&mgr, &token).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;

    assert!(!mgr.is_valid(&token).await);
    let (new, _) = refresher(&mgr)
        .refresh_access_token(&refresh)
        .await
        .unwrap();
    assert!(mgr.is_valid(&new).await);
}

/// 刷新与踢下线并发：无论谁先，踢下线返回后账号不能再有有效 token。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_refresh_and_kick_leave_no_live_token() {
    for _ in 0..200 {
        let mgr = Arc::new(manager(refresh_config()).await);
        let token = login(&mgr, ADMIN, "PC").await;
        let refresh = refresh_token_of(&mgr, &token).await;

        let refreshing = tokio::spawn({
            let refresher = refresher(&mgr);
            let refresh = refresh.clone();
            async move { refresher.refresh_access_token(&refresh).await }
        });
        let kicking = tokio::spawn({
            let mgr = mgr.clone();
            async move { mgr.kick_out(ADMIN, USER).await }
        });
        kicking.await.unwrap().unwrap();
        if let Ok((new, _)) = refreshing.await.unwrap() {
            assert!(
                !mgr.is_valid(&new).await,
                "refreshed token survived kick-out"
            );
        }
        assert!(!mgr.is_valid(&token).await);
        assert!(
            refresher(&mgr)
                .refresh_access_token(&refresh)
                .await
                .is_err()
        );
    }
}

// ── 互斥登录 | Exclusive login ──

#[tokio::test]
async fn replaced_device_cannot_refresh_back_online() {
    for range in [ReplacedRange::AllDeviceType, ReplacedRange::CurrDeviceType] {
        let mgr = manager(
            SaTokenConfigBuilder::from(refresh_config())
                .is_concurrent(false)
                .replaced_range(range)
                .build_config(),
        )
        .await;
        let old = login(&mgr, ADMIN, "PC").await;
        let refresh = refresh_token_of(&mgr, &old).await;
        // access token 已过期，只剩 refresh token
        drop_access_token(&mgr, &old).await;

        let new = login(&mgr, ADMIN, "PC").await;
        assert!(
            refresher(&mgr)
                .refresh_access_token(&refresh)
                .await
                .is_err()
        );
        assert!(mgr.is_valid(&new).await);
    }
}

#[tokio::test]
async fn replacing_one_device_type_keeps_the_others_refreshable() {
    let mgr = manager(
        SaTokenConfigBuilder::from(refresh_config())
            .is_concurrent(false)
            .replaced_range(ReplacedRange::CurrDeviceType)
            .build_config(),
    )
    .await;
    let app = login(&mgr, ADMIN, "APP").await;
    let app_refresh = refresh_token_of(&mgr, &app).await;
    login(&mgr, ADMIN, "PC").await;

    assert!(mgr.is_valid(&app).await);
    assert!(
        refresher(&mgr)
            .refresh_access_token(&app_refresh)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn overflow_logout_does_not_log_out_the_new_login() {
    let mgr = manager(
        SaTokenConfig::builder()
            .max_login_count(1)
            .overflow_logout_mode(LogoutMode::Logout)
            .logout_range(LogoutRange::Account)
            .build_config(),
    )
    .await;
    let first = login(&mgr, ADMIN, "PC").await;
    let second = login(&mgr, ADMIN, "PC").await;
    assert!(!mgr.is_valid(&first).await);
    assert!(mgr.is_valid(&second).await);
}

// ── 续签 | Renewal ──

#[tokio::test]
async fn renewed_token_stays_reachable_by_kick_out() {
    let mgr = manager(
        SaTokenConfig::builder()
            .timeout(1)
            .auto_renew(true)
            .renew_threshold(-1)
            .build_config(),
    )
    .await;
    let renewed = login(&mgr, ADMIN, "PC").await;
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(mgr.is_valid(&renewed).await);
    }
    // 新登录会重建索引，过去因此把续签过的旧 token 漏掉
    let fresh = login(&mgr, ADMIN, "APP").await;

    mgr.kick_out(ADMIN, USER).await.unwrap();
    assert!(!mgr.is_valid(&renewed).await);
    assert!(!mgr.is_valid(&fresh).await);
}

#[tokio::test]
async fn explicit_renewal_extends_the_account_index() {
    for seconds in [3600, -1] {
        let mgr = manager(SaTokenConfig::builder().timeout(1).build_config()).await;
        let token = login(&mgr, ADMIN, "PC").await;
        mgr.renew_timeout(&token, seconds).await.unwrap();
        // 之后的短寿命登录不能把索引寿命缩短回去
        login(&mgr, ADMIN, "APP").await;
        tokio::time::sleep(Duration::from_millis(1200)).await;

        assert!(mgr.is_valid(&token).await);
        mgr.kick_out(ADMIN, USER).await.unwrap();
        assert!(!mgr.is_valid(&token).await);
    }
}

/// 续签读到 token 之后、写回之前被撤销：写回必须失败。
/// Revoked after renewal read the token and before it wrote: the write must fail.
#[tokio::test]
async fn renewal_never_resurrects_a_revoked_token() {
    let storage = Arc::new(FaultStorage::new(Arc::new(MemoryStorage::new())));
    let mgr = SaTokenManager::new(storage.clone(), SaTokenConfig::default());
    let token = login(&mgr, ADMIN, "PC").await;

    let read = storage.pause_after(Op::Get, token.as_str());
    let renewing = tokio::spawn({
        let (mgr, token) = (mgr.clone(), token.clone());
        async move { mgr.renew_timeout(&token, 3600).await }
    });
    read.reached().await;
    mgr.logout(&token).await.unwrap();
    read.release();

    assert!(renewing.await.unwrap().is_err());
    assert!(!mgr.is_valid(&token).await);
    let index = mgr.get_all_tokens_by_login_id(ADMIN, USER).await.unwrap();
    assert!(index.is_empty(), "a revoked token must not come back");
}

#[tokio::test]
async fn updating_fields_keeps_the_remaining_lifetime() {
    let mgr = manager(
        SaTokenConfig::builder()
            .dynamic_active_timeout(true)
            .build_config(),
    )
    .await;
    let token = login(&mgr, ADMIN, "PC").await;
    mgr.renew_timeout(&token, 100).await.unwrap();
    mgr.update_extra_data(&token, serde_json::json!({"k": 1}))
        .await
        .unwrap();
    mgr.update_active_timeout(&token, 50).await.unwrap();

    let key = mgr.keys().token_info(token.as_str());
    let ttl = mgr.storage().ttl(&key).await.unwrap().expect("has a ttl");
    assert!(ttl <= Duration::from_secs(100), "ttl was reset to {ttl:?}");
}

#[tokio::test]
async fn activity_prevents_freezing_without_auto_renew() {
    let mgr = manager(
        SaTokenConfig::builder()
            .auto_renew(false)
            .active_timeout(2)
            .build_config(),
    )
    .await;
    let token = login(&mgr, ADMIN, "PC").await;
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(mgr.is_valid(&token).await, "an active token was frozen");
    }
    tokio::time::sleep(Duration::from_millis(3100)).await;
    assert!(matches!(
        mgr.get_token_info(&token).await,
        Err(SaTokenError::TokenInactive)
    ));
}

#[tokio::test]
async fn expired_token_does_not_log_out_the_account() {
    let mgr = manager(
        SaTokenConfig::builder()
            .logout_range(LogoutRange::Account)
            .build_config(),
    )
    .await;
    let expired = mgr
        .login_with_options(
            USER,
            Some(ADMIN.to_string()),
            None,
            None,
            None,
            Some(chrono::Utc::now() - chrono::Duration::seconds(1)),
        )
        .await
        .unwrap();
    let other = login(&mgr, ADMIN, "PC").await;

    assert!(!mgr.is_valid(&expired).await);
    assert!(mgr.is_valid(&other).await);
}

// ── 并发登录 | Concurrent logins ──

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_logins_are_all_registered() {
    for round in 0..50 {
        let mgr =
            Arc::new(manager(SaTokenConfig::builder().max_login_count(100).build_config()).await);
        let logins: Vec<_> = (0..16)
            .map(|_| {
                let mgr = mgr.clone();
                tokio::spawn(async move { login(&mgr, ADMIN, "PC").await })
            })
            .collect();
        let mut tokens = Vec::new();
        for handle in logins {
            tokens.push(handle.await.unwrap());
        }

        let index = mgr.get_all_tokens_by_login_id(ADMIN, USER).await.unwrap();
        let terminals = mgr.get_terminal_list(ADMIN, USER, None).await.unwrap();
        assert_eq!((index.len(), terminals.len()), (16, 16), "round {round}");

        mgr.kick_out(ADMIN, USER).await.unwrap();
        for token in &tokens {
            assert!(!mgr.is_valid(token).await, "round {round}: token survived");
        }
    }
}

/// 登录时指定的较短有效期是有意的限制，自动续期只能按它自己的长度顺延。
/// A shorter lifetime chosen at login is deliberate; automatic renewal slides it by its own
/// length only.
#[tokio::test]
async fn automatic_renewal_keeps_a_shorter_lifetime() {
    let mgr = manager(
        SaTokenConfig::builder()
            .timeout(2_592_000)
            .auto_renew(true)
            .build_config(),
    )
    .await;
    let token = mgr
        .login_with_options(
            USER,
            Some(ADMIN.to_string()),
            None,
            None,
            None,
            Some(chrono::Utc::now() + chrono::Duration::seconds(3)),
        )
        .await
        .unwrap();
    let left = async || {
        let info = mgr.get_token_info(&token).await.unwrap();
        (info.expire_time.unwrap() - chrono::Utc::now()).num_milliseconds()
    };
    // 总时长超过 3 秒，活跃用户不掉线 | Longer than 3 seconds in total; an active user stays
    for _ in 0..5 {
        assert!(left().await <= 3000, "the lifetime was extended");
        tokio::time::sleep(Duration::from_millis(900)).await;
    }
    tokio::time::sleep(Duration::from_millis(2400)).await;
    assert!(!mgr.is_valid(&token).await);
}
