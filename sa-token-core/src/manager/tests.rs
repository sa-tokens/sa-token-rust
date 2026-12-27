use super::*;
use crate::config::{LogoutMode, TokenStyle};
use crate::error::SaTokenError;
use chrono::{Duration, Utc};
use sa_token_storage_memory::MemoryStorage;

fn make_manager(is_concurrent: bool, auto_renew: bool, active_timeout: i64) -> SaTokenManager {
    let config = SaTokenConfig::builder()
        .timeout(3600)
        .token_style(TokenStyle::Uuid)
        .is_concurrent(is_concurrent)
        .auto_renew(auto_renew)
        .active_timeout(active_timeout)
        .build_config();
    SaTokenManager::new(Arc::new(MemoryStorage::new()), config)
}

#[tokio::test]
async fn test_non_concurrent_login_invalidates_previous_token() {
    let mgr = make_manager(false, false, -1);
    let t1 = mgr.login("user_1").await.unwrap();
    assert!(mgr.is_valid(&t1).await);
    let t2 = mgr.login("user_1").await.unwrap();
    assert!(!mgr.is_valid(&t1).await);
    assert!(mgr.is_valid(&t2).await);
}

#[tokio::test]
async fn an_account_lists_its_logins_until_they_end() {
    let mgr = make_manager(true, false, -1);
    let t1 = mgr.login("user_1").await.unwrap();
    let t2 = mgr.login("user_1").await.unwrap();
    let logic = mgr.stp_logic("default");
    assert_eq!(
        logic.get_all_tokens_by_login_id("user_1").await.unwrap(),
        [t1.clone(), t2.clone()]
    );
    mgr.logout(&t2).await.unwrap();
    assert_eq!(logic.get_token_by_login_id("user_1").await.unwrap(), t1);
    mgr.logout(&t1).await.unwrap();
    let record = mgr.keys().account_record("default", "user_1");
    assert!(mgr.storage().get(&record).await.unwrap().is_none());
}

#[tokio::test]
async fn test_active_timeout_freeze_returns_inactive() {
    let mgr = make_manager(true, false, 1);
    let token = mgr.login("user_1").await.unwrap();
    let key = mgr.keys().token_info(token.as_str());
    let mut info = mgr.get_token_info(&token).await.unwrap();
    info.last_active_time = Utc::now() - Duration::seconds(10);
    mgr.storage()
        .set(
            &key,
            &mgr.config().encode(&info).unwrap(),
            mgr.config().timeout_duration().into(),
        )
        .await
        .unwrap();
    let result = mgr.get_token_info(&token).await;
    assert!(matches!(result, Err(SaTokenError::TokenInactive)));
}

#[tokio::test]
async fn test_auto_renew_updates_last_active_time() {
    // renew_threshold=-1：每次访问都续期；否则默认 300 对新 token 永不触发
    let config = SaTokenConfig::builder()
        .timeout(3600)
        .token_style(TokenStyle::Uuid)
        .is_concurrent(true)
        .auto_renew(true)
        .active_timeout(3600)
        .renew_threshold(-1)
        .build_config();
    let mgr = SaTokenManager::new(Arc::new(MemoryStorage::new()), config);
    let token = mgr.login("user_1").await.unwrap();
    let before = mgr.get_token_info(&token).await.unwrap().last_active_time;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let after_info = mgr.get_token_info(&token).await.unwrap();
    assert!(
        after_info.last_active_time > before,
        "auto_renew must advance last_active_time"
    );
}

#[tokio::test]
async fn test_auto_renew_skipped_when_remaining_above_threshold() {
    let config = SaTokenConfig::builder()
        .timeout(3600)
        .auto_renew(true)
        .renew_threshold(300)
        .active_timeout(-1)
        .token_style(TokenStyle::Uuid)
        .build_config();
    let mgr = SaTokenManager::new(Arc::new(MemoryStorage::new()), config);
    let token = mgr.login("user_skip").await.unwrap();
    let before = mgr.get_token_info(&token).await.unwrap().last_active_time;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let after = mgr.get_token_info(&token).await.unwrap().last_active_time;
    // remaining ~3600 > 300 → 不应续期
    assert_eq!(after, before);
}

#[tokio::test]
async fn test_login_with_nonce_when_enabled() {
    let config = SaTokenConfig::builder()
        .enable_nonce(true)
        .nonce_timeout(60)
        .auto_renew(false)
        .build_config();
    let mgr = SaTokenManager::new(Arc::new(MemoryStorage::new()), config);
    let nonce_mgr = crate::nonce::NonceManager::from_dao(mgr.dao().clone(), 60);
    let nonce = nonce_mgr.generate();
    let token = mgr
        .login_with_options("user_1", None, None, None, Some(nonce.clone()), None)
        .await
        .unwrap();
    assert!(mgr.is_valid(&token).await);
    let result = mgr
        .login_with_options("user_1", None, None, None, Some(nonce), None)
        .await;
    assert!(matches!(result, Err(SaTokenError::NonceAlreadyUsed)));
}

#[tokio::test]
async fn test_kickout_token_returns_kicked_out() {
    let mgr = make_manager(true, false, -1);
    let token = mgr.login("user_kick").await.unwrap();
    mgr.kick_out_by_token(&token).await.unwrap();
    let err = mgr.get_token_info(&token).await.unwrap_err();
    assert!(matches!(err, SaTokenError::AccountKickedOut));
}

#[tokio::test]
async fn test_replaced_token_returns_replaced() {
    let mgr = make_manager(false, false, -1);
    let t1 = mgr.login("user_rep").await.unwrap();
    let _t2 = mgr.login("user_rep").await.unwrap();
    let err = mgr.get_token_info(&t1).await.unwrap_err();
    assert!(matches!(err, SaTokenError::AccountReplaced));
}

#[tokio::test]
async fn test_is_share_reuses_token() {
    let config = SaTokenConfig::builder()
        .is_share(true)
        .is_concurrent(true)
        .build_config();
    let mgr = SaTokenManager::new(Arc::new(MemoryStorage::new()), config);
    let t1 = mgr.login("user_share").await.unwrap();
    let t2 = mgr.login("user_share").await.unwrap();
    assert_eq!(t1.as_str(), t2.as_str());
}

#[tokio::test]
async fn test_max_login_count_overflow_kickout() {
    let config = SaTokenConfig::builder()
        .is_concurrent(true)
        .max_login_count(2)
        .overflow_logout_mode(LogoutMode::KickOut)
        .build_config();
    let mgr = SaTokenManager::new(Arc::new(MemoryStorage::new()), config);
    let t1 = mgr.login("user_max").await.unwrap();
    let _t2 = mgr.login("user_max").await.unwrap();
    let t3 = mgr.login("user_max").await.unwrap();
    assert!(matches!(
        mgr.get_token_info(&t1).await,
        Err(SaTokenError::AccountKickedOut)
    ));
    assert!(mgr.is_valid(&t3).await);
}

#[tokio::test]
async fn test_login_writes_terminal_and_logout_removes() {
    let mgr = make_manager(true, false, -1);
    let token = mgr
        .login_with_options("u1", None, Some("PC".to_string()), None, None, None)
        .await
        .unwrap();
    let terminals = mgr.get_terminal_list("default", "u1", None).await.unwrap();
    assert_eq!(terminals.len(), 1);
    assert_eq!(terminals[0].token_value, token.as_str());
    assert_eq!(terminals[0].device_type, "PC");
    assert_eq!(terminals[0].index, 1);

    mgr.logout(&token).await.unwrap();
    let terminals = mgr.get_terminal_list("default", "u1", None).await.unwrap();
    assert!(terminals.is_empty());
}

#[tokio::test]
async fn test_terminal_filter_by_device_type() {
    let mgr = make_manager(true, false, -1);
    mgr.login_with_options("u1", None, Some("PC".to_string()), None, None, None)
        .await
        .unwrap();
    mgr.login_with_options("u1", None, Some("APP".to_string()), None, None, None)
        .await
        .unwrap();
    assert_eq!(
        mgr.get_terminal_list("default", "u1", Some("PC"))
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        mgr.get_token_value_list_by_login_id("default", "u1", None)
            .await
            .unwrap()
            .len(),
        2
    );
}
