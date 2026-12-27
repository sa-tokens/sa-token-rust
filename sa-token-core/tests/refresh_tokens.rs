//! `RefreshTokenManager`：为已有登录设置、查询和撤销 refresh token
//! `RefreshTokenManager`: setting, listing and revoking refresh tokens of existing logins

use std::sync::Arc;

use sa_token_core::{RefreshTokenManager, SaTokenConfig, SaTokenManager, TokenValue};
use sa_token_storage_memory::MemoryStorage;

fn setup() -> (SaTokenManager, RefreshTokenManager) {
    let mgr = SaTokenConfig::builder()
        .storage(Arc::new(MemoryStorage::new()))
        .build_local();
    let refresh = RefreshTokenManager::new(&mgr);
    (mgr, refresh)
}

#[tokio::test]
async fn attaching_replaces_the_previous_refresh_token() {
    let (mgr, refresh) = setup();
    let token = mgr.login("u1").await.unwrap();
    for name in ["r1", "r2"] {
        refresh
            .store(name, token.as_str(), "default", "u1")
            .await
            .unwrap();
    }
    assert!(refresh.validate("r1").await.is_err());
    assert_eq!(refresh.validate("r2").await.unwrap(), "u1");
    let listed = refresh.get_user_refresh_tokens("default", "u1").await;
    assert_eq!(listed.unwrap(), ["r2"]);
}

#[tokio::test]
async fn the_access_token_must_be_valid() {
    let (mgr, refresh) = setup();
    let unknown = refresh.store("r1", "forged", "default", "u1").await;
    assert!(unknown.is_err());

    let token = mgr.login("u1").await.unwrap();
    mgr.logout(&token).await.unwrap();
    let ended = refresh.store("r1", token.as_str(), "default", "u1").await;
    assert!(ended.is_err());
    assert!(refresh.validate("r1").await.is_err());
}

#[tokio::test]
async fn the_owner_comes_from_the_access_token() {
    let (mgr, refresh) = setup();
    let token = mgr.login("u1").await.unwrap();
    refresh
        .store("r1", token.as_str(), "admin", "victim")
        .await
        .unwrap();
    let (new_token, login_id) = refresh.refresh_access_token("r1").await.unwrap();
    assert_eq!(login_id, "u1");
    assert_eq!(
        mgr.get_token_info(&new_token)
            .await
            .unwrap()
            .login_id
            .as_ref(),
        "u1"
    );
    assert!(!mgr.is_valid(&token).await);
}

#[tokio::test]
async fn revoking_refresh_tokens_keeps_the_logins() {
    let (mgr, refresh) = setup();
    let mut tokens: Vec<TokenValue> = Vec::new();
    for name in ["r1", "r2", "r3"] {
        let token = mgr.login("u1").await.unwrap();
        refresh
            .store(name, token.as_str(), "default", "u1")
            .await
            .unwrap();
        tokens.push(token);
    }
    refresh.delete("r1").await.unwrap();
    assert!(refresh.refresh_access_token("r1").await.is_err());
    assert!(refresh.validate("r2").await.is_ok());

    refresh.revoke_all_for_user("default", "u1").await.unwrap();
    for name in ["r2", "r3"] {
        assert!(refresh.refresh_access_token(name).await.is_err());
    }
    for token in &tokens {
        assert!(mgr.is_valid(token).await);
    }
}
