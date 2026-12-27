//! Same-Token / HTTP Basic 校验集成测试。

mod common;

use common::setup;
use sa_token_core::{SaTokenError, StpUtil, http_basic};

#[tokio::test]
async fn test_http_basic_decode_and_verify() {
    assert_eq!(
        http_basic::decode_basic_authorization("Basic dXNlcjpwYXNz"),
        Some("user:pass".into())
    );
    assert!(http_basic::decode_basic_authorization("Bearer x").is_none());
    let header = Some("Basic dXNlcjpwYXNz");
    assert!(http_basic::verify(header, "realm", "user:pass").is_ok());
    assert!(http_basic::verify(header, "realm", "user:past").is_err());
    assert!(http_basic::verify(header, "realm", "").is_err());
}

#[tokio::test]
async fn test_same_token_roundtrip_via_stp() {
    let _mgr = setup::shared_manager();
    let same_token = StpUtil::same_token().expect("manager");
    let token = StpUtil::get_same_token().await.expect("get_token");
    assert_ne!(token, "");
    StpUtil::check_same_token(&token)
        .await
        .expect("check current");
    assert!(same_token.is_valid(&token).await.expect("valid"));
    assert!(
        !same_token
            .is_valid("totally_wrong_token_value")
            .await
            .expect("invalid")
    );
}

#[tokio::test]
async fn test_http_basic_check_fails_without_authorization() {
    let _mgr = setup::shared_manager();
    let err = StpUtil::check_http_basic("realm", "user:pass");
    assert!(
        matches!(err, Err(SaTokenError::BasicAuthFailed { .. })),
        "without Authorization header, got {err:?}"
    );
}
