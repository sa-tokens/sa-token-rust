//! 宏编译与展开 smoke test

use sa_token_core::SaTokenResult;
use sa_token_macro::*;

#[sa_check_safe]
async fn need_safe_default() -> SaTokenResult<()> {
    Ok(())
}

#[sa_check_safe("pay")]
async fn need_safe_pay() -> SaTokenResult<()> {
    Ok(())
}

#[sa_check_disable]
async fn need_not_disabled() -> SaTokenResult<()> {
    Ok(())
}

#[sa_check_disable("login", level = 1)]
async fn need_not_disabled_level() -> SaTokenResult<()> {
    Ok(())
}

#[sa_check_or(permission = "admin:read", role = "admin")]
async fn need_or_auth() -> SaTokenResult<()> {
    Ok(())
}

#[sa_check_or(login, permission = "user:read")]
async fn need_or_login_or_perm() -> SaTokenResult<()> {
    Ok(())
}

#[sa_check_disable(service = "comment", level = 3)]
async fn named_disable_fields() -> SaTokenResult<()> {
    Ok(())
}

#[sa_check_or(disable = "login", permission = "a", safe = "")]
async fn or_accepts_a_trailing_comma() -> SaTokenResult<()> {
    Ok(())
}

struct Controller;

impl Controller {
    #[sa_ignore("/macro-test/{id}", method = "post")]
    async fn method(&self) -> u8 {
        1
    }
}

#[tokio::test]
async fn ignored_routes_are_registered_even_from_methods() {
    assert_eq!(Controller.method().await, 1);
    let route = sa_token_core::ignored_routes()
        .find(|route| route.path() == "/macro-test/{id}")
        .expect("registered at link time");
    assert_eq!(route.method(), Some("post"));
    // 没有请求上下文时一律拒绝 | Without a request context everything is refused
    assert!(named_disable_fields().await.is_err());
    assert!(or_accepts_a_trailing_comma().await.is_err());
}
