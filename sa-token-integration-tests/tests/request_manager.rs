//! 请求上下文携带所属 Manager 与校验结果。
//! The request context carries its manager and the verified login.

use std::collections::HashMap;
use std::sync::Arc;

use sa_token_adapter::context::SaRequest;
use sa_token_core::router::run_auth_flow;
use sa_token_core::{SaTokenConfig, SaTokenManager, StpUtil, TokenValue};
use sa_token_storage_memory::MemoryStorage;

struct Req(HashMap<String, String>);

impl SaRequest for Req {
    fn get_header(&self, name: &str) -> Option<String> {
        self.0.get(name).cloned()
    }
    fn get_cookie(&self, _: &str) -> Option<String> {
        None
    }
    fn get_param(&self, _: &str) -> Option<String> {
        None
    }
    fn get_path(&self) -> String {
        "/".into()
    }
    fn get_method(&self) -> String {
        "GET".into()
    }
}

fn manager() -> SaTokenManager {
    SaTokenManager::new(Arc::new(MemoryStorage::new()), SaTokenConfig::default())
}

fn request(manager: &SaTokenManager, token: &TokenValue) -> Req {
    let name = manager.config().token.name.clone();
    Req(HashMap::from([(name, token.to_string())]))
}

#[tokio::test]
async fn stp_util_prefers_the_requests_manager_over_the_global_one() {
    let global = manager();
    let local = manager();
    let _init = StpUtil::try_init_manager(global.clone());
    let token = local.login("u1").await.unwrap();

    run_auth_flow(&request(&local, &token), &local, None)
        .await
        .run(async {
            assert!(StpUtil::is_login(&token).await);
            StpUtil::check_login_current_async().await.unwrap();
            StpUtil::recheck_login().await.unwrap();
            StpUtil::kick_out("u1").await.unwrap();
        })
        .await;

    assert!(!local.is_valid(&token).await);
}

#[tokio::test]
async fn logout_inside_the_request_takes_effect_immediately() {
    let manager = manager();
    for by_account in [false, true] {
        let token = manager.login("u1").await.unwrap();
        run_auth_flow(&request(&manager, &token), &manager, None)
            .await
            .run(async {
                StpUtil::check_login_current_async().await.unwrap();
                if by_account {
                    StpUtil::kick_out("u1").await.unwrap();
                } else {
                    StpUtil::logout_current().await.unwrap();
                }
                assert!(!StpUtil::is_login_current_async().await);
                assert!(StpUtil::get_login_id_as_string().await.is_err());
            })
            .await;
    }
}

#[tokio::test]
async fn kick_from_elsewhere_is_seen_by_recheck_and_by_the_next_request() {
    let manager = manager();
    let token = manager.login("u1").await.unwrap();
    let flow = run_auth_flow(&request(&manager, &token), &manager, None).await;
    // 在本请求的作用域之外踢下线，等同于另一个请求发起。
    // Kicked outside this request's scope, as another request would do.
    manager.kick_out("default", "u1").await.unwrap();

    flow.run(async {
        StpUtil::check_login_current_async().await.unwrap();
        assert!(StpUtil::recheck_login().await.is_err());
    })
    .await;

    let next = run_auth_flow(&request(&manager, &token), &manager, None).await;
    assert!(next.login_id.is_none());
    next.run(async { assert!(StpUtil::check_login_current_async().await.is_err()) })
        .await;
}

#[tokio::test]
async fn anonymous_flow_rejects_permission_checks() {
    let manager = manager();
    let flow = run_auth_flow(&Req(HashMap::new()), &manager, None).await;
    assert!(flow.check_permission("a").await.is_err());
    assert!(flow.check_role("a").await.is_err());
}
