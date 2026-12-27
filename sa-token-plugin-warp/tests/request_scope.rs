//! 验证 `TokenData::scope` 为处理函数建立请求级上下文。
//! `TokenData::scope` gives handlers a request-scoped context.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use sa_token_plugin_warp::*;
use warp::Filter;

async fn whoami() -> Result<String, Infallible> {
    tokio::time::sleep(Duration::from_micros(300)).await;
    Ok(StpUtil::get_login_id_as_string().await.unwrap_or_default())
}

#[sa_check_login]
async fn protected() -> SaTokenResult<&'static str> {
    Ok("ok")
}

fn state() -> SaTokenState {
    SaTokenState::new(Arc::new(MemoryStorage::new()), SaTokenConfig::default())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_keep_their_own_identity() {
    let state = state();
    let name = state.manager.config().token.name.clone();
    let route = sa_token_filter(state.clone(), None)
        .and_then(|auth: TokenData| async move { auth.scope(whoami()).await })
        .boxed();

    let mut tasks = Vec::new();
    for i in 0..200 {
        let user = format!("u{i}");
        let token = state.manager.login(user.clone()).await.unwrap();
        let (route, name) = (route.clone(), name.clone());
        tasks.push(tokio::spawn(async move {
            let request = warp::test::request().header(name, token.as_str());
            (user, request.reply(&route).await.into_body())
        }));
    }
    for task in tasks {
        let (user, body) = task.await.unwrap();
        assert_eq!(user.as_bytes(), body.as_ref());
    }
    assert!(SaTokenContext::try_current().is_none());
}

#[tokio::test]
async fn macros_and_guards_use_the_requests_manager() {
    let state = state();
    let name = state.manager.config().token.name.clone();
    let route = with_permission(state.clone(), "order:read")
        .and(sa_token_filter(state.clone(), None))
        .and_then(|auth: TokenData| async move {
            auth.scope(protected())
                .await
                .map_err(|e| warp::reject::custom(SaTokenRejection(e)))
        })
        .recover(handle_sa_rejection);
    let token = state.manager.login("u1").await.unwrap();
    let get = || warp::test::request().header(&name, token.as_str());

    assert_eq!(get().reply(&route).await.status(), 403);
    state
        .manager
        .stp_logic("default")
        .set_permissions("u1", vec!["order:read".into()])
        .await
        .unwrap();
    assert_eq!(get().reply(&route).await.status(), 200);
    let anonymous = warp::test::request().reply(&route).await;
    assert_eq!(anonymous.status(), 401);
}
