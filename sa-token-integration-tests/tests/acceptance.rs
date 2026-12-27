//! 方案第 13 节的验收标准：存储读取次数、高并发不串号、多个 Manager 互不影响。
//! Acceptance criteria of section 13 of the plan: storage reads per request, no identity mix-ups
//! under load, and managers that do not affect each other.

#![allow(clippy::unwrap_used, reason = "test helpers fail by panicking")]

use std::sync::Arc;

use axum_08::Router;
use axum_08::body::{Body, to_bytes};
use axum_08::http::{Request, StatusCode};
use axum_08::routing::get;
use sa_token_plugin_axum::*;
use sa_token_storage_testkit::CountingStorage;
use tower_08::ServiceExt;

async fn plain() -> &'static str {
    "ok"
}

#[sa_check_login]
async fn login_only() -> SaTokenResult<String> {
    StpUtil::get_login_id_as_string().await
}

#[sa_check_permission("doc:read")]
async fn permission_only() -> SaTokenResult<&'static str> {
    Ok("ok")
}

#[sa_check_login]
#[sa_check_permission("doc:read")]
async fn both() -> SaTokenResult<&'static str> {
    Ok("ok")
}

/// 让出执行权后再读取，使请求在线程间迁移
/// Yields before reading, so that requests move between threads
async fn whoami(LoginIdExtractor(extracted): LoginIdExtractor) -> SaTokenResult<String> {
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
    let current = StpUtil::get_login_id_as_string().await?;
    Ok(format!("{extracted}={current}"))
}

/// 不经过中间件的错误转换：测试只关心状态码 | Only the status matters to these tests
fn respond<T>(result: SaTokenResult<T>) -> Result<T, StatusCode> {
    result.map_err(|error| match error {
        SaTokenError::PermissionDenied | SaTokenError::PermissionDeniedDetail(_) => {
            StatusCode::FORBIDDEN
        }
        _ => StatusCode::UNAUTHORIZED,
    })
}

fn app(state: SaTokenState) -> Router {
    Router::new()
        .route("/plain", get(plain))
        .route("/login", get(async || respond(login_only().await)))
        .route(
            "/permission",
            get(async || respond(permission_only().await)),
        )
        .route("/both", get(async || respond(both().await)))
        .route(
            "/whoami",
            get(async |id: LoginIdExtractor| respond(whoami(id).await)),
        )
        .layer(SaTokenLayer::new(state.clone()))
        .with_state(state)
}

async fn call(app: &Router, path: &str, token: &TokenValue) -> (StatusCode, String) {
    let request = Request::get(path)
        .header("sa-token", token.as_str())
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn a_request_reads_the_login_once() {
    for (cache_ttl, expected) in [
        (
            0,
            [
                ("/plain", 1),
                ("/login", 1),
                ("/permission", 2),
                ("/both", 2),
            ],
        ),
        (
            60,
            [
                ("/plain", 1),
                ("/login", 1),
                ("/permission", 1),
                ("/both", 1),
            ],
        ),
    ] {
        let storage = Arc::new(CountingStorage::new(Arc::new(MemoryStorage::new())));
        let manager = SaTokenConfig::builder()
            .storage(storage.clone())
            .grant_cache_ttl(cache_ttl)
            .build_local();
        let token = manager.login("u1").await.unwrap();
        manager
            .set_permissions("u1", vec!["doc:read".into()])
            .await
            .unwrap();
        let app = app(SaTokenState { manager });
        // 预热授权缓存 | Warm the grant cache
        assert_eq!(call(&app, "/permission", &token).await.0, StatusCode::OK);

        for (path, reads) in expected {
            storage.reset_counts();
            assert_eq!(call(&app, path, &token).await.0, StatusCode::OK, "{path}");
            assert_eq!(
                (storage.get_count(), storage.set_count()),
                (reads, 0),
                "{path}, cache {cache_ttl}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_thousand_concurrent_requests_keep_their_identity() {
    let manager = SaTokenConfig::builder()
        .storage(Arc::new(MemoryStorage::new()))
        .build_local();
    let app = app(SaTokenState {
        manager: manager.clone(),
    });
    let mut tokens = Vec::new();
    for user in 0..100 {
        tokens.push(manager.login(format!("user-{user}")).await.unwrap());
    }
    let tasks: Vec<_> = (0..2000)
        .map(|n| {
            let (app, token) = (app.clone(), tokens[n % 100].clone());
            tokio::spawn(async move { (n % 100, call(&app, "/whoami", &token).await) })
        })
        .collect();
    for task in tasks {
        let (user, response) = task.await.unwrap();
        let expected = format!("user-{user}=user-{user}");
        assert_eq!(response, (StatusCode::OK, expected));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_managers_use_their_own_permissions() {
    let mut apps = Vec::new();
    for allowed in [true, false] {
        let manager = SaTokenConfig::builder()
            .storage(Arc::new(MemoryStorage::new()))
            .build_local();
        let token = manager.login("u1").await.unwrap();
        if allowed {
            manager
                .set_permissions("u1", vec!["doc:read".into()])
                .await
                .unwrap();
        }
        apps.push((app(SaTokenState { manager }), token, allowed));
    }
    let tasks: Vec<_> = (0..200)
        .map(|n| {
            let (app, token, allowed) = apps[n % 2].clone();
            let foreign = apps[(n + 1) % 2].1.clone();
            tokio::spawn(async move {
                let (status, _) = call(&app, "/both", &token).await;
                let (stranger, _) = call(&app, "/login", &foreign).await;
                (allowed, status, stranger)
            })
        })
        .collect();
    for task in tasks {
        let (allowed, status, stranger) = task.await.unwrap();
        let expected = if allowed {
            StatusCode::OK
        } else {
            StatusCode::FORBIDDEN
        };
        assert_eq!(status, expected);
        assert_eq!(stranger, StatusCode::UNAUTHORIZED);
    }
}
