//! 所有框架插件共用的一致性测试：同一组请求在每个框架上必须得到相同的结果。
//! The conformance suite shared by every framework plugin: the same requests must get the same
//! answers in each framework.
//!
//! 每个框架提供四条路由，处理函数都返回 [`probe`]：
//! Each framework provides four routes whose handlers all return [`probe`]:
//!
//! | 路径 Path | 中间件 Middleware |
//! |---|---|
//! | `/open` | `SaTokenLayer::new` |
//! | `/login` | `SaCheckLoginMiddleware` |
//! | `/perm` | `SaCheckPermissionMiddleware("p")` |
//! | `/role` | `SaCheckRoleMiddleware("r")` |

#![allow(clippy::unwrap_used, reason = "test helpers fail by panicking")]

use std::sync::Arc;

use futures::future::join_all;
use sa_token_core::{SaTokenConfig, SaTokenManager, SaTokenResult, StpUtil, TokenValue};

use sa_token_plugin_axum::{SaTokenState, sa_check_permission};
use sa_token_storage_memory::MemoryStorage;
use sa_token_storage_testkit::{FaultStorage, Op};

const TOKEN: &str = "sa-token";
const DEFAULT: &str = "default";
const ADMIN: &str = "admin";

/// 被测应用。future 不要求 `Send`，因为部分框架是单线程的。
/// An application under test. Futures need not be `Send`; some frameworks are single-threaded.
pub(crate) trait App {
    /// 发送 GET 请求，返回等价的 HTTP 状态码和响应体
    /// Send a GET request; returns the equivalent HTTP status and the body
    async fn get(&self, path: &'static str, headers: &[(&'static str, String)]) -> (u16, String);
}

#[sa_check_permission("p")]
async fn guarded_by_macro() -> SaTokenResult<()> {
    Ok(())
}

/// 处理函数的响应体：当前账号，以及权限宏是否放行。
/// 多次让出执行权，以暴露依赖线程的上下文。
///
/// The body of every handler: the current account, and whether the permission macro let the
/// call through. Yields repeatedly to expose a context that depends on the thread.
pub(crate) async fn probe() -> String {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let login_id = StpUtil::get_login_id_as_string().await;
    let login_id = login_id.unwrap_or_else(|_| "nobody".into());
    let permitted = guarded_by_macro().await.is_ok();
    format!("{login_id} {permitted}")
}

fn header(token: &TokenValue) -> [(&'static str, String); 1] {
    [(TOKEN, token.to_string())]
}

/// 登录、授权、账号体系、多个 Manager、Cookie、存储故障、并发
/// Login, grants, login types, several managers, cookies, storage failures, concurrency
pub(crate) async fn run<A: App>(build: impl AsyncFnOnce(SaTokenState) -> A) {
    let storage = Arc::new(FaultStorage::new(Arc::new(MemoryStorage::new())));
    let manager = SaTokenManager::new(storage.clone(), SaTokenConfig::default());
    // 全局 Manager 与应用使用的不同：插件必须用自己的
    // The global manager differs from the application's; a plugin must use its own
    let global = SaTokenManager::new(Arc::new(MemoryStorage::new()), SaTokenConfig::default());
    let _ = StpUtil::try_init_manager(global.clone());
    let app = build(SaTokenState::from_manager(manager.clone())).await;

    anonymous_requests(&app).await;
    grants(&app, &manager).await;
    login_types_are_separate(&app, &manager).await;
    foreign_tokens_are_refused(&app, &global).await;
    every_cookie_header_is_read(&app, &manager).await;
    storage_failures_are_not_logouts(&app, &manager, &storage).await;
    concurrent_requests_keep_their_identity(&app, &manager).await;
}

async fn anonymous_requests(app: &impl App) {
    assert_eq!(app.get("/open", &[]).await, (200, "nobody false".into()));
    for path in ["/login", "/perm", "/role"] {
        assert_eq!(app.get(path, &[]).await.0, 401, "{path} without a token");
        let forged = [(TOKEN, "forged".to_string())];
        assert_eq!(app.get(path, &forged).await.0, 401, "{path}, forged token");
    }
}

async fn grants(app: &impl App, manager: &SaTokenManager) {
    let token = manager.login("ann").await.unwrap();
    let headers = header(&token);
    for path in ["/open", "/login"] {
        assert_eq!(app.get(path, &headers).await, (200, "ann false".into()));
    }
    assert_eq!(app.get("/perm", &headers).await.0, 403);
    assert_eq!(app.get("/role", &headers).await.0, 403);

    let logic = manager.stp_logic(DEFAULT);
    logic
        .set_permissions("ann", vec!["p".into()])
        .await
        .unwrap();
    logic.set_roles("ann", vec!["r".into()]).await.unwrap();
    for path in ["/open", "/perm", "/role"] {
        assert_eq!(app.get(path, &headers).await, (200, "ann true".into()));
    }

    manager.logout(&token).await.unwrap();
    assert_eq!(app.get("/login", &headers).await.0, 401);
}

async fn login_types_are_separate(app: &impl App, manager: &SaTokenManager) {
    let admin = manager.stp_logic(ADMIN);
    admin
        .set_permissions("bob", vec!["p".into()])
        .await
        .unwrap();
    let as_admin = admin.login("bob").await.unwrap();
    let as_user = manager.login("bob").await.unwrap();
    let reply = app.get("/perm", &header(&as_admin)).await;
    assert_eq!(reply, (200, "bob true".into()));
    assert_eq!(app.get("/perm", &header(&as_user)).await.0, 403);
}

async fn foreign_tokens_are_refused(app: &impl App, global: &SaTokenManager) {
    let token = global.login("eve").await.unwrap();
    assert_eq!(app.get("/login", &header(&token)).await.0, 401);
    let reply = app.get("/open", &header(&token)).await;
    assert_eq!(reply, (200, "nobody false".into()));
}

/// HTTP/2 允许把 cookie 拆成多个头 | HTTP/2 may split cookies over several headers
async fn every_cookie_header_is_read(app: &impl App, manager: &SaTokenManager) {
    let token = manager.login("cat").await.unwrap();
    let headers = [
        ("cookie", "theme=dark".to_string()),
        ("cookie", format!("{TOKEN}={token}")),
    ];
    let reply = app.get("/login", &headers).await;
    assert_eq!(reply, (200, "cat false".into()));
}

/// 存储故障时返回 503，客户端因此不会丢弃仍然有效的 token
/// A storage failure answers 503, so that clients do not discard a token that is still valid
async fn storage_failures_are_not_logouts(
    app: &impl App,
    manager: &SaTokenManager,
    storage: &FaultStorage,
) {
    let token = manager.login("dan").await.unwrap();
    for path in ["/login", "/perm", "/role"] {
        storage.fail_before(Op::Get, token.as_str());
        assert_eq!(app.get(path, &header(&token)).await.0, 503, "{path}");
        assert_eq!(storage.pending(), 0, "{path} never read the token");
    }
    assert_eq!(app.get("/login", &header(&token)).await.0, 200);
}

async fn concurrent_requests_keep_their_identity(app: &impl App, manager: &SaTokenManager) {
    let requests = (0..200).map(async |n| {
        let login_id = format!("user{n}");
        let token = manager.login(&login_id).await.unwrap();
        let reply = app.get("/open", &header(&token)).await;
        assert_eq!(reply, (200, format!("{login_id} false")));
    });
    join_all(requests).await;
}
