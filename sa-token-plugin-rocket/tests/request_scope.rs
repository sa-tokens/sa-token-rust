//! 在真实 Rocket 中验证：身份不串号，被拒绝的请求不进入处理函数。
//! Against a real Rocket: identities never cross requests, and rejected requests never
//! reach their handler.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test helpers fail by panicking"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rocket::{Build, Rocket, State, get, head, post, routes};
use sa_token_plugin_rocket::*;

#[derive(Default)]
struct Hits(AtomicUsize);

/// 不安装全局 Manager，确保测试依赖的是请求自己的 Manager。
/// Does not install the global manager, so tests rely on the request's own one.
fn local_state() -> SaTokenState {
    SaTokenState::new(Arc::new(MemoryStorage::new()), SaTokenConfig::default())
}

fn auth(state: &SaTokenState, token: &TokenValue) -> Header<'static> {
    Header::new(state.manager.config().token.name.clone(), token.to_string())
}

async fn client(rocket: Rocket<Build>) -> Client {
    Client::untracked(rocket).await.expect("valid rocket")
}

#[post("/transfer")]
fn transfer(hits: &State<Hits>) -> &'static str {
    hits.0.fetch_add(1, Ordering::SeqCst);
    "done"
}

#[head("/transfer")]
fn transfer_head(hits: &State<Hits>) {
    hits.0.fetch_add(1, Ordering::SeqCst);
}

#[get("/<_..>")]
fn catch_all(hits: &State<Hits>) -> &'static str {
    hits.0.fetch_add(1, Ordering::SeqCst);
    "catch-all"
}

#[get("/me")]
async fn me() -> String {
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_micros(300)).await;
    }
    StpUtil::get_login_id_as_string().await.unwrap_or_default()
}

#[sa_check_permission("order:read")]
async fn read_order() -> SaTokenResult<&'static str> {
    Ok("order")
}

#[get("/order")]
async fn order() -> Result<&'static str, Status> {
    read_order().await.map_err(|_| Status::Forbidden)
}

fn guarded(state: &SaTokenState) -> Rocket<Build> {
    let mut routes = routes![catch_all, transfer, transfer_head];
    routes[0].rank = -100;
    rocket::build()
        .manage(Hits::default())
        .attach(SaCheckLoginFairing::new(state.clone()))
        .mount("/", routes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_keep_their_own_identity() {
    let state = local_state();
    let mut tokens = Vec::new();
    for i in 0..500 {
        let user = format!("u{i}");
        let token = state.manager.login(user.clone()).await.unwrap();
        tokens.push((user, auth(&state, &token)));
    }
    let rocket = rocket::build()
        .attach(SaTokenLayer::new(state.clone()))
        .mount("/", routes![me].with_sa_token(&state));
    let client = Arc::new(client(rocket).await);

    let tasks: Vec<_> = tokens
        .into_iter()
        .map(|(user, header)| {
            let client = client.clone();
            tokio::spawn(async move {
                let response = client.get("/me").header(header).dispatch().await;
                (user, response.into_string().await.unwrap_or_default())
            })
        })
        .collect();
    for task in tasks {
        let (user, seen) = task.await.unwrap();
        assert_eq!(user, seen);
    }
}

#[tokio::test]
async fn unwrapped_route_has_no_ambient_identity() {
    let state = local_state();
    let token = state.manager.login("u1").await.unwrap();
    let rocket = rocket::build()
        .attach(SaTokenLayer::new(state.clone()))
        .mount("/", routes![me]);
    let response = client(rocket).await;
    let response = response.get("/me").header(auth(&state, &token));
    let body = response.dispatch().await.into_string().await;
    assert_eq!(body.unwrap_or_default(), "");
}

#[tokio::test]
async fn rejected_request_never_reaches_the_handler() {
    let state = local_state();
    let client = client(guarded(&state)).await;

    let response = client.post("/transfer").dispatch().await;
    assert_eq!(response.status(), Status::Unauthorized);
    assert_eq!(response.content_type(), Some(ContentType::JSON));
    let body = response.into_string().await.unwrap();
    assert!(body.contains("401"), "{body}");

    for response in [
        client.get("/anything").dispatch().await,
        client.head("/transfer").dispatch().await,
        client.get("/__sa_token/denied").dispatch().await,
    ] {
        assert_eq!(response.status(), Status::Unauthorized);
    }

    let hits = client.rocket().state::<Hits>().unwrap();
    assert_eq!(hits.0.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn accepted_request_reaches_the_handler() {
    let state = local_state();
    let token = state.manager.login("u1").await.unwrap();
    let client = client(guarded(&state)).await;
    let request = client.post("/transfer").header(auth(&state, &token));
    assert_eq!(request.dispatch().await.status(), Status::Ok);
}

#[tokio::test]
async fn permission_and_role_fairings_use_the_tokens_login_type() {
    let state = local_state();
    let manager = &state.manager;
    let token = manager
        .login_with_options("u1", Some("admin".into()), None, None, None, None)
        .await
        .unwrap();
    let build = || {
        rocket::build()
            .manage(Hits::default())
            .attach(SaCheckPermissionFairing::new(state.clone(), "order:write"))
            .attach(SaCheckRoleFairing::new(state.clone(), "boss"))
            .mount("/", routes![transfer])
    };
    let client = client(build()).await;
    let post = || client.post("/transfer").header(auth(&state, &token));

    // 同名的 default 账号有权限，不应惠及 admin 账号。
    // The `default` account of the same name must not lend its grants.
    manager
        .stp_logic("default")
        .set_permissions("u1", vec!["order:write".into()])
        .await
        .unwrap();
    assert_eq!(post().dispatch().await.status(), Status::Forbidden);

    manager
        .stp_logic("admin")
        .set_permissions("u1", vec!["order:write".into()])
        .await
        .unwrap();
    let body = post().dispatch().await.into_string().await.unwrap();
    assert!(body.contains("Role"), "role is checked next: {body}");

    manager
        .stp_logic("admin")
        .set_roles("u1", vec!["boss".into()])
        .await
        .unwrap();
    assert_eq!(post().dispatch().await.status(), Status::Ok);
}

#[tokio::test]
async fn macros_work_on_wrapped_routes_without_a_global_manager() {
    let state = local_state();
    let token = state.manager.login("u1").await.unwrap();
    let rocket = rocket::build().mount("/", routes![order].with_sa_token(&state));
    let client = client(rocket).await;
    let get = || client.get("/order").header(auth(&state, &token));

    assert_eq!(get().dispatch().await.status(), Status::Forbidden);
    state
        .manager
        .stp_logic("default")
        .set_permissions("u1", vec!["order:read".into()])
        .await
        .unwrap();
    assert_eq!(get().dispatch().await.status(), Status::Ok);
    assert!(StpUtil::try_get_manager().is_err());
}

#[get("/admin")]
fn admin(id: LoginIdGuard) -> String {
    id.0
}

#[get("/token")]
fn token_only(_token: SaTokenGuard) -> &'static str {
    "ok"
}

#[get("/ctx")]
#[expect(
    clippy::needless_pass_by_value,
    reason = "Rocket guards are taken by value"
)]
fn ctx(ctx: SaCtx) -> String {
    ctx.0.login_id().unwrap_or_default()
}

/// 路由绑定了哪个 Manager，守卫就只认哪个 Manager 的登录态。
/// Guards accept only the manager their route is bound to.
#[tokio::test]
async fn guards_follow_the_manager_of_the_wrapped_route() {
    let (users, admins) = (local_state(), local_state());
    let user_token = users.manager.login("1").await.unwrap();
    let admin_token = admins.manager.login("root").await.unwrap();
    let rocket = rocket::build()
        .attach(SaTokenLayer::new(users.clone()))
        .mount("/", routes![admin, token_only, ctx].with_sa_token(&admins));
    let client = client(rocket).await;

    for path in ["/admin", "/token"] {
        let request = client.get(path).header(auth(&users, &user_token));
        let status = request.dispatch().await.status();
        assert_eq!(status, Status::Unauthorized, "{path}");
    }
    let request = client.get("/ctx").header(auth(&users, &user_token));
    let body = request.dispatch().await.into_string().await;
    assert_eq!(body.unwrap_or_default(), "");

    let request = client.get("/admin").header(auth(&admins, &admin_token));
    let body = request.dispatch().await.into_string().await;
    assert_eq!(body.as_deref(), Some("root"));
}

#[tokio::test]
async fn token_guard_rejects_invalid_tokens_on_unwrapped_routes() {
    let state = local_state();
    let rocket = rocket::build()
        .attach(SaTokenLayer::new(state.clone()))
        .mount("/", routes![token_only]);
    let client = client(rocket).await;
    let forged = TokenValue::new("forged");
    let request = client.get("/token").header(auth(&state, &forged));
    assert_eq!(request.dispatch().await.status(), Status::Unauthorized);
}
