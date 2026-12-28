//! 路径规则、`#[sa_ignore]` 与 `#[sa_check_*]` 的配合，以及有效 token 被误判为 401 的回归测试。
//! How path rules, `#[sa_ignore]` and `#[sa_check_*]` work together, plus regression tests for
//! valid tokens that used to be answered with 401.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::unused_async,
    clippy::indexing_slicing,
    reason = "test helpers fail by panicking; handlers must be async"
)]

use std::sync::Arc;
use std::time::Duration;

use axum::{Router, body::Body, http::Request, routing::get};
use axum_08 as axum;
use sa_token_plugin_axum::{
    MemoryStorage, PathAuthConfig, SaTokenLayer, SaTokenRejection, SaTokenState,
    SaTokenStateBuilder, sa_check_login, sa_check_permission, sa_ignore,
};
use tower::ServiceExt;
use tower_08 as tower;

type Handled = Result<&'static str, SaTokenRejection>;

#[sa_ignore("/api/{id}/user/login")]
async fn login() -> &'static str {
    "login"
}

#[sa_ignore("/api/{id}/user/form", method = "GET")]
async fn form() -> &'static str {
    "form"
}

#[sa_check_login]
async fn me() -> Handled {
    Ok("me")
}

#[sa_check_permission(value = "a", or_role = "r")]
async fn guarded() -> Handled {
    Ok("guarded")
}

async fn plain() -> &'static str {
    "plain"
}

fn builder() -> SaTokenStateBuilder {
    SaTokenState::builder().storage(Arc::new(MemoryStorage::new()))
}

fn state() -> SaTokenState {
    builder().try_build_local().unwrap()
}

fn rules(include: &[&str], exclude: &[&str]) -> PathAuthConfig {
    let own = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect();
    PathAuthConfig::new()
        .include(own(include))
        .exclude(own(exclude))
}

async fn send<S>(app: &S, method: &str, path: &str, headers: &[(&str, &str)]) -> u16
where
    S: tower::Service<Request<Body>, Response = axum::response::Response> + Clone + Send + Sync,
    S::Error: std::fmt::Debug,
    S::Future: Send,
{
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request.body(Body::empty()).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    response.status().as_u16()
}

fn user_routes() -> Router {
    Router::new()
        .route("/{id}/user/login", get(login).post(login))
        .route("/{id}/user/form", get(form).post(plain))
        .route("/{id}/user/me", get(me))
        .route("/{id}/user/guarded", get(guarded))
        .route("/{id}/user/plain", get(plain))
}

#[tokio::test]
async fn sa_ignore_lifts_path_rules_for_its_route_only() {
    let layer = || SaTokenLayer::with_path_auth(state(), rules(&["/api/**/user/**"], &[]));
    let outside = Router::new().nest("/api", user_routes()).layer(layer());
    let inside = Router::new().nest("/api", user_routes().layer(layer()));
    for app in [outside, inside] {
        assert_eq!(send(&app, "GET", "/api/1/user/login", &[]).await, 200);
        assert_eq!(send(&app, "POST", "/api/2/user/login", &[]).await, 200);
        assert_eq!(send(&app, "GET", "/api/1/user/form", &[]).await, 200);
        assert_eq!(send(&app, "POST", "/api/1/user/form", &[]).await, 401);
        assert_eq!(send(&app, "GET", "/api/1/user/plain", &[]).await, 401);
        // 有歧义的写法不放行 | Ambiguous spellings are not exempt
        assert_ne!(send(&app, "GET", "/api/1/user/login/", &[]).await, 200);
        assert_ne!(send(&app, "GET", "/api/1/user/%6cogin", &[]).await, 200);
    }
}

#[tokio::test]
async fn a_similar_route_of_another_handler_is_not_exempt() {
    #[sa_ignore("/item/{id}")]
    async fn item() -> &'static str {
        "item"
    }
    let layer = SaTokenLayer::with_path_auth(state(), rules(&["/**"], &[]));
    let router = Router::new()
        .route("/item/{id}", get(item))
        .route("/item/admin", get(plain));

    let app = router.clone().layer(layer.clone());
    assert_eq!(send(&app, "GET", "/item/1", &[]).await, 200);
    assert_eq!(send(&app, "GET", "/item/admin", &[]).await, 401);

    let app = layer.protect(router);
    assert_eq!(send(&app, "GET", "/item/1", &[]).await, 200);
    assert_eq!(send(&app, "GET", "/item/admin", &[]).await, 401);
    assert_eq!(send(&app, "GET", "/missing", &[]).await, 401);
}

#[tokio::test]
async fn checks_still_run_on_excluded_paths() {
    for soft_login in [true, false] {
        let state = state();
        let token = state.manager.login("u1").await.unwrap();
        let rules = rules(&["/**"], &["/api/**/user/**"]).check_token_on_exclude(soft_login);
        let app = Router::new()
            .nest("/api", user_routes())
            .layer(SaTokenLayer::with_path_auth(state, rules));
        let valid = [("sa-token", token.as_str())];
        assert_eq!(send(&app, "GET", "/api/1/user/plain", &[]).await, 200);
        assert_eq!(send(&app, "GET", "/api/1/user/me", &[]).await, 401);
        let forged = [("sa-token", "forged")];
        assert_eq!(send(&app, "GET", "/api/1/user/me", &forged).await, 401);
        assert_eq!(send(&app, "GET", "/api/1/user/me", &valid).await, 200);
        assert_eq!(send(&app, "GET", "/api/1/user/guarded", &[]).await, 401);
        assert_eq!(send(&app, "GET", "/api/1/user/guarded", &valid).await, 403);
    }
}

#[tokio::test]
async fn nested_routers_match_full_and_inner_paths() {
    let app = |include: &[&str], exclude: &[&str]| {
        let inner = user_routes().layer(SaTokenLayer::with_path_auth(
            state(),
            rules(include, exclude),
        ));
        Router::new().nest("/api", Router::new().nest("/v1", inner))
    };
    let path = "/api/v1/1/user/plain";
    assert_eq!(send(&app(&["/api/**"], &[]), "GET", path, &[]).await, 401);
    assert_eq!(
        send(&app(&["/{id}/user/**"], &[]), "GET", path, &[]).await,
        401
    );
    assert_eq!(
        send(&app(&["/**"], &["/api/v1/*/user/plain"]), "GET", path, &[]).await,
        200
    );
    assert_eq!(
        send(&app(&["/**"], &["/*/user/plain"]), "GET", path, &[]).await,
        200
    );
    assert_eq!(send(&app(&["/other/**"], &[]), "GET", path, &[]).await, 200);
}

#[tokio::test]
async fn protect_covers_routes_whatever_their_order() {
    let layer = SaTokenLayer::with_path_auth(state(), rules(&["/**"], &["/open"]));
    let late = Router::new().layer(layer.clone()).route("/x", get(plain));
    assert_eq!(
        send(&late, "GET", "/x", &[]).await,
        200,
        "axum skips late routes"
    );

    let app = layer.protect(late.route("/open", get(plain)).nest("/api", user_routes()));
    assert_eq!(send(&app, "GET", "/x", &[]).await, 401);
    assert_eq!(send(&app, "GET", "/open", &[]).await, 200);
    assert_eq!(send(&app, "GET", "/api/1/user/login", &[]).await, 200);
    assert_eq!(send(&app, "GET", "/api/1/user/plain", &[]).await, 401);
}

#[tokio::test]
async fn preflights_pass_only_when_allowed() {
    let preflight = [
        ("origin", "http://site"),
        ("access-control-request-method", "GET"),
    ];
    let app = |allowed| {
        let rules = rules(&["/**"], &[]).allow_cors_preflight(allowed);
        Router::new()
            .route("/x", get(plain).options(plain))
            .layer(SaTokenLayer::with_path_auth(state(), rules))
    };
    assert_eq!(send(&app(false), "OPTIONS", "/x", &preflight).await, 401);
    assert_eq!(send(&app(true), "OPTIONS", "/x", &preflight).await, 200);
    assert_eq!(send(&app(true), "OPTIONS", "/x", &[]).await, 401);
    assert_eq!(send(&app(true), "GET", "/x", &preflight).await, 401);
}

#[tokio::test]
async fn unusable_credentials_do_not_hide_a_valid_cookie() {
    let app = |state: &SaTokenState| {
        Router::new()
            .route("/x", get(plain))
            .layer(SaTokenLayer::with_path_auth(
                state.clone(),
                rules(&["/**"], &[]),
            ))
    };
    let state = state();
    let token = state.manager.login("u1").await.unwrap();
    let cookie = format!("sa-token={token}");
    for (name, value) in [
        ("authorization", "Basic eDp5"),
        ("authorization", "Bearer "),
        ("sa-token", "null"),
        ("sa-token", "undefined"),
    ] {
        let headers = [("cookie", cookie.as_str()), (name, value)];
        let status = send(&app(&state), "GET", "/x", &headers).await;
        assert_eq!(status, 200, "{name}: {value}");
    }
    let lower = format!("bearer {token}");
    assert_eq!(
        send(&app(&state), "GET", "/x", &[("authorization", &lower)]).await,
        200
    );
    // 无效 token 不会退回 Cookie | An invalid token does not fall back to the cookie
    let headers = [("cookie", cookie.as_str()), ("sa-token", "forged")];
    assert_eq!(send(&app(&state), "GET", "/x", &headers).await, 401);
}

#[tokio::test]
async fn a_cookie_without_the_prefix_counts_only_if_we_write_it() {
    for (write_cookie, expected) in [(true, 200), (false, 401)] {
        let state = builder()
            .token_prefix("Bearer")
            .is_write_cookie(write_cookie)
            .try_build_local()
            .unwrap();
        let token = state.manager.login("u1").await.unwrap();
        let app = Router::new()
            .route("/x", get(plain))
            .layer(SaTokenLayer::with_path_auth(state, rules(&["/**"], &[])));
        let cookie = format!("sa-token={token}");
        assert_eq!(
            send(&app, "GET", "/x", &[("cookie", &cookie)]).await,
            expected
        );
        assert_eq!(
            send(&app, "GET", "/x", &[("sa-token", token.as_str())]).await,
            401
        );
    }
}

/// 拨动存储中的时间，不真正等待 | Move the stored times instead of waiting
async fn age(state: &SaTokenState, token: &str, by: Duration) {
    let dao = state.manager.dao();
    let key = dao.keys().token_info(token);
    let raw = dao.get_string(&key).await.unwrap().unwrap();
    let mut info: sa_token_core::TokenInfo = dao.decode(&raw).unwrap();
    let by = chrono::Duration::from_std(by).unwrap();
    info.last_active_time -= by;
    info.expire_time = info.expire_time.map(|at| at - by);
    let raw = dao.encode(&info).unwrap();
    let ttl = dao.ttl(&key).await.unwrap();
    dao.set_string(&key, &raw, ttl).await.unwrap();
}

/// 每次间隔都不到上限的用户永远不会掉线；真正闲置过久的会。
/// A user who never pauses for the whole limit stays logged in; one who does is logged out.
#[tokio::test]
async fn active_users_stay_logged_in() {
    let minutes = |n: u64| Duration::from_secs(n * 60);
    let configs: [(&str, SaTokenStateBuilder); 4] = [
        ("idle limit", builder().active_timeout(1800)),
        ("renewal", builder().timeout(1800).auto_renew(true)),
        ("both", builder().active_timeout(1800).auto_renew(true)),
        (
            "both, short",
            builder()
                .timeout(1800)
                .active_timeout(1800)
                .auto_renew(true),
        ),
    ];
    for (name, config) in configs {
        let state = config.try_build_local().unwrap();
        let token = state.manager.login("u1").await.unwrap();
        for pause in [2, 7, 29, 1, 24, 8, 29, 29, 6, 25, 29] {
            age(&state, token.as_str(), minutes(pause)).await;
            let outcome = state.manager.authenticate(&token).await;
            assert!(
                outcome.is_ok(),
                "{name}: rejected after {pause} idle minutes"
            );
        }
        age(&state, token.as_str(), minutes(32)).await;
        assert!(state.manager.authenticate(&token).await.is_err(), "{name}");
    }
}

mod poem_nest {
    use poem::listener::{Acceptor, Listener, TcpListener};
    use poem::{EndpointExt, Route, Server, get, handler};
    use sa_token_plugin_poem::SaTokenLayer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::{rules, sa_ignore, state};

    #[sa_ignore("/poem/{id}/login")]
    #[handler]
    async fn login() -> &'static str {
        "login"
    }

    #[handler]
    async fn plain() -> &'static str {
        "plain"
    }

    async fn send(include: &[&str], exclude: &[&str], path: &str) -> u16 {
        let inner = Route::new()
            .at("/:id/login", get(login))
            .at("/:id/plain", get(plain))
            .with(SaTokenLayer::with_path_auth(
                state(),
                rules(include, exclude),
            ));
        let app = Route::new().nest("/poem", inner);
        // 只有真实服务器会设置 `original_uri` | Only a real server sets `original_uri`
        let acceptor = TcpListener::bind("127.0.0.1:0")
            .into_acceptor()
            .await
            .unwrap();
        let address = *acceptor.local_addr()[0].as_socket_addr().unwrap();
        let server = tokio::spawn(Server::new_with_acceptor(acceptor).run(app));
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        server.abort();
        response.split(' ').nth(1).unwrap().parse().unwrap()
    }

    #[tokio::test]
    async fn full_paths_work_inside_nest() {
        assert_eq!(send(&["/poem/**"], &[], "/poem/1/plain").await, 401);
        assert_eq!(send(&["/poem/**"], &[], "/poem/1/login").await, 200);
        assert_eq!(
            send(&["/**"], &["/poem/*/plain"], "/poem/1/plain").await,
            200
        );
        assert_eq!(send(&["/*/plain"], &[], "/poem/1/plain").await, 401);
    }
}

mod actix_scope {
    use actix_web::{App, get, test, web};
    use sa_token_plugin_actix_web::SaTokenLayer;

    use super::{rules, sa_ignore, state};

    #[sa_ignore("/actix/{id}/login", method = "GET")]
    #[get("/{user}/login")]
    async fn login() -> &'static str {
        "login"
    }

    #[get("/admin/login")]
    async fn admin_login() -> &'static str {
        "admin"
    }

    #[actix_web::test]
    async fn exemptions_follow_the_matched_route() {
        let app = test::init_service(
            App::new()
                .wrap(SaTokenLayer::with_path_auth(
                    state(),
                    rules(&["/actix/**"], &[]),
                ))
                .service(web::scope("/actix").service(admin_login).service(login)),
        )
        .await;
        for (path, expected) in [("/actix/1/login", 200), ("/actix/admin/login", 401)] {
            let request = test::TestRequest::get().uri(path).to_request();
            let status = match test::try_call_service(&app, request).await {
                Ok(response) => response.status(),
                Err(error) => error.as_response_error().status_code(),
            };
            assert_eq!(status.as_u16(), expected, "{path}");
        }
    }

    /// actix 的 `{tail:.*}` 也匹配空串，所以 `/files/` 会到达处理函数，规则必须覆盖它。
    /// `{tail:.*}` in actix accepts an empty string, so `/files/` reaches the handler and the
    /// rule has to cover it.
    #[expect(
        clippy::literal_string_with_formatting_args,
        reason = "a route pattern, not a format string"
    )]
    #[actix_web::test]
    async fn a_tail_rule_covers_the_empty_tail() {
        let app = test::init_service(
            App::new()
                .wrap(SaTokenLayer::with_path_auth(
                    state(),
                    rules(&["/files/{tail:.*}"], &[]),
                ))
                .route("/files/{tail:.*}", web::get().to(async || "secret")),
        )
        .await;
        for path in ["/files/a", "/files/a/b", "/files/"] {
            let request = test::TestRequest::get().uri(path).to_request();
            let status = match test::try_call_service(&app, request).await {
                Ok(response) => response.status(),
                Err(error) => error.as_response_error().status_code(),
            };
            assert_eq!(status.as_u16(), 401, "{path}");
        }
    }
}
