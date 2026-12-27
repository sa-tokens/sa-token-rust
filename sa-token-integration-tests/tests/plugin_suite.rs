//! 在每个框架上运行 [`common::plugin_suite`] | Runs [`common::plugin_suite`] in every framework

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::future_not_send,
    reason = "test helpers fail by panicking; some frameworks are single-threaded"
)]

#[path = "common/plugin_suite.rs"]
mod suite;

use suite::{App, probe};

mod axum {
    use axum_08::body::{Body, to_bytes};
    use axum_08::{Router, routing::get};
    use http::Request;
    use sa_token_plugin_axum::{
        SaCheckLoginLayer, SaCheckPermissionLayer, SaCheckRoleLayer, SaTokenLayer,
    };
    use tower_08::ServiceExt;

    use super::{App, probe, suite};

    impl App for Router {
        async fn get(
            &self,
            path: &'static str,
            headers: &[(&'static str, String)],
        ) -> (u16, String) {
            let mut request = Request::get(path);
            for (name, value) in headers {
                request = request.header(*name, value);
            }
            let request = request.body(Body::empty()).unwrap();
            let response = self.clone().oneshot(request).await.unwrap();
            let status = response.status().as_u16();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            (status, String::from_utf8(body.to_vec()).unwrap())
        }
    }

    #[tokio::test]
    async fn conformance() {
        suite::run(async |state| {
            Router::new()
                .route("/open", get(probe))
                .route("/login", get(probe).layer(SaCheckLoginLayer::new()))
                .route("/perm", get(probe).layer(SaCheckPermissionLayer::new("p")))
                .route("/role", get(probe).layer(SaCheckRoleLayer::new("r")))
                .layer(SaTokenLayer::new(state))
        })
        .await;
    }
}

mod actix {
    use actix_web::dev::{Service, ServiceResponse};
    use actix_web::http::StatusCode;
    use actix_web::{Error, test, web};
    use sa_token_plugin_actix_web::{
        SaCheckLoginMiddleware, SaCheckPermissionMiddleware, SaCheckRoleMiddleware, SaTokenLayer,
    };

    use super::{App, probe, suite};

    struct Actix<S>(S);

    impl<S> App for Actix<S>
    where
        S: Service<actix_http::Request, Response = ServiceResponse, Error = Error>,
    {
        async fn get(
            &self,
            path: &'static str,
            headers: &[(&'static str, String)],
        ) -> (u16, String) {
            let mut request = test::TestRequest::get().uri(path);
            for (name, value) in headers {
                request = request.append_header((*name, value.as_str()));
            }
            match self.0.call(request.to_request()).await {
                Ok(response) => {
                    let status: StatusCode = response.status();
                    let body = test::read_body(response).await;
                    (status.as_u16(), String::from_utf8(body.to_vec()).unwrap())
                }
                Err(error) => {
                    let status = error.as_response_error().status_code();
                    (status.as_u16(), error.to_string())
                }
            }
        }
    }

    #[actix_web::test]
    async fn conformance() {
        suite::run(async |state| {
            let route = || web::get().to(probe);
            let app = actix_web::App::new()
                .service(
                    web::resource("/open")
                        .wrap(SaTokenLayer::new(state.clone()))
                        .route(route()),
                )
                .service(
                    web::resource("/login")
                        .wrap(SaCheckLoginMiddleware::new(state.clone()))
                        .route(route()),
                )
                .service(
                    web::resource("/perm")
                        .wrap(SaCheckPermissionMiddleware::new(state.clone(), "p"))
                        .route(route()),
                )
                .service(
                    web::resource("/role")
                        .wrap(SaCheckRoleMiddleware::new(state, "r"))
                        .route(route()),
                );
            Actix(test::init_service(app).await)
        })
        .await;
    }
}

mod ntex {
    use ::ntex::http::Request;
    use ::ntex::service::{Pipeline, Service};
    use ::ntex::web::{self, WebResponse, test};
    use sa_token_plugin_ntex::{
        SaCheckLoginMiddleware, SaCheckPermissionMiddleware, SaCheckRoleMiddleware, SaTokenLayer,
    };

    use super::{App, probe, suite};

    struct Ntex<S>(Pipeline<S>);

    impl<S> App for Ntex<S>
    where
        S: Service<Request, Response = WebResponse, Error = web::Error>,
    {
        async fn get(
            &self,
            path: &'static str,
            headers: &[(&'static str, String)],
        ) -> (u16, String) {
            let mut request = test::TestRequest::with_uri(path);
            for (name, value) in headers {
                request = request.header(*name, value.as_str());
            }
            match self.0.call(request.to_request()).await {
                Ok(response) => {
                    let status = response.status().as_u16();
                    let body = test::read_body(response).await;
                    (status, String::from_utf8(body.to_vec()).unwrap())
                }
                Err(error) => {
                    // 与服务器一样把错误转为响应 | Turn the error into a response as the server does
                    let request = test::TestRequest::default().to_http_request();
                    let response = error.as_response_error().error_response(&request);
                    (response.status().as_u16(), error.to_string())
                }
            }
        }
    }

    #[::ntex::test]
    async fn conformance() {
        suite::run(async |state| {
            let route = || web::get().to(probe);
            let app = web::App::new()
                .service(
                    web::resource("/open")
                        .wrap(SaTokenLayer::new(state.clone()))
                        .route(route()),
                )
                .service(
                    web::resource("/login")
                        .wrap(SaCheckLoginMiddleware::new(state.clone()))
                        .route(route()),
                )
                .service(
                    web::resource("/perm")
                        .wrap(SaCheckPermissionMiddleware::new(state.clone(), "p"))
                        .route(route()),
                )
                .service(
                    web::resource("/role")
                        .wrap(SaCheckRoleMiddleware::new(state, "r"))
                        .route(route()),
                );
            Ntex(test::init_service(app).await)
        })
        .await;
    }
}

mod poem {
    use ::poem::endpoint::BoxEndpoint;
    use ::poem::{Endpoint, EndpointExt, Request, Route, get, handler};
    use sa_token_plugin_poem::{
        SaCheckLoginMiddleware, SaCheckPermissionMiddleware, SaCheckRoleMiddleware, SaTokenLayer,
    };

    use super::{App, probe, suite};

    #[handler]
    async fn whoami() -> String {
        probe().await
    }

    impl App for BoxEndpoint<'static> {
        async fn get(
            &self,
            path: &'static str,
            headers: &[(&'static str, String)],
        ) -> (u16, String) {
            let mut request = Request::builder().uri(path.parse().unwrap());
            for (name, value) in headers {
                request = request.header(*name, value);
            }
            let response = self.get_response(request.finish()).await;
            let status = response.status().as_u16();
            (status, response.into_body().into_string().await.unwrap())
        }
    }

    #[tokio::test]
    async fn conformance() {
        suite::run(async |state| {
            Route::new()
                .at("/open", get(whoami).with(SaTokenLayer::new(state.clone())))
                .at(
                    "/login",
                    get(whoami).with(SaCheckLoginMiddleware::new(state.clone())),
                )
                .at(
                    "/perm",
                    get(whoami).with(SaCheckPermissionMiddleware::new(state.clone(), "p")),
                )
                .at(
                    "/role",
                    get(whoami).with(SaCheckRoleMiddleware::new(state, "r")),
                )
                .map_to_response()
                .boxed()
        })
        .await;
    }
}

mod salvo {
    use ::salvo::prelude::{Router, Service, handler};
    use ::salvo::test::{ResponseExt, TestClient};
    use sa_token_plugin_salvo::{
        SaCheckLoginMiddleware, SaCheckPermissionMiddleware, SaCheckRoleMiddleware, SaTokenLayer,
    };

    use super::{App, probe, suite};

    #[handler]
    async fn whoami() -> String {
        probe().await
    }

    impl App for Service {
        async fn get(
            &self,
            path: &'static str,
            headers: &[(&'static str, String)],
        ) -> (u16, String) {
            let mut request = TestClient::get(format!("http://localhost{path}"));
            for (name, value) in headers {
                request = request.add_header(*name, value, false);
            }
            let mut response = request.send(self).await;
            let status = response.status_code.map_or(200, |status| status.as_u16());
            (status, response.take_string().await.unwrap())
        }
    }

    #[tokio::test]
    async fn conformance() {
        suite::run(async |state| {
            let at = |path| Router::with_path(path);
            Service::new(
                Router::new()
                    .push(
                        at("open")
                            .hoop(SaTokenLayer::new(state.clone()))
                            .get(whoami),
                    )
                    .push(
                        at("login")
                            .hoop(SaCheckLoginMiddleware::new(state.clone()))
                            .get(whoami),
                    )
                    .push(
                        at("perm")
                            .hoop(SaCheckPermissionMiddleware::new(state.clone(), "p"))
                            .get(whoami),
                    )
                    .push(
                        at("role")
                            .hoop(SaCheckRoleMiddleware::new(state, "r"))
                            .get(whoami),
                    ),
            )
        })
        .await;
    }
}

mod tide {
    use ::tide::Server;
    use ::tide::http::{Method, Request, Response, Url};
    use sa_token_plugin_tide::{
        SaCheckLoginMiddleware, SaCheckPermissionMiddleware, SaCheckRoleMiddleware, SaTokenLayer,
    };

    use super::{App, probe, suite};

    async fn whoami(_: ::tide::Request<()>) -> ::tide::Result<String> {
        Ok(probe().await)
    }

    impl App for Server<()> {
        async fn get(
            &self,
            path: &'static str,
            headers: &[(&'static str, String)],
        ) -> (u16, String) {
            let url = Url::parse(&format!("http://localhost{path}")).unwrap();
            let mut request = Request::new(Method::Get, url);
            for (name, value) in headers {
                request.append_header(*name, value.as_str());
            }
            let mut response: Response = self.respond(request).await.unwrap();
            let status = response.status().into();
            (status, response.body_string().await.unwrap())
        }
    }

    #[tokio::test]
    async fn conformance() {
        suite::run(async |state| {
            let mut app = ::tide::new();
            app.at("/open")
                .with(SaTokenLayer::new(state.clone()))
                .get(whoami);
            app.at("/login")
                .with(SaCheckLoginMiddleware::new(state.clone()))
                .get(whoami);
            app.at("/perm")
                .with(SaCheckPermissionMiddleware::new(state.clone(), "p"))
                .get(whoami);
            app.at("/role")
                .with(SaCheckRoleMiddleware::new(state, "r"))
                .get(whoami);
            app
        })
        .await;
    }
}

mod gotham {
    use std::pin::Pin;

    use ::gotham::handler::{HandlerFuture, IntoResponse};
    use ::gotham::pipeline::{single_middleware, single_pipeline};
    use ::gotham::plain::test::AsyncTestServer;
    use ::gotham::prelude::{DefineSingleRoute, DrawRoutes};
    use ::gotham::router::{Router, build_router};
    use ::gotham::state::State;
    use sa_token_plugin_gotham::{
        SaCheckLoginMiddleware, SaCheckPermissionMiddleware, SaCheckRoleMiddleware, SaTokenLayer,
    };

    use super::{App, probe, suite};

    fn whoami(state: State) -> Pin<Box<HandlerFuture>> {
        Box::pin(async move {
            let response = probe().await.into_response(&state);
            Ok((state, response))
        })
    }

    struct Gotham([(&'static str, AsyncTestServer); 4]);

    impl App for Gotham {
        async fn get(
            &self,
            path: &'static str,
            headers: &[(&'static str, String)],
        ) -> (u16, String) {
            let (_, server) = self.0.iter().find(|(p, _)| *p == path).unwrap();
            let client = server.client();
            let mut request = client.get(format!("http://localhost{path}"));
            for (name, value) in headers {
                request = request.header(*name, value);
            }
            let response = request.perform().await.unwrap();
            let status = response.status().as_u16();
            (status, response.read_utf8_body().await.unwrap())
        }
    }

    async fn serve(path: &'static str, router: Router) -> (&'static str, AsyncTestServer) {
        (path, AsyncTestServer::new(router).await.unwrap())
    }

    macro_rules! route {
        ($path:literal, $middleware:expr) => {{
            let (chain, pipelines) = single_pipeline(single_middleware($middleware));
            let router = build_router(chain, pipelines, |route| route.get($path).to(whoami));
            serve($path, router).await
        }};
    }

    #[tokio::test]
    async fn conformance() {
        suite::run(async |state| {
            Gotham([
                route!("/open", SaTokenLayer::new(state.clone())),
                route!("/login", SaCheckLoginMiddleware::new(state.clone())),
                route!(
                    "/perm",
                    SaCheckPermissionMiddleware::new(state.clone(), "p")
                ),
                route!("/role", SaCheckRoleMiddleware::new(state, "r")),
            ])
        })
        .await;
    }
}

mod rocket {
    use ::rocket::http::{Cookie, Header};
    use ::rocket::local::asynchronous::Client;
    use ::rocket::{get, routes};
    use sa_token_plugin_rocket::{
        SaCheckLoginMiddleware, SaCheckPermissionMiddleware, SaCheckRoleMiddleware, SaTokenRoutes,
        SaTokenState,
    };

    use super::{App, probe, suite};

    #[get("/open")]
    async fn open() -> String {
        probe().await
    }
    #[get("/login")]
    async fn login() -> String {
        probe().await
    }
    #[get("/perm")]
    async fn perm() -> String {
        probe().await
    }
    #[get("/role")]
    async fn role() -> String {
        probe().await
    }

    /// Rocket 的 Fairing 作用于整个应用，因此每条路由用一个实例
    /// Rocket fairings apply to a whole application, so each route gets its own instance
    struct Rocket([(&'static str, Client); 4]);

    impl App for Rocket {
        async fn get(
            &self,
            path: &'static str,
            headers: &[(&'static str, String)],
        ) -> (u16, String) {
            let (_, client) = self.0.iter().find(|(p, _)| *p == path).unwrap();
            let mut request = client.get(path);
            for (name, value) in headers {
                if *name == "cookie" {
                    // 本地客户端不解析 `Cookie` 头，真实服务器会解析每一个
                    // The local client ignores `Cookie` headers; a real server parses each
                    request = request.cookie(Cookie::parse(value.clone()).unwrap());
                } else {
                    request.add_header(Header::new(*name, value.clone()));
                }
            }
            let response = request.dispatch().await;
            (
                response.status().code,
                response.into_string().await.unwrap(),
            )
        }
    }

    fn app(state: &SaTokenState) -> ::rocket::Rocket<::rocket::Build> {
        let config = ::rocket::Config {
            log_level: ::rocket::config::LogLevel::Off,
            ..::rocket::Config::debug_default()
        };
        let routes = routes![open, login, perm, role].with_sa_token(state);
        ::rocket::custom(config).mount("/", routes)
    }

    #[tokio::test]
    async fn conformance() {
        suite::run(async |state| {
            let login = SaCheckLoginMiddleware::new(state.clone());
            let perm = SaCheckPermissionMiddleware::new(state.clone(), "p");
            let role = SaCheckRoleMiddleware::new(state.clone(), "r");
            let client = async |rocket| Client::untracked(rocket).await.unwrap();
            Rocket([
                ("/open", client(app(&state)).await),
                ("/login", client(app(&state).attach(login)).await),
                ("/perm", client(app(&state).attach(perm)).await),
                ("/role", client(app(&state).attach(role)).await),
            ])
        })
        .await;
    }
}

mod warp {
    use ::warp::filters::BoxedFilter;
    use ::warp::reply::Response;
    use ::warp::{Filter, Reply};
    use sa_token_plugin_warp::{
        TokenData, handle_sa_rejection, sa_token_filter, with_auth, with_permission, with_role,
    };

    use super::{App, probe, suite};

    impl App for BoxedFilter<(Response,)> {
        async fn get(
            &self,
            path: &'static str,
            headers: &[(&'static str, String)],
        ) -> (u16, String) {
            let mut request = ::warp::test::request().path(path);
            for (name, value) in headers {
                request = request.header(*name, value);
            }
            let response = request.reply(self).await;
            let body = String::from_utf8(response.body().to_vec()).unwrap();
            (response.status().as_u16(), body)
        }
    }

    #[tokio::test]
    async fn conformance() {
        suite::run(async |state| {
            let context = sa_token_filter(state.clone(), None);
            let run = |auth: TokenData| async move {
                Ok::<_, ::warp::Rejection>(auth.scope(probe()).await.into_response())
            };
            let open = ::warp::path!("open").and(context.clone()).and_then(run);
            let login = ::warp::path!("login")
                .and(with_auth(state.clone()))
                .and(context.clone())
                .and_then(run);
            let perm = ::warp::path!("perm")
                .and(with_permission(state.clone(), "p"))
                .and(context.clone())
                .and_then(run);
            let role = ::warp::path!("role")
                .and(with_role(state, "r"))
                .and(context)
                .and_then(run);
            open.or(login)
                .unify()
                .or(perm)
                .unify()
                .or(role)
                .unify()
                .recover(handle_sa_rejection)
                .map(Reply::into_response)
                .boxed()
        })
        .await;
    }
}

mod tonic {
    use std::convert::Infallible;

    use http::{Request, Response};
    use sa_token_plugin_tonic::{
        SaCheckLoginMiddleware, SaCheckPermissionMiddleware, SaCheckRoleMiddleware,
        SaTokenGrpcLayer,
    };
    use tower_08::util::BoxCloneSyncService;
    use tower_08::{Layer, ServiceExt, service_fn};

    use super::{App, probe, suite};

    type Grpc = BoxCloneSyncService<Request<()>, Response<String>, Infallible>;

    struct Tonic([(&'static str, Grpc); 4]);

    impl App for Tonic {
        async fn get(
            &self,
            path: &'static str,
            headers: &[(&'static str, String)],
        ) -> (u16, String) {
            let (_, service) = self.0.iter().find(|(p, _)| *p == path).unwrap();
            let mut request = Request::post(path);
            for (name, value) in headers {
                request = request.header(*name, value);
            }
            let request = request.body(()).unwrap();
            let response = service.clone().oneshot(request).await.unwrap();
            // gRPC 的错误在 `grpc-status` 里，HTTP 状态码始终是 200
            // gRPC reports errors in `grpc-status`; the HTTP status is always 200
            assert_eq!(response.status(), 200);
            let status = response.headers().get("grpc-status");
            let status = match status.map(|value| value.to_str().unwrap()) {
                None | Some("0") => 200,
                Some("16") => 401,
                Some("7") => 403,
                Some("14") => 503,
                Some(other) => panic!("unexpected grpc-status {other}"),
            };
            (status, response.into_body())
        }
    }

    #[tokio::test]
    async fn conformance() {
        suite::run(async |state| {
            let handler = service_fn(async |_: Request<()>| {
                Ok::<_, Infallible>(Response::new(probe().await))
            });
            let boxed = BoxCloneSyncService::new;
            Tonic([
                (
                    "/open",
                    boxed(SaTokenGrpcLayer::new(state.clone()).layer(handler)),
                ),
                (
                    "/login",
                    boxed(SaCheckLoginMiddleware::new(state.clone()).layer(handler)),
                ),
                (
                    "/perm",
                    boxed(SaCheckPermissionMiddleware::new(state.clone(), "p").layer(handler)),
                ),
                (
                    "/role",
                    boxed(SaCheckRoleMiddleware::new(state, "r").layer(handler)),
                ),
            ])
        })
        .await;
    }
}
