# Mounting by framework

Read only the section you need. `state` = `init_sa_token().await?`, `rules` = `PathAuthConfig` (no path rules: `SaTokenLayer::new(state)`). Import `use sa_token_plugin_<framework>::*;`. Handlers, macros and `StpUtil` are as in SKILL.md unless noted.

"Error" = how a `SaTokenError` `e` becomes a response. For macros and `?`, the handler's error type needs `From<SaTokenError>`.

## axum

SKILL.md step 5. Error: `sa_token_error_response(&e)` → `Response`.

## actix-web

```rust
HttpServer::new(move || {
    App::new()
        .wrap(SaTokenLayer::with_path_auth(state.clone(), rules.clone()))
        .route("/api/me", web::get().to(me))
})
```
Build `state` once, outside the `HttpServer::new` closure. Error: `sa_token_error_response(&e)` → `HttpResponse`, use it in `ResponseError::error_response`, and return its `.status()` from `status_code`. Without an own error type: `.map_err(|e| sa_token_error(&e))?` → `actix_web::Error`.

## poem

```rust
let app = Route::new()
    .at("/api/me", get(me))
    .with(SaTokenLayer::with_path_auth(state, rules)); // use poem::EndpointExt
```
Error: `sa_token_error_response(&e)` → `Response`, for `ResponseError::as_response`; or `.map_err(|e| sa_token_error(&e))?` → `poem::Error`.

## salvo

```rust
let router = Router::new()
    .hoop(SaTokenLayer::with_path_auth(state, rules))
    .push(Router::with_path("api/me").get(me));
```
Error: `sa_token_error_response(res, &e)` writes into `&mut Response`; call it in the error type's `Writer`.

## rocket

```rust
rocket::build()
    .attach(SaTokenLayer::with_path_auth(state.clone(), rules))
    .mount("/api", routes![me].with_sa_token(&state)) // on every mount that uses StpUtil or macros
```
Error: return `Result<_, AuthError>`, it has `From<SaTokenError>`. Login id as a guard: `fn me(id: LoginIdGuard)`, `id.0`.

## warp

```rust
let me = warp::path!("api" / "me")
    .and(sa_check_login_filter(state.clone(), Some(rules)))
    .and_then(me)
    .recover(handle_sa_rejection);

async fn me(token: TokenData) -> Result<String, Rejection> {
    // StpUtil's current-request methods and the macros must run inside `scope`
    let id = token.scope(StpUtil::get_login_id_as_string()).await;
    id.map_err(|e| warp::reject::custom(SaTokenRejection::from(e)))
}
```
Public routes: `sa_token_filter(state, None)`. One permission: `.and(with_permission(state, "user:add"))`.

## tide

```rust
app.with(SaTokenLayer::with_path_auth(state, rules)); // on the outermost app, before the routes
app.at("/api/me").get(me);
```
Error: `Ok(sa_token_error_response(&e))`. A plain `?` on a `SaTokenError` would answer 500.

## gotham

```rust
let (chain, pipelines) = single_pipeline(single_middleware(SaTokenLayer::with_path_auth(state, rules)));
let router = build_router(chain, pipelines, |route| route.get("/api/me").to(me));

fn me(state: State) -> (State, String) {
    let id = LoginIdWrapper::borrow_from(&state).0.clone(); // only on routes that require login
    (state, id)
}
```
Error: `sa_token_error_response(&e)` → `Response<Body>`.

## ntex

```rust
App::new()
    .wrap(SaTokenLayer::with_path_auth(state.clone(), rules.clone()))
    .route("/api/me", web::get().to(me))
```
Error: `.map_err(|e| sa_token_error(&e))?` → `web::Error`.

## tonic

```rust
let rules = PathAuthConfig::new()
    .include(vec!["/**".into()])
    .exclude(vec!["/auth.AuthService/Login".into()]); // /package.Service/Method

Server::builder()
    .layer(SaTokenGrpcLayer::with_path_auth(state, rules))
    .add_service(service)
```
The token travels in the `authorization` metadata. Error: `.map_err(|e| sa_token_status(&e))?` → `Status`.
