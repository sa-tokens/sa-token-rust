// Author: 金书记
//
//! 路径鉴权示例 | Path-auth example
//!
//! 演示 `PathAuthConfig`、Ant 路径匹配、`run_auth_flow`。
//! Demonstrates `PathAuthConfig`, Ant-style matching, `run_auth_flow`.
//!
//! 运行 | Run:
//! ```bash
//! cargo run --example path_auth_example
//! ```
//!
//! Web 框架中请用 `SaTokenLayer::with_path_auth` / `SaTokenMiddleware::with_path_auth`，
//! 公开路由写在 `exclude` 里，或用 `#[sa_ignore("/完整/路由/路径")]`。
//! In Web apps use `with_path_auth`; list public routes in `exclude` or use
//! `#[sa_ignore("/full/route/path")]`.

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::collections::HashMap;
use std::sync::Arc;

use sa_token_adapter::context::SaRequest;
use sa_token_core::{
    SaTokenConfig, StpUtil,
    router::{PathAuthConfig, match_path, need_auth, run_auth_flow},
};
use sa_token_macro::sa_ignore;
use sa_token_storage_memory::MemoryStorage;

/// 简易请求桩，模拟 Header / Cookie / Query | Minimal `SaRequest` stub
struct DemoRequest {
    headers: HashMap<String, String>,
    cookies: HashMap<String, String>,
    params: HashMap<String, String>,
    path: String,
    method: String,
}

impl DemoRequest {
    fn get(path: &str) -> Self {
        Self {
            headers: HashMap::new(),
            cookies: HashMap::new(),
            params: HashMap::new(),
            path: path.to_string(),
            method: "GET".to_string(),
        }
    }

    fn post(path: &str) -> Self {
        Self {
            method: "POST".to_string(),
            ..Self::get(path)
        }
    }

    fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.insert(name.to_string(), value.to_string());
        self
    }
}

impl SaRequest for DemoRequest {
    fn get_header(&self, name: &str) -> Option<String> {
        self.headers.get(name).cloned()
    }

    fn get_cookie(&self, name: &str) -> Option<String> {
        self.cookies.get(name).cloned()
    }

    fn get_param(&self, name: &str) -> Option<String> {
        self.params.get(name).cloned()
    }

    fn get_path(&self) -> String {
        self.path.clone()
    }

    fn get_method(&self) -> String {
        self.method.clone()
    }
}

/// 路由免登录：写完整的路由路径，只放行 POST
/// Exempt a route: give the full route path; only POST is exempt
#[sa_ignore("/api/{id}/user/login", method = "POST")]
async fn tenant_login() -> &'static str {
    "ok"
}

fn print_section(title: &str) {
    println!("\n{}", "=".repeat(60));
    println!("{title}");
    println!("{}", "=".repeat(60));
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("sa-token path-auth example | 路径鉴权示例\n");

    // ------------------------------------------------------------------
    // 1. Ant 风格匹配 | Ant-style matching
    // ------------------------------------------------------------------
    print_section("1. match_path / need_auth");

    let cases = [
        ("/api/user", "/api/**", true),
        ("/api/user/profile", "/api/*", false),
        ("/api/user", "/api/*", true),
        ("/page.html", "*.html", true),
        ("/health", "/**", true),
        // 中间的 `**` 代表任意多段 | `**` in the middle stands for any number of segments
        ("/api/1/user/login", "/api/**/user/**", true),
        ("/user/42", "/user/{id}", true),
        ("/user/42/edit", "/user/{id}", false),
        ("/places", "/pl*", true),
    ];
    for (path, pattern, expect) in cases {
        let hit = match_path(path, pattern);
        println!("  match_path({path:?}, {pattern:?}) = {hit} (expect {expect})");
        assert_eq!(hit, expect);
    }

    let include = ["/api/**"];
    let exclude = ["/api/login", "/api/public/**"];
    for path in ["/api/user", "/api/login", "/api/public/info", "/health"] {
        let need = need_auth(path, &include, &exclude);
        println!("  need_auth({path:?}) = {need}");
    }

    // ------------------------------------------------------------------
    // 2. PathAuthConfig + 登录 | PathAuthConfig + login
    // ------------------------------------------------------------------
    print_section("2. PathAuthConfig + StpUtil::login");

    let manager = SaTokenConfig::builder()
        .storage(Arc::new(MemoryStorage::new()))
        .token_name("sa-token")
        .timeout(3600)
        .try_build()?;

    let path_cfg = PathAuthConfig::new()
        .include(vec!["/**".into()])
        .exclude(vec![
            "/health".into(),
            "/api/login".into(),
            "/public/**".into(),
        ])
        .validator(|login_id| !login_id.is_empty());

    println!("  /health     need_auth = {}", path_cfg.check("/health"));
    println!("  /api/login  need_auth = {}", path_cfg.check("/api/login"));
    println!("  /api/me     need_auth = {}", path_cfg.check("/api/me"));
    println!("  /public/a   need_auth = {}", path_cfg.check("/public/a"));

    let token = StpUtil::login("user_10001").await?;
    println!("  logged in as user_10001, token = {token}");

    // ------------------------------------------------------------------
    // 3. run_auth_flow：模拟 HTTP Header | run_auth_flow via header
    // ------------------------------------------------------------------
    print_section("3. run_auth_flow (header sa-token)");

    let req_ok = DemoRequest::get("/api/me").with_header("sa-token", token.as_str());
    let flow_ok = run_auth_flow(&req_ok, &manager, Some(&path_cfg)).await;
    println!(
        "  with valid header: should_reject={}, login_id={:?}",
        flow_ok.should_reject(),
        flow_ok.login_id
    );

    let req_anon = DemoRequest::get("/api/me");
    let flow_anon = run_auth_flow(&req_anon, &manager, Some(&path_cfg)).await;
    println!(
        "  without header:    should_reject={} (middleware would return 401)",
        flow_anon.should_reject()
    );

    let req_public = DemoRequest::get("/api/login");
    let flow_public = run_auth_flow(&req_public, &manager, Some(&path_cfg)).await;
    println!(
        "  /api/login exclude: should_reject={}",
        flow_public.should_reject()
    );

    // path_config = None：有 token 则填充上下文，不按路径拒绝
    // None: validate token when present; never reject by path
    let req_optional = DemoRequest::get("/anything").with_header("sa-token", token.as_str());
    let flow_optional = run_auth_flow(&req_optional, &manager, None).await;
    println!(
        "  path_config=None:   should_reject={}, login_id={:?}",
        flow_optional.should_reject(),
        flow_optional.login_id
    );

    // ------------------------------------------------------------------
    // 4. #[sa_ignore]：在处理函数上声明免登录 | Exempt a route on its handler
    // ------------------------------------------------------------------
    print_section("4. #[sa_ignore]");

    println!("  handler returns {:?}", tenant_login().await);
    for (request, rejected) in [
        (DemoRequest::post("/api/1/user/login"), false),
        (DemoRequest::get("/api/1/user/login"), true),
    ] {
        let flow = run_auth_flow(&request, &manager, Some(&path_cfg)).await;
        println!(
            "  {} {}: should_reject={}",
            request.method,
            request.path,
            flow.should_reject()
        );
        assert_eq!(flow.should_reject(), rejected);
    }

    println!("\nDone. Tip: in Axum use SaTokenLayer::with_path_auth(state, path_cfg).");
    Ok(())
}
