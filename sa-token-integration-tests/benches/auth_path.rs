//! 单个请求鉴权路径的耗时，不含 Web 框架和网络：
//! `cargo bench -p sa-token-integration-tests --bench auth_path`
//!
//! 每个场景取多轮的中位数。内存存储几乎不耗时，因此结果只反映框架自身的开销；使用 Redis 时，
//! 主要成本是读取次数，由 `tests/acceptance.rs` 断言。
//!
//! Time of the authentication path of one request, without a web framework or network. Each
//! scenario reports the median of several rounds. Memory storage costs next to nothing, so this
//! shows the framework's own overhead; with Redis the number of reads dominates, which
//! `tests/acceptance.rs` asserts.

#![allow(
    clippy::unwrap_used,
    clippy::print_stdout,
    clippy::indexing_slicing,
    missing_docs,
    reason = "a benchmark prints its results and fails by panicking"
)]

use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use sa_token_adapter::context::SaRequest;
use sa_token_core::router::{PathAuthConfig, run_auth_flow};
use sa_token_core::{SaTokenConfig, SaTokenError, SaTokenManager};
use sa_token_plugin_axum::{sa_check_login, sa_check_permission};
use sa_token_storage_memory::MemoryStorage;

const ROUNDS: usize = 15;
const REQUESTS: u32 = 10_000;

struct Req(Option<String>);

impl SaRequest for Req {
    fn get_header(&self, name: &str) -> Option<String> {
        self.0.clone().filter(|_| name == "sa-token")
    }
    fn get_cookie(&self, _: &str) -> Option<String> {
        None
    }
    fn get_param(&self, _: &str) -> Option<String> {
        None
    }
    fn get_path(&self) -> String {
        "/api/docs/42".into()
    }
    fn get_method(&self) -> String {
        "GET".into()
    }
}

#[sa_check_login]
async fn login_only() -> Result<(), SaTokenError> {
    Ok(())
}

#[sa_check_login]
#[sa_check_permission("doc:read")]
async fn login_and_permission() -> Result<(), SaTokenError> {
    Ok(())
}

async fn measure(name: &str, request: impl AsyncFn()) {
    let mut rounds = Vec::with_capacity(ROUNDS);
    // 第一轮用于预热 | The first round warms up
    for round in 0..=ROUNDS {
        let start = Instant::now();
        for _ in 0..REQUESTS {
            request().await;
        }
        if round > 0 {
            rounds.push(start.elapsed() / REQUESTS);
        }
    }
    rounds.sort_unstable();
    println!("{name:<28}{:>8} ns", rounds[ROUNDS / 2].as_nanos());
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let manager: SaTokenManager = SaTokenConfig::builder()
        .storage(Arc::new(MemoryStorage::new()))
        .build();
    let token = manager.login("u1").await.unwrap();
    manager
        .set_permissions("u1", vec!["doc:read".into()])
        .await
        .unwrap();
    let signed_in = Req(Some(token.to_string()));
    let anonymous = Req(None);
    let rules = PathAuthConfig::new()
        .include(vec!["/api/**".into(), "/admin/**".into()])
        .exclude(vec!["/api/login".into(), "/api/public/**".into()]);
    let (manager, rules) = (&manager, Some(&rules));

    measure("anonymous", async || {
        black_box(run_auth_flow(&anonymous, manager, None).await);
    })
    .await;
    measure("middleware", async || {
        black_box(run_auth_flow(&signed_in, manager, None).await);
    })
    .await;
    measure("middleware + path rules", async || {
        black_box(run_auth_flow(&signed_in, manager, rules).await);
    })
    .await;
    measure("+ login macro", async || {
        let flow = run_auth_flow(&signed_in, manager, None).await;
        flow.run(login_only()).await.unwrap();
    })
    .await;
    measure("+ login, permission macros", async || {
        let flow = run_auth_flow(&signed_in, manager, None).await;
        flow.run(login_and_permission()).await.unwrap();
    })
    .await;
}
