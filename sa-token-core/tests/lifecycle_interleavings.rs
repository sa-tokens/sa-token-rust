//! 并发与崩溃的确定性测试，逐行对应架构方案 5.5 的表格。
//!
//! 每个测试把一个操作停在指定的存储调用上，让另一个操作先完成，再放行；“崩溃”用中止停住
//! 的任务模拟。
//!
//! Deterministic tests of concurrency and crashes, one per row of table 5.5 in the
//! architecture plan. An operation is parked at a chosen storage call while another one runs;
//! a crash is simulated by aborting the parked task.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers fail by panicking"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use sa_token_adapter::storage::SaStorage;
use sa_token_core::config::ReplacedLoginExitMode;
use sa_token_core::{
    IssuedLogin, LifecycleHook, LoginRequest, LoginSnapshot, RevokeReason, SaTokenConfig,
    SaTokenError, SaTokenManager, SaTokenResult, TokenValue,
};
use sa_token_storage_memory::MemoryStorage;
use sa_token_storage_testkit::{FaultStorage, Gate, Op};
use tokio::task::JoinHandle;

const USER: &str = "u1";

struct World {
    storage: Arc<FaultStorage>,
    mgr: SaTokenManager,
}

impl World {
    fn new(change: impl FnOnce(&mut SaTokenConfig)) -> Self {
        let mut config = SaTokenConfig::builder()
            .timeout(3600)
            .enable_refresh_token(true)
            .build_config();
        change(&mut config);
        let storage = Arc::new(FaultStorage::new(Arc::new(MemoryStorage::new())));
        let mgr = SaTokenManager::new(storage.clone(), config);
        Self { storage, mgr }
    }

    fn token_key(&self, token: &str) -> String {
        self.mgr.keys().token_info(token)
    }

    fn account_key(&self) -> String {
        self.mgr.keys().account_record("default", USER)
    }

    async fn login(&self, token: &str) -> SaTokenResult<IssuedLogin> {
        login(self.mgr.clone(), USER, token).await
    }

    fn spawn_login(&self, token: &'static str) -> JoinHandle<SaTokenResult<IssuedLogin>> {
        tokio::spawn(login(self.mgr.clone(), USER, token))
    }

    fn spawn_refresh(&self, refresh: &str) -> JoinHandle<SaTokenResult<IssuedLogin>> {
        let (mgr, refresh) = (self.mgr.clone(), refresh.to_string());
        tokio::spawn(async move { mgr.refresh(&refresh).await })
    }

    fn spawn_kick(&self) -> JoinHandle<SaTokenResult<()>> {
        let mgr = self.mgr.clone();
        tokio::spawn(async move { mgr.kick_out("default", USER).await })
    }

    async fn is_valid(&self, token: &str) -> bool {
        self.mgr.is_valid(&TokenValue::new(token)).await
    }

    /// 登记的登录必须与有效 token 一一对应 | Registered logins must match valid tokens exactly
    async fn assert_logins(&self, expected: &[&str]) {
        let registered: Vec<String> = self
            .mgr
            .get_terminal_list("default", USER, None)
            .await
            .unwrap()
            .into_iter()
            .map(|t| t.token_value)
            .collect();
        assert_eq!(registered, expected);
        for token in expected {
            assert!(self.is_valid(token).await, "{token} must be valid");
        }
        assert_eq!(self.storage.pending(), 0, "every fault must have fired");
    }
}

async fn login(mgr: SaTokenManager, user: &str, token: &str) -> SaTokenResult<IssuedLogin> {
    mgr.issue(LoginRequest::new(user).preset_token(token)).await
}

async fn crash<T>(gate: Gate, task: JoinHandle<T>) {
    gate.reached().await;
    task.abort();
    assert!(task.await.is_err_and(|e| e.is_cancelled()));
    gate.release();
}

#[tokio::test]
async fn kick_before_the_token_is_written_fails_the_login() {
    let w = World::new(|_| {});
    let gate = w.storage.pause_before(Op::Swap, &w.token_key("new"));
    let task = w.spawn_login("new");
    gate.reached().await;
    w.mgr.kick_out("default", USER).await.unwrap();
    gate.release();

    let error = task.await.unwrap().unwrap_err();
    assert!(matches!(error, SaTokenError::AccountKickedOut), "{error}");
    assert!(!w.is_valid("new").await);
    w.assert_logins(&[]).await;
}

#[tokio::test]
async fn crash_after_the_commit_leaves_no_usable_token_and_no_occupied_slot() {
    let w = World::new(|c| c.session.max_login_count = 1);
    let gate = w.storage.pause_before(Op::Swap, &w.token_key("lost"));
    crash(gate, w.spawn_login("lost")).await;
    assert!(!w.is_valid("lost").await);

    w.login("next").await.unwrap();
    w.assert_logins(&["next"]).await;
}

#[tokio::test]
async fn renewal_does_not_resurrect_a_logged_out_token() {
    let w = World::new(|c| {
        c.token.auto_renew = true;
        c.token.renew_threshold = -1;
    });
    let token = w.login("t").await.unwrap().token().clone();
    let gate = w.storage.pause_after(Op::Get, &w.token_key("t"));
    let (mgr, renewed) = (w.mgr.clone(), token.clone());
    let task = tokio::spawn(async move { mgr.authenticate(&renewed).await });
    gate.reached().await;
    w.mgr.logout(&token).await.unwrap();
    gate.release();

    assert!(task.await.unwrap().is_err());
    assert!(!w.is_valid("t").await);
    w.assert_logins(&[]).await;
}

#[tokio::test]
async fn renewal_of_an_unregistered_token_invalidates_it() {
    let w = World::new(|_| {});
    let token = w.login("t").await.unwrap().token().clone();
    w.storage.delete(&w.account_key()).await.unwrap();

    let error = w.mgr.renew_timeout(&token, 360_000).await.unwrap_err();
    assert!(matches!(error, SaTokenError::TokenNotFound), "{error}");
    assert!(!w.is_valid("t").await);
}

#[tokio::test]
async fn kick_committed_before_a_refresh_defeats_it() {
    let w = World::new(|_| {});
    let refresh = w
        .login("t")
        .await
        .unwrap()
        .refresh_token()
        .unwrap()
        .to_string();
    let gate = w.storage.pause_before(Op::Swap, &w.account_key());
    let task = w.spawn_refresh(&refresh);
    gate.reached().await;
    w.mgr.kick_out("default", USER).await.unwrap();
    gate.release();

    assert!(task.await.unwrap().is_err());
    assert!(w.mgr.refresh(&refresh).await.is_err());
    w.assert_logins(&[]).await;
}

#[tokio::test]
async fn kick_after_a_refresh_commits_also_revokes_the_new_token() {
    let w = World::new(|_| {});
    let refresh = w
        .login("t")
        .await
        .unwrap()
        .refresh_token()
        .unwrap()
        .to_string();
    let gate = w.storage.pause_before(Op::Swap, &w.account_key());
    let kick = w.spawn_kick();
    gate.reached().await;
    let new = w.mgr.refresh(&refresh).await.unwrap().token().to_string();
    assert!(w.is_valid(&new).await);
    gate.release();

    kick.await.unwrap().unwrap();
    assert!(!w.is_valid(&new).await);
    w.assert_logins(&[]).await;
}

#[tokio::test]
async fn refresh_can_be_retried_after_crashing_behind_the_tombstone() {
    let w = World::new(|_| {});
    let refresh = w
        .login("t")
        .await
        .unwrap()
        .refresh_token()
        .unwrap()
        .to_string();
    let gate = w.storage.pause_after(Op::Swap, &w.token_key("t"));
    crash(gate, w.spawn_refresh(&refresh)).await;
    assert!(!w.is_valid("t").await);

    let new = w.mgr.refresh(&refresh).await.unwrap().token().to_string();
    w.assert_logins(&[&new]).await;
}

#[tokio::test]
async fn refresh_can_be_retried_after_crashing_behind_the_commit() {
    let w = World::new(|_| {});
    let refresh = w
        .login("t")
        .await
        .unwrap()
        .refresh_token()
        .unwrap()
        .to_string();
    let gate = w.storage.pause_after(Op::Swap, &w.account_key());
    crash(gate, w.spawn_refresh(&refresh)).await;

    let new = w.mgr.refresh(&refresh).await.unwrap().token().to_string();
    w.assert_logins(&[&new]).await;
}

#[tokio::test]
async fn the_later_of_two_concurrent_refreshes_wins() {
    let w = World::new(|_| {});
    let refresh = w
        .login("t")
        .await
        .unwrap()
        .refresh_token()
        .unwrap()
        .to_string();
    let gate = w.storage.pause_before(Op::Swap, &w.account_key());
    let task = w.spawn_refresh(&refresh);
    gate.reached().await;
    let first = w.mgr.refresh(&refresh).await.unwrap().token().to_string();
    gate.release();

    let second = task.await.unwrap().unwrap().token().to_string();
    assert!(!w.is_valid(&first).await);
    w.assert_logins(&[&second]).await;
}

#[tokio::test]
async fn exclusive_logins_racing_leave_exactly_one() {
    let w = World::new(|c| c.session.concurrent = false);
    let gate = w.storage.pause_before(Op::Swap, &w.account_key());
    let task = w.spawn_login("a");
    gate.reached().await;
    w.login("b").await.unwrap();
    gate.release();

    task.await.unwrap().unwrap();
    assert!(!w.is_valid("b").await);
    w.assert_logins(&["a"]).await;
}

#[tokio::test]
async fn exclusive_login_that_loses_the_race_is_refused_when_so_configured() {
    let w = World::new(|c| {
        c.session.concurrent = false;
        c.session.replaced_login_exit_mode = ReplacedLoginExitMode::NewDevice;
    });
    let gate = w.storage.pause_before(Op::Swap, &w.account_key());
    let task = w.spawn_login("a");
    gate.reached().await;
    w.login("b").await.unwrap();
    gate.release();

    let error = task.await.unwrap().unwrap_err();
    assert!(matches!(error, SaTokenError::AccountReplaced), "{error}");
    w.assert_logins(&["b"]).await;
}

#[tokio::test]
async fn a_preset_token_cannot_take_over_another_account() {
    let w = World::new(|_| {});
    w.login("same").await.unwrap();
    assert!(login(w.mgr.clone(), "u2", "same").await.is_err());

    let info = w
        .mgr
        .get_token_info(&TokenValue::new("same"))
        .await
        .unwrap();
    assert_eq!(info.login_id.as_ref(), USER);
    let other = w
        .mgr
        .get_terminal_list("default", "u2", None)
        .await
        .unwrap();
    assert!(other.is_empty());
    w.assert_logins(&["same"]).await;
}

#[tokio::test]
async fn a_login_cleaned_up_before_writing_its_token_fails() {
    let w = World::new(|c| {
        c.session.max_login_count = 1;
        c.session.enable_refresh_token = false;
    });
    let gate = w.storage.pause_before(Op::Swap, &w.token_key("slow"));
    let task = w.spawn_login("slow");
    gate.reached().await;
    w.login("fast").await.unwrap();
    gate.release();

    assert!(task.await.unwrap().is_err());
    assert!(!w.is_valid("slow").await);
    w.assert_logins(&["fast"]).await;
}

#[tokio::test]
async fn an_expired_login_does_not_block_a_new_one() {
    let w = World::new(|c| {
        c.session.concurrent = false;
        c.session.replaced_login_exit_mode = ReplacedLoginExitMode::NewDevice;
        c.session.enable_refresh_token = false;
    });
    w.login("old").await.unwrap();
    w.storage.delete(&w.token_key("old")).await.unwrap();

    w.login("new").await.unwrap();
    w.assert_logins(&["new"]).await;
}

#[tokio::test]
async fn a_ban_during_login_is_noticed_after_the_token_is_written() {
    let w = World::new(|_| {});
    let write = w.storage.pause_before(Op::Swap, &w.token_key("t"));
    let task = w.spawn_login("t");
    write.reached().await;
    // 封禁记录已写入，但还没来得及撤销登录 | The ban is recorded but has not revoked anything
    let mark = w.storage.pause_before(Op::Swap, &w.account_key());
    let mgr = w.mgr.clone();
    let ban = tokio::spawn(async move { mgr.disable(USER, 600).await });
    mark.reached().await;
    write.release();

    let error = task.await.unwrap().unwrap_err();
    assert!(
        matches!(
            error,
            SaTokenError::DisableService { .. } | SaTokenError::AccountBanned(_)
        ),
        "{error}"
    );
    mark.release();
    ban.await.unwrap().unwrap();
    assert!(!w.is_valid("t").await);
    w.assert_logins(&[]).await;
}

#[tokio::test]
async fn a_failed_tombstone_prevents_the_replacing_login() {
    let w = World::new(|c| c.session.concurrent = false);
    w.login("old").await.unwrap();
    // 存储访问层会重试几次，全部失败才算失败 | The access layer retries a few times
    for _ in 0..3 {
        w.storage.fail_before(Op::Swap, &w.token_key("old"));
    }
    assert!(w.login("new").await.is_err());
    assert!(!w.is_valid("new").await);

    w.login("retry").await.unwrap();
    assert!(!w.is_valid("old").await);
    w.assert_logins(&["retry"]).await;
}

#[tokio::test]
async fn an_interrupted_kick_is_finished_by_the_next_login() {
    let w = World::new(|_| {});
    let refresh = w
        .login("t")
        .await
        .unwrap()
        .refresh_token()
        .unwrap()
        .to_string();
    let gate = w.storage.pause_before(Op::Swap, &w.token_key("t"));
    crash(gate, w.spawn_kick()).await;
    // 方案 14.3 接受的窗口：墓碑写入前 access token 仍有效
    // The window accepted in 14.3: the access token works until its tombstone is written
    assert!(w.is_valid("t").await);

    assert!(w.mgr.refresh(&refresh).await.is_err());
    assert!(!w.is_valid("t").await, "the refused refresh repairs it");
    w.login("next").await.unwrap();
    w.assert_logins(&["next"]).await;
}

#[tokio::test]
async fn lost_replies_do_not_break_a_login() {
    let w = World::new(|_| {});
    w.storage.lose_reply(Op::Swap, &w.account_key());
    w.storage.lose_reply(Op::Swap, &w.token_key("t"));
    w.login("t").await.unwrap();
    w.assert_logins(&["t"]).await;
}

#[tokio::test]
async fn reusing_a_rotated_refresh_token_ends_the_login() {
    let w = World::new(|c| c.session.rotate_refresh_token = true);
    let first = w
        .login("t")
        .await
        .unwrap()
        .refresh_token()
        .unwrap()
        .to_string();
    let next = w.mgr.refresh(&first).await.unwrap();
    let second = next.refresh_token().unwrap().to_string();
    assert_ne!(first, second);

    let error = w.mgr.refresh(&first).await.unwrap_err();
    assert!(matches!(error, SaTokenError::RefreshTokenReused), "{error}");
    assert!(!w.is_valid(next.token().as_str()).await);
    assert!(w.mgr.refresh(&second).await.is_err());
    w.assert_logins(&[]).await;
}

#[derive(Default)]
struct Counter {
    issued: AtomicUsize,
    revoked: AtomicUsize,
}

#[async_trait::async_trait]
impl LifecycleHook for Counter {
    async fn on_issued(&self, _login: &LoginSnapshot) -> SaTokenResult<()> {
        self.issued.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn on_revoked(&self, _login: &LoginSnapshot, _reason: RevokeReason) -> SaTokenResult<()> {
        self.revoked.fetch_add(1, Ordering::SeqCst);
        Err(SaTokenError::InternalError(
            "hook failures are ignored".into(),
        ))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_revocations_are_announced_once() {
    let counter = Arc::new(Counter::default());
    let mgr = SaTokenConfig::builder()
        .storage(Arc::new(MemoryStorage::new()))
        .hook(counter.clone())
        .try_build_local()
        .unwrap();
    for _ in 0..20 {
        let token = mgr.login(USER).await.unwrap();
        let tasks: Vec<_> = (0..6)
            .map(|i| {
                let (mgr, token) = (mgr.clone(), token.clone());
                tokio::spawn(async move {
                    if i % 2 == 0 {
                        mgr.kick_out("default", USER).await
                    } else {
                        mgr.logout(&token).await
                    }
                })
            })
            .collect();
        for task in tasks {
            task.await.unwrap().unwrap();
        }
    }
    assert_eq!(counter.issued.load(Ordering::SeqCst), 20);
    assert_eq!(counter.revoked.load(Ordering::SeqCst), 20);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_logins_always_match_the_registered_ones() {
    for round in 0..50 {
        let w = World::new(|c| {
            c.session.max_login_count = if round % 2 == 0 { -1 } else { 5 };
        });
        let tasks: Vec<_> = (0..16)
            .map(|_| {
                let mgr = w.mgr.clone();
                tokio::spawn(async move { mgr.login(USER).await })
            })
            .collect();
        let mut tokens = Vec::new();
        for task in tasks {
            // 被更晚的登录挤下线时，登录本身可能报错 | May fail when evicted by a later login
            tokens.extend(task.await.unwrap());
        }
        let mut valid = 0;
        for token in &tokens {
            valid += usize::from(w.mgr.is_valid(token).await);
        }
        let registered = w
            .mgr
            .get_terminal_list("default", USER, None)
            .await
            .unwrap();
        assert_eq!(registered.len(), valid, "round {round}");
        assert_eq!(valid, if round % 2 == 0 { 16 } else { 5 }, "round {round}");
    }
}
