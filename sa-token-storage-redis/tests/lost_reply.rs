//! 响应丢失时，非幂等操作必须报错而不是重试；需要 `REDIS_URL`。
//!
//! 用一个本地代理转发流量，并在 Redis 已执行命令后切断连接。
//!
//! When a reply is lost, non-idempotent operations must report an error instead of
//! retrying. A local proxy forwards the traffic and cuts the connection after Redis has
//! executed the command. Needs `REDIS_URL`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers fail by panicking"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use redis::IntoConnectionInfo;
use sa_token_adapter::storage::{Expiry, SaStorage};
use sa_token_storage_redis::RedisStorage;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct Setup {
    /// 经过代理的连接 | Goes through the proxy
    flaky: RedisStorage,
    /// 直连 Redis，用来查看真实状态 | Talks to Redis directly to see the real state
    direct: RedisStorage,
    drop_next_reply: Arc<AtomicBool>,
}

impl Setup {
    async fn new(name: &str) -> Self {
        let url = std::env::var("REDIS_URL").expect("REDIS_URL");
        let info = url.as_str().into_connection_info().expect("valid url");
        let redis::ConnectionAddr::Tcp(host, port) = info.addr().clone() else {
            panic!("REDIS_URL must be a plain TCP address");
        };
        let drop_next_reply = Arc::new(AtomicBool::new(false));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_url = format!("redis://{}/", listener.local_addr().unwrap());
        tokio::spawn(proxy(listener, (host, port), drop_next_reply.clone()));

        let prefix = format!("sa-lost:{}:{name}:", std::process::id());
        Self {
            flaky: RedisStorage::new_with_pool(&proxy_url, &prefix, 1)
                .await
                .unwrap(),
            direct: RedisStorage::new_with_pool(&url, &prefix, 1).await.unwrap(),
            drop_next_reply,
        }
    }

    fn lose_next_reply(&self) {
        self.drop_next_reply.store(true, Ordering::SeqCst);
    }

    fn assert_reply_was_lost(&self) {
        assert!(!self.drop_next_reply.load(Ordering::SeqCst));
    }
}

async fn proxy(listener: TcpListener, target: (String, u16), drop_next: Arc<AtomicBool>) {
    while let Ok((client, _)) = listener.accept().await {
        let server = TcpStream::connect((target.0.as_str(), target.1))
            .await
            .unwrap();
        let drop_next = drop_next.clone();
        tokio::spawn(async move {
            let (mut client_rx, mut client_tx) = client.into_split();
            let (mut server_rx, mut server_tx) = server.into_split();
            let upstream =
                tokio::spawn(async move { tokio::io::copy(&mut client_rx, &mut server_tx).await });
            let mut buffer = vec![0u8; 16 * 1024];
            while let Ok(n @ 1..) = server_rx.read(&mut buffer).await {
                if drop_next.swap(false, Ordering::SeqCst)
                    || client_tx.write_all(&buffer[..n]).await.is_err()
                {
                    break;
                }
            }
            upstream.abort();
        });
    }
}

#[tokio::test]
#[ignore = "requires REDIS_URL"]
async fn non_idempotent_operations_run_once_and_report_the_error() {
    let t = Setup::new("once").await;
    // 先各执行一次，让脚本缓存到 Redis | Run each once so that Redis has the scripts
    assert!(
        t.flaky
            .swap("k", None, Some("0"), Expiry::Never)
            .await
            .unwrap()
    );
    assert_eq!(t.flaky.take("k").await.unwrap().as_deref(), Some("0"));

    t.lose_next_reply();
    let swapped = t.flaky.swap("k", None, Some("1"), Expiry::Never).await;
    t.assert_reply_was_lost();
    assert!(
        swapped.is_err(),
        "a retry would answer Ok(false): {swapped:?}"
    );
    assert_eq!(t.direct.get("k").await.unwrap().as_deref(), Some("1"));

    t.lose_next_reply();
    let taken = until_reconnected(&t, "k").await;
    assert!(taken.is_err(), "a retry would answer Ok(None): {taken:?}");
    assert_eq!(t.direct.get("k").await.unwrap(), None);

    assert_eq!(t.flaky.incr("n").await.unwrap(), 1);
    t.lose_next_reply();
    assert!(t.flaky.incr("n").await.is_err());
    assert_eq!(t.direct.take("n").await.unwrap().as_deref(), Some("2"));
}

/// 重连后的第一次响应可能属于握手，因此先确认连接可用再切断。
/// The first reply after a reconnect may belong to the handshake, so get the
/// connection working again before cutting it.
async fn until_reconnected(
    t: &Setup,
    key: &str,
) -> sa_token_adapter::storage::StorageResult<Option<String>> {
    t.drop_next_reply.store(false, Ordering::SeqCst);
    for _ in 0..50 {
        if t.flaky.get(key).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    t.lose_next_reply();
    let result = t.flaky.take(key).await;
    t.assert_reply_was_lost();
    // 恢复连接，供后续步骤使用 | Recover for the next step
    for _ in 0..50 {
        if t.flaky.get(key).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    result
}

#[tokio::test]
#[ignore = "requires REDIS_URL"]
async fn idempotent_operations_are_retried() {
    let t = Setup::new("retry").await;
    t.lose_next_reply();
    t.flaky.set("k", "v", Expiry::Never).await.unwrap();
    t.assert_reply_was_lost();
    assert_eq!(t.direct.take("k").await.unwrap().as_deref(), Some("v"));
}
