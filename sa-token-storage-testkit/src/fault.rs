//! 在指定操作处暂停或失败的包装存储 | A wrapper that pauses or fails chosen operations

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use sa_token_adapter::storage::{
    Capabilities, Expiry, SaStorage, ScanPage, StorageError, StorageResult,
};
use tokio::sync::Semaphore;

/// 可以拦截的操作。由它们推导的方法（如 `set_if_absent`）按底层操作计算。
/// Operations that can be intercepted; derived methods such as `set_if_absent` count as
/// the operation underneath.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    missing_docs,
    reason = "each variant is the `SaStorage` method of the same name"
)]
pub enum Op {
    Get,
    Set,
    Delete,
    Take,
    Swap,
    Expire,
    Ttl,
    ListPush,
    ListRemove,
    ListRange,
    ListLen,
    Scan,
}

/// 一个暂停点。丢弃时自动放行，测试提前失败也不会卡死。
/// A pause point. Dropping it releases the operation, so a failing test cannot hang.
#[derive(Debug)]
pub struct Gate(Arc<GateState>);

#[derive(Debug)]
struct GateState {
    reached: Semaphore,
    released: Semaphore,
}

impl Gate {
    fn new() -> Self {
        Self(Arc::new(GateState {
            reached: Semaphore::new(0),
            released: Semaphore::new(0),
        }))
    }

    /// 等到操作停在这里 | Wait until the operation is parked here
    pub async fn reached(&self) {
        if let Ok(permit) = self.0.reached.acquire().await {
            permit.forget();
        }
    }

    /// 放行 | Let the operation continue
    pub fn release(self) {
        drop(self);
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.0.released.close();
    }
}

impl GateState {
    async fn park(&self) {
        self.reached.add_permits(1);
        // 信号量只会被关闭，因此这里返回 Err 就是放行。
        // The semaphore is only ever closed, so an `Err` is the release signal.
        let _ = self.released.acquire().await;
    }
}

#[derive(Debug, Clone)]
enum Fault {
    PauseBefore(Arc<GateState>),
    PauseAfter(Arc<GateState>),
    FailBefore,
    LoseReply,
}

#[derive(Debug)]
struct Rule {
    op: Op,
    key_part: String,
    fault: Fault,
}

/// 包装任意存储，在匹配的操作上触发**一次**暂停或失败。
///
/// 规则按添加顺序匹配，操作类型相同且键包含 `key_part` 即命中，命中后失效。
/// 用 [`pending`](Self::pending) 确认规则确实触发过，否则测试可能什么都没验证。
///
/// Wraps any storage and pauses or fails a matching operation **once**. Rules match in the
/// order they were added, when the operation is the same and the key contains `key_part`.
/// Check [`pending`](Self::pending) to make sure a rule really fired.
///
/// ```rust,ignore
/// let storage = Arc::new(FaultStorage::new(backend));
/// let gate = storage.pause_after(Op::Get, "token");
/// let renewal = tokio::spawn(renew(storage.clone()));
/// gate.reached().await;         // 续期已读到旧值 | the renewal has read the old value
/// logout(&storage).await;
/// gate.release();
/// assert!(renewal.await?.is_err());
/// ```
pub struct FaultStorage {
    inner: Arc<dyn SaStorage>,
    rules: Mutex<Vec<Rule>>,
}

impl std::fmt::Debug for FaultStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FaultStorage")
            .field("rules", &self.rules)
            .finish_non_exhaustive()
    }
}

impl FaultStorage {
    /// 包装一个存储，初始没有规则 | Wrap a storage, with no rules yet
    pub fn new(inner: Arc<dyn SaStorage>) -> Self {
        Self {
            inner,
            rules: Mutex::new(Vec::new()),
        }
    }

    /// 在操作执行前暂停 | Pause before the operation runs
    pub fn pause_before(&self, op: Op, key_part: &str) -> Gate {
        let gate = Gate::new();
        self.add(op, key_part, Fault::PauseBefore(gate.0.clone()));
        gate
    }

    /// 在操作执行后、返回结果前暂停 | Pause after the operation ran, before it returns
    pub fn pause_after(&self, op: Op, key_part: &str) -> Gate {
        let gate = Gate::new();
        self.add(op, key_part, Fault::PauseAfter(gate.0.clone()));
        gate
    }

    /// 不执行操作，直接返回错误 | Return an error without running the operation
    pub fn fail_before(&self, op: Op, key_part: &str) {
        self.add(op, key_part, Fault::FailBefore);
    }

    /// 执行操作，但返回错误，模拟响应丢失
    /// Run the operation but return an error, as if the reply had been lost
    pub fn lose_reply(&self, op: Op, key_part: &str) {
        self.add(op, key_part, Fault::LoseReply);
    }

    /// 尚未触发的规则数 | Number of rules that have not fired yet
    pub fn pending(&self) -> usize {
        self.lock().len()
    }

    fn add(&self, op: Op, key_part: &str, fault: Fault) {
        self.lock().push(Rule {
            op,
            key_part: key_part.to_string(),
            fault,
        });
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Rule>> {
        self.rules.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn next_fault(&self, op: Op, key: &str) -> Option<Fault> {
        let mut rules = self.lock();
        let index = rules
            .iter()
            .position(|r| r.op == op && key.contains(&r.key_part))?;
        Some(rules.remove(index).fault)
    }

    async fn guard<T: Send>(
        &self,
        op: Op,
        key: &str,
        work: impl Future<Output = StorageResult<T>> + Send,
    ) -> StorageResult<T> {
        let injected = || Err(StorageError::ConnectionError(format!("injected at {op:?}")));
        match self.next_fault(op, key) {
            None => work.await,
            Some(Fault::FailBefore) => injected(),
            Some(Fault::LoseReply) => {
                work.await?;
                injected()
            }
            Some(Fault::PauseBefore(gate)) => {
                gate.park().await;
                work.await
            }
            Some(Fault::PauseAfter(gate)) => {
                let result = work.await;
                gate.park().await;
                result
            }
        }
    }
}

#[async_trait]
impl SaStorage for FaultStorage {
    async fn get(&self, key: &str) -> StorageResult<Option<String>> {
        self.guard(Op::Get, key, self.inner.get(key)).await
    }

    async fn set(&self, key: &str, value: &str, expiry: Expiry) -> StorageResult<()> {
        self.guard(Op::Set, key, self.inner.set(key, value, expiry))
            .await
    }

    async fn delete(&self, key: &str) -> StorageResult<bool> {
        self.guard(Op::Delete, key, self.inner.delete(key)).await
    }

    async fn take(&self, key: &str) -> StorageResult<Option<String>> {
        self.guard(Op::Take, key, self.inner.take(key)).await
    }

    async fn swap(
        &self,
        key: &str,
        expected: Option<&str>,
        new: Option<&str>,
        expiry: Expiry,
    ) -> StorageResult<bool> {
        self.guard(Op::Swap, key, self.inner.swap(key, expected, new, expiry))
            .await
    }

    async fn expire(&self, key: &str, expiry: Expiry) -> StorageResult<bool> {
        self.guard(Op::Expire, key, self.inner.expire(key, expiry))
            .await
    }

    async fn ttl(&self, key: &str) -> StorageResult<Option<Duration>> {
        self.guard(Op::Ttl, key, self.inner.ttl(key)).await
    }

    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn limitation(&self) -> Option<&'static str> {
        self.inner.limitation()
    }

    async fn clear(&self) -> StorageResult<()> {
        self.inner.clear().await
    }

    async fn list_push(
        &self,
        key: &str,
        member: &str,
        unique: bool,
        ttl: Option<Duration>,
    ) -> StorageResult<usize> {
        let work = self.inner.list_push(key, member, unique, ttl);
        self.guard(Op::ListPush, key, work).await
    }

    async fn list_remove(&self, key: &str, member: &str) -> StorageResult<bool> {
        self.guard(Op::ListRemove, key, self.inner.list_remove(key, member))
            .await
    }

    async fn list_range(
        &self,
        key: &str,
        start: usize,
        limit: Option<usize>,
    ) -> StorageResult<Vec<String>> {
        let work = self.inner.list_range(key, start, limit);
        self.guard(Op::ListRange, key, work).await
    }

    async fn list_len(&self, key: &str) -> StorageResult<usize> {
        self.guard(Op::ListLen, key, self.inner.list_len(key)).await
    }

    async fn scan(&self, pattern: &str, cursor: u64, limit: usize) -> StorageResult<ScanPage> {
        let work = self.inner.scan(pattern, cursor, limit);
        self.guard(Op::Scan, pattern, work).await
    }
}
