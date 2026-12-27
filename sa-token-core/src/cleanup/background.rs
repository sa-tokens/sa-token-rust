//! 可选的定时清理，默认关闭 | Optional periodic cleanup, off by default

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::watch;
use tokio::time::{self, MissedTickBehavior};

use crate::error::SaTokenResult;
use crate::nonce::NonceManager;

/// 一项定期执行的清理 | A piece of cleanup that runs periodically
#[async_trait]
pub trait CleanupTask: Send + Sync {
    /// 用于日志的名称 | Name used in logs
    fn name(&self) -> &str;

    /// 执行一次；失败只记日志，下个周期再试 | Run once; failures are logged and retried next time
    async fn run(&self) -> SaTokenResult<()>;
}

#[async_trait]
impl CleanupTask for NonceManager {
    fn name(&self) -> &'static str {
        "nonce"
    }

    async fn run(&self) -> SaTokenResult<()> {
        self.cleanup_expired().await.map(drop)
    }
}

/// 清理设置 | Cleanup settings
#[derive(Clone)]
#[non_exhaustive]
pub struct CleanupConfig {
    /// 总开关，默认关闭 | Master switch, off by default
    pub enabled: bool,
    /// 两次清理的间隔，默认 5 分钟；为零时按 1 毫秒处理
    /// Interval between runs, 5 minutes by default; zero counts as one millisecond
    pub interval: Duration,
    /// 是否清理 nonce，默认开启 | Whether to clean up nonces, on by default
    pub cleanup_nonce: bool,
    tasks: Vec<Arc<dyn CleanupTask>>,
}

impl std::fmt::Debug for CleanupConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<_> = self.tasks.iter().map(|t| t.name()).collect();
        f.debug_struct("CleanupConfig")
            .field("enabled", &self.enabled)
            .field("interval", &self.interval)
            .field("cleanup_nonce", &self.cleanup_nonce)
            .field("tasks", &names)
            .finish()
    }
}

impl Default for CleanupConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval: Duration::from_mins(5),
            cleanup_nonce: true,
            tasks: Vec::new(),
        }
    }
}

impl CleanupConfig {
    /// 已开启的设置，按给定间隔执行 | Enabled settings with the given interval
    #[must_use]
    pub fn every(interval: Duration) -> Self {
        Self {
            enabled: true,
            interval,
            ..Self::default()
        }
    }

    /// 追加一项清理，例如在线用户管理器 | Add a task, such as an online-user manager
    #[must_use]
    pub fn task(mut self, task: Arc<dyn CleanupTask>) -> Self {
        self.tasks.push(task);
        self
    }
}

/// 运行中的清理任务；丢弃它会停止清理，正在执行的一轮会先完成。
/// A running cleanup. Dropping it stops the cleanup after the current run.
#[derive(Debug)]
pub struct BackgroundCleanupTask {
    stop: watch::Sender<bool>,
}

impl BackgroundCleanupTask {
    /// 启动清理；`config.enabled` 为 `false` 时返回一个空句柄。
    /// Start the cleanup; an inert handle is returned unless `config.enabled`.
    pub(crate) fn spawn(config: CleanupConfig, nonce: NonceManager) -> Self {
        let (stop, mut stopped) = watch::channel(false);
        if config.enabled {
            let mut tasks = config.tasks;
            if config.cleanup_nonce {
                tasks.push(Arc::new(nonce));
            }
            let mut ticker = time::interval(config.interval.max(Duration::from_millis(1)));
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = ticker.tick() => run_all(&tasks).await,
                        // 句柄被丢弃时返回错误，同样停止 | An error means the handle is gone
                        _ = stopped.changed() => break,
                    }
                }
            });
        }
        Self { stop }
    }

    /// 停止清理 | Stop the cleanup
    pub fn shutdown(&self) {
        self.stop.send_replace(true);
    }
}

async fn run_all(tasks: &[Arc<dyn CleanupTask>]) {
    for task in tasks {
        if let Err(error) = task.run().await {
            tracing::warn!(task = task.name(), %error, "cleanup failed");
        }
    }
}
