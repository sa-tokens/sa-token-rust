// Author: 金书记
//
//! Sa-Token 配置初始化
//! Sa-Token Configuration Initialization

use std::sync::Arc;

use sa_token_plugin_actix_web::*;

/// 初始化 Sa-Token，`StpUtil` 随之可用
/// Initialize Sa-Token, which also makes `StpUtil` available
///
/// 默认使用内存存储；启用 `redis` feature 后使用 Redis，地址取自环境变量 `REDIS_URL`。
/// Uses the in-memory storage by default, and Redis at `REDIS_URL` with the `redis` feature.
pub async fn init_sa_token() -> anyhow::Result<SaTokenState> {
    let builder = SaTokenState::builder()
        .token_name("Authorization")
        .timeout(86400) // 24 小时 | 24 hours
        .token_style(TokenStyle::Random64)
        // 活跃用户的登录自动续期 | Keep the logins of active users alive
        .auto_renew(true);

    #[cfg(feature = "redis")]
    let builder = {
        let url =
            std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string());
        // 地址可能含密码，不写入日志 | The URL may hold a password, so it is not logged
        tracing::info!("使用 Redis 存储 | Using Redis storage");
        builder.storage(Arc::new(RedisStorage::new(&url, "").await?))
    };
    #[cfg(not(feature = "redis"))]
    let builder = {
        tracing::info!("使用内存存储 | Using in-memory storage");
        builder.storage(Arc::new(MemoryStorage::new()))
    };

    Ok(builder.build())
}
