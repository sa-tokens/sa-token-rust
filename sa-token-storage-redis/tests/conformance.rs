//! `RedisStorage` 必须遵守存储契约；需要 `REDIS_URL`。
//! `RedisStorage` must honour the storage contract; needs `REDIS_URL`.

#![allow(clippy::expect_used, reason = "test helpers fail by panicking")]

use sa_token_storage_redis::RedisStorage;

async fn storage() -> RedisStorage {
    let url = std::env::var("REDIS_URL").expect("REDIS_URL");
    // 前缀含 glob 字符，验证扫描时会转义 | Glob characters in the prefix must be escaped
    RedisStorage::new(&url, "sa-testkit[1]*:")
        .await
        .expect("connect")
}

sa_token_storage_testkit::storage_conformance_tests!(
    storage,
    #[ignore = "requires REDIS_URL"]
);
