//! `MemoryStorage` 必须遵守存储契约 | `MemoryStorage` must honour the storage contract

use sa_token_storage_memory::MemoryStorage;

sa_token_storage_testkit::storage_conformance_tests!(|| async { MemoryStorage::new() });
