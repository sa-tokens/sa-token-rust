# sa-token-storage-testkit

`SaStorage` 后端的一致性测试与故障注入工具。Conformance tests and fault injection for `SaStorage` backends.

## 验证后端 | Verify a backend

没有发布到 crates.io，用 git 依赖；`sa-token-adapter` 也要来自同一个仓库。
Not published to crates.io: use a git dependency, and take `sa-token-adapter` from the same repository.

```toml
[dependencies]
sa-token-adapter = { git = "https://github.com/sa-tokens/sa-token-rust" }

[dev-dependencies]
sa-token-storage-testkit = { git = "https://github.com/sa-tokens/sa-token-rust" }
```

```rust
// tests/conformance.rs
sa_token_storage_testkit::storage_conformance_tests!(
    || async { MyStorage::connect(&std::env::var("MY_DB_URL").unwrap()).await.unwrap() },
    #[ignore = "requires MY_DB_URL"]
);
```

每条规则生成一个独立的 `#[test]`。列表和扫描的规则只在后端声明了对应的 `Capabilities` 时检查。

Every rule becomes its own `#[test]`. List and scan rules are only checked when the backend declares the matching `Capabilities`.

## 故障注入 | Fault injection

`FaultStorage` 包装任意存储，可以让指定操作暂停、失败，或在执行后丢失响应，用来确定性地重现并发问题。

`FaultStorage` wraps any storage and can pause an operation, fail it, or lose its reply after it ran, which reproduces concurrency problems deterministically.

## 许可证 | License

MIT OR Apache-2.0

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
