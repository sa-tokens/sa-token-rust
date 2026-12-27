//! `SaStorage` 实现的一致性测试与故障注入工具。
//!
//! 在后端 crate 的 `tests/` 目录中加入以下内容，每条规则会生成一个独立的 `#[test]`。
//! 全部通过即表示该后端可以用于 sa-token-rust：
//!
//! Conformance tests and fault injection for `SaStorage` implementations. Put this in the
//! `tests/` directory of a backend: every rule becomes its own `#[test]`, and a backend that
//! passes them all can be used with sa-token-rust.
//!
//! ```rust,ignore
//! sa_token_storage_testkit::storage_conformance_tests!(|| async { MyStorage::connect().await });
//! ```
//!
//! 需要外部服务时可以附加属性 | Attributes can be added when a server is needed:
//!
//! ```rust,ignore
//! sa_token_storage_testkit::storage_conformance_tests!(
//!     || async { MyStorage::connect().await },
//!     #[ignore = "requires MY_DB_URL"]
//! );
//! ```
//!
//! - 列表和扫描测试只在后端声明了对应的 `Capabilities` 时运行；
//! - 每次运行使用不同的键，不会清空数据库，但会留下少量以 `testkit:` 开头的键。
//!
//! List and scan rules only run when the backend declares the matching `Capabilities`. Keys
//! differ between runs and nothing is wiped; a few `testkit:` keys are left behind.
//!
//! [`FaultStorage`] 用于测试调用方：在指定操作处暂停或失败，确定性地重现并发交错与响应丢失。
//! [`FaultStorage`] is for testing callers: it pauses or fails chosen operations to reproduce
//! interleavings and lost replies deterministically.

pub mod cases;
mod counting;
mod fault;

use std::future::Future;
use std::sync::Arc;

use sa_token_adapter::storage::SaStorage;

pub use counting::CountingStorage;
pub use fault::{FaultStorage, Gate, Op};

/// 在独立的多线程运行时中执行一条测试，供宏调用。
/// Run one case on its own multi-threaded runtime; called by the macro.
///
/// # Panics
///
/// 后端违反规则时 panic | Panics when the backend breaks the rule.
#[expect(
    clippy::expect_used,
    reason = "a test helper reports failure by panicking"
)]
pub fn run<S, F, Fut, C, CFut>(factory: F, case: C)
where
    S: SaStorage + 'static,
    F: FnOnce() -> Fut,
    Fut: Future<Output = S>,
    C: FnOnce(Arc<dyn SaStorage>) -> CFut,
    CFut: Future<Output = ()>,
{
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(async { case(Arc::new(factory().await)).await });
}

/// 为一个后端生成全部一致性测试，用法见 crate 文档。
/// Generate every conformance test for a backend; see the crate docs.
#[macro_export]
macro_rules! storage_conformance_tests {
    ($factory:expr $(, $(#[$attr:meta])+)? $(,)?) => {
        $crate::__storage_cases! {
            [$($(#[$attr])+)?] $factory;
            basic_operations,
            empty_string_is_a_value,
            keys_and_values_compare_by_bytes,
            special_and_large_content,
            sub_second_expiry,
            set_replaces_the_expiry,
            keep_preserves_the_expiry,
            expired_keys_are_absent_everywhere,
            expire_changes_only_existing_keys,
            swap_forms,
            failed_swap_changes_nothing,
            concurrent_swap_from_absent_has_one_winner,
            concurrent_swap_loses_no_update,
            concurrent_removal_has_one_winner,
            counters,
            batches,
            list_basics,
            list_expiry_only_extends,
            concurrent_unique_push_adds_once,
            lists_and_scalars_are_separate,
            scan_finds_exactly_the_matches,
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __storage_cases {
    ($attrs:tt $factory:expr; $($name:ident),* $(,)?) => {
        $($crate::__storage_case! { $attrs $factory; $name })*
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __storage_case {
    ([$(#[$attr:meta])*] $factory:expr; $name:ident) => {
        $(#[$attr])*
        #[test]
        fn $name() {
            $crate::run($factory, $crate::cases::$name);
        }
    };
}
