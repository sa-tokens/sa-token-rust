//! 一致性测试，每个函数对应 `SaStorage` 文档中的一条规则。
//! Conformance cases; each function covers one rule from the `SaStorage` docs.

#![expect(
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    reason = "test cases report failure by panicking"
)]

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sa_token_adapter::storage::{Capabilities, Expiry, SaStorage};
use tokio::sync::Barrier;

type Storage = Arc<dyn SaStorage>;

const TASKS: usize = 16;
const SHORT: Duration = Duration::from_millis(300);
const AFTER_SHORT: Duration = Duration::from_millis(450);
const LONG: Duration = Duration::from_secs(600);

/// 每次运行都不同的键前缀 | A key prefix unique to this run
fn unique(case: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "testkit:{case}:{nanos}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

async fn value(s: &Storage, key: &str) -> Option<String> {
    s.get(key).await.unwrap()
}

/// 剩余时间接近 `LONG` | The remaining lifetime is close to `LONG`
async fn assert_long(s: &Storage, key: &str) {
    let left = s.ttl(key).await.unwrap();
    assert!(
        left.is_some_and(|t| t <= LONG && t > LONG / 2),
        "expected a remaining lifetime close to {LONG:?}, got {left:?}"
    );
}

/// 同时启动多个任务并收集结果 | Start tasks at the same moment and collect the results
async fn race<T, F, Fut>(tasks: usize, op: F) -> Vec<T>
where
    T: Send + 'static,
    F: Fn(usize) -> Fut,
    Fut: Future<Output = T> + Send + 'static,
{
    let barrier = Arc::new(Barrier::new(tasks));
    let handles: Vec<_> = (0..tasks)
        .map(|i| {
            let (barrier, work) = (barrier.clone(), op(i));
            tokio::spawn(async move {
                barrier.wait().await;
                work.await
            })
        })
        .collect();
    let mut out = Vec::with_capacity(tasks);
    for handle in handles {
        out.push(handle.await.unwrap());
    }
    out
}

fn winners(results: &[bool]) -> usize {
    results.iter().filter(|won| **won).count()
}

/// 读、写、覆盖、删除、取出 | Read, write, overwrite, delete, take
pub async fn basic_operations(s: Storage) {
    let k = unique("basic");
    assert_eq!(value(&s, &k).await, None);
    assert!(!s.exists(&k).await.unwrap());
    assert!(!s.delete(&k).await.unwrap(), "nothing to delete yet");
    assert_eq!(s.take(&k).await.unwrap(), None);
    assert_eq!(s.ttl(&k).await.unwrap(), None);

    s.set(&k, "1", Expiry::Never).await.unwrap();
    s.set(&k, "2", Expiry::Never).await.unwrap();
    assert_eq!(value(&s, &k).await.as_deref(), Some("2"));
    assert!(s.exists(&k).await.unwrap());
    assert_eq!(s.ttl(&k).await.unwrap(), None, "Never has no ttl");
    assert!(s.delete(&k).await.unwrap(), "the key existed");
    assert_eq!(value(&s, &k).await, None);

    s.set(&k, "3", Expiry::Never).await.unwrap();
    assert_eq!(s.take(&k).await.unwrap().as_deref(), Some("3"));
    assert_eq!(value(&s, &k).await, None, "take removes the key");
}

/// 空字符串不等于不存在 | An empty string is not "absent"
pub async fn empty_string_is_a_value(s: Storage) {
    let k = unique("empty");
    let never = Expiry::Never;
    assert!(!s.swap(&k, Some(""), Some("x"), never).await.unwrap());
    assert!(!s.swap(&k, Some(""), None, never).await.unwrap());

    s.set(&k, "", never).await.unwrap();
    assert_eq!(value(&s, &k).await.as_deref(), Some(""));
    assert!(s.exists(&k).await.unwrap());
    assert!(!s.swap(&k, None, Some("x"), never).await.unwrap());
    assert!(s.swap(&k, Some(""), Some("x"), never).await.unwrap());
    assert!(s.swap(&k, Some("x"), Some(""), never).await.unwrap());
    assert_eq!(s.take(&k).await.unwrap().as_deref(), Some(""));
    assert_eq!(value(&s, &k).await, None);
}

/// 键和值区分大小写、尾部空格和重音 | Case, trailing spaces and accents all matter
pub async fn keys_and_values_compare_by_bytes(s: Storage) {
    let k = unique("bytes");
    let variants = [format!("{k}:a"), format!("{k}:A"), format!("{k}:a ")];
    for key in &variants {
        s.set(key, key, Expiry::Never).await.unwrap();
    }
    for key in &variants {
        assert_eq!(value(&s, key).await.as_ref(), Some(key));
    }

    s.set(&k, "cafe", Expiry::Never).await.unwrap();
    for wrong in ["CAFE", "cafe ", "café"] {
        assert!(
            !s.swap(&k, Some(wrong), Some("x"), Expiry::Never)
                .await
                .unwrap(),
            "{wrong:?} must not equal \"cafe\""
        );
        assert!(!s.swap(&k, Some(wrong), None, Expiry::Never).await.unwrap());
    }
}

/// 特殊字符与较大的内容原样保存 | Special characters and larger values survive unchanged
pub async fn special_and_large_content(s: Storage) {
    let k = unique("content");
    let odd_key = format!("{k}:*?[a]\\%_'\" 用户");
    let long = "0123456789abcdef".repeat(8 * 1024);
    for content in ["{\"a\":\"b\\n\"}", "'; --\n\t%_*\\", "用户🙂", &long] {
        s.set(&odd_key, content, Expiry::Never).await.unwrap();
        assert_eq!(value(&s, &odd_key).await.as_deref(), Some(content));
        assert!(
            s.swap(&odd_key, Some(content), Some("y"), Expiry::Never)
                .await
                .unwrap()
        );
    }
}

/// 不足 1 秒的过期时间不报错、不取整、不变成永久
/// Sub-second expiry neither fails, rounds up nor becomes permanent
pub async fn sub_second_expiry(s: Storage) {
    let k = unique("subsecond");
    let (set, swapped) = (format!("{k}:set"), format!("{k}:swap"));
    let expired = format!("{k}:expire");
    let tiny = format!("{k}:tiny");
    s.set(&expired, "v", Expiry::Never).await.unwrap();
    s.set(&tiny, "v", Expiry::In(Duration::from_nanos(1)))
        .await
        .unwrap();
    s.set(&set, "v", Expiry::In(SHORT)).await.unwrap();
    assert!(
        s.swap(&swapped, None, Some("v"), Expiry::In(SHORT))
            .await
            .unwrap()
    );
    assert!(s.expire(&expired, Expiry::In(SHORT)).await.unwrap());

    for key in [&set, &swapped, &expired] {
        let left = s.ttl(key).await.unwrap();
        assert!(left.is_some_and(|t| t <= SHORT), "{key}: {left:?}");
    }
    tokio::time::sleep(AFTER_SHORT).await;
    for key in [&set, &swapped, &expired, &tiny] {
        assert_eq!(value(&s, key).await, None, "{key} should have expired");
    }
}

/// 普通写入替换过期时间 | A plain write replaces the expiry
pub async fn set_replaces_the_expiry(s: Storage) {
    let k = unique("replace");
    s.set(&k, "1", Expiry::In(SHORT)).await.unwrap();
    s.set(&k, "2", Expiry::Never).await.unwrap();
    assert_eq!(s.ttl(&k).await.unwrap(), None);
    tokio::time::sleep(AFTER_SHORT).await;
    assert_eq!(value(&s, &k).await.as_deref(), Some("2"));

    s.set(&k, "3", Expiry::In(LONG)).await.unwrap();
    assert_long(&s, &k).await;
    assert!(
        s.swap(&k, Some("3"), Some("4"), Expiry::Never)
            .await
            .unwrap()
    );
    assert_eq!(s.ttl(&k).await.unwrap(), None);
}

/// `Keep` 保留过期时间，键不存在时等同 `Never`
/// `Keep` preserves the expiry and equals `Never` for an absent key
pub async fn keep_preserves_the_expiry(s: Storage) {
    let k = unique("keep");
    s.set(&k, "1", Expiry::In(LONG)).await.unwrap();
    s.set(&k, "2", Expiry::Keep).await.unwrap();
    assert_long(&s, &k).await;
    assert!(
        s.swap(&k, Some("2"), Some("3"), Expiry::Keep)
            .await
            .unwrap()
    );
    assert_long(&s, &k).await;
    assert!(s.expire(&k, Expiry::Keep).await.unwrap());
    assert_long(&s, &k).await;
    assert_eq!(value(&s, &k).await.as_deref(), Some("3"));

    for key in [format!("{k}:set"), format!("{k}:swap")] {
        if key.ends_with("set") {
            s.set(&key, "1", Expiry::Keep).await.unwrap();
        } else {
            assert!(s.swap(&key, None, Some("1"), Expiry::Keep).await.unwrap());
        }
        assert_eq!(value(&s, &key).await.as_deref(), Some("1"));
        assert_eq!(s.ttl(&key).await.unwrap(), None);
        s.set(&key, "2", Expiry::Keep).await.unwrap();
        assert_eq!(s.ttl(&key).await.unwrap(), None, "permanent stays so");
    }
}

/// 已过期的键在每个方法中都等同于不存在，且不会被复活
/// An expired key is absent for every method and is never revived
pub async fn expired_keys_are_absent_everywhere(s: Storage) {
    let base = unique("expired");
    let key = |name: &str| format!("{base}:{name}");
    let names = [
        "get", "exists", "ttl", "delete", "take", "expire", "replace", "remove", "create", "keep",
        "incr",
    ];
    for name in names {
        s.set(&key(name), "7", Expiry::In(SHORT)).await.unwrap();
    }
    tokio::time::sleep(AFTER_SHORT).await;

    assert_eq!(value(&s, &key("get")).await, None);
    assert!(!s.exists(&key("exists")).await.unwrap());
    assert_eq!(s.ttl(&key("ttl")).await.unwrap(), None);
    assert!(!s.delete(&key("delete")).await.unwrap());
    assert_eq!(s.take(&key("take")).await.unwrap(), None);
    assert!(!s.expire(&key("expire"), Expiry::In(LONG)).await.unwrap());
    assert_eq!(value(&s, &key("expire")).await, None, "expire revived it");

    let never = Expiry::Never;
    let (replace, remove) = (key("replace"), key("remove"));
    assert!(!s.swap(&replace, Some("7"), Some("8"), never).await.unwrap());
    assert!(!s.swap(&remove, Some("7"), None, never).await.unwrap());

    let create = key("create");
    assert!(
        s.swap(&create, None, Some("8"), Expiry::Keep)
            .await
            .unwrap()
    );
    s.set(&key("keep"), "8", Expiry::Keep).await.unwrap();
    for k in [create, key("keep")] {
        assert_eq!(value(&s, &k).await.as_deref(), Some("8"));
        assert_eq!(s.ttl(&k).await.unwrap(), None, "inherited a dead expiry");
    }
    assert_eq!(s.incr(&key("incr")).await.unwrap(), 1);
}

/// `expire` 不创建键，能设置、替换、取消过期时间
/// `expire` never creates a key and can set, replace and remove an expiry
pub async fn expire_changes_only_existing_keys(s: Storage) {
    let k = unique("expire");
    assert!(!s.expire(&k, Expiry::In(LONG)).await.unwrap());
    assert_eq!(value(&s, &k).await, None);

    s.set(&k, "v", Expiry::Never).await.unwrap();
    assert!(s.expire(&k, Expiry::In(SHORT)).await.unwrap());
    assert!(s.expire(&k, Expiry::In(LONG)).await.unwrap());
    assert_long(&s, &k).await;
    assert!(s.expire(&k, Expiry::Never).await.unwrap());
    assert_eq!(s.ttl(&k).await.unwrap(), None);
    assert!(
        s.expire(&k, Expiry::Never).await.unwrap(),
        "an already permanent key still exists"
    );
    assert_eq!(value(&s, &k).await.as_deref(), Some("v"));
}

/// `swap` 的四种形态 | The four forms of `swap`
pub async fn swap_forms(s: Storage) {
    let k = unique("swap");
    let never = Expiry::Never;
    assert!(s.swap(&k, None, None, never).await.unwrap(), "absent");
    assert_eq!(value(&s, &k).await, None);
    assert!(!s.swap(&k, Some("a"), Some("b"), never).await.unwrap());
    assert!(!s.swap(&k, Some("a"), None, never).await.unwrap());

    assert!(s.swap(&k, None, Some("a"), never).await.unwrap());
    assert!(!s.swap(&k, None, Some("b"), never).await.unwrap());
    assert!(!s.swap(&k, None, None, never).await.unwrap(), "present");
    assert!(
        s.swap(&k, Some("a"), Some("a"), Expiry::In(LONG))
            .await
            .unwrap(),
        "an equal value still counts as success"
    );
    assert_long(&s, &k).await;
    assert!(s.swap(&k, Some("a"), Some("b"), never).await.unwrap());
    assert_eq!(value(&s, &k).await.as_deref(), Some("b"));
    assert!(!s.swap(&k, Some("a"), None, never).await.unwrap());
    assert!(s.swap(&k, Some("b"), None, never).await.unwrap());
    assert_eq!(value(&s, &k).await, None);

    // 由 swap 推导的旧方法 | The older methods derived from swap
    assert!(s.set_if_absent(&k, "a", Some(LONG)).await.unwrap());
    assert!(!s.set_if_absent(&k, "b", None).await.unwrap());
    assert_long(&s, &k).await;
    assert!(s.compare_and_swap(&k, Some("a"), "b", None).await.unwrap());
    assert_eq!(s.ttl(&k).await.unwrap(), None);
    assert!(!s.compare_and_delete(&k, "a").await.unwrap());
    assert!(s.compare_and_delete(&k, "b").await.unwrap());
    assert_eq!(s.get_del(&k).await.unwrap(), None);
}

/// 失败的 `swap` 不改变值和过期时间 | A failed `swap` leaves value and expiry alone
pub async fn failed_swap_changes_nothing(s: Storage) {
    let k = unique("failed-swap");
    s.set(&k, "v", Expiry::In(LONG)).await.unwrap();
    for (expected, new) in [
        (None, Some("x")),
        (Some("x"), Some("y")),
        (Some("x"), None),
        (None, None),
    ] {
        for expiry in [Expiry::Never, Expiry::In(Duration::from_secs(1))] {
            assert!(!s.swap(&k, expected, new, expiry).await.unwrap());
        }
    }
    assert_eq!(value(&s, &k).await.as_deref(), Some("v"));
    assert_long(&s, &k).await;
}

/// 并发“不存在才写入”只有一个成功，包括旧值刚过期的情况
/// Exactly one concurrent create wins, also when an expired value is in the way
pub async fn concurrent_swap_from_absent_has_one_winner(s: Storage) {
    for round in 0..10 {
        let k = unique("create-race");
        if round % 2 == 1 {
            s.set(&k, "old", Expiry::In(Duration::from_millis(1)))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let results = race(TASKS, |i| {
            let (s, k) = (s.clone(), k.clone());
            async move {
                s.swap(&k, None, Some(&i.to_string()), Expiry::In(LONG))
                    .await
                    .unwrap()
            }
        })
        .await;
        assert_eq!(winners(&results), 1, "{results:?}");
        let winner = results.iter().position(|won| *won).unwrap();
        assert_eq!(value(&s, &k).await, Some(winner.to_string()));
    }
}

/// 并发“读取 → 比较并替换”不丢失更新 | Concurrent read-then-swap loses no update
pub async fn concurrent_swap_loses_no_update(s: Storage) {
    const TASKS: usize = 8;
    const EACH: usize = 10;
    let k = unique("lost-update");
    s.set(&k, "0", Expiry::Never).await.unwrap();
    race(TASKS, |_| {
        let (s, k) = (s.clone(), k.clone());
        async move {
            for _ in 0..EACH {
                loop {
                    let old = value(&s, &k).await.unwrap();
                    let new = (old.parse::<usize>().unwrap() + 1).to_string();
                    if s.swap(&k, Some(&old), Some(&new), Expiry::Keep)
                        .await
                        .unwrap()
                    {
                        break;
                    }
                }
            }
        }
    })
    .await;
    assert_eq!(value(&s, &k).await, Some((TASKS * EACH).to_string()));
}

/// 并发取出、比较并删除都只有一个成功 | Concurrent removals have exactly one winner
pub async fn concurrent_removal_has_one_winner(s: Storage) {
    for by_take in [true, false].repeat(5) {
        let k = unique("remove-race");
        s.set(&k, "v", Expiry::In(LONG)).await.unwrap();
        let results = race(TASKS, |_| {
            let (s, k) = (s.clone(), k.clone());
            async move {
                if by_take {
                    s.take(&k).await.unwrap().is_some()
                } else {
                    s.swap(&k, Some("v"), None, Expiry::Never).await.unwrap()
                }
            }
        })
        .await;
        assert_eq!(winners(&results), 1, "take: {by_take}, {results:?}");
    }
}

/// 计数器原子、保留过期时间、拒绝非整数和溢出
/// Counters are atomic, keep the expiry and reject non-integers and overflow
pub async fn counters(s: Storage) {
    let k = unique("counter");
    assert_eq!(s.incr(&k).await.unwrap(), 1);
    assert_eq!(s.decr(&k).await.unwrap(), 0);
    assert_eq!(s.decr(&k).await.unwrap(), -1);
    assert!(s.expire(&k, Expiry::In(LONG)).await.unwrap());
    assert_eq!(s.incr(&k).await.unwrap(), 0);
    assert_long(&s, &k).await;

    race(TASKS, |_| {
        let (s, k) = (s.clone(), k.clone());
        async move { s.incr(&k).await.unwrap() }
    })
    .await;
    assert_eq!(value(&s, &k).await, Some(TASKS.to_string()));

    for bad in ["text", "", &i64::MAX.to_string()] {
        s.set(&k, bad, Expiry::Never).await.unwrap();
        assert!(s.incr(&k).await.is_err(), "{bad:?}");
        assert_eq!(value(&s, &k).await.as_deref(), Some(bad));
    }
}

/// 批量操作保持顺序、允许空输入 | Batches keep the order and accept empty input
pub async fn batches(s: Storage) {
    let k = unique("batch");
    let (a, b, missing) = (format!("{k}:a"), format!("{k}:b"), format!("{k}:none"));
    s.mset(&[(&a, "1"), (&b, "2")], Expiry::In(LONG))
        .await
        .unwrap();
    assert_long(&s, &a).await;
    s.mset(&[(&a, "3")], Expiry::Keep).await.unwrap();
    assert_long(&s, &a).await;
    assert_eq!(
        s.mget(&[&b, &missing, &a]).await.unwrap(),
        [Some("2".to_string()), None, Some("3".to_string())]
    );
    s.mdel(&[&a, &missing, &b]).await.unwrap();
    assert_eq!(s.mget(&[&a, &b]).await.unwrap(), [None, None]);

    s.mset(&[], Expiry::Never).await.unwrap();
    s.mdel(&[]).await.unwrap();
    assert!(s.mget(&[]).await.unwrap().is_empty());
}

/// 列表的顺序、去重、分页与移除 | List order, uniqueness, paging and removal
pub async fn list_basics(s: Storage) {
    if !s.capabilities().contains(Capabilities::LIST) {
        return;
    }
    let k = unique("list");
    assert_eq!(s.list_len(&k).await.unwrap(), 0);
    assert!(s.list_range(&k, 0, None).await.unwrap().is_empty());
    assert!(!s.list_remove(&k, "a").await.unwrap());

    for (member, unique, len) in [
        ("a", true, 1),
        ("b", true, 2),
        ("a", true, 2),
        ("a", false, 3),
        ("c", true, 4),
    ] {
        assert_eq!(s.list_push(&k, member, unique, None).await.unwrap(), len);
    }
    let range = |start, limit| {
        let (s, k) = (s.clone(), k.clone());
        async move { s.list_range(&k, start, limit).await.unwrap() }
    };
    assert_eq!(range(0, None).await, ["a", "b", "a", "c"]);
    assert_eq!(range(1, Some(2)).await, ["b", "a"]);
    assert_eq!(range(3, Some(9)).await, ["c"]);
    assert!(range(4, None).await.is_empty());
    assert!(range(0, Some(0)).await.is_empty());

    assert!(s.list_remove(&k, "a").await.unwrap(), "removes duplicates");
    assert_eq!(range(0, None).await, ["b", "c"]);
    assert!(s.list_remove(&k, "b").await.unwrap());
    assert!(s.list_remove(&k, "c").await.unwrap());
    assert_eq!(s.list_len(&k).await.unwrap(), 0);
}

/// 列表过期时间只延长；清空或过期后重新开始
/// A list's expiry only extends, and starts afresh once the list is empty or expired
pub async fn list_expiry_only_extends(s: Storage) {
    if !s.capabilities().contains(Capabilities::LIST) {
        return;
    }
    let base = unique("list-expiry");
    let key = |name: &str| format!("{base}:{name}");
    let (long, extended, permanent) = (key("long"), key("extended"), key("permanent"));
    let (emptied, dead) = (key("emptied"), key("dead"));

    s.list_push(&long, "a", true, Some(LONG)).await.unwrap();
    for member in ["b", "a"] {
        s.list_push(&long, member, true, Some(SHORT)).await.unwrap();
    }
    s.list_push(&extended, "a", true, Some(SHORT))
        .await
        .unwrap();
    s.list_push(&extended, "a", true, Some(LONG)).await.unwrap();
    s.list_push(&permanent, "a", true, None).await.unwrap();
    s.list_push(&permanent, "b", true, Some(SHORT))
        .await
        .unwrap();
    s.list_push(&emptied, "a", true, None).await.unwrap();
    assert!(s.list_remove(&emptied, "a").await.unwrap());
    s.list_push(&emptied, "b", true, Some(SHORT)).await.unwrap();
    s.list_push(&dead, "a", true, Some(SHORT)).await.unwrap();
    s.list_push(&dead, "b", true, None).await.unwrap();
    tokio::time::sleep(AFTER_SHORT).await;

    assert_eq!(s.list_len(&long).await.unwrap(), 2, "ttl was shortened");
    assert_eq!(s.list_len(&extended).await.unwrap(), 1, "ttl not extended");
    assert_eq!(s.list_len(&permanent).await.unwrap(), 2);
    assert_eq!(
        s.list_len(&emptied).await.unwrap(),
        0,
        "an emptied list must not stay permanent"
    );
    assert_eq!(s.list_len(&dead).await.unwrap(), 0, "None changed the ttl");
    assert!(!s.list_remove(&dead, "a").await.unwrap());
    assert_eq!(s.list_push(&dead, "c", true, None).await.unwrap(), 1);
    assert_eq!(s.list_range(&dead, 0, None).await.unwrap(), ["c"]);
}

/// 并发去重追加：同一成员只加一次，不同成员不丢失
/// Concurrent unique pushes add a member once and lose no other member
pub async fn concurrent_unique_push_adds_once(s: Storage) {
    if !s.capabilities().contains(Capabilities::LIST) {
        return;
    }
    let k = unique("push-race");
    race(TASKS, |i| {
        let (s, k) = (s.clone(), k.clone());
        async move {
            for member in ["same", &i.to_string()] {
                s.list_push(&k, member, true, None).await.unwrap();
            }
        }
    })
    .await;
    let mut members = s.list_range(&k, 0, None).await.unwrap();
    assert_eq!(members.len(), TASKS + 1, "{members:?}");
    members.sort();
    members.dedup();
    assert_eq!(members.len(), TASKS + 1, "a member was added twice");
}

/// 同名的标量与列表互不影响 | A scalar and a list of the same name are independent
pub async fn lists_and_scalars_are_separate(s: Storage) {
    if !s.capabilities().contains(Capabilities::LIST) {
        return;
    }
    let k = unique("separate");
    s.list_push(&k, "m", true, None).await.unwrap();
    assert_eq!(value(&s, &k).await, None);
    assert!(!s.exists(&k).await.unwrap());
    assert!(!s.delete(&k).await.unwrap());
    assert!(!s.expire(&k, Expiry::In(SHORT)).await.unwrap());
    assert!(s.swap(&k, None, Some("v"), Expiry::In(LONG)).await.unwrap());
    assert!(s.list_remove(&k, "m").await.unwrap());
    assert_eq!(value(&s, &k).await.as_deref(), Some("v"));
    s.list_push(&k, "n", true, None).await.unwrap();
    assert!(s.delete(&k).await.unwrap());
    assert_eq!(s.list_len(&k).await.unwrap(), 1);
}

/// 扫描返回全部匹配键，且只返回匹配键 | A scan returns every match and nothing else
pub async fn scan_finds_exactly_the_matches(s: Storage) {
    if !s.capabilities().contains(Capabilities::SCAN) {
        return;
    }
    let k = unique("scan");
    let mut expected: Vec<String> = (0..60).map(|i| format!("{k}:hit:{i:02}")).collect();
    for key in &expected {
        s.set(key, "v", Expiry::In(LONG)).await.unwrap();
    }
    s.set(&format!("x{k}:hit:0"), "v", Expiry::In(LONG))
        .await
        .unwrap();
    s.set(&format!("{k}:miss"), "v", Expiry::In(LONG))
        .await
        .unwrap();
    s.set(&format!("{k}:hit:dead"), "v", Expiry::In(SHORT))
        .await
        .unwrap();
    if s.capabilities().contains(Capabilities::LIST) {
        let list = format!("{k}:hit:list");
        s.list_push(&list, "m", true, Some(LONG)).await.unwrap();
    }
    tokio::time::sleep(AFTER_SHORT).await;

    assert_eq!(scan_all(&s, &format!("{k}:hit:*")).await, expected);
    expected.truncate(10);
    assert_eq!(scan_all(&s, &format!("{k}:hit:0?")).await, expected);

    // 除 `*` 和 `?` 外都是普通字符 | Everything but `*` and `?` is literal
    for (literal, decoy) in [("[ab]", "a"), ("a.b", "axb"), ("a%b", "axxb")] {
        for name in [literal, decoy] {
            s.set(&format!("{k}:lit:{name}:1"), "v", Expiry::In(LONG))
                .await
                .unwrap();
        }
        assert_eq!(
            scan_all(&s, &format!("{k}:lit:{literal}:*")).await,
            [format!("{k}:lit:{literal}:1")]
        );
    }
}

async fn scan_all(s: &Storage, pattern: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut cursor = 0;
    loop {
        let page = s.scan(pattern, cursor, 7).await.unwrap();
        keys.extend(page.keys);
        cursor = page.next_cursor;
        if cursor == 0 {
            break;
        }
    }
    keys.sort();
    keys.dedup();
    keys
}
