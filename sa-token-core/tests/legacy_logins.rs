//! 用旧版本真实写出的两种格式的数据验证迁移：升级后旧登录继续可用，也都能被撤销。
//!
//! Migration checked against data in both formats really written by older versions: old logins
//! keep working after the upgrade and every one of them can still be revoked.
//!
//! 样本 `tests/fixtures/*.json` 只保存在本地，不提交；缺少样本时跳过检查并打印提示。
//! The samples `tests/fixtures/*.json` are kept locally and not committed; without them the
//! checks are skipped with a notice.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    reason = "test helpers fail by panicking and report skipped samples"
)]

use std::collections::BTreeMap;
use std::sync::Arc;

#[cfg(feature = "fory")]
use sa_token_adapter::serializer::ForySerializer;
use sa_token_adapter::serializer::SharedSerializer;
use sa_token_adapter::storage::{Expiry, SaStorage};
use sa_token_core::{SaTokenConfig, SaTokenError, SaTokenManager, TokenValue};
use sa_token_storage_memory::MemoryStorage;
use serde::Deserialize;

const FIXTURES: [&str; 2] = [
    "logins-legacy",
    // refresh 记录带账号体系和设备 | Refresh records carry the login type and device
    "logins-legacy-typed-refresh",
];

/// 读取本地样本，不存在时返回 `None` | Read a local sample, `None` when it is absent
fn read_fixture(name: &str) -> Option<String> {
    let path = format!("{}/tests/fixtures/{name}.json", env!("CARGO_MANIFEST_DIR"));
    match std::fs::read_to_string(&path) {
        Ok(json) => Some(json),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipped: {path} is not available");
            None
        }
        Err(e) => panic!("cannot read {path}: {e}"),
    }
}

#[derive(Deserialize)]
struct Fixture {
    names: BTreeMap<String, String>,
    strings: BTreeMap<String, String>,
    lists: BTreeMap<String, Vec<String>>,
}

struct Upgraded {
    version: &'static str,
    names: BTreeMap<String, String>,
    storage: Arc<MemoryStorage>,
    mgr: SaTokenManager,
}

impl Upgraded {
    fn token(&self, name: &str) -> TokenValue {
        TokenValue::new(&self.names[name])
    }

    async fn valid(&self, name: &str) -> bool {
        self.mgr.is_valid(&self.token(name)).await
    }
}

/// 每种格式的数据各加载一份 | Load the data of each format
async fn upgraded() -> Vec<Upgraded> {
    upgraded_with(&SharedSerializer::default()).await
}

/// 把样本改用指定的序列化器保存 | Store the samples with the given serializer
async fn upgraded_with(serializer: &SharedSerializer) -> Vec<Upgraded> {
    let mut all = Vec::new();
    for version in FIXTURES {
        let Some(json) = read_fixture(version) else {
            continue;
        };
        let fixture: Fixture = serde_json::from_str(&json).unwrap();
        let storage = Arc::new(MemoryStorage::new());
        for (key, value) in &fixture.strings {
            let value = match serde_json::from_str::<serde_json::Value>(value) {
                Ok(json) if json.is_object() => serializer.encode(&json).unwrap(),
                _ => value.clone(),
            };
            storage.set(key, &value, Expiry::Never).await.unwrap();
        }
        for (key, members) in &fixture.lists {
            for member in members {
                storage.list_push(key, member, false, None).await.unwrap();
            }
        }
        let config = SaTokenConfig::builder()
            .enable_refresh_token(true)
            .serializer(serializer.clone())
            .build_config();
        all.push(Upgraded {
            version,
            names: fixture.names,
            mgr: SaTokenManager::new(storage.clone(), config),
            storage,
        });
    }
    all
}

#[tokio::test]
async fn old_logins_and_their_data_survive() {
    for u in upgraded().await {
        let v = u.version;
        for name in ["alice_pc", "alice_app", "root_pc", "swapped_old"] {
            assert_eq!(u.valid(name).await, name != "swapped_old", "{v} {name}");
        }
        let root = u.mgr.get_token_info(&u.token("root_pc")).await.unwrap();
        assert_eq!(root.login_type.as_ref(), "admin", "{v}");

        let list = u
            .mgr
            .get_terminal_list("default", "alice", None)
            .await
            .unwrap();
        let devices: Vec<_> = list.iter().map(|t| t.device_type.as_str()).collect();
        assert_eq!(devices, ["pc", "app"], "{v}");
        assert_eq!(
            list[0].extra_data,
            Some(serde_json::json!({"team": 7})),
            "{v}"
        );

        let session = u.mgr.get_session("alice").await.unwrap();
        assert_eq!(
            session.get::<String>("theme").as_deref(),
            Some("dark"),
            "{v}"
        );
        let own = u.mgr.get_token_session(&u.token("alice_pc")).await.unwrap();
        assert_eq!(own.get::<i32>("step"), Some(2), "{v}");
        assert_eq!(
            u.mgr.get_permissions("alice").await.unwrap(),
            ["doc:read"],
            "{v}"
        );
        assert_eq!(u.mgr.get_roles("alice").await.unwrap(), ["editor"], "{v}");
    }
}

#[tokio::test]
async fn offline_markers_keep_their_meaning() {
    for u in upgraded().await {
        let kicked = u.mgr.authenticate(&u.token("kicked_pc")).await.unwrap_err();
        assert!(
            matches!(kicked, SaTokenError::AccountKickedOut),
            "{}: {kicked}",
            u.version
        );
        let replaced = u
            .mgr
            .authenticate(&u.token("swapped_old"))
            .await
            .unwrap_err();
        assert!(
            matches!(replaced, SaTokenError::AccountReplaced),
            "{}: {replaced}",
            u.version
        );
    }
}

#[tokio::test]
async fn a_banned_account_stays_out() {
    for u in upgraded().await {
        assert!(u.mgr.login("banned").await.is_err(), "{}", u.version);
        if let Some(refresh) = u.names.get("banned_pc_refresh") {
            assert!(u.mgr.refresh(refresh).await.is_err(), "{}", u.version);
        }
    }
}

#[tokio::test]
async fn old_refresh_tokens_still_work_once_the_access_token_is_gone() {
    for u in upgraded().await {
        let v = u.version;
        for (name, id, login_type) in [
            ("alice_pc", "alice", "default"),
            ("idle_pc", "idle", "default"),
            ("root_pc", "root", "admin"),
        ] {
            let issued = u
                .mgr
                .refresh(&u.names[&format!("{name}_refresh")])
                .await
                .unwrap();
            let info = u.mgr.get_token_info(issued.token()).await.unwrap();
            assert_eq!(
                (info.login_id.as_ref(), info.login_type.as_ref()),
                (id, login_type),
                "{v}"
            );
            assert!(
                !u.valid(name).await,
                "{v}: the old access token is replaced"
            );
            let list = u.mgr.get_terminal_list(login_type, id, None).await.unwrap();
            assert!(
                list.iter()
                    .any(|t| t.token_value == issued.token().as_str()),
                "{v}"
            );
        }
    }
}

#[tokio::test]
async fn kicking_an_account_catches_logins_that_were_never_migrated() {
    for u in upgraded().await {
        u.mgr.kick_out("default", "alice").await.unwrap();
        for name in ["alice_pc", "alice_app"] {
            assert!(!u.valid(name).await, "{} {name}", u.version);
            let refresh = &u.names[&format!("{name}_refresh")];
            assert!(
                u.mgr.refresh(refresh).await.is_err(),
                "{} {name}",
                u.version
            );
        }
        assert!(u.valid("root_pc").await, "other accounts are unaffected");
        // 踢出之后的新登录不受截止时间影响 | A login after the kick is not cut off
        let token = u.mgr.login("alice").await.unwrap();
        assert!(u.mgr.is_valid(&token).await);
    }
}

#[tokio::test]
async fn kicking_an_account_also_catches_logins_missing_from_the_old_index() {
    for u in upgraded().await {
        for index in [
            u.mgr.keys().login_token_index("default", "alice"),
            u.mgr.keys().refresh_user_index("default", "alice"),
        ] {
            u.storage.delete(&index).await.unwrap();
        }
        u.mgr.kick_out("default", "alice").await.unwrap();
        for name in ["alice_pc", "alice_app"] {
            assert!(!u.valid(name).await, "{} {name}", u.version);
            let refresh = &u.names[&format!("{name}_refresh")];
            assert!(
                u.mgr.refresh(refresh).await.is_err(),
                "{} {name}",
                u.version
            );
        }
    }
}

#[tokio::test]
async fn logging_out_one_old_login_ends_only_that_one() {
    for u in upgraded().await {
        u.mgr.logout(&u.token("alice_pc")).await.unwrap();
        assert!(!u.valid("alice_pc").await);
        assert!(u.mgr.refresh(&u.names["alice_pc_refresh"]).await.is_err());
        assert!(u.valid("alice_app").await);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_first_reads_migrate_a_login_once() {
    for u in upgraded().await {
        let token = u.token("alice_pc");
        let tasks: Vec<_> = (0..16)
            .map(|_| {
                let (mgr, token) = (u.mgr.clone(), token.clone());
                tokio::spawn(async move { mgr.authenticate(&token).await })
            })
            .collect();
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        let list = u
            .mgr
            .get_terminal_list("default", "alice", None)
            .await
            .unwrap();
        assert_eq!(list.len(), 2, "{}", u.version);
    }
}

#[tokio::test]
async fn migration_can_be_turned_off() {
    for u in upgraded().await {
        let config = SaTokenConfig::builder()
            .migrate_legacy_logins(false)
            .build_config();
        let strict = SaTokenManager::new(u.storage.clone(), config);
        assert!(!strict.is_valid(&u.token("alice_pc")).await);
    }
}

/// fory 编码的旧数据同样缺少新字段 | Old fory data lacks the new fields just the same
#[cfg(feature = "fory")]
#[tokio::test]
async fn old_fory_logins_survive() {
    for u in upgraded_with(&SharedSerializer::Fory(ForySerializer::default())).await {
        let v = u.version;
        let key = format!("sa:token:{}", u.names["alice_pc"]);
        let raw = u.storage.get(&key).await.unwrap().unwrap();
        assert!(!raw.starts_with('{'), "{v}: the sample must be binary");

        assert!(u.valid("alice_pc").await, "{v}");
        let refresh = &u.names["alice_pc_refresh"];
        let renewed = u.mgr.refresh(refresh).await.unwrap();
        assert!(!u.valid("alice_pc").await, "{v}");
        assert!(u.mgr.is_valid(renewed.token()).await, "{v}");
        u.mgr.kick_out("default", "alice").await.unwrap();
        assert!(!u.mgr.is_valid(renewed.token()).await, "{v}");
        assert!(!u.valid("alice_app").await, "{v}");
    }
}
