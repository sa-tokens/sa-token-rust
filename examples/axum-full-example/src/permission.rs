// Author: 金书记
//
//! 从自己的数据源读取权限和角色
//! Reading permissions and roles from your own source
//!
//! 实现 `StpInterface` 并在构建时用 `.stp_interface(..)` 注册后，所有权限检查都从这里读取，
//! 通配规则仍由框架处理。设置环境变量 `DEMO_STP_INTERFACE=1` 启用本实现。
//!
//! Implement `StpInterface` and register it with `.stp_interface(..)` when building: every
//! permission check then reads from here, while the framework still applies the wildcards. Set
//! `DEMO_STP_INTERFACE=1` to use this implementation.

use std::collections::HashMap;

use async_trait::async_trait;
use sa_token_plugin_axum::{SaTokenResult, StpInterface};

#[derive(Default)]
struct Grants {
    permissions: Vec<String>,
    roles: Vec<String>,
}

/// 实际应用中这里持有数据库连接池，在下面的方法里查询
/// A real application holds a database pool here and queries it in the methods below
#[derive(Default)]
pub struct PermissionService {
    users: HashMap<String, Grants>,
}

impl PermissionService {
    /// 测试账号的权限和角色 | Permissions and roles of the test accounts
    pub fn with_test_users() -> Self {
        let mut service = Self::default();
        service.add(
            "admin",
            &["user:*", "system:*", "admin:*"],
            &["admin", "user"],
        );
        service.add(
            "user",
            &["user:list", "user:view", "profile:edit"],
            &["user"],
        );
        service.add("guest", &["user:view"], &["guest"]);
        service
    }

    fn add(&mut self, user_id: &str, permissions: &[&str], roles: &[&str]) {
        let own = |items: &[&str]| items.iter().map(ToString::to_string).collect();
        let grants = Grants {
            permissions: own(permissions),
            roles: own(roles),
        };
        self.users.insert(user_id.to_string(), grants);
    }
}

#[async_trait]
impl StpInterface for PermissionService {
    async fn get_permission_list(
        &self,
        login_id: &str,
        _login_type: &str,
    ) -> SaTokenResult<Vec<String>> {
        Ok(self
            .users
            .get(login_id)
            .map(|g| g.permissions.clone())
            .unwrap_or_default())
    }

    async fn get_role_list(&self, login_id: &str, _login_type: &str) -> SaTokenResult<Vec<String>> {
        Ok(self
            .users
            .get(login_id)
            .map(|g| g.roles.clone())
            .unwrap_or_default())
    }
}
