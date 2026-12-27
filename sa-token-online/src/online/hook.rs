//! 随登录态更新在线状态 | Following login state

use async_trait::async_trait;
use sa_token_core::cleanup::CleanupTask;
use sa_token_core::{LifecycleHook, LoginSnapshot, RevokeReason, SaTokenResult, TokenValue};

use super::{MessageType, OnlineManager, OnlineUser, PushMessage};

fn presence(login: &LoginSnapshot) -> OnlineUser {
    let device = if login.device_type.is_empty() {
        "unknown"
    } else {
        &login.device_type
    };
    let mut user = OnlineUser::new(&login.login_id, login.token.as_str(), device);
    user.login_type.clone_from(&login.login_type);
    user.login_uid = Some(login.login_uid.clone());
    user
}

/// 登录即在线，下线即离线；被踢下线时还会推送一条 [`MessageType::KickOut`] 消息，元数据中的
/// `login_type` 和 `login_uid` 指明是哪一次登录。
///
/// Logging in marks a user online and a revocation marks them offline. A kick also pushes a
/// [`MessageType::KickOut`] message whose `login_type` and `login_uid` metadata name the login.
#[async_trait]
impl LifecycleHook for OnlineManager {
    async fn on_issued(&self, login: &LoginSnapshot) -> SaTokenResult<()> {
        self.mark_online(presence(login)).await
    }

    async fn on_rotated(&self, _old: &TokenValue, login: &LoginSnapshot) -> SaTokenResult<()> {
        self.store
            .replace_token(
                &login.login_type,
                &login.login_id,
                &login.login_uid,
                login.token.as_str(),
            )
            .await
    }

    async fn on_revoked(&self, login: &LoginSnapshot, reason: RevokeReason) -> SaTokenResult<()> {
        let pushed = if reason == RevokeReason::KickOut {
            let mut message = PushMessage::new(MessageType::KickOut, "Account kicked out");
            message.metadata = [
                ("login_type".to_string(), login.login_type.clone()),
                ("login_uid".to_string(), login.login_uid.clone()),
            ]
            .into();
            self.push_message_to_user(&login.login_id, message).await
        } else {
            Ok(())
        };
        // 推送失败也要标记离线 | Mark offline even if the push failed
        self.mark_offline_with_type(&login.login_type, &login.login_id, &login.login_uid)
            .await?;
        pushed
    }
}

/// 清理已过期但仍在索引中的在线记录 | Prunes expired records that are still indexed
#[async_trait]
impl CleanupTask for OnlineManager {
    fn name(&self) -> &'static str {
        "online"
    }

    async fn run(&self) -> SaTokenResult<()> {
        for (login_type, login_id) in self.store.online_accounts().await? {
            self.store.prune_index(&login_type, &login_id).await?;
        }
        Ok(())
    }
}
