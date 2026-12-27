// Author: 金书记
//
//! 配置模块 | Configuration module

mod flat;
mod groups;

pub use groups::{
    GrantConfig, GuardConfig, JwtConfig, SessionConfig, TokenConfig, TokenCookieConfig,
};

use crate::error::{SaTokenError, SaTokenResult};
use crate::keys::SaKeyLayout;
use sa_token_adapter::serializer::SharedSerializer;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::time::Duration;

/// 秒数转 `Duration`；负数表示永久，返回 `None`
/// Seconds to a `Duration`; negative means permanent and gives `None`
pub(crate) fn non_negative_secs(secs: i64) -> Option<Duration> {
    u64::try_from(secs).ok().map(Duration::from_secs)
}

/// 秒数转 `Duration`；零和负数返回 `None`
/// Seconds to a `Duration`; zero and negative values give `None`
pub(crate) fn positive_secs(secs: i64) -> Option<Duration> {
    non_negative_secs(secs).filter(|d| !d.is_zero())
}

/// sa-token 的配置，按用途分组。
///
/// 用 [`builder`](Self::builder) 创建；也可以从配置文件反序列化，未写出的选项取默认值。文件中
/// 所有选项都在同一层，名字与构建器方法一致，例如 `timeout`、`jwt_secret_key`。
///
/// The sa-token configuration, grouped by purpose. Create it with [`builder`](Self::builder) or
/// deserialize it from a file, where missing options take their defaults. In a file every option
/// is on the same level and named like its builder method, e.g. `timeout` or `jwt_secret_key`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "flat::FlatConfig", into = "flat::FlatConfig")]
#[non_exhaustive]
pub struct SaTokenConfig {
    /// Token 的生成、读取与续期 | Issuing, reading and renewing tokens
    pub token: TokenConfig,

    /// 同一账号的多个登录、登出范围、Token-Session 与 refresh token
    /// Several logins of one account, logout scope, token sessions and refresh tokens
    pub session: SessionConfig,

    /// JWT 风格 token 的签名 | Signing of JWT style tokens
    pub jwt: JwtConfig,

    /// 权限、角色的读取与匹配 | Reading and matching permissions and roles
    pub grants: GrantConfig,

    /// 防重放、HTTP Basic、Same-Token 与请求签名
    /// Replay protection, HTTP Basic, Same-Token and request signing
    pub guard: GuardConfig,

    /// 是否以及如何写入 token Cookie | Whether and how to write the token cookie
    pub cookie: TokenCookieConfig,

    /// 是否输出操作日志
    /// Whether to emit operation logs
    pub is_log: bool,

    /// 存储键前缀（Redis / 数据库等后端的键命名）。
    /// 默认 `"sa:"`，所有逻辑键以此为前缀，如 `"sa:token:"`、`"sa:session:"`。
    ///
    /// Storage key prefix for Redis/DB backends.
    /// Default `"sa:"`; all logical keys are prefixed, e.g. `"sa:token:"`, `"sa:session:"`.
    pub storage_key_prefix: String,

    /// 存储键布局策略（A3-1）
    /// Storage key layout strategy (A3-1)
    pub key_layout: SaKeyLayout,

    /// 存储层序列化器（默认 JSON；可选 fory；不参与本结构的 serde 序列化）
    /// Storage serializer (JSON by default; optional fory; skipped by this struct's serde)
    pub serializer: SharedSerializer,
}

impl Default for SaTokenConfig {
    fn default() -> Self {
        Self {
            token: TokenConfig::default(),
            session: SessionConfig::default(),
            jwt: JwtConfig::default(),
            grants: GrantConfig::default(),
            guard: GuardConfig::default(),
            cookie: TokenCookieConfig::default(),
            is_log: false,
            storage_key_prefix: "sa:".to_string(),
            key_layout: SaKeyLayout::ThreeSegment,
            serializer: SharedSerializer::default(),
        }
    }
}

impl SaTokenConfig {
    /// 创建配置构建器 | Create a configuration builder
    pub fn builder() -> SaTokenConfigBuilder {
        SaTokenConfigBuilder::default()
    }

    /// 将 `timeout` 转为 `Duration`；永久（`< 0`）时返回 `None`
    /// Convert `timeout` to a `Duration`; returns `None` when permanent (`< 0`)
    #[must_use]
    pub fn timeout_duration(&self) -> Option<Duration> {
        non_negative_secs(self.token.timeout)
    }

    /// Reject Jwt style without a usable secret. Call from builders.
    /// Jwt 风格必须带可用密钥。由 builder 调用。
    pub fn validate_jwt(&self) -> SaTokenResult<()> {
        if matches!(self.token.style, TokenStyle::Jwt) {
            match self.jwt.secret_key.as_deref() {
                Some(s) if !s.trim().is_empty() => Ok(()),
                _ => Err(SaTokenError::ConfigError(
                    "jwt_secret_key required for Jwt token style".into(),
                )),
            }
        } else {
            Ok(())
        }
    }

    /// Reject unusable token-read / prefix combinations.
    /// 拒绝无法工作的读取开关 / 前缀组合。
    pub fn validate_token_io(&self) -> SaTokenResult<()> {
        if !self.token.read_header && !self.token.read_cookie && !self.token.read_body {
            return Err(SaTokenError::ConfigError(
                "at least one of is_read_header, is_read_cookie, is_read_body must be true".into(),
            ));
        }
        if let Some(p) = self.token.prefix.as_deref()
            && p.is_empty()
        {
            return Err(SaTokenError::ConfigError(
                "token_prefix cannot be empty; use None to disable a custom prefix".into(),
            ));
        }
        Ok(())
    }

    /// 权限缓存 TTL 的 `Duration` 形式；返回 `None` 表示**不启用缓存**。
    ///
    /// The grant cache TTL as a `Duration`; `None` means the cache is disabled.
    #[must_use]
    pub fn grant_cache_duration(&self) -> Option<Duration> {
        positive_secs(self.grants.cache_ttl)
    }

    /// 构造存储键：拼接 `storage_key_prefix` 与后缀。
    /// Build a storage key by joining `storage_key_prefix` and a suffix.
    ///
    /// # Deprecated
    ///
    /// 请改用 [`SaKeys`](crate::keys::SaKeys) 具名方法，以尊重键布局策略。
    /// Use [`SaKeys`](crate::keys::SaKeys) named methods instead so key layout is respected.
    #[deprecated(
        since = "0.2.0",
        note = "Use SaKeys named key methods (token_info / login_token / ...) instead"
    )]
    #[must_use]
    pub fn make_key(&self, suffix: &str, id: &str) -> String {
        format!("{}{}{}", self.storage_key_prefix, suffix, id)
    }

    /// 获取存储键前缀 | Get the storage key prefix
    #[must_use]
    pub fn key_prefix(&self) -> &str {
        &self.storage_key_prefix
    }

    /// 将领域对象编码为存储字符串 | Encode a domain object into a storage string
    pub fn encode<T: Serialize + ?Sized>(&self, value: &T) -> SaTokenResult<String> {
        self.serializer.encode(value).map_err(SaTokenError::from)
    }

    /// 从存储字符串解码领域对象 | Decode a domain object from a storage string
    pub fn decode<T: DeserializeOwned>(&self, raw: &str) -> SaTokenResult<T> {
        self.serializer.decode(raw).map_err(SaTokenError::from)
    }
}

/// 构建器已移到 [`crate::builder`]，此处保留原路径。
/// The builder lives in [`crate::builder`]; its old path keeps working.
pub use crate::builder::SaTokenConfigBuilder;

/// Token 风格 | Token style
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TokenStyle {
    /// UUID 风格 | UUID style
    Uuid,
    /// 简化 UUID（去掉横杠）| Simple UUID (without hyphens)
    SimpleUuid,
    /// 32 位随机字符串 | 32-character random string
    Random32,
    /// 64 位随机字符串 | 64-character random string
    Random64,
    /// 128 位随机字符串 | 128-character random string
    Random128,
    /// JWT 风格（JSON Web Token）| JWT style (JSON Web Token)
    Jwt,
    /// Hash 风格（SHA256）| Hash style (SHA256)
    Hash,
    /// 时间戳风格（毫秒时间戳 + 随机数）| Timestamp style (ms timestamp + random)
    Timestamp,
    /// Tik 风格（短小的 8 位字符）| Tik style (short 8-character token)
    Tik,
}

/// How a session is ended: normal logout, kick-out, or replaced.
/// 会话结束方式：正常登出、踢下线、或顶号替换。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[non_exhaustive]
pub enum LogoutMode {
    /// 正常登出 | Normal logout
    #[default]
    Logout,
    /// 踢下线（标记 `-5`）| Kick out (marker `-5`)
    KickOut,
    /// 顶下线（标记 `-4`）| Replaced / bumped offline (marker `-4`)
    Replaced,
}

/// 非并发顶号时：踢旧设备还是拒绝新登录
/// Non-concurrent replace policy: kick old device or reject new login
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[non_exhaustive]
pub enum ReplacedLoginExitMode {
    /// 踢掉旧设备，允许新登录 | Kick the old device and allow the new login
    #[default]
    OldDevice,
    /// 拒绝新登录，保留旧设备 | Reject the new login and keep the old device
    NewDevice,
}

/// 顶号影响范围 | Scope of a replace (bump) operation
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[non_exhaustive]
pub enum ReplacedRange {
    /// 仅当前设备类型 | Current device type only
    #[default]
    CurrDeviceType,
    /// 全部设备类型 | All device types
    AllDeviceType,
}

/// 注入只读 `StpInterface` 时，权限/角色**写操作**的处理策略。
///
/// Write policy for permission/role mutations when a **read-only**
/// `StpInterface` is injected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[non_exhaustive]
pub enum GrantWritePolicy {
    /// 静默写入 storage，不告警
    /// Write to storage silently; use only when the caller knows the trade-off.
    Allow,

    /// 写入 storage 并输出 `tracing::warn!`（默认，向后兼容且不静默）
    /// Write to storage and emit a `tracing::warn!`. Default: compatible, not silent.
    #[default]
    Warn,

    /// 直接拒绝写操作，返回 `SaTokenError::ConfigError`
    /// Reject the write outright with `SaTokenError::ConfigError`.
    Reject,
}

/// Logout range for `AuthService::logout` / default config.
/// `AuthService::logout` / 默认配置使用的登出范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[non_exhaustive]
pub enum LogoutRange {
    /// Current token only | 仅当前 token
    #[default]
    Token,
    /// Entire account | 整个账号
    Account,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 0.2 配置文件中的名字全部继续有效 | Every name used in a 0.2 file keeps working
    #[test]
    fn reads_the_flat_format() {
        let config: SaTokenConfig = serde_json::from_value(serde_json::json!({
            "token_name": "satoken",
            "timeout": 7200,
            "token_style": "Jwt",
            "is_read_cookie": false,
            "is_concurrent": false,
            "is_share": true,
            "right_now_create_token_session": true,
            "is_logout_keep_token_session": true,
            "jwt_secret_key": "secret",
            "grant_cache_ttl": 5,
            "nonce_timeout": 60,
            "context_auto_create": true,
            "cookie": { "is_write_cookie": true, "domain": null, "path": "/api", "same_site": null },
            "storage_key_prefix": "app:"
        }))
        .unwrap();
        assert_eq!(config.token.name, "satoken");
        assert_eq!(config.token.timeout, 7200);
        assert!(matches!(config.token.style, TokenStyle::Jwt));
        assert!(!config.token.read_cookie);
        assert!(!config.session.concurrent);
        assert!(config.session.share_token);
        assert!(config.session.create_token_session_on_login);
        assert!(config.session.keep_token_session_on_logout);
        assert_eq!(config.jwt.secret_key.as_deref(), Some("secret"));
        assert_eq!(config.grants.cache_ttl, 5);
        assert_eq!(config.guard.nonce_timeout, 60);
        assert_eq!(config.cookie.path.as_deref(), Some("/api"));
        assert!(config.cookie.http_only);
        assert_eq!(config.storage_key_prefix, "app:");
        // 未写出的选项取默认值 | Missing options take their defaults
        assert_eq!(config.session.max_logins_per_account, 256);
        assert!(config.token.read_header);
    }

    #[test]
    fn serializes_to_one_level() {
        let config = SaTokenConfig::builder().timeout(60).build_config();
        let json = serde_json::to_value(&config).unwrap();
        assert_eq!(json["timeout"], 60);
        assert_eq!(json["same_token_header"], "SA-SAME-TOKEN");
        let back: SaTokenConfig = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(serde_json::to_value(&back).unwrap(), json);
    }

    #[test]
    fn debug_output_hides_secrets() {
        let config = SaTokenConfig::builder()
            .jwt_secret_key("hidden-1")
            .sign_secret_key("hidden-2")
            .http_basic("user:hidden-3")
            .build_config();
        assert!(!format!("{config:?}").contains("hidden"));
    }
}
