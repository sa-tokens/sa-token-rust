//! 配置的序列化格式：所有选项都在同一层，与 0.2 相同。
//!
//! 不用 `#[serde(flatten)]`：它会先缓存全部字段，使 `config`、`envy` 等库无法再把环境变量
//! 中的字符串解析为数字。
//!
//! The serialized form keeps every option on one level, as in 0.2. `#[serde(flatten)]` would
//! buffer the fields and stop libraries such as `config` or `envy` from parsing numbers out of
//! environment variables.

use serde::{Deserialize, Serialize};

use super::{
    GrantConfig, GrantWritePolicy, GuardConfig, JwtConfig, LogoutMode, LogoutRange,
    ReplacedLoginExitMode, ReplacedRange, SaKeyLayout, SaTokenConfig, SessionConfig,
    SharedSerializer, TokenConfig, TokenCookieConfig, TokenStyle,
};

/// `配置文件中的名字 => 分组中的字段: 类型` | `name in the file => field of the group: type`
macro_rules! flat_config {
    (
        common { $($common:ident: $common_ty:ty,)* }
        $($group:ident: $group_ty:ident { $($name:ident => $field:ident: $ty:ty,)* })*
    ) => {
        #[derive(Serialize, Deserialize)]
        #[serde(default)]
        pub(super) struct FlatConfig {
            $($common: $common_ty,)*
            $($($name: $ty,)*)*
        }

        impl From<FlatConfig> for SaTokenConfig {
            fn from(flat: FlatConfig) -> Self {
                Self {
                    $($common: flat.$common,)*
                    $($group: $group_ty { $($field: flat.$name,)* },)*
                    serializer: SharedSerializer::default(),
                }
            }
        }

        impl From<SaTokenConfig> for FlatConfig {
            fn from(config: SaTokenConfig) -> Self {
                Self {
                    $($common: config.$common,)*
                    $($($name: config.$group.$field,)*)*
                }
            }
        }
    };
}

flat_config! {
    common {
        is_log: bool,
        cookie: TokenCookieConfig,
        storage_key_prefix: String,
        key_layout: SaKeyLayout,
    }
    token: TokenConfig {
        token_name => name: String,
        timeout => timeout: i64,
        active_timeout => active_timeout: i64,
        dynamic_active_timeout => dynamic_active_timeout: bool,
        auto_renew => auto_renew: bool,
        renew_threshold => renew_threshold: i64,
        token_style => style: TokenStyle,
        token_prefix => prefix: Option<String>,
        is_read_header => read_header: bool,
        is_read_cookie => read_cookie: bool,
        is_read_body => read_body: bool,
        max_try_times => max_try_times: i32,
    }
    session: SessionConfig {
        is_concurrent => concurrent: bool,
        is_share => share_token: bool,
        max_login_count => max_login_count: i64,
        max_logins_per_account => max_logins_per_account: usize,
        overflow_logout_mode => overflow_logout_mode: LogoutMode,
        replaced_login_exit_mode => replaced_login_exit_mode: ReplacedLoginExitMode,
        replaced_range => replaced_range: ReplacedRange,
        logout_range => logout_range: LogoutRange,
        right_now_create_token_session => create_token_session_on_login: bool,
        token_session_check_login => token_session_check_login: bool,
        is_logout_keep_token_session => keep_token_session_on_logout: bool,
        enable_refresh_token => enable_refresh_token: bool,
        refresh_token_timeout => refresh_token_timeout: i64,
        rotate_refresh_token => rotate_refresh_token: bool,
        migrate_legacy_logins => migrate_legacy_logins: bool,
    }
    jwt: JwtConfig {
        jwt_secret_key => secret_key: Option<String>,
        jwt_algorithm => algorithm: Option<String>,
        jwt_issuer => issuer: Option<String>,
        jwt_audience => audience: Option<String>,
        jwt_fallback_on_error => fallback_on_error: bool,
    }
    grants: GrantConfig {
        grant_cache_ttl => cache_ttl: i64,
        grant_cache_max_entries => cache_max_entries: usize,
        grant_cache_single_flight => cache_single_flight: bool,
        grant_request_scope => request_scope: bool,
        grant_write_policy => write_policy: GrantWritePolicy,
        role_wildcard => role_wildcard: bool,
    }
    guard: GuardConfig {
        enable_nonce => enable_nonce: bool,
        nonce_timeout => nonce_timeout: i64,
        http_basic => http_basic: String,
        same_token_timeout => same_token_timeout: i64,
        same_token_header => same_token_header: String,
        sign_secret_key => sign_secret_key: Option<String>,
        sign_window_secs => sign_window_secs: i64,
    }
}

impl Default for FlatConfig {
    fn default() -> Self {
        SaTokenConfig::default().into()
    }
}
