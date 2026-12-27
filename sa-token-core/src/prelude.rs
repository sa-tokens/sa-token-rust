//! 已弃用，请从 crate 根导入 | Deprecated; import from the crate root

pub use crate::{
    BackgroundCleanupTask, CleanupConfig, JwtAlgorithm, JwtClaims, JwtManager, LoggingListener,
    LoginId, LoginRequest, NonceManager, RefreshTokenManager, RequestSign, SaLogic, SaSession,
    SaTerminalInfo, SaTokenConfig, SaTokenContext, SaTokenContextBuilder, SaTokenError,
    SaTokenEvent, SaTokenEventBus, SaTokenEventType, SaTokenListener, SaTokenManager,
    SaTokenResult, StpUtil, TempTokenManager, TempTokenRecord, TokenBuilder, TokenInfo, TokenValue,
    config::TokenStyle,
    context::RequestAuthMeta,
    error, generate_unique, intern_login_type,
    router::{
        AuthFailureKind, AuthFlowResult, AuthResult, PathAuthConfig, extract_token,
        extract_token_from, match_any, match_path, need_auth, run_auth_flow,
    },
    token,
    token_io::{apply_token_prefix, delete_token_cookie, read_token, write_token_cookie},
};
