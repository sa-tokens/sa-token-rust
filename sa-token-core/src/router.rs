// Author: 金书记
//
//! 路径规则与请求鉴权流程，所有 Web 插件共用。
//! Path rules and the request authentication flow shared by every web plugin.

use std::borrow::Cow;
use std::sync::Arc;

use sa_token_adapter::context::SaRequest;

use crate::config::SaTokenConfig;
pub use crate::context::AuthFailureKind;
use crate::context::{RequestAuthMeta, SaTokenContext};
use crate::error::SaTokenResult;
use crate::manager::SaTokenManager;
use crate::token::{TokenInfo, TokenValue};
use crate::token_io;

type LoginIdValidator = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Match a path against a pattern (Ant-style wildcard)
/// 匹配路径与模式（Ant 风格通配符）
///
/// # Arguments
/// - `path`: The request path to match
/// - `pattern`: The pattern to match against
///
/// # Patterns Supported
/// - `/**`: Match all paths
/// - `/api/**`: Match `/api` and everything below it, by path segment: `/apixyz` does not match
/// - `/api/*`: Match single-level paths under `/api/`
/// - `*.html`: Match paths ending with `.html`
/// - `/exact`: Exact match
///
/// # Examples
/// ```
/// use sa_token_core::router::match_path;
/// assert!(match_path("/api/user", "/api/**"));
/// assert!(match_path("/api/user", "/api/*"));
/// assert!(!match_path("/api/user/profile", "/api/*"));
/// assert!(!match_path("/apixyz", "/api/**"));
/// ```
#[must_use]
pub fn match_path(path: &str, pattern: &str) -> bool {
    PathPattern::parse(pattern).matches(path)
}

/// 预先解析的路径模式，匹配时不分配内存。
/// A pre-parsed path pattern; matching never allocates.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PathPattern<'a> {
    /// `/**`
    All,
    /// `/api/**` → `/api`
    Subtree(Cow<'a, str>),
    /// `*.html` → `.html`
    Suffix(Cow<'a, str>),
    /// `/api/*` → `/api`
    Children(Cow<'a, str>),
    Exact(Cow<'a, str>),
}

impl<'a> PathPattern<'a> {
    fn parse(pattern: &'a str) -> Self {
        if pattern == "/**" {
            Self::All
        } else if let Some(prefix) = pattern.strip_suffix("/**") {
            Self::Subtree(Cow::Borrowed(prefix))
        } else if let Some(suffix) = pattern.strip_prefix('*') {
            Self::Suffix(Cow::Borrowed(suffix))
        } else if let Some(prefix) = pattern.strip_suffix("/*") {
            Self::Children(Cow::Borrowed(prefix))
        } else {
            Self::Exact(Cow::Borrowed(pattern))
        }
    }

    fn into_owned(self) -> PathPattern<'static> {
        let own = |s: Cow<'a, str>| Cow::Owned(s.into_owned());
        match self {
            Self::All => PathPattern::All,
            Self::Subtree(s) => PathPattern::Subtree(own(s)),
            Self::Suffix(s) => PathPattern::Suffix(own(s)),
            Self::Children(s) => PathPattern::Children(own(s)),
            Self::Exact(s) => PathPattern::Exact(own(s)),
        }
    }

    fn matches(&self, path: &str) -> bool {
        // 前缀之后必须是路径边界，否则 `/public/**` 会放行 `/public-admin`。
        // The prefix must end at a segment boundary, or `/public/**` would also
        // cover `/public-admin`.
        let below = |prefix: &str| {
            path.strip_prefix(prefix)
                .filter(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        match self {
            Self::All => true,
            Self::Subtree(prefix) => below(prefix).is_some(),
            Self::Suffix(suffix) => path.ends_with(suffix.as_ref()),
            Self::Children(prefix) => {
                below(prefix).is_some_and(|rest| !rest.trim_start_matches('/').contains('/'))
            }
            Self::Exact(exact) => path == exact,
        }
    }
}

/// 规范化请求路径：解码百分号编码、合并重复斜杠、去掉末尾斜杠。
///
/// 无法得到唯一含义的路径返回 `None`：编码无效、解码后多出斜杠或反斜杠、
/// 含 `.` / `..` 段。各框架对它们的路由方式不同，调用方应按需要鉴权处理。
///
/// Normalise a request path: percent-decode it, collapse repeated slashes and drop
/// the trailing one. Ambiguous paths yield `None` — invalid encoding, separators
/// hidden behind encoding, `.` / `..` segments — because frameworks route them
/// differently; callers must treat those as requiring authentication.
fn normalize_path(path: &str) -> Option<Cow<'_, str>> {
    let decoded = if path.contains('%') {
        let decoded = urlencoding::decode(path).ok()?;
        if decoded.matches('/').count() != path.matches('/').count() {
            return None;
        }
        decoded
    } else {
        Cow::Borrowed(path)
    };
    if decoded.contains('\\') || decoded.split('/').any(|seg| seg == "." || seg == "..") {
        return None;
    }
    let trailing_slash = decoded.len() > 1 && decoded.ends_with('/');
    if !trailing_slash && !decoded.contains("//") {
        return Some(decoded);
    }
    let mut out = String::with_capacity(decoded.len());
    for segment in decoded.split('/').filter(|seg| !seg.is_empty()) {
        out.push('/');
        out.push_str(segment);
    }
    if out.is_empty() {
        out.push('/');
    }
    Some(Cow::Owned(out))
}

/// Check if path matches any pattern in the list
/// 检查路径是否匹配列表中的任意模式
#[must_use]
pub fn match_any(path: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|p| match_path(path, p))
}

/// Determine if authentication is needed for a path
/// 判断路径是否需要鉴权
///
/// 按字面匹配，不做路径规范化；处理真实请求请用 [`PathAuthConfig::check`]。
/// Literal matching without normalisation; use [`PathAuthConfig::check`] for requests.
///
/// Returns `true` if path matches include patterns but not exclude patterns
/// 如果路径匹配包含模式但不匹配排除模式，返回 `true`
#[must_use]
pub fn need_auth(path: &str, include: &[&str], exclude: &[&str]) -> bool {
    match_any(path, include) && !match_any(path, exclude)
}

/// Path-based authentication configuration
/// 基于路径的鉴权配置
///
/// Configure which paths require authentication and which are excluded
/// 配置哪些路径需要鉴权，哪些路径被排除
#[derive(Clone)]
pub struct PathAuthConfig {
    /// Paths that require authentication (include patterns)
    /// 需要鉴权的路径（包含模式）
    include: Vec<PathPattern<'static>>,
    /// Paths excluded from authentication (exclude patterns)
    /// 排除鉴权的路径（排除模式）
    exclude: Vec<PathPattern<'static>>,
    /// Optional login ID validator function
    /// 可选的登录ID验证函数
    validator: Option<LoginIdValidator>,
    /// exclude 路径是否仍尝试解析/校验 token（软登录）。
    /// `true`=兼容旧行为；`false`=纯公开，完全跳过存储。
    /// Whether exclude paths still soft-validate a token (default `true`).
    check_token_on_exclude: bool,
}

impl std::fmt::Debug for PathAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PathAuthConfig { .. }")
    }
}

impl PathAuthConfig {
    /// Create a new path authentication configuration
    /// 创建新的路径鉴权配置
    #[must_use]
    pub fn new() -> Self {
        Self {
            include: Vec::new(),
            exclude: Vec::new(),
            validator: None,
            check_token_on_exclude: true,
        }
    }

    /// Set paths that require authentication
    /// 设置需要鉴权的路径
    #[must_use]
    #[expect(clippy::needless_pass_by_value, reason = "public API signature")]
    pub fn include(mut self, patterns: Vec<String>) -> Self {
        self.include = Self::compile(&patterns);
        self
    }

    /// Set paths excluded from authentication
    /// 设置排除鉴权的路径
    #[must_use]
    #[expect(clippy::needless_pass_by_value, reason = "public API signature")]
    pub fn exclude(mut self, patterns: Vec<String>) -> Self {
        self.exclude = Self::compile(&patterns);
        self
    }

    /// Set a custom login ID validator function
    /// 设置自定义的登录ID验证函数
    #[must_use]
    pub fn validator<F>(mut self, f: F) -> Self
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        self.validator = Some(Arc::new(f));
        self
    }

    /// 设置 exclude 路径是否做软登录校验（默认 true）
    /// Whether exclude paths still hit storage for soft login (default `true`).
    #[must_use]
    pub fn check_token_on_exclude(mut self, enabled: bool) -> Self {
        self.check_token_on_exclude = enabled;
        self
    }

    fn compile(patterns: &[String]) -> Vec<PathPattern<'static>> {
        patterns
            .iter()
            .map(|p| PathPattern::parse(p).into_owned())
            .collect()
    }

    /// Check if a path requires authentication
    /// 检查路径是否需要鉴权
    ///
    /// 有歧义时一律偏向鉴权：原始路径与规范化路径**任一**命中 include 即需要鉴权，
    /// **两者都**命中 exclude 才放行；无法规范化的路径在配置了 include 时需要鉴权。
    ///
    /// Ambiguity always favours authentication: matching include with either the raw
    /// or the normalised path is enough, while exclude must match both. A path that
    /// cannot be normalised requires authentication whenever include is configured.
    #[must_use]
    pub fn check(&self, path: &str) -> bool {
        let Some(normalized) = normalize_path(path) else {
            return !self.include.is_empty();
        };
        let hit = |patterns: &[PathPattern<'_>], p: &str| patterns.iter().any(|m| m.matches(p));
        let raw_differs = normalized != path;

        let included = hit(&self.include, &normalized) || (raw_differs && hit(&self.include, path));
        included && !(hit(&self.exclude, &normalized) && (!raw_differs || hit(&self.exclude, path)))
    }

    /// Validate a login ID using the configured validator
    /// 使用配置的验证器验证登录ID
    #[must_use]
    pub fn validate_login_id(&self, login_id: &str) -> bool {
        self.validator.as_ref().is_none_or(|v| v(login_id))
    }
}

impl Default for PathAuthConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// 处理后的鉴权结果 | Outcome of authenticating a request
#[derive(Debug)]
pub struct AuthResult {
    /// 路径规则是否要求登录 | Whether the path rules require a login
    pub need_auth: bool,
    /// 请求携带的 token | Token sent with the request
    pub token: Option<TokenValue>,
    /// 校验通过时的 token 信息 | Token info when validation succeeded
    pub token_info: Option<Arc<TokenInfo>>,
    /// token 是否有效 | Whether the token is valid
    pub is_valid: bool,
    /// 失败原因；成功或尚未校验时为 `None` | Failure reason; `None` on success or before validation
    pub failure: Option<AuthFailureKind>,
}

impl AuthResult {
    /// 需要登录而没有登录，应返回 401 | A login is required but missing: respond 401
    #[must_use]
    pub fn should_reject(&self) -> bool {
        self.need_auth && !self.is_valid && !self.should_service_unavailable()
    }

    /// 需要登录但存储不可用，应返回 503 | A login is required but storage is down: respond 503
    #[must_use]
    pub fn should_service_unavailable(&self) -> bool {
        self.need_auth && matches!(self.failure, Some(AuthFailureKind::StorageUnavailable(_)))
    }

    /// 已登录的账号 ID | Login id when logged in
    #[must_use]
    pub fn login_id(&self) -> Option<&str> {
        self.token_info.as_ref().map(|t| t.login_id.as_ref())
    }
}

/// 从请求提取 token，读取方式全开、无自定义前缀。
/// Extract a token from a request with every source enabled and no custom prefix.
pub fn extract_token<R: SaRequest>(req: &R, token_name: &str) -> Option<String> {
    let mut cfg = SaTokenConfig::default();
    cfg.token.name = token_name.to_string();
    token_io::read_token(req, &cfg)
}

/// 按配置从请求提取 token | Extract a token from a request as configured
pub fn extract_token_from<R: SaRequest>(req: &R, config: &SaTokenConfig) -> Option<String> {
    token_io::read_token(req, config)
}

/// 已从请求中取出凭证、尚未校验的鉴权流程。不再借用请求，可以跨 `.await` 持有。
/// An authentication whose credentials were taken from the request but not validated yet. It
/// no longer borrows the request and may be held across `.await`.
#[must_use = "call `authenticate` to continue"]
pub struct PendingAuth {
    manager: SaTokenManager,
    token: Option<TokenValue>,
    meta: RequestAuthMeta,
    need_auth: bool,
    validate_now: bool,
    validator: Option<LoginIdValidator>,
}

impl std::fmt::Debug for PendingAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingAuth")
            .field("need_auth", &self.need_auth)
            .field("has_token", &self.token.is_some())
            .finish_non_exhaustive()
    }
}

impl PendingAuth {
    /// 同步取出凭证并判定路径规则，不访问存储。
    ///
    /// `path_config` 为 `None` 时任何路径都不要求登录。
    ///
    /// Take the credentials and evaluate the path rules, synchronously and without touching
    /// storage. No path requires a login when `path_config` is `None`.
    pub fn extract<R: SaRequest>(
        req: &R,
        manager: &SaTokenManager,
        path_config: Option<&PathAuthConfig>,
    ) -> Self {
        let config = manager.config();
        let need_auth = path_config.is_some_and(|rules| rules.check(&req.path()));
        Self {
            token: extract_token_from(req, config).map(TokenValue::new),
            meta: RequestAuthMeta::from_request(req, &config.guard.same_token_header),
            need_auth,
            validate_now: need_auth || path_config.is_none_or(|rules| rules.check_token_on_exclude),
            validator: path_config
                .filter(|_| need_auth)
                .and_then(|rules| rules.validator.clone()),
            manager: manager.clone(),
        }
    }

    /// 校验凭证并建立上下文。关闭了 `check_token_on_exclude` 的排除路径在这里跳过校验，
    /// 之后首次用到登录态时才进行。
    ///
    /// Validate the credentials and build the context. Excluded paths skip this when
    /// `check_token_on_exclude` is off; the token is then validated when a login is first
    /// needed.
    pub async fn authenticate(self) -> AuthFlowResult {
        let outcome = match &self.token {
            None => Some(Err(AuthFailureKind::MissingToken)),
            Some(_) if !self.validate_now => None,
            Some(token) => Some(
                self.manager
                    .authenticate(token)
                    .await
                    .map_err(AuthFailureKind::from)
                    .and_then(|info| match &self.validator {
                        Some(accepts) if !accepts(&info.login_id) => {
                            Err(AuthFailureKind::InvalidToken)
                        }
                        _ => Ok(info),
                    }),
            ),
        };
        let auth = AuthResult {
            need_auth: self.need_auth,
            token: self.token.clone(),
            token_info: outcome.as_ref().and_then(|o| o.as_ref().ok().cloned()),
            is_valid: matches!(outcome, Some(Ok(_))),
            failure: outcome.as_ref().and_then(|o| o.as_ref().err().cloned()),
        };
        let mut context = SaTokenContext::builder()
            .manager(self.manager)
            .auth_meta(self.meta)
            .outcome(outcome);
        if let Some(token) = &self.token {
            context = context.token(token.clone());
        }
        AuthFlowResult {
            login_id: auth.login_id().map(str::to_string),
            token: self.token,
            context: context.build(),
            auth,
        }
    }
}

/// [`run_auth_flow`] 的结果 | Outcome of [`run_auth_flow`]
#[derive(Debug)]
pub struct AuthFlowResult {
    /// 路径规则与校验摘要 | Path rules and validation summary
    pub auth: AuthResult,
    /// 已登录的账号 ID | Login id when logged in
    pub login_id: Option<String>,
    /// 请求携带的 token | Token sent with the request
    pub token: Option<TokenValue>,
    /// 请求上下文 | Request context
    pub context: SaTokenContext,
}

impl AuthFlowResult {
    /// 见 [`AuthResult::should_reject`] | See [`AuthResult::should_reject`]
    #[must_use]
    pub fn should_reject(&self) -> bool {
        self.auth.should_reject()
    }

    /// 见 [`AuthResult::should_service_unavailable`]
    /// See [`AuthResult::should_service_unavailable`]
    #[must_use]
    pub fn should_service_unavailable(&self) -> bool {
        self.auth.should_service_unavailable()
    }

    /// 见 [`SaTokenContext::require_permission`] | See [`SaTokenContext::require_permission`]
    pub async fn check_permission(&self, permission: &str) -> SaTokenResult<()> {
        self.context.require_permission(permission).await
    }

    /// 见 [`SaTokenContext::require_role`] | See [`SaTokenContext::require_role`]
    pub async fn check_role(&self, role: &str) -> SaTokenResult<()> {
        self.context.require_role(role).await
    }

    /// 在请求上下文中运行 `fut` | Run `fut` inside the request context
    pub async fn run<F: Future>(self, fut: F) -> F::Output {
        SaTokenContext::scope(self.context, fut).await
    }
}

/// 完整的鉴权流程：[`PendingAuth::extract`] 之后 [`PendingAuth::authenticate`]。
///
/// 凭证在调用时就已取出，返回的 future 不读取请求。适配器借用了请求、而 future 需要活得更久时，
/// 请分两步调用。
///
/// The whole flow, [`PendingAuth::extract`] followed by [`PendingAuth::authenticate`]. The
/// credentials are taken when this is called; the returned future does not read the request.
/// Call the two steps separately if the adapter borrows the request and the future must
/// outlive it.
pub fn run_auth_flow<R: SaRequest>(
    req: &R,
    manager: &SaTokenManager,
    path_config: Option<&PathAuthConfig>,
) -> impl Future<Output = AuthFlowResult> + Send + use<R> {
    PendingAuth::extract(req, manager, path_config).authenticate()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(include: &[&str], exclude: &[&str]) -> PathAuthConfig {
        let own = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect();
        PathAuthConfig::new()
            .include(own(include))
            .exclude(own(exclude))
    }

    #[test]
    fn wildcards_stop_at_segment_boundaries() {
        for pattern in ["/api/**", "/api/*"] {
            assert!(match_path("/api", pattern));
            assert!(match_path("/api/user", pattern));
            assert!(!match_path("/apixyz", pattern));
            assert!(!match_path("/api-admin/x", pattern));
        }
    }

    #[test]
    fn exclude_does_not_leak_to_sibling_prefixes() {
        let cfg = config(&["/**"], &["/public/**", "/login"]);
        assert!(!cfg.check("/public"));
        assert!(!cfg.check("/public/a/b"));
        assert!(!cfg.check("/login"));
        assert!(cfg.check("/public-admin/x"));
    }

    #[test]
    fn ambiguous_paths_require_auth() {
        let cfg = config(&["/**"], &["/public/**"]);
        for path in [
            "/public/../admin",
            "/public/./x",
            "/public/%2e%2e/admin",
            "/public/%2E./admin",
            "/public/..%2fadmin",
            "/public/a%2Fb",
            "/public/a%5Cb",
            "/public/%ff",
            "//public/x",
            "/%70ublic/x",
        ] {
            assert!(cfg.check(path), "{path} must require auth");
        }
    }

    #[test]
    fn include_cannot_be_bypassed_by_rewriting_the_path() {
        let cfg = config(&["/admin", "/api/**"], &[]);
        for path in [
            "/admin/",
            "//admin",
            "/%61dmin",
            "//api//x",
            "/api/",
            "/x/../admin",
        ] {
            assert!(cfg.check(path), "{path} must require auth");
        }
        assert!(!cfg.check("/other"));
    }

    #[test]
    fn encoded_non_ascii_paths_match_plain_patterns() {
        let cfg = config(&["/用户/**"], &[]);
        assert!(cfg.check("/%E7%94%A8%E6%88%B7/1"));
    }

    #[test]
    fn no_include_means_no_path_requires_auth() {
        assert!(!config(&[], &[]).check("/a/../b"));
    }
}
