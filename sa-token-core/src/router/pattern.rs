//! 路径模式的解析与匹配 | Parsing and matching path patterns

use std::borrow::Cow;

/// 预先解析的路径模式，匹配时不分配内存。
/// A pre-parsed path pattern; matching never allocates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PathPattern<'a> {
    /// `/**`
    All,
    /// `/api/**` → `/api`
    Subtree(Cow<'a, str>),
    /// `*.html` → `.html`
    Suffix(Cow<'a, str>),
    /// `/api/*` → `/api`
    Children(Cow<'a, str>),
    /// 没有通配符 | No wildcard
    Exact(Cow<'a, str>),
    /// 其他写法，逐段匹配 | Anything else, matched segment by segment
    Segments(Box<[Segment]>),
}

/// 路径中的一段 | One path segment
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Segment {
    /// `**`：零段或多段 | Zero or more segments
    Many,
    /// `*`、`{id}`、`:id`、`<id>`：恰好一段 | Exactly one segment
    One,
    /// 普通文字 | Plain text
    Literal(Box<str>),
    /// 段内通配，如 `pl*` | A wildcard inside the segment, such as `pl*`
    Glob(Box<str>),
}

impl<'a> PathPattern<'a> {
    pub(super) fn parse(pattern: &'a str) -> Self {
        if matches!(pattern, "/**" | "**" | "*") {
            return Self::All;
        }
        if let Some(suffix) = pattern.strip_prefix('*')
            && !has_wildcard(suffix)
        {
            return Self::Suffix(Cow::Borrowed(suffix));
        }
        // 漏写开头的 `/` 时补上，否则永远匹配不到 | Without a leading `/` it would never match
        let pattern = if pattern.is_empty() || pattern.starts_with('/') {
            Cow::Borrowed(pattern)
        } else {
            Cow::Owned(format!("/{pattern}"))
        };
        let literal_prefix = |suffix: &str| {
            pattern
                .strip_suffix(suffix)
                .filter(|prefix| !has_wildcard(prefix))
                .map(str::len)
        };
        if let Some(len) = literal_prefix("/**") {
            Self::Subtree(truncate(pattern, len))
        } else if let Some(len) = literal_prefix("/*") {
            Self::Children(truncate(pattern, len))
        } else if !has_wildcard(&pattern) || !braces_balanced(&pattern) {
            Self::Exact(pattern)
        } else {
            Self::Segments(parse_segments(&pattern))
        }
    }

    pub(super) fn into_owned(self) -> PathPattern<'static> {
        let own = |s: Cow<'a, str>| Cow::Owned(s.into_owned());
        match self {
            Self::All => PathPattern::All,
            Self::Subtree(s) => PathPattern::Subtree(own(s)),
            Self::Suffix(s) => PathPattern::Suffix(own(s)),
            Self::Children(s) => PathPattern::Children(own(s)),
            Self::Exact(s) => PathPattern::Exact(own(s)),
            Self::Segments(s) => PathPattern::Segments(s),
        }
    }

    pub(super) fn matches(&self, path: &str) -> bool {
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
            Self::Segments(segments) => match_segments(segments, path),
        }
    }
}

/// 模式不可能按预期匹配的原因 | Why a pattern cannot match as intended
pub(super) fn problem(pattern: &str) -> Option<&'static str> {
    if pattern.trim().is_empty() {
        Some("it is empty")
    } else if pattern.contains(char::is_whitespace) {
        Some("it contains whitespace; write only the path, without an HTTP method")
    } else if pattern.contains("://") {
        Some("it is a URL; write only the path")
    } else if !braces_balanced(pattern) {
        Some("its braces are unbalanced")
    } else if pattern.contains(['?', '#']) && !pattern.contains('{') {
        Some("it contains a query string or fragment; only the path is matched")
    } else {
        None
    }
}

/// 是否为路由参数：`{id}`、`:id`、`<id>` | Whether a segment is a route parameter
pub(super) fn is_param(segment: &str) -> bool {
    segment.starts_with(':')
        || (segment.starts_with('{') && segment.ends_with('}'))
        || (segment.starts_with('<') && segment.ends_with('>'))
}

/// 参数是否匹配余下的整个路径，如 `{*rest}` | Whether a parameter takes the whole rest
pub(super) fn is_catch_all(segment: &str) -> bool {
    segment.starts_with("{*") || segment.ends_with("..>") || segment.ends_with(":.*}")
}

/// 可以匹配零段的写法。`{tail:.*}` 的正则能匹配空串，若要求至少一段，`/files/` 会漏掉鉴权。
/// Spellings that may match nothing. The regex in `{tail:.*}` accepts an empty string;
/// demanding a segment would leave `/files/` unprotected.
fn matches_empty(segment: &str) -> bool {
    segment == "**"
        || segment.starts_with("{**")
        || segment.ends_with("..>")
        || segment.ends_with(":.*}")
}

fn has_wildcard(pattern: &str) -> bool {
    pattern.contains(['*', '{', '}', '<']) || pattern.contains("/:")
}

fn braces_balanced(pattern: &str) -> bool {
    let mut depth = 0_i32;
    for c in pattern.chars() {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
        if depth < 0 {
            return false;
        }
    }
    depth == 0
}

fn truncate(s: Cow<'_, str>, len: usize) -> Cow<'_, str> {
    match s {
        Cow::Borrowed(s) => Cow::Borrowed(s.get(..len).unwrap_or(s)),
        Cow::Owned(mut s) => {
            s.truncate(len);
            Cow::Owned(s)
        }
    }
}

/// 按 `/` 分段，花括号内的 `/`（正则约束）不算 | Split at `/`, except inside braces
pub(super) fn split_template(path: &str) -> impl Iterator<Item = &str> {
    let mut depth = 0_i32;
    path.strip_prefix('/').unwrap_or(path).split(move |c| {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
        c == '/' && depth == 0
    })
}

fn parse_segments(pattern: &str) -> Box<[Segment]> {
    let mut segments = Vec::new();
    for segment in split_template(pattern) {
        if matches_empty(segment) {
            segments.push(Segment::Many);
        } else if is_param(segment) && !segment.contains("}{") {
            segments.push(Segment::One);
            if is_catch_all(segment) {
                segments.push(Segment::Many);
            }
        } else {
            let glob = params_to_stars(segment);
            segments.push(match glob.as_str() {
                "*" => Segment::One,
                s if s.contains('*') => Segment::Glob(s.into()),
                s => Segment::Literal(s.into()),
            });
        }
    }
    segments.into()
}

/// `{id}.json` → `*.json`
fn params_to_stars(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    let mut depth = 0_u32;
    for c in segment.chars() {
        match c {
            '{' => {
                if depth == 0 {
                    out.push('*');
                }
                depth += 1;
            }
            '}' => depth = depth.saturating_sub(1),
            c if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

impl Segment {
    fn matches(&self, segment: &str) -> bool {
        match self {
            Self::Many => true,
            Self::One => !segment.is_empty(),
            Self::Literal(text) => segment == text.as_ref(),
            Self::Glob(glob) => match_glob(glob, segment),
        }
    }
}

/// 段内匹配：首尾文字固定，中间各部分依次出现。
/// Match inside a segment: fixed ends, with the parts between appearing in order.
fn match_glob(glob: &str, text: &str) -> bool {
    let Some((first, rest)) = glob.split_once('*') else {
        return glob == text;
    };
    let (middle, last) = rest.rsplit_once('*').unwrap_or(("", rest));
    let Some(mut text) = text
        .strip_prefix(first)
        .and_then(|text| text.strip_suffix(last))
    else {
        return false;
    };
    for part in middle.split('*') {
        let Some((_, after)) = text.split_once(part) else {
            return false;
        };
        text = after;
    }
    true
}

/// 取出第一段，返回它和余下部分 | Take the first segment off
fn next_segment(path: &str) -> (&str, Option<&str>) {
    path.split_once('/')
        .map_or((path, None), |(segment, rest)| (segment, Some(rest)))
}

/// 只需回溯到最近一个 `**`，因此耗时不会随 `**` 的个数指数增长。
/// Backtracks only to the latest `**`, so several of them cannot blow up the running time.
fn match_segments(pattern: &[Segment], path: &str) -> bool {
    let mut rest = Some(path.strip_prefix('/').unwrap_or(path));
    let mut remaining = pattern;
    let mut retry: Option<(&[Segment], &str)> = None;
    loop {
        if let [Segment::Many, after @ ..] = remaining {
            let Some(path) = rest else {
                remaining = after;
                continue;
            };
            retry = Some((after, path));
            remaining = after;
            continue;
        }
        let Some(path) = rest else {
            return remaining.is_empty();
        };
        let (segment, next) = next_segment(path);
        if let [first, after @ ..] = remaining
            && first.matches(segment)
        {
            remaining = after;
            rest = next;
            continue;
        }
        // 让最近的 `**` 多吃一段再试 | Let the latest `**` take one more segment
        let Some((after, from)) = retry else {
            return false;
        };
        rest = next_segment(from).1;
        remaining = after;
        retry = rest.map(|path| (after, path));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, path: &str) -> bool {
        PathPattern::parse(pattern).matches(path)
    }

    #[test]
    fn double_star_matches_any_depth_in_the_middle() {
        let pattern = "/api/**/user/**";
        for path in [
            "/api/1/user/login",
            "/api/1/2/user",
            "/api/user/x",
            "/api/user/user/x/y",
        ] {
            assert!(matches(pattern, path), "{path}");
        }
        for path in [
            "/api/1/users/login",
            "/apix/1/user/x",
            "/api/1/2",
            "/api",
            "/user/x",
        ] {
            assert!(!matches(pattern, path), "{path}");
        }
        assert!(matches("/api/**/plain", "/api/plain"));
        assert!(matches("/api/**/plain", "/api/v1/x/plain"));
        assert!(!matches("/api/**/plain", "/api/v1/plain/x"));
        assert!(matches("/**/a/**/b", "/a/x/a/b"));
        assert!(!matches("/**/a/**/b", "/a/x/a"));
    }

    #[test]
    #[expect(
        clippy::literal_string_with_formatting_args,
        reason = "route patterns, not format strings"
    )]
    fn route_parameters_match_one_segment() {
        for pattern in ["/user/{id}", "/user/:id", "/user/<id>", r"/user/{id:\d+}"] {
            assert!(matches(pattern, "/user/1"), "{pattern}");
            assert!(!matches(pattern, "/user/1/x"), "{pattern}");
            assert!(!matches(pattern, "/user/"), "{pattern}");
            assert!(!matches(pattern, "/user"), "{pattern}");
        }
        assert!(matches("/f/{*path}", "/f/a/b"));
        assert!(!matches("/f/{*path}", "/f"));
        // 正则 `.*` 也匹配空的末段 | The regex `.*` accepts an empty tail too
        for path in ["/f/a/b", "/f/", "/f"] {
            assert!(matches("/f/{path:.*}", path), "{path}");
        }
        assert!(matches("/f/<path..>", "/f/a/b"));
        assert!(matches("/f/{id}.json", "/f/12.json"));
        assert!(!matches("/f/{id}.json", "/f/12.xml"));
    }

    #[test]
    fn a_star_inside_a_segment_stays_inside_it() {
        assert!(matches("/pl*", "/plain"));
        assert!(!matches("/pl*", "/plain/x"));
        assert!(!matches("/pl*", "/apple"));
        assert!(matches("/a*b*c", "/aXbYc"));
        assert!(!matches("/a*b*c", "/aXc"));
        assert!(!matches("/ab*ba", "/aba"));
        assert!(matches("/v*/x", "/v2/x"));
    }

    #[test]
    fn a_missing_leading_slash_is_added() {
        assert!(matches("**", "/a/b"));
        assert!(matches("plain", "/plain"));
        assert!(matches("api/**", "/api/x"));
        assert!(!matches("api/**", "/x/api/y"));
        // 后缀写法不变 | Suffix patterns are unchanged
        assert!(matches("*.html", "/a/b.html"));
        assert!(!matches("", "/"));
    }

    #[test]
    fn many_double_stars_finish_quickly() {
        let pattern = "/**/a".repeat(30) + "/z";
        let path = "/a".repeat(2000);
        assert!(!matches(&pattern, &path));
    }

    #[test]
    fn unusable_patterns_are_reported() {
        for pattern in ["", " ", "GET /x", "https://h/x", "/{id", "/x?a=1"] {
            assert!(problem(pattern).is_some(), "{pattern}");
        }
        for pattern in ["/**", "plain", r"/{id:\d{2}?}", "/{id}", "*.html"] {
            assert_eq!(problem(pattern), None, "{pattern}");
        }
    }
}
