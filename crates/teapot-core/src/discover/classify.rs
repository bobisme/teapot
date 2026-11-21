//! Does a string look like a URL or a path worth requesting?
//!
//! One decision for every reader (script literals, JSON leaves, source map
//! names). A plain scan over at most [`MAX_LITERAL`](super::MAX_LITERAL)
//! bytes, no regular expression.
//!
//! Accepted: `http(s)://host/...`, `//host.tld/...`, rooted paths `/x/y`,
//! `./x` and `../x` (when the reader allows them), and, only when the text
//! sits in a place that names a URL (a `fetch(` argument, a router `path:`
//! entry, a JSON key such as `href`), a bare relative path such as `api/x`.
//!
//! Refused: anything with whitespace, control characters or any of the
//! characters `<`, `>`, `"`, `'`, `\`, `^`, a backtick, `|` and `*` (CSS, SVG
//! path data, regular expressions, markup),
//! XML namespace URLs (`http://www.w3.org/2000/svg`), `/` alone, `//` alone,
//! `/*`, one-character paths and the two-letter regex-flag look-alikes
//! (`/g`, `/gi`).

use super::MAX_LITERAL;

/// What names the string: decides whether a bare relative path is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ctx {
    /// Nothing: only absolute URLs and rooted paths.
    None,
    /// An argument of a request call, or a JSON key like `href`.
    Call,
    /// A router `path:` entry (`:param` segments allowed).
    Route,
}

/// An accepted string.
pub struct Class {
    /// Has a `:param`, `{param}` or `[param]` segment.
    pub templated: bool,
}

/// Hosts that only ever name XML namespaces and schemas, never a page.
const NAMESPACE_HOSTS: &[&str] = &[
    "www.w3.org",
    "schemas.xmlsoap.org",
    "schemas.openxmlformats.org",
    "ns.adobe.com",
    "purl.org",
    "xmlns.com",
    "www.sitemaps.org",
];

const fn bad_char(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || matches!(c, '<' | '>' | '"' | '\'' | '\\' | '^' | '`' | '|' | '*')
}

fn path_char(c: char) -> bool {
    c.is_alphanumeric()
        || !c.is_ascii()
        || matches!(
            c,
            '-' | '.'
                | '_'
                | '~'
                | '%'
                | '!'
                | '$'
                | '&'
                | '('
                | ')'
                | '+'
                | ','
                | ';'
                | '='
                | ':'
                | '@'
                | '/'
                | '?'
                | '#'
                | '['
                | ']'
                | '{'
                | '}'
        )
}

fn starts_with_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn is_templated(s: &str) -> bool {
    let path = s.split(['?', '#']).next().unwrap_or("");
    path.split('/').any(|seg| {
        (seg.len() > 1 && seg.starts_with(':'))
            || (seg.contains('{') && seg.contains('}'))
            || (seg.starts_with('[') && seg.ends_with(']') && seg.len() > 2)
    })
}

/// A host part: letters, digits, dots, hyphens, an optional port, an IPv6
/// literal in brackets, an optional userinfo.
fn host_ok(host: &str, need_dot: bool) -> bool {
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    let host_only = host.rsplit('@').next().unwrap_or(host);
    let Some(first) = host_only.chars().next() else {
        return false;
    };
    if !(first.is_alphanumeric() || first == '[') {
        return false;
    }
    if !host
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | ':' | '@' | '[' | ']' | '_' | '%'))
    {
        return false;
    }
    let name = host_only.split(':').next().unwrap_or(host_only);
    let name = name.to_ascii_lowercase();
    if NAMESPACE_HOSTS.contains(&name.as_str()) {
        return false;
    }
    !need_dot || name.contains('.') || name == "localhost"
}

fn host_of(rest: &str) -> &str {
    rest.split(['/', '?', '#']).next().unwrap_or("")
}

/// Classify `s` (already unescaped). `relative` allows `./x` and `../x`.
pub fn classify(s: &str, ctx: Ctx, relative: bool) -> Option<Class> {
    let n = s.len();
    if !(2..=MAX_LITERAL).contains(&n) || s.chars().any(bad_char) {
        return None;
    }
    let templated = || {
        Some(Class {
            templated: is_templated(s),
        })
    };
    let templated_url = |rest: &str| {
        // A `{` or `}` in the host means a placeholder, not a host.
        if host_of(rest).contains(['{', '}']) {
            return None;
        }
        templated()
    };

    if starts_with_ci(s, "http://") || starts_with_ci(s, "https://") {
        let rest = &s[s.find("//")? + 2..];
        if !host_ok(host_of(rest), false) {
            return None;
        }
        return templated_url(rest);
    }
    if let Some(rest) = s.strip_prefix("//") {
        if !host_ok(host_of(rest), true) {
            return None;
        }
        return templated_url(rest);
    }
    if let Some(rest) = s.strip_prefix('/') {
        if !s.chars().all(path_char) {
            return None;
        }
        let first = rest.chars().next()?;
        if !(first.is_alphanumeric()
            || !first.is_ascii()
            || matches!(first, '_' | '~' | '.' | '%' | '-'))
        {
            return None;
        }
        if first == '-' && rest.len() < 3 {
            return None;
        }
        let path = rest.split(['?', '#']).next().unwrap_or("");
        if !path.contains(['/', '.']) && path.chars().count() <= 1 {
            return None;
        }
        // `/gi`, `/im`: regex flags after a regex literal that was cut.
        if rest.len() <= 2
            && !rest.contains(['/', '.', '?'])
            && rest.chars().all(|c| "gimsuyd".contains(c))
        {
            return None;
        }
        return templated();
    }
    if relative && (s.starts_with("./") || s.starts_with("../")) {
        if !s.chars().all(path_char) {
            return None;
        }
        let after = s.trim_start_matches("../").trim_start_matches("./");
        let first = after.chars().next()?;
        if !(first.is_alphanumeric() || matches!(first, '_' | '.')) || after.chars().count() < 2 {
            return None;
        }
        return templated();
    }
    if ctx != Ctx::None {
        let first = s.chars().next()?;
        if !(first.is_alphanumeric() || first == '_') || !s.chars().all(path_char) {
            return None;
        }
        // `:` is a route parameter marker, or the scheme of something that
        // is not a path (`mailto:`, `data:`).
        if ctx == Ctx::Call && s.contains(':') {
            return None;
        }
        if ctx == Ctx::Route && s.contains(':') && !is_templated(s) {
            return None;
        }
        return templated();
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    fn ok(s: &str) -> bool {
        classify(s, Ctx::None, true).is_some()
    }

    #[test]
    fn accepts_paths_and_urls() {
        for s in [
            "/api/users",
            "/api/users/123?x=1",
            "/v1",
            "/.well-known/security.txt",
            "https://api.example.test/v2/items",
            "//cdn.example.test/lib.js",
            "./chunk.1a2b.js",
            "../static/app.js",
            "/users/:id",
            "/users/{id}/posts",
        ] {
            assert!(ok(s), "{s}");
        }
        assert!(classify("/users/:id", Ctx::None, false).unwrap().templated);
        assert!(!classify("/users", Ctx::None, false).unwrap().templated);
    }

    #[test]
    fn bare_needs_context() {
        assert!(!ok("api/users"));
        assert!(classify("api/users", Ctx::Call, false).is_some());
        assert!(classify("users/:id", Ctx::Route, false).is_some());
        assert!(classify("settings", Ctx::Route, false).is_some());
        assert!(classify("mailto:a@b.test", Ctx::Call, false).is_none());
    }

    /// 50 strings that appear in CSS, SVG, markup, formats and regexes and
    /// are not requests.
    #[test]
    fn fifty_negatives() {
        let negatives = [
            // CSS
            ".a>.b",
            "0 0 1px rgba(0,0,0,.5)",
            "url(data:image/png;base64,AAAA)",
            "#fff",
            "100%",
            "calc(100% - 4px)",
            "translateX(-50%)",
            "linear-gradient(to right, #fff, #000)",
            "@media (max-width: 600px)",
            "font-family: Arial, sans-serif",
            "/* comment */",
            "a:hover",
            "::before",
            "1px solid #ccc",
            "inherit",
            "url(#a)",
            "/**/",
            "/*!",
            // SVG
            "M10 10L20 20Z",
            "http://www.w3.org/2000/svg",
            "http://www.w3.org/1999/xlink",
            "https://www.w3.org/2000/svg",
            "0 0 24 24",
            "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10",
            "/>",
            "</svg>",
            "<path d=\"M0 0h24v24H0z\"/>",
            "xMidYMid meet",
            "evenodd",
            "#clip0",
            "currentColor",
            "M0 0h24v24H0z",
            "fill-rule",
            "http://schemas.xmlsoap.org/soap/envelope/",
            "http://ns.adobe.com/xap/1.0/",
            // formats, regexes, flags, mime types
            "text/html",
            "application/json",
            "GET",
            "MM/DD/YYYY",
            "a/b",
            "1/2",
            "yyyy-MM-dd",
            "/g",
            "/gi",
            "/",
            "//",
            "./",
            "../",
            "image/svg+xml",
            "/^\\/api\\//",
            "/[a-z]+/",
            "/a b/c",
        ];
        assert!(negatives.len() >= 50);
        for s in negatives {
            assert!(!ok(s), "wrongly accepted {s:?}");
            assert!(
                classify(s, Ctx::None, false).is_none(),
                "wrongly accepted {s:?}"
            );
        }
    }
}
