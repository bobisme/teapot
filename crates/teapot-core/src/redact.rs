//! Redaction rules: cookies, authorization headers, configured fields and URL
//! parameters, matched secret formats (plan 13).
//!
//! A [`Redactor`] edits the working copy of a message ([`Msg`]) before any
//! format reads it, so the same rules hold in HAR, curl, `HTTPie` and raw.
//! The stored flow is never changed.
//!
//! # The rules
//!
//! - **Headers.** `Authorization` and `Proxy-Authorization` keep their scheme
//!   word (`Bearer [REDACTED]`). `Cookie` keeps cookie names and masks every
//!   value; `Set-Cookie` masks the value and keeps the attributes. A header
//!   whose name is sensitive (see below) is masked whole. `Referer`,
//!   `Location`, `Content-Location` and `Origin` are URLs and are redacted as
//!   URLs.
//! - **URLs.** In the request target and in URL-valued headers: the password
//!   of `user:password@` (or the whole user part when there is no colon), the
//!   value of a sensitive query or fragment parameter, and the value of a
//!   sensitive path parameter (`;jsessionid=...`).
//! - **Bodies.** Form bodies and the fields of `multipart/form-data` by field
//!   name; JSON by key, at any depth (a sensitive key's whole value is
//!   masked); XML by element name. A coded body (gzip and the like) is
//!   decoded first so the rules can see inside; one that cannot be decoded
//!   completely is replaced whole, because it cannot be checked.
//! - **Secret formats**, anywhere in a header value, a URL or a body, whatever
//!   the field name: JWTs, AWS access key IDs, GitHub, Slack, Stripe and Google
//!   API keys, PEM private keys, `Bearer`/`Basic` credentials, passwords in URL
//!   user information, and `password=...`-style pairs in text.
//! - **Sensitive names** are matched without regard to case, with `-` and `_`
//!   alike: a list of exact names (`password`, `api_key`, `x_csrf_token`, ...),
//!   any name containing `token`, `secret`, `passw`, `apikey`, `api_key`,
//!   `credential`, `signature`, `private_key` or `session`, and the names the
//!   caller adds ([`Redactor::with_names`]).
//!
//! The mask is the text `[REDACTED]`, everywhere, so a value is recognisably
//! redacted in every format. Masks never contain a quote, a backslash or a
//! delimiter of the structure they sit in, and pattern matches never cross a
//! quote, so a redacted JSON body is still JSON and a redacted HAR is still a
//! valid HAR. Redaction is idempotent.
//!
//! This is a list of what is known, not a proof that no secret is left: a
//! credential in an arbitrary field of an arbitrary body with no known format
//! survives. `BodyPolicy::Omit` (HAR) drops bodies altogether.
//!
//! Owner: bn-148; moved here from `teapot-store` by bn-37b2, so the export
//! formats and the audit log (`teapot-api`'s `CommandInfo::redact`) share one
//! list of sensitive names. What needs an export message (`Msg`: the whole
//! message, its body and raw head) stays in `teapot_store::export::redact`.
//! The log mask in the engine (`obs/mask.rs`) is separate: a log
//! line never carries values at all.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::bytes::{Captures, Regex};

use crate::flow::Headers;

/// What replaces a secret.
pub const MASK: &[u8] = b"[REDACTED]";

/// Most layers of percent-encoding [`Redactor::url`] reads inside a query
/// value; a deeper value is masked (bn-td0z).
pub const MAX_NESTING: u8 = 3;
/// Most bytes of a decoded nested value it reads; a longer one is masked.
const MAX_NESTED: usize = 16 * 1024;

/// `text` with the user information (everything up to the last `@` of the
/// authority, a name alone included) removed from every `scheme://`.
#[must_use]
pub fn strip_userinfo(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    let mut last = 0;
    while i < text.len() {
        // `scheme://authority`, or a network-path reference `//authority`
        // (bn-td0z) at the start of the text or of a word.
        let after = if text[i..].starts_with(b"://") {
            Some(i + 3)
        } else if text[i..].starts_with(b"//")
            && (i == 0
                || matches!(text[i - 1], b'"' | b'\'' | b'(')
                || text[i - 1].is_ascii_whitespace()
                // The start of a query or fragment value, never inside a path.
                || (matches!(text[i - 1], b'=' | b'&' | b'#' | b'?')
                    && text[..i].iter().any(|b| matches!(b, b'?' | b'#'))))
        {
            Some(i + 2)
        } else {
            None
        };
        let Some(after) = after else {
            i += 1;
            continue;
        };
        let tail = &text[after..];
        let end = tail
            .iter()
            .position(|b| {
                matches!(b, b'/' | b'?' | b'#' | b'"' | b'\'' | b')' | b'>')
                    || b.is_ascii_whitespace()
            })
            .unwrap_or(tail.len());
        let authority = &tail[..end];
        out.extend_from_slice(&text[last..after]);
        match authority.iter().rposition(|&b| b == b'@') {
            Some(at) => out.extend_from_slice(&authority[at + 1..]),
            None => out.extend_from_slice(authority),
        }
        i = after + end;
        last = i;
    }
    out.extend_from_slice(&text[last..]);
    out
}

const EXACT: &[&str] = &[
    "authorization",
    "proxy_authorization",
    "cookie",
    "set_cookie",
    "x_api_key",
    "api_key",
    "apikey",
    "key",
    "auth",
    "x_auth",
    "access_key",
    "csrf",
    "_csrf",
    "xsrf",
    "authenticity_token",
    "password",
    "passwd",
    "pwd",
    "pass",
    "passphrase",
    "pin",
    "otp",
    "cvv",
    "cvc",
    "ssn",
    "sig",
    "sid",
    "card_number",
    "client_secret",
    "private_key",
];

const SUBSTRINGS: &[&str] = &[
    "token",
    "secret",
    "passw",
    "apikey",
    "api_key",
    "credential",
    "signature",
    "private_key",
    "session",
    "sessid",
];

/// Names that look sensitive by the substring rule and are not (a challenge
/// from the server, not a credential).
const NOT_SENSITIVE: &[&str] = &["www_authenticate", "proxy_authenticate"];

/// URL-valued headers.
const URL_HEADERS: &[&str] = &["referer", "location", "content_location", "origin"];

struct Patterns {
    jwt: Regex,
    aws: Regex,
    github: Regex,
    slack: Regex,
    stripe: Regex,
    google: Regex,
    pem: Regex,
    scheme_credential: Regex,
    userinfo: Regex,
    pair: Regex,
    path_param: Regex,
    xml: Regex,
    disposition_name: Regex,
}

static PATTERNS: LazyLock<Patterns> = LazyLock::new(|| {
    // The patterns are constants; a failure to compile is a bug caught by the
    // tests, so the fallback never runs. It matches nothing.
    let re = |p: &str| Regex::new(p).unwrap_or_else(|_| never());
    Patterns {
        jwt: re(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),
        aws: re(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b"),
        github: re(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})"),
        slack: re(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
        stripe: re(r"\b(?:[sr]k|whsec)_(?:live_|test_)?[A-Za-z0-9]{16,}"),
        google: re(r"\bAIza[0-9A-Za-z_-]{35,}"),
        pem: re(
            r#"-----BEGIN [A-Z ]*PRIVATE KEY-----[^"]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)"#,
        ),
        scheme_credential: re(r"(?i)\b(bearer|basic)([ \t]+)[A-Za-z0-9._~+/=-]{8,}"),
        userinfo: re(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@?#]*):([^/\s@?#]+)@"),
        pair: re(
            r#"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?token|client[_-]?secret)([ \t]*[=:][ \t]*)([^\s&"',;\\]+)"#,
        ),
        path_param: re(r"(?i);(jsessionid|sessionid|phpsessid|sid)=[^;/?#\s]*"),
        xml: re(r"(?s)(<([A-Za-z_][A-Za-z0-9_.:-]*)(?:\s[^>]*)?>)([^<]*)(</)"),
        disposition_name: re(r#"(?i)content-disposition:[^\r\n]*?[; ]name="([^"]*)""#),
    }
});

#[cold]
fn never() -> Regex {
    // `\b\B` cannot match; building it cannot fail.
    Regex::new(r"\b\B").unwrap_or_else(|_| never())
}

/// Redaction rules.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    names: BTreeSet<String>,
    patterns: Vec<Regex>,
    clearance_identity: bool,
}

fn normalise(name: &[u8]) -> String {
    String::from_utf8_lossy(name)
        .trim()
        .to_ascii_lowercase()
        .replace('-', "_")
}

fn mask_if_new(value: &[u8], f: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
    if value == MASK { value.to_vec() } else { f() }
}

impl Redactor {
    /// The built-in rules.
    #[must_use]
    pub fn standard() -> Self {
        Self::default()
    }

    /// Adds sensitive names (header, parameter and field names), matched
    /// exactly, without regard to case or `-` against `_`.
    #[must_use]
    pub fn with_names<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.names
            .extend(names.into_iter().map(|n| normalise(n.as_ref().as_bytes())));
        self
    }

    /// Masks the identity-bearing headers whose values came from a clearance:
    /// `User-Agent` and the `Sec-CH-UA` family. This is intentionally opt-in
    /// and is selected from flow provenance, so ordinary browser evidence
    /// under these names remains visible.
    #[must_use]
    pub const fn with_clearance_identity(mut self) -> Self {
        self.clearance_identity = true;
        self
    }

    /// Adds a pattern whose matches are replaced by the mask.
    ///
    /// # Errors
    ///
    /// [`regex::Error`] for a pattern that does not compile.
    pub fn with_pattern(mut self, pattern: &str) -> Result<Self, regex::Error> {
        self.patterns.push(Regex::new(pattern)?);
        Ok(self)
    }

    /// True when a field with this name holds a secret.
    #[must_use]
    pub fn is_sensitive_name(&self, name: &[u8]) -> bool {
        let n = normalise(name);
        if n.is_empty() || NOT_SENSITIVE.contains(&n.as_str()) {
            return false;
        }
        self.names.contains(&n)
            || EXACT.contains(&n.as_str())
            || SUBSTRINGS.iter().any(|s| n.contains(s))
    }

    /// Masks every secret format in `text`, and any added pattern.
    #[must_use]
    pub fn scrub(&self, text: &[u8]) -> Vec<u8> {
        let p = &*PATTERNS;
        let mut cur: Cow<'_, [u8]> = Cow::Borrowed(text);
        let simple = [
            &p.jwt, &p.aws, &p.github, &p.slack, &p.stripe, &p.google, &p.pem,
        ];
        for re in simple.into_iter().chain(self.patterns.iter()) {
            if let Cow::Owned(next) = re.replace_all(&cur, MASK) {
                cur = Cow::Owned(next);
            }
        }
        let next = p
            .scheme_credential
            .replace_all(&cur, |c: &Captures<'_>| {
                let mut out = c[1].to_vec();
                out.extend_from_slice(&c[2]);
                out.extend_from_slice(MASK);
                out
            })
            .into_owned();
        let next = p
            .userinfo
            .replace_all(&next, |c: &Captures<'_>| {
                let mut out = c[1].to_vec();
                out.extend_from_slice(&c[2]);
                out.push(b':');
                out.extend_from_slice(MASK);
                out.push(b'@');
                out
            })
            .into_owned();
        p.pair
            .replace_all(&next, |c: &Captures<'_>| {
                let mut out = c[1].to_vec();
                out.extend_from_slice(&c[2]);
                out.extend_from_slice(&mask_if_new(&c[3], || MASK.to_vec()));
                out
            })
            .into_owned()
    }

    /// Redacts a URL, an origin-form target or a bare query string.
    #[must_use]
    pub fn url(&self, url: &[u8]) -> Vec<u8> {
        self.url_at(url, 0)
    }

    fn url_at(&self, url: &[u8], depth: u8) -> Vec<u8> {
        let mut rest = url;
        let mut out = Vec::with_capacity(url.len());
        // Scheme and authority: mask user information.
        let authority_at = find(rest, b"://")
            .map(|i| i + 3)
            .or_else(|| rest.starts_with(b"//").then_some(2));
        if let Some(after) = authority_at {
            let end = rest[after..]
                .iter()
                .position(|b| matches!(b, b'/' | b'?' | b'#'))
                .map_or(rest.len(), |p| after + p);
            let authority = &rest[after..end];
            out.extend_from_slice(&rest[..after]);
            if let Some(at) = authority.iter().rposition(|&b| b == b'@') {
                let user = &authority[..at];
                match user.iter().position(|&b| b == b':') {
                    Some(colon) => {
                        out.extend_from_slice(&user[..=colon]);
                        out.extend_from_slice(MASK);
                    }
                    None => out.extend_from_slice(MASK),
                }
                out.extend_from_slice(&authority[at..]);
            } else {
                out.extend_from_slice(authority);
            }
            rest = &rest[end..];
        }
        // Path, query, fragment.
        let path_end = rest
            .iter()
            .position(|b| matches!(b, b'?' | b'#'))
            .unwrap_or(rest.len());
        let (path, tail) = rest.split_at(path_end);
        let path = path.to_vec();
        out.extend_from_slice(&path);
        let mut tail = tail;
        if tail.first() == Some(&b'?') {
            let end = tail.iter().position(|&b| b == b'#').unwrap_or(tail.len());
            out.push(b'?');
            out.extend_from_slice(&self.pairs_at(&tail[1..end], false, depth));
            tail = &tail[end..];
        }
        if tail.first() == Some(&b'#') {
            out.push(b'#');
            let frag = &tail[1..];
            if frag.contains(&b'=') {
                out.extend_from_slice(&self.pairs_at(frag, false, depth));
            } else {
                out.extend_from_slice(&self.nested(frag, false, depth));
            }
        }
        // `;jsessionid=...` is a path parameter, and some servers also read it
        // from the query, so it is masked anywhere in the URL.
        let out = PATTERNS
            .path_param
            .replace_all(&out, |c: &Captures<'_>| {
                let mut o = b";".to_vec();
                o.extend_from_slice(&c[1]);
                o.push(b'=');
                o.extend_from_slice(MASK);
                o
            })
            .into_owned();
        self.scrub(&out)
    }

    /// `a=b&c=d` with sensitive values masked.
    fn pairs_at(&self, text: &[u8], plus: bool, depth: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(text.len());
        for (i, piece) in text.split(|&b| b == b'&').enumerate() {
            if i > 0 {
                out.push(b'&');
            }
            match piece.iter().position(|&b| b == b'=') {
                Some(eq) => {
                    let name = percent_decode(&piece[..eq], plus);
                    out.extend_from_slice(&piece[..=eq]);
                    if self.is_sensitive_name(&name) {
                        out.extend_from_slice(MASK);
                    } else {
                        out.extend_from_slice(&self.nested(&piece[eq + 1..], plus, depth));
                    }
                }
                None => out.extend_from_slice(&self.nested(piece, plus, depth)),
            }
        }
        out
    }

    /// bn-td0z: a query value that was percent-encoded. Every value that
    /// decodes to something else is untrusted text in its own right (a
    /// `Location`'s `next=` holds the URL a person came from, with its
    /// user information and query): it gets the record rules (all user
    /// information removed, sensitive names and secret formats masked, a
    /// nested query again by the same rule) and is written back
    /// percent-encoded. A value with nothing to redact is returned as it
    /// was. Decoding goes [`MAX_NESTING`] layers deep and [`MAX_NESTED`]
    /// bytes long; past either bound the value is masked.
    fn nested(&self, value: &[u8], plus: bool, depth: u8) -> Vec<u8> {
        let mut decoded = percent_decode(value, plus);
        let raw = decoded == value;
        // Zero layers is a layer: a raw `next=//bob:pw@h/` is read too. The
        // text inside a value that was already read is not read again.
        if raw && depth >= MAX_NESTING {
            return value.to_vec();
        }
        // Every layer of encoding is read as the text it holds.
        let mut layers = u8::from(!raw);
        loop {
            if decoded.len() > MAX_NESTED {
                return MASK.to_vec();
            }
            let next = percent_decode(&decoded, plus);
            if next == decoded {
                break;
            }
            layers += 1;
            if layers > MAX_NESTING || depth >= MAX_NESTING {
                return MASK.to_vec();
            }
            decoded = next;
        }
        let plain = strip_userinfo(&decoded);
        let inner =
            if plain.contains(&b'=') && !plain.iter().any(|b| matches!(b, b'?' | b'#' | b'/')) {
                // A bare query (`a=1&token=x`), as a value of its own.
                self.scrub(&self.pairs_at(&plain, plus, MAX_NESTING))
            } else {
                self.url_at(&plain, MAX_NESTING)
            };
        if inner == decoded {
            return value.to_vec();
        }
        if raw {
            // Not encoded to start with: written back as it was written.
            return inner;
        }
        let mut out = Vec::with_capacity(inner.len() * 2);
        for &b in &inner {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/' | b':') {
                out.push(b);
            } else {
                out.extend_from_slice(format!("%{b:02X}").as_bytes());
            }
        }
        out
    }

    /// The redacted value of header `name`, or `None` when it is unchanged.
    #[must_use]
    pub fn header_value(&self, name: &[u8], value: &[u8]) -> Option<Vec<u8>> {
        let n = normalise(name);
        let new = match n.as_str() {
            "user_agent" if self.clearance_identity => mask_if_new(value, || MASK.to_vec()),
            hint if self.clearance_identity
                && (hint == "sec_ch_ua" || hint.starts_with("sec_ch_ua_")) =>
            {
                mask_if_new(value, || MASK.to_vec())
            }
            "cookie" => cookie_header(value),
            "set_cookie" => set_cookie_header(value),
            "authorization" | "proxy_authorization" => authorization(value),
            other if URL_HEADERS.contains(&other) => self.url(value),
            _ if self.is_sensitive_name(name) => mask_if_new(value, || MASK.to_vec()),
            _ => self.scrub(value),
        };
        (new != value).then_some(new)
    }

    /// Redacts every header value in place.
    pub fn headers(&self, headers: &mut Headers) {
        for i in 0..headers.len() {
            let Some(h) = headers.as_slice().get(i) else {
                break;
            };
            if let Some(new) = self.header_value(h.name(), h.value())
                && let Some(h) = headers.get_mut(i)
            {
                h.set_value(new);
            }
        }
    }

    /// Redacts text with no structure (an error message, a note).
    #[must_use]
    pub fn text(&self, text: &str) -> String {
        String::from_utf8_lossy(&self.scrub(text.as_bytes())).into_owned()
    }

    /// Redacts body bytes by their content type, then by secret format.
    #[must_use]
    pub fn body_bytes(&self, headers: &Headers, bytes: &[u8]) -> Vec<u8> {
        let content_type = headers.get(b"content-type").map_or_else(String::new, |v| {
            String::from_utf8_lossy(v).to_ascii_lowercase()
        });
        let first = bytes.iter().find(|b| !b.is_ascii_whitespace());
        let shaped = if content_type.contains("x-www-form-urlencoded") {
            self.pairs_at(bytes, true, 0)
        } else if content_type.contains("multipart/form-data") {
            multipart_boundary(&content_type, headers)
                .map_or_else(|| bytes.to_vec(), |b| self.multipart(bytes, &b))
        } else if content_type.contains("xml") {
            self.xml(bytes)
        } else if content_type.contains("json") || matches!(first, Some(b'{' | b'[')) {
            self.json(bytes)
        } else {
            bytes.to_vec()
        };
        self.scrub(&shaped)
    }

    fn xml(&self, text: &[u8]) -> Vec<u8> {
        PATTERNS
            .xml
            .replace_all(text, |c: &Captures<'_>| {
                let mut out = c[1].to_vec();
                if self.is_sensitive_name(&c[2]) && !c[3].is_empty() {
                    out.extend_from_slice(MASK);
                } else {
                    out.extend_from_slice(&c[3]);
                }
                out.extend_from_slice(&c[4]);
                out
            })
            .into_owned()
    }

    /// JSON: the value of every sensitive key becomes the string mask. A
    /// scanner, not a parser, so the text keeps its layout and key order and a
    /// malformed document is still scanned.
    fn json(&self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len());
        let mut i = 0;
        while i < input.len() {
            if input[i] != b'"' {
                out.push(input[i]);
                i += 1;
                continue;
            }
            let end = json_string_end(input, i);
            let colon = skip_ws(input, end);
            let is_key = input.get(colon) == Some(&b':');
            if is_key && self.is_sensitive_name(&json_key(&input[i..end])) {
                out.extend_from_slice(&input[i..=colon]);
                let start = skip_ws(input, colon + 1);
                out.extend_from_slice(&input[colon + 1..start]);
                let stop = json_value_end(input, start);
                let literal = &input[start..stop];
                if matches!(literal, b"null" | b"true" | b"false") {
                    out.extend_from_slice(literal);
                } else if start < stop {
                    out.extend_from_slice(b"\"[REDACTED]\"");
                }
                i = stop;
            } else {
                out.extend_from_slice(&input[i..end]);
                i = end;
            }
        }
        out
    }

    fn multipart(&self, body: &[u8], boundary: &[u8]) -> Vec<u8> {
        let mut delim = b"--".to_vec();
        delim.extend_from_slice(boundary);
        let mut starts = Vec::new();
        let mut from = 0;
        while let Some(p) = find(&body[from..], &delim) {
            let at = from + p;
            if at == 0 || body[at - 1] == b'\n' {
                starts.push(at);
            }
            from = at + delim.len();
        }
        let Some(&first) = starts.first() else {
            return body.to_vec();
        };
        let mut out = body[..first].to_vec();
        for (n, &start) in starts.iter().enumerate() {
            let stop = starts.get(n + 1).copied().unwrap_or(body.len());
            let part = &body[start..stop];
            out.extend_from_slice(&delim);
            let inner = &part[delim.len()..];
            out.extend_from_slice(&self.multipart_part(inner));
        }
        out
    }

    /// One part: the text after the delimiter, up to the next delimiter.
    fn multipart_part(&self, inner: &[u8]) -> Vec<u8> {
        let split = find(inner, b"\r\n\r\n")
            .map(|p| (p, 4))
            .or_else(|| find(inner, b"\n\n").map(|p| (p, 2)));
        let Some((at, sep)) = split else {
            return inner.to_vec();
        };
        let head = &inner[..at];
        let content = &inner[at + sep..];
        let name = PATTERNS
            .disposition_name
            .captures(head)
            .map(|c| c[1].to_vec());
        if !name.is_some_and(|n| self.is_sensitive_name(&n)) {
            return inner.to_vec();
        }
        // The content ends before the line break that precedes the delimiter.
        let tail: &[u8] = if content.ends_with(b"\r\n") {
            b"\r\n"
        } else if content.ends_with(b"\n") {
            b"\n"
        } else {
            b""
        };
        let mut out = inner[..at + sep].to_vec();
        out.extend_from_slice(MASK);
        out.extend_from_slice(tail);
        out
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn cookie_header(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    for (i, piece) in value.split(|&b| b == b';').enumerate() {
        if i > 0 {
            out.push(b';');
        }
        let lead = piece.len() - piece.trim_ascii_start().len();
        out.extend_from_slice(&piece[..lead]);
        let rest = &piece[lead..];
        match rest.iter().position(|&b| b == b'=') {
            Some(eq) => {
                out.extend_from_slice(&rest[..=eq]);
                out.extend_from_slice(MASK);
            }
            None if rest.is_empty() => {}
            None => out.extend_from_slice(MASK),
        }
        // Keep trailing space before the next separator.
        let trail = piece.len() - piece.trim_ascii_end().len();
        out.extend_from_slice(&piece[piece.len() - trail..]);
    }
    out
}

fn set_cookie_header(value: &[u8]) -> Vec<u8> {
    let end = value.iter().position(|&b| b == b';').unwrap_or(value.len());
    let (pair, attributes) = value.split_at(end);
    let mut out = Vec::with_capacity(value.len());
    match pair.iter().position(|&b| b == b'=') {
        Some(eq) => {
            out.extend_from_slice(&pair[..=eq]);
            out.extend_from_slice(MASK);
        }
        None => out.extend_from_slice(MASK),
    }
    out.extend_from_slice(attributes);
    out
}

fn authorization(value: &[u8]) -> Vec<u8> {
    let value = value.trim_ascii();
    match value.iter().position(u8::is_ascii_whitespace) {
        Some(i) if !value[i..].trim_ascii().is_empty() => {
            let mut out = value[..i].to_vec();
            out.push(b' ');
            out.extend_from_slice(MASK);
            out
        }
        _ => MASK.to_vec(),
    }
}

fn multipart_boundary(content_type: &str, headers: &Headers) -> Option<Vec<u8>> {
    // The boundary is case-sensitive: read it from the original value.
    let original = headers.get(b"content-type")?;
    let lower = content_type.as_bytes();
    let at = find(lower, b"boundary=")?;
    let rest = original.get(at + 9..)?;
    let rest = rest.trim_ascii_start();
    let boundary = if let Some(quoted) = rest.strip_prefix(b"\"") {
        &quoted[..quoted.iter().position(|&b| b == b'"')?]
    } else {
        &rest[..rest
            .iter()
            .position(|&b| matches!(b, b';' | b' ' | b'\t'))
            .unwrap_or(rest.len())]
    };
    (!boundary.is_empty()).then(|| boundary.to_vec())
}

fn skip_ws(input: &[u8], mut i: usize) -> usize {
    while input.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    i
}

/// The index just past the string that starts at `start` (an unterminated one
/// runs to the end).
fn json_string_end(input: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while let Some(&b) = input.get(i) {
        match b {
            b'\\' => i += 2,
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    input.len()
}

/// The text of a key token (with quotes), unescaped; the raw text when it is
/// not valid JSON.
fn json_key(token: &[u8]) -> Vec<u8> {
    serde_json::from_slice::<String>(token).map_or_else(
        |_| {
            let inner = token.strip_prefix(b"\"").unwrap_or(token);
            inner.strip_suffix(b"\"").unwrap_or(inner).to_vec()
        },
        String::into_bytes,
    )
}

/// The end of the JSON value that starts at `start`.
fn json_value_end(input: &[u8], start: usize) -> usize {
    match input.get(start) {
        None => start,
        Some(b'"') => json_string_end(input, start),
        Some(b'{' | b'[') => {
            let mut depth = 0usize;
            let mut i = start;
            while let Some(&b) = input.get(i) {
                match b {
                    b'"' => {
                        i = json_string_end(input, i);
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return i + 1;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            input.len()
        }
        Some(_) => input[start..]
            .iter()
            .position(|b| matches!(b, b',' | b'}' | b']') || b.is_ascii_whitespace())
            .map_or(input.len(), |p| start + p),
    }
}

/// Percent-decodes `text` (and `+` as a space when `plus`), leniently: a bad
/// escape stays as it is.
#[must_use]
pub fn percent_decode(text: &[u8], plus: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        match text[i] {
            b'%' if i + 2 < text.len()
                && hex(text[i + 1]).is_some()
                && hex(text[i + 2]).is_some() =>
            {
                let high = hex(text[i + 1]).unwrap_or(0);
                let low = hex(text[i + 2]).unwrap_or(0);
                out.push(high << 4 | low);
                i += 3;
            }
            b'+' if plus => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

const fn hex(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// bn-td0z: a network-path reference (`//user:pass@host/`) has an
    /// authority, so its user information goes like a `scheme://` URL's.
    #[test]
    fn a_network_path_reference_loses_its_user_information() {
        for (input, want) in [
            ("//bob:PW@other.test/x?a=1#f", "//other.test/x?a=1#f"),
            ("//MARK@other.test/", "//other.test/"),
            (
                "see //bob:PW@h.test/a and (//U@h.test/b)",
                "see //h.test/a and (//h.test/b)",
            ),
            ("/a//b@c", "/a//b@c"),
            ("http://u:p@h.test/a", "http://h.test/a"),
        ] {
            let got = String::from_utf8(strip_userinfo(input.as_bytes())).expect("utf8");
            assert_eq!(got, want, "{input}");
        }
        let r = Redactor::standard();
        for input in ["//bob:PW@other.test/x", "//MARK@other.test/x"] {
            let got = String::from_utf8(r.url(input.as_bytes())).expect("utf8");
            assert!(!got.contains("PW") && !got.contains("MARK"), "{got}");
        }
    }

    /// bn-td0z: a raw (not encoded) URL in a query or fragment value is read
    /// too: zero layers of decoding is a layer.
    #[test]
    fn a_raw_network_path_in_a_query_or_fragment_value_is_recorded() {
        let r = Redactor::standard();
        for input in [
            "/login?next=//bob:PW@other.test/x",
            "/login?next=//MARK@other.test/x",
            "/login?a=1&to=//bob:PW@other.test/x&b=2",
            "/login?go=https://bob:PW@other.test/x?k=1",
            "/p#//bob:PW@other.test/x",
            "/p?a=1#//MARK@other.test/",
            "/login?//bob:PW@other.test/",
        ] {
            let got = String::from_utf8(r.url(input.as_bytes())).expect("utf8");
            assert!(
                !got.contains("PW") && !got.contains("MARK"),
                "{input}: {got}"
            );
            let got = String::from_utf8(strip_userinfo(input.as_bytes())).expect("utf8");
            assert!(
                !got.contains("PW") && !got.contains("MARK"),
                "{input}: {got}"
            );
        }
        // Nothing to record: as it was; and a `//` inside a path is not an
        // authority.
        for same in [
            "/login?next=/a/b&x=1",
            "/a//b@c/d?x=1",
            "/a//b@c?x=//plain.test/p#frag",
            "/p?q=hello+world",
        ] {
            let got = String::from_utf8(r.url(same.as_bytes())).expect("utf8");
            assert_eq!(got, same);
        }
        assert_eq!(
            String::from_utf8(strip_userinfo(b"/a//b@c/d?x=1")).expect("utf8"),
            "/a//b@c/d?x=1"
        );
    }
}
