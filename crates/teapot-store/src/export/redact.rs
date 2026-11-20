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
//! Owner: bn-148. The log mask in the engine (`obs/mask.rs`) is separate: a log
//! line never carries values at all.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::bytes::{Captures, Regex};
use teapot_core::decode::{Limits, decode_body};
use teapot_core::flow::Headers;

use super::msg::{Line, Msg};

/// What replaces a secret.
pub const MASK: &[u8] = b"[REDACTED]";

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
        let mut rest = url;
        let mut out = Vec::with_capacity(url.len());
        // Scheme and authority: mask user information.
        if let Some(i) = find(rest, b"://") {
            let after = i + 3;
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
            out.extend_from_slice(&self.pairs(&tail[1..end], false));
            tail = &tail[end..];
        }
        if tail.first() == Some(&b'#') {
            out.push(b'#');
            let frag = &tail[1..];
            if frag.contains(&b'=') {
                out.extend_from_slice(&self.pairs(frag, false));
            } else {
                out.extend_from_slice(frag);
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
    fn pairs(&self, text: &[u8], plus: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(text.len());
        for (i, piece) in text.split(|&b| b == b'&').enumerate() {
            if i > 0 {
                out.push(b'&');
            }
            match piece.iter().position(|&b| b == b'=') {
                Some(eq) => {
                    let name = super::url::percent_decode(&piece[..eq], plus);
                    out.extend_from_slice(&piece[..=eq]);
                    if self.is_sensitive_name(&name) {
                        out.extend_from_slice(MASK);
                    } else {
                        out.extend_from_slice(&piece[eq + 1..]);
                    }
                }
                None => out.extend_from_slice(piece),
            }
        }
        out
    }

    /// The redacted value of header `name`, or `None` when it is unchanged.
    #[must_use]
    pub fn header_value(&self, name: &[u8], value: &[u8]) -> Option<Vec<u8>> {
        let n = normalise(name);
        let new = match n.as_str() {
            "cookie" => cookie_header(value),
            "set_cookie" => set_cookie_header(value),
            "authorization" | "proxy_authorization" => authorization(value),
            other if URL_HEADERS.contains(&other) => self.url(value),
            _ if self.is_sensitive_name(name) => mask_if_new(value, || MASK.to_vec()),
            _ => self.scrub(value),
        };
        (new != value).then_some(new)
    }

    fn headers(&self, headers: &mut Headers) {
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

    /// Redacts `msg` in place: the target, the headers, the trailers, the raw
    /// head and the body. Notes anything that could not be checked.
    pub fn message(&self, msg: &mut Msg) {
        if let Line::Request { target, .. } = &mut msg.line {
            *target = self.url(target);
        }
        self.headers(&mut msg.headers);
        if let Some(trailers) = &mut msg.trailers {
            self.headers(trailers);
        }
        let old_len = msg
            .body
            .as_ref()
            .and_then(|b| b.bytes.as_ref())
            .map(Vec::len);
        let decoded = self.body(msg);
        let new_len = msg
            .body
            .as_ref()
            .and_then(|b| b.bytes.as_ref())
            .map(Vec::len);
        let fix = HeadFix {
            old_len: old_len.filter(|_| old_len != new_len || decoded),
            new_len,
            drop_encoding: decoded,
        };
        if let (Some(old), Some(new)) = (fix.old_len, fix.new_len) {
            fix_content_length(&mut msg.headers, old, new);
        }
        msg.raw_head = self.head(&msg.raw_head, &fix);
    }

    /// Redacts the body; true when it was decoded on the way.
    fn body(&self, msg: &mut Msg) -> bool {
        let Some(body) = &mut msg.body else {
            return false;
        };
        let Some(bytes) = body.bytes.take() else {
            return false;
        };
        let mut decoded = false;
        let mut bytes = bytes;
        if !body.decoded && msg.headers.contains(b"content-encoding") {
            match decode_body(&msg.headers, &bytes, &Limits::default()) {
                Ok(d) if d.is_complete() => {
                    bytes = d.data;
                    decoded = true;
                    body.decoded = true;
                }
                _ => {
                    msg.notes.push(
                        "a body in a content coding that could not be decoded completely was replaced by the mask"
                            .to_owned(),
                    );
                    body.bytes = Some(MASK.to_vec());
                    body.decoded = true;
                    body.cut = false;
                    return true;
                }
            }
        }
        body.bytes = Some(self.body_bytes(&msg.headers, &bytes));
        decoded
    }

    /// Redacts body bytes by their content type, then by secret format.
    #[must_use]
    pub fn body_bytes(&self, headers: &Headers, bytes: &[u8]) -> Vec<u8> {
        let content_type = headers.get(b"content-type").map_or_else(String::new, |v| {
            String::from_utf8_lossy(v).to_ascii_lowercase()
        });
        let first = bytes.iter().find(|b| !b.is_ascii_whitespace());
        let shaped = if content_type.contains("x-www-form-urlencoded") {
            self.pairs(bytes, true)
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

    /// Redacts a raw head line by line, keeping every other byte.
    fn head(&self, raw: &[u8], fix: &HeadFix) -> Vec<u8> {
        let mut out = Vec::with_capacity(raw.len());
        let mut lines = raw.split_inclusive(|&b| b == b'\n').peekable();
        if let Some(start) = lines.next() {
            out.extend_from_slice(&self.start_line(start));
        }
        while let Some(line) = lines.next() {
            if line == b"\r\n" || line == b"\n" {
                out.extend_from_slice(line);
                for rest in lines.by_ref() {
                    out.extend_from_slice(rest);
                }
                break;
            }
            let mut logical = line.to_vec();
            while let Some(next) = lines.peek() {
                if next.first().is_some_and(|b| matches!(b, b' ' | b'\t')) {
                    logical.extend_from_slice(next);
                    lines.next();
                } else {
                    break;
                }
            }
            out.extend_from_slice(&self.head_field(&logical, fix));
        }
        out
    }

    fn start_line(&self, line: &[u8]) -> Vec<u8> {
        let (body, ending) = split_ending(line);
        let first = body.iter().position(|&b| b == b' ');
        let last = body.iter().rposition(|&b| b == b' ');
        let mut out = Vec::with_capacity(line.len());
        match (first, last) {
            (Some(f), Some(l)) if l > f && !body.starts_with(b"HTTP/") => {
                out.extend_from_slice(&body[..=f]);
                out.extend_from_slice(&self.url(&body[f + 1..l]));
                out.extend_from_slice(&body[l..]);
            }
            _ => out.extend_from_slice(&self.scrub(body)),
        }
        out.extend_from_slice(ending);
        out
    }

    fn head_field(&self, logical: &[u8], fix: &HeadFix) -> Vec<u8> {
        let (text, ending) = split_ending(logical);
        let Some(colon) = text.iter().position(|&b| b == b':') else {
            return [&self.scrub(text)[..], ending].concat();
        };
        let raw_name = &text[..colon];
        let name = raw_name.trim_ascii();
        let value = text[colon + 1..].trim_ascii();
        if fix.drop_encoding && name.eq_ignore_ascii_case(b"content-encoding") {
            return Vec::new();
        }
        let replaced = match (fix.old_len, fix.new_len) {
            (Some(old), Some(new))
                if name.eq_ignore_ascii_case(b"content-length")
                    && value == old.to_string().as_bytes() =>
            {
                Some(new.to_string().into_bytes())
            }
            _ => self.header_value(name, value),
        };
        replaced.map_or_else(
            || logical.to_vec(),
            |new| {
                let mut out = raw_name.to_vec();
                out.extend_from_slice(b": ");
                out.extend_from_slice(&new);
                out.extend_from_slice(ending);
                out
            },
        )
    }
}

/// How the body edit changes the head.
struct HeadFix {
    old_len: Option<usize>,
    new_len: Option<usize>,
    drop_encoding: bool,
}

fn fix_content_length(headers: &mut Headers, old: usize, new: usize) {
    if headers.count(b"content-length") != 1 {
        return;
    }
    if let Some(i) = headers.position(b"content-length")
        && let Some(h) = headers.get_mut(i)
        && h.value().trim_ascii() == old.to_string().as_bytes()
    {
        h.set_value(new.to_string());
    }
}

fn split_ending(line: &[u8]) -> (&[u8], &[u8]) {
    line.strip_suffix(b"\r\n").map_or_else(
        || {
            line.strip_suffix(b"\n")
                .map_or((line, &b""[..]), |body| (body, &b"\n"[..]))
        },
        |body| (body, &b"\r\n"[..]),
    )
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
