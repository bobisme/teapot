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
//! formats and the audit log (`teapot-api`'s `CommandInfo::for_record`) share one
//! list of sensitive names. What needs an export message (`Msg`: the whole
//! message, its body and raw head) stays in `teapot_store::export::redact`.
//! The log mask in the engine (`obs/mask.rs`) is separate: a log
//! line never carries values at all.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::bytes::{Captures, Regex};

use crate::flow::Headers;

pub mod recorded;
pub mod scan;

pub use recorded::{
    EVIDENCE_VERSION, RecordedUrl, WITHHELD_EVIDENCE, reading_evidence, trusted_version,
    url_for_record,
};
use scan::End;
pub use scan::{closing_quote, escaped_closing_quote};

/// What replaces a secret.
pub const MASK: &[u8] = b"[REDACTED]";

/// Most layers of percent-encoding [`Redactor::url`] reads inside a query
/// value; a deeper value is masked (bn-td0z).
pub const MAX_NESTING: u8 = 3;
/// Most bytes of a decoded nested value it reads; a longer one is masked.
const MAX_NESTED: usize = 16 * 1024;

/// `text` for an error message, at most `max` characters (bn-13yf).
///
/// An error type stores what it quotes; the layer that shows the message
/// records it before anything is cut. Where a type must cut, a cut text
/// cannot be recorded (the cut can split user information from its `@`, a
/// key from its pattern, a value from its name), so a text longer than
/// `max` that holds anything a credential could hide in (`://`, `@`, `:`,
/// `=`, a quote, a backslash, a secret format) is withheld whole
/// ([`MASK`]); a plain one is cut with `...`. A text of `max` characters or
/// fewer is kept whole.
#[must_use]
pub fn cut_for_message(text: &str, max: usize) -> String {
    if text.char_indices().nth(max).is_none() {
        return text.to_owned();
    }
    // The cut text and its `...` stay within `max` characters.
    let keep = max.saturating_sub(3);
    let end = text
        .char_indices()
        .nth(keep)
        .map_or(text.len(), |(at, _)| at);
    let marks = text.contains("://")
        || text.contains(['@', ':', '=', '"', '\'', '`', '\\'])
        || Redactor::standard().text(text) != text;
    if marks {
        String::from_utf8_lossy(MASK).into_owned()
    } else {
        format!("{}...", &text[..end])
    }
}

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

/// The names [`Redactor::is_sensitive_name`] treats as sensitive by
/// themselves (lower case, `_` for `-`), for tests that check every layer
/// that reads a name against the same list.
#[must_use]
pub const fn sensitive_exact_names() -> &'static [&'static str] {
    EXACT
}

/// The parts that make any name holding them sensitive
/// ([`Redactor::is_sensitive_name`]), for tests that generate names from
/// the one list.
#[must_use]
pub const fn sensitive_name_parts() -> &'static [&'static str] {
    SUBSTRINGS
}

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

/// Non-ASCII letters that look like an ASCII one, read as that letter
/// when a name is judged ([`ascii_projection`], bn-13yf round 14): Cyrillic
/// and Greek lookalikes of Latin letters. Fullwidth ASCII is mapped by its
/// offset. A fixed list, not a confusables table: any other non-ASCII
/// character is dropped from the projection.
const CONFUSABLES: &[(char, char)] = &[
    ('\u{0430}', 'a'),
    ('\u{0435}', 'e'),
    ('\u{043e}', 'o'),
    ('\u{0440}', 'p'),
    ('\u{0441}', 'c'),
    ('\u{0443}', 'y'),
    ('\u{0445}', 'x'),
    ('\u{0456}', 'i'),
    ('\u{0458}', 'j'),
    ('\u{0501}', 'd'),
    ('\u{0455}', 's'),
    ('\u{0410}', 'A'),
    ('\u{0415}', 'E'),
    ('\u{041e}', 'O'),
    ('\u{0420}', 'P'),
    ('\u{0421}', 'C'),
    ('\u{0425}', 'X'),
    ('\u{0406}', 'I'),
    ('\u{0408}', 'J'),
    ('\u{0405}', 'S'),
    ('\u{03bf}', 'o'),
    ('\u{03bd}', 'v'),
    ('\u{039f}', 'O'),
];

/// How a sensitive name's value is read and masked ([`Redactor::header_kind`],
/// bn-13yf round 16): the one header-kind decision of every layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderKind {
    /// An authorization field (`Authorization`, `Proxy-Authorization`, any
    /// name ending in `authorization`): the value is the whole field (over
    /// continued lines), its scheme word kept ([`mask_field`]).
    Field,
    /// A cookie field (`Cookie`, `Set-Cookie`, any name ending in
    /// `cookie`): every `name=value` of the field loses its value; with
    /// `attributes` (`Set-Cookie`), the attributes after the cookie
    /// (`Path=/`, `HttpOnly`) are kept.
    CookieList {
        /// The attributes after the first pair are kept.
        attributes: bool,
    },
    /// Any other sensitive name: one value.
    Word,
    /// Not a sensitive name.
    NotSensitive,
}

impl HeaderKind {
    const fn rank(self) -> u8 {
        match self {
            Self::NotSensitive => 0,
            Self::Word => 1,
            Self::Field | Self::CookieList { .. } => 2,
        }
    }

    /// The value is a whole header field ([`HeaderKind::Field`],
    /// [`HeaderKind::CookieList`]), not one word.
    #[must_use]
    pub const fn is_field(self) -> bool {
        matches!(self, Self::Field | Self::CookieList { .. })
    }
}

/// The words an authorization value starts with that name its scheme, kept
/// before the withheld credentials ([`mask_field`]).
const AUTH_SCHEMES: &[&str] = &[
    "basic",
    "bearer",
    "digest",
    "token",
    "negotiate",
    "ntlm",
    "aws4-hmac-sha256",
];

/// `Set-Cookie` attribute names, which hold no credential ([`mask_field`]).
const COOKIE_ATTRIBUTES: &[&str] = &[
    "path",
    "domain",
    "expires",
    "max-age",
    "samesite",
    "secure",
    "httponly",
    "partitioned",
    "priority",
];

/// `value` (a field's value) with its secrets replaced by `mask`, as `kind`
/// says (bn-13yf round 16, the one field masker of every layer):
/// - [`HeaderKind::Field`]: a known scheme word (`Digest`, `Bearer`) kept,
///   everything after it withheld as one; a value with no known scheme is
///   withheld whole;
/// - [`HeaderKind::CookieList`]: every `name=value` keeps its name and
///   loses its value, a piece with no `=` is withheld, and with
///   `attributes` the attributes after the first pair are kept;
/// - [`HeaderKind::Word`]: withheld whole; [`HeaderKind::NotSensitive`]:
///   unchanged.
///
/// White space around the value and between pieces is kept.
#[must_use]
pub fn mask_field(kind: HeaderKind, value: &[u8], mask: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + mask.len());
    match kind {
        HeaderKind::NotSensitive => out.extend_from_slice(value),
        HeaderKind::Field => {
            let body = value.trim_ascii_start();
            out.extend_from_slice(&value[..value.len() - body.len()]);
            let end = body
                .iter()
                .position(u8::is_ascii_whitespace)
                .unwrap_or(body.len());
            let (first, after) = body.split_at(end);
            let first_text = String::from_utf8_lossy(first);
            let held = if AUTH_SCHEMES
                .iter()
                .any(|s| first_text.eq_ignore_ascii_case(s))
            {
                out.extend_from_slice(first);
                let words = after.trim_ascii_start();
                out.extend_from_slice(&after[..after.len() - words.len()]);
                words
            } else {
                body
            };
            let held_text = held.trim_ascii_end();
            if !held_text.is_empty() {
                out.extend_from_slice(mask);
            }
            out.extend_from_slice(&held[held_text.len()..]);
        }
        HeaderKind::CookieList { attributes } => {
            for (n, part) in value.split(|&b| b == b';').enumerate() {
                if n > 0 {
                    out.push(b';');
                }
                let body = part.trim_ascii_start();
                out.extend_from_slice(&part[..part.len() - body.len()]);
                let text = body.trim_ascii_end();
                if text.is_empty() {
                    out.extend_from_slice(body);
                    continue;
                }
                let eq = text.iter().position(|&b| b == b'=');
                let name = String::from_utf8_lossy(eq.map_or(text, |e| &text[..e]));
                if attributes
                    && n > 0
                    && COOKIE_ATTRIBUTES
                        .iter()
                        .any(|a| name.trim().eq_ignore_ascii_case(a))
                {
                    out.extend_from_slice(text);
                } else if let Some(e) = eq {
                    out.extend_from_slice(&text[..=e]);
                    out.extend_from_slice(mask);
                } else {
                    out.extend_from_slice(mask);
                }
                out.extend_from_slice(&body[text.len()..]);
            }
        }
        HeaderKind::Word => {
            let body = value.trim_ascii();
            if body.is_empty() {
                out.extend_from_slice(value);
            } else {
                let lead = value.len() - value.trim_ascii_start().len();
                out.extend_from_slice(&value[..lead]);
                out.extend_from_slice(mask);
                out.extend_from_slice(&value[lead + body.len()..]);
            }
        }
    }
    out
}

/// Punctuation that may wrap a bare key or value in text (bn-13yf round 15):
/// Markdown code, emphasis and strike (`` ` `` `*` `_` `~`), brackets, guillemets
/// and corner brackets. Quotes are not wrappers: a quoted key keeps its
/// escape-aware reading ([`scan::keys`]). [`scan::keys`] reads a bare name
/// through a run of at most [`scan::WRAP_MOST`] of them after it before the
/// separator (`` `password`=v ``, `**Authorization**: v`, `[token]=v`); any
/// other character ends the key as before.
const WRAPPERS: &[char] = &[
    '`', '*', '_', '~', '[', ']', '(', ')', '<', '>', '{', '}', '\u{ab}', '\u{bb}', '\u{2039}',
    '\u{203a}', '\u{300c}', '\u{300d}', '\u{300e}', '\u{300f}',
];

/// `name` as the ASCII name it imitates: each [`CONFUSABLES`] letter and
/// each fullwidth ASCII character (`U+FF01`..`U+FF5E`) as its ASCII letter,
/// every other non-ASCII character dropped.
#[must_use]
pub fn ascii_projection(name: &str) -> String {
    name.chars()
        .filter_map(|c| {
            if c.is_ascii() {
                return Some(c);
            }
            if let Some(&(_, ascii)) = CONFUSABLES.iter().find(|(from, _)| *from == c) {
                return Some(ascii);
            }
            let code = u32::from(c);
            (0xFF01..=0xFF5E)
                .contains(&code)
                .then(|| char::from_u32(code - 0xFEE0))
                .flatten()
        })
        .collect()
}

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
        // bn-13yf round 12: any `;name=value` path parameter; the name is
        // judged by `is_sensitive_name`, the one list.
        path_param: re(r";([A-Za-z0-9_.-]+)=([^;/?#\s]*)"),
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
    if withheld(value) { value.to_vec() } else { f() }
}

/// Whether `value` is withheld already: masks only (`[REDACTED]`, two
/// references masked side by side, with white space between), or a run of
/// `*` (another masker's).
fn withheld(value: &[u8]) -> bool {
    if !value.is_empty() && value.iter().all(|&b| b == b'*') {
        return true;
    }
    let mut rest = value.trim_ascii();
    if rest.is_empty() {
        return false;
    }
    while let Some(after) = rest.strip_prefix(MASK) {
        rest = after.trim_ascii_start();
    }
    rest.is_empty()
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
    ///
    /// bn-13yf round 14: a name with non-ASCII characters is also judged by
    /// its ASCII projection ([`ascii_projection`]: the [`CONFUSABLES`] mapped
    /// to their letters, every other non-ASCII character dropped), so a
    /// lookalike (`Authorizati` + Cyrillic `о` + `n`, an emoji inside
    /// `Authorization`) is as sensitive as the name it imitates, and a
    /// different name (`café`, `имя`) is not.
    #[must_use]
    pub fn is_sensitive_name(&self, name: &[u8]) -> bool {
        self.header_kind(name) != HeaderKind::NotSensitive
    }

    /// How the value under `name` is read and masked (bn-13yf round 16):
    /// the one header-kind decision every layer asks. Judged on the same
    /// names as [`Redactor::is_sensitive_name`]: the name normalised, and
    /// for a name with non-ASCII characters its [`ascii_projection`] too
    /// (the stronger kind wins), so a lookalike `Authorization` is a
    /// [`HeaderKind::Field`] like the name it imitates.
    #[must_use]
    pub fn header_kind(&self, name: &[u8]) -> HeaderKind {
        let n = normalise(name);
        let mut kind = self.kind_normalised(&n);
        let text = String::from_utf8_lossy(name);
        if !text.is_ascii() {
            let projected = self.kind_normalised(&normalise(ascii_projection(&text).as_bytes()));
            if projected.rank() > kind.rank() {
                kind = projected;
            }
        }
        kind
    }

    fn kind_normalised(&self, n: &str) -> HeaderKind {
        if !self.is_sensitive_normalised(n) {
            HeaderKind::NotSensitive
        } else if n.ends_with("authorization") {
            HeaderKind::Field
        } else if n.ends_with("set_cookie") {
            HeaderKind::CookieList { attributes: true }
        } else if n.ends_with("cookie") {
            HeaderKind::CookieList { attributes: false }
        } else {
            HeaderKind::Word
        }
    }

    fn is_sensitive_normalised(&self, n: &str) -> bool {
        if n.is_empty() || NOT_SENSITIVE.contains(&n) {
            return false;
        }
        // bn-13yf round 12: an `X-` header form of an exact name (`X-CSRF`,
        // `X-Session`, `X-OTP`) is as sensitive as the name.
        let bare = n.strip_prefix("x_").unwrap_or(n);
        self.names.contains(n)
            || self.names.contains(bare)
            || EXACT.contains(&n)
            || EXACT.contains(&bare)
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
        self.named_values(&next)
    }

    /// `text` with the value after every sensitive name masked: the one
    /// name rule ([`Redactor::is_sensitive_name`]) over the one tokenizer
    /// ([`scan`], bn-13yf round 14): a key bare or quoted (decoded; one that
    /// hides its name is sensitive), the one separator rule, a value quoted
    /// to its closing quote ([`closing_quote`]) or the end, escaped-quoted,
    /// or one bare word ([`End::Word`]).
    fn named_values(&self, text: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(text.len());
        let mut last = 0;
        for key in scan::keys(text) {
            if key.start < last || !key.is_sensitive(|n| self.is_sensitive_name(n.as_bytes())) {
                continue;
            }
            // bn-13yf round 16: the one header-kind decision. A field
            // (`Authorization: Digest a=1, b=2`, `Cookie: a=1; b=2`, over
            // continued lines) is masked by the one field masker; a key that
            // hides its name is one value (JSON stays JSON).
            let kind = key
                .name
                .as_deref()
                .map_or(HeaderKind::Word, |n| self.header_kind(n.as_bytes()));
            if kind.is_field() {
                let Some(found) = scan::value(text, &key, End::Field) else {
                    continue;
                };
                let v = &text[found.range.clone()];
                let masked = mask_field(kind, v, MASK);
                if masked == v {
                    continue;
                }
                out.extend_from_slice(&text[last..found.range.start]);
                out.extend_from_slice(&masked);
                last = found.range.end;
                continue;
            }
            let Some(found) = scan::value(text, &key, End::Word) else {
                continue;
            };
            let value = found.range;
            let v = &text[value.clone()];
            let quoted_key = key.quote.is_some();
            let value_quoted = found.quote.is_some();
            // A JSON literal under a quoted key holds no secret (the export
            // keeps `null` and booleans).
            let json_literal =
                quoted_key && !value_quoted && matches!(v, b"null" | b"true" | b"false");
            // A value a finer rule withheld in part (`sid=[REDACTED]` of a
            // cookie, `Digest [REDACTED]`), or a credential header's scheme
            // before a value withheld already (`Authorization: Digest
            // [REDACTED]`): its shape is kept.
            let scheme = v.windows(MASK.len()).any(|w| w == MASK);
            if withheld(v) || text[value.start..].starts_with(MASK) || json_literal || scheme {
                continue;
            }
            out.extend_from_slice(&text[last..value.start]);
            // A bare value under a quoted key (JSON) is masked as a string,
            // so JSON stays JSON.
            if quoted_key && !value_quoted {
                out.push(b'"');
                out.extend_from_slice(MASK);
                out.push(b'"');
            } else {
                out.extend_from_slice(MASK);
            }
            last = value.end;
        }
        out.extend_from_slice(&text[last..]);
        out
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
                if !self.is_sensitive_name(&c[1]) {
                    return c[0].to_vec();
                }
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
            other if URL_HEADERS.contains(&other) => self.url(value),
            // bn-13yf round 16: the one header-kind decision and field masker.
            _ => match self.header_kind(name) {
                HeaderKind::NotSensitive => self.scrub(value),
                HeaderKind::Word => mask_if_new(value, || MASK.to_vec()),
                kind => mask_field(kind, value, MASK),
            },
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
            if is_key && self.json_key_is_sensitive(&input[i..end]) {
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

    /// Whether a JSON key token (with its quotes) names a secret: decoded by
    /// the one key reader ([`scan::decode_key`]); one that does not decode
    /// cleanly is taken for a secret (bn-13yf round 14, fail closed).
    fn json_key_is_sensitive(&self, token: &[u8]) -> bool {
        let inner = token.strip_prefix(b"\"").unwrap_or(token);
        let inner = inner.strip_suffix(b"\"").unwrap_or(inner);
        scan::decode_key(inner, false).is_none_or(|n| self.is_sensitive_name(n.as_bytes()))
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
    closing_quote(input, start + 1, b'"').map_or(input.len(), |end| end + 1)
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
