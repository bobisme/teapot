//! Redaction rules: cookies, authorization headers, configured fields and URL
//! parameters, matched secret formats (plan 13).
//!
//! A [`Redactor`] edits the working copy of a message ([`Msg`]) before any
//! format reads it, so the same rules hold in HAR, curl, `HTTPie` and raw.
//! The stored flow is never changed. The one exception is the literal
//! secrets the engine itself makes ([`literal`]): the writers mask those
//! before anything is stored.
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
//!   sensitive path parameter (`;jsessionid=...`). A URL is read by its own
//!   grammar (bn-20fp): each value ends at its URL delimiter, so masking a
//!   path parameter keeps the query and fragment after it. Text that is not
//!   a URL keeps the free-text rules.
//! - **Bodies.** Form bodies and the fields of `multipart/form-data` by field
//!   name; JSON by key, at any depth (a sensitive key's whole value is
//!   masked); a declared XML or HTML body by its own strict reader
//!   ([`markup`], bn-2k90): a sensitive element's whole content, a
//!   sensitive attribute, a sensitive form control's value and a sensitive
//!   `meta` content are masked, the rest scanned for the secret formats
//!   (a PEM key across nodes, from its opening line to its closing line,
//!   whatever markup splits its lines: bn-207fy);
//!   anything the reader cannot prove masks the body whole, as every other
//!   body that is not proven is. A body that is a JSON document is read
//!   as one: the secret formats and `password=...` pairs below are looked
//!   for in each of its strings, decoded (and a string that is itself a JSON
//!   document is redacted as one), never across its quotes. A coded body (gzip and the like) is
//!   decoded first so the rules can see inside; one that cannot be decoded
//!   completely is replaced whole, because it cannot be checked.
//! - **Bodies that are not whole** (cut at capture or by a read bound): the
//!   tail from the earliest place a detector could still match past the
//!   cut is withheld, and the rest redacted ([`Redactor::cut_body_bytes`],
//!   bn-3ds12).
//! - **Secret formats**, anywhere in a header value, a URL or a body, whatever
//!   the field name: JWTs (found by the token search, as written or behind
//!   percent, base64 or JSON escapes: [`Redactor::formats`], bn-1d8ix), AWS
//!   access key IDs, GitHub, Slack, Stripe and Google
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
//! delimiter of the structure they sit in, and the secret format patterns
//! never cross a quote, so a redacted JSON body is still JSON and a redacted
//! HAR is still a valid HAR. The one exception is a private key (PEM, PGP,
//! SSH2 or `PuTTY`, [`pem_spans`]): with no closing line it runs to the end of
//! the text, past quotes, and what it masks is the mask alone, which holds no
//! quote. Redaction is idempotent.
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

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::bytes::{Captures, Regex};

use crate::flow::Headers;

mod cut;
mod html;
pub mod literal;
pub mod markup;
pub mod message;
pub(crate) mod record;
pub mod recorded;
pub mod scan;
mod url;
pub mod work;
mod xml;

pub use message::message_for_record;
pub use recorded::{
    EVIDENCE_VERSION, RecordedText, RecordedUrl, WITHHELD_CUT, WITHHELD_EVIDENCE, reading_evidence,
    trusted_version, url_for_record,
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

/// Most levels of JSON shown inside a JSON string that a JSON body is
/// redacted through as JSON (bn-oex6); a string that starts a deeper one
/// is masked whole (th-2bh6sf).
const MAX_JSON_NESTING: u8 = 4;

/// A JSON string that holds the mask.
const QUOTED_MASK: &[u8] = b"\"[REDACTED]\"";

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
///
/// bn-3jfd: the secret of every `user:secret@host` token is masked first
/// ([`mask_userinfo`]), so a secret that holds a byte that ends an
/// authority here (`'`, `)`) is masked all the same, and the authority then
/// reads to the mask's `@` (one pass is all it takes).
#[must_use]
pub fn strip_userinfo(text: &[u8]) -> Vec<u8> {
    let masked = mask_userinfo(text);
    let text = masked.as_slice();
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

impl Redactor {
    /// `text` with its user-information secrets masked: by the word rule
    /// ([`mask_userinfo`]), or for a refusal by the parsed reading
    /// ([`Redactor::for_refusal`]).
    fn mask_userinfo(&self, text: &[u8]) -> Vec<u8> {
        if self.parsed_userinfo {
            if !work::charge(2 * text.len()) {
                return MASK.to_vec();
            }
            crate::url_credential::replace(text, crate::url_credential::passwords(text), MASK)
        } else {
            mask_userinfo(text)
        }
    }

    /// `text` with its user information removed ([`strip_userinfo`]), or for
    /// a refusal masked as the parser reads it, a user name alone too
    /// ([`Redactor::for_refusal`]).
    fn strip_userinfo(&self, text: &[u8]) -> Vec<u8> {
        if self.parsed_userinfo {
            if !work::charge(2 * text.len()) {
                return MASK.to_vec();
            }
            crate::url_credential::replace(text, crate::url_credential::userinfos(text), MASK)
        } else {
            strip_userinfo(text)
        }
    }
}

/// `text` with the secret of every `user:secret@host` token masked.
///
/// `user:[REDACTED]@host` (bn-3jfd): the one free-text rule of user
/// information ([`scan::Reader::userinfo_secrets`]), wherever the token
/// stands, with or without a scheme before it. [`Redactor::scrub`] applies
/// it with its other rules; this is it alone, for a text no other rule
/// reads. Idempotent.
#[must_use]
pub fn mask_userinfo(text: &[u8]) -> Vec<u8> {
    let reader = scan::Reader::new(text);
    let mut out = Vec::with_capacity(text.len());
    let mut last = 0;
    for secret in reader.userinfo_secrets() {
        out.extend_from_slice(&text[last..secret.start]);
        out.extend_from_slice(MASK);
        last = secret.end;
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
    // bn-33mr9: OAuth secrets that hold none of the SUBSTRINGS.
    "code_verifier",
    "client_assertion",
];

/// bn-33mr9: the check ids of the OAuth lead rules start with this
/// (`oauth.no-state`); their evidence is redacted with [`OAUTH_NAMES`] too.
pub const OAUTH_CHECK_PREFIX: &str = "oauth.";

/// bn-33mr9: names that hold an OAuth secret in an OAuth flow.
///
/// `code` is too common to mask everywhere (it is also a country, error or
/// promotion code), and `code_challenge` is the verifier itself under
/// `plain` PKCE. They are added with [`Redactor::with_names`] where a flow is
/// known to be an OAuth flow (a promoted OAuth lead's evidence in a findings
/// export). Tokens, `client_secret`, `code_verifier` and `client_assertion`
/// are masked everywhere already.
pub const OAUTH_NAMES: &[&str] = &["code", "code_challenge"];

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
    scheme_credential: Regex,
    path_param: Regex,
    /// The built-in secret formats ([`FORMATS`]) as one alternation, read
    /// in one pass.
    formats: Regex,
    /// [`KEY_BEGIN`].
    across: Regex,
}

/// The built-in secret formats, one alternative each. A JWT is not one of
/// them: the token search finds it ([`Redactor::formats`], bn-1d8ix).
const FORMATS: &[&str] = &[
    r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b",
    r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})",
    r"\bxox[abprs]-[A-Za-z0-9-]{10,}",
    r"\b(?:[sr]k|whsec)_(?:live_|test_)?[A-Za-z0-9]{16,}",
    r"\bAIza[0-9A-Za-z_-]{35,}",
    // PEM and PGP armor (`-----BEGIN PGP PRIVATE KEY BLOCK-----`), SSH2
    // (`---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----`) and `PuTTY` files
    // (`PuTTY-User-Key-File-3: ..` to its `Private-MAC:` line): bn-1lrko.
    // The pattern is the cut-body rule's view of the key ([`cut`]); where a
    // key really ends is [`pem_spans`]'s rule.
    r#"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[^"]*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\z)"#,
    r#"---- BEGIN SSH2 (?:ENCRYPTED )?PRIVATE KEY ----[^"]*?(?:---- END SSH2 (?:ENCRYPTED )?PRIVATE KEY ----|\z)"#,
    r#"PuTTY-User-Key-File-[0-9]+:[^"]*?(?:Private-(?:MAC|Hash):|\z)"#,
];

/// The opening line of a private key, as the markup readers look for it
/// across the parts of a body (bn-207fy, review cr-1pv26f, [`markup`]): a
/// PEM or PGP armor line (`-----BEGIN RSA PRIVATE KEY-----`,
/// `-----BEGIN PGP PRIVATE KEY BLOCK-----`, the name captured), an SSH2 line
/// (`---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----`, the name captured), or the
/// first line of a `PuTTY` file (`PuTTY-User-Key-File-3:`, bn-1lrko). There
/// a key runs from this line to the first whole closing line of its own
/// kind, in any part, whatever markup or quote stands between, or to the end
/// of the body when it has none.
const KEY_BEGIN: &str = r"-----BEGIN ([A-Z ]*PRIVATE KEY(?: BLOCK)?)-----|---- BEGIN (SSH2 (?:ENCRYPTED )?PRIVATE KEY) ----|PuTTY-User-Key-File-[0-9]+:";

/// What closes a private key ([`pem_spans`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum KeyEnd {
    /// A whole line of exactly these bytes (`-----END RSA PRIVATE KEY-----`).
    Line(Vec<u8>),
    /// A `PuTTY` file's `Private-MAC:` or `Private-Hash:` line, to its end.
    Putty,
}

type KeyHead = (std::ops::Range<usize>, KeyEnd);

/// Every opening line of a private key in `text` ([`KEY_BEGIN`]) and what
/// closes it, wherever it stands and whatever is attached to it: liberal, an
/// opening line starts masking (bn-207fy).
/// Overlapping ones too: the next search starts at the last five bytes of a
/// match, the only place inside one another opening line can start (a name
/// holds no dash and the other openings start with a letter or five dashes),
/// so every search moves on and the whole is linear.
fn pem_openings(text: &[u8]) -> Vec<KeyHead> {
    let mut heads = Vec::new();
    let mut from = 0;
    while let Some(c) = PATTERNS.across.captures_at(text, from) {
        let Some(head) = c.get(0) else {
            break;
        };
        let end = match (c.get(1), c.get(2)) {
            (Some(name), _) => [b"-----END ", name.as_bytes(), b"-----"].concat(),
            (None, Some(name)) => [b"---- END ", name.as_bytes(), b" ----"].concat(),
            (None, None) => Vec::new(),
        };
        let end = if end.is_empty() {
            KeyEnd::Putty
        } else {
            KeyEnd::Line(end)
        };
        heads.push((head.range(), end));
        from = head.end() - 5;
    }
    heads
}

/// Most distinct kinds of key [`pem_spans`] reads in one text; past it the
/// text is masked whole (every kind costs one pass over the text).
pub(super) const MAX_PEM_LABELS: usize = 16;

/// The places of every private key in `text` (PEM, PGP armor, SSH2,
/// `PuTTY`), whose parts meet at `bounds` (bn-207fy, review cr-1pv26f; bn-1lrko):
/// the one rule of where a key is, of the markup readers' view of every part
/// and of the secret formats in free text ([`Redactor::formats`]).
///
/// Order-independent (round 3): every opening line of `heads` (as places
/// in `text`, with what closes it) starts its own key, whatever stands
/// before it, inside another key or not, of the same kind or not. Each key
/// runs to the end of the first whole closing line of its own kind that
/// starts after its opening line ([`pem_closing_line`]:
/// `-----BEGIN RSA PRIVATE KEY-----` closes at `-----END RSA PRIVATE
/// KEY-----` alone on its line, or alone in its part; a `PuTTY` file at the
/// end of its `Private-MAC:` line); a part of a line, another kind's line,
/// or a line with anything attached ends nothing. What is masked is the
/// union of all keys, merged and in order.
///
/// A key with no closing line runs to `usize::MAX`, past the last part and
/// the end of the text, whatever quote stands after it (bn-g2eoi: a quote
/// in a key's body, such as an SSH2 `Comment: "..."` line, ends nothing,
/// and a text is masked from the key to its end, as a body in markup is).
///
/// The closing lines of each kind are found once (one pass over the text a
/// kind, every marker, overlapping ones too), and each opening line finds
/// its own by a binary search. `None` past [`MAX_PEM_LABELS`] kinds or the
/// work meter: the caller masks the text whole.
fn pem_spans(
    text: &[u8],
    bounds: &[usize],
    heads: &[KeyHead],
) -> Option<Vec<std::ops::Range<usize>>> {
    use std::collections::BTreeMap;
    if heads.is_empty() {
        return Some(Vec::new());
    }
    // Where each kind's whole closing lines start and end, in order.
    let mut closings: BTreeMap<&KeyEnd, Vec<(usize, usize)>> = BTreeMap::new();
    for (_, kind) in heads {
        if closings.contains_key(kind) {
            continue;
        }
        if closings.len() >= MAX_PEM_LABELS || !work::charge(work::SCAN + 2 * text.len()) {
            return None;
        }
        let markers: Vec<&[u8]> = match kind {
            KeyEnd::Line(end) => vec![end.as_slice()],
            KeyEnd::Putty => vec![b"Private-MAC:".as_slice(), b"Private-Hash:".as_slice()],
        };
        let mut whole = Vec::new();
        for marker in markers {
            let finder = memchr::memmem::Finder::new(marker);
            let mut look = 0;
            // Every place the marker stands, overlapping ones too: a marker
            // that is no closing line may share bytes with one that is.
            while let Some(p) = finder.find(&text[look..]) {
                let at = look + p;
                let range = at..at + marker.len();
                if pem_closing_line(text, bounds, range.clone(), *kind == KeyEnd::Putty) {
                    let end = if *kind == KeyEnd::Putty {
                        let end = putty_value_end(text, range.end);
                        // What the value scan read, charged as it ends
                        // (bn-1lrko review th-36btc5): the run of spaces,
                        // tabs and hex digits after the marker, which no
                        // other marker's scan reads ([`putty_value_end`]):
                        // linear in the text.
                        if !work::charge(work::PART + (end - range.end)) {
                            return None;
                        }
                        end
                    } else {
                        range.end
                    };
                    whole.push((at, end));
                }
                look = at + 1;
            }
        }
        whole.sort_unstable();
        closings.insert(kind, whole);
    }
    if !work::charge(work::PART * heads.len()) {
        return None;
    }
    let mut spans: Vec<std::ops::Range<usize>> = Vec::with_capacity(heads.len());
    for (head, kind) in heads {
        let after = head.end.min(text.len());
        let whole = &closings[kind];
        let end = whole
            .get(whole.partition_point(|&(at, _)| at < after))
            .map_or(usize::MAX, |&(_, end)| end);
        spans.push(head.start..end);
    }
    spans.sort_by_key(|r| r.start);
    let mut merged: Vec<std::ops::Range<usize>> = Vec::with_capacity(heads.len());
    for r in spans {
        match merged.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => merged.push(r),
        }
    }
    Some(merged)
}

/// The end of the value of the `PuTTY` `Private-MAC:` or `Private-Hash:`
/// line whose marker ends at `from` (bn-1lrko, reviews th-3u8gwg,
/// th-17yx8z): the whole run of hex digits, spaces and tabs after it, with
/// no length cap (fail closed), read in the text of every part end to end,
/// so a value that markup puts in the next node
/// (`Private-MAC: <span>0123abcd</span>`), a comment or a CDATA section is
/// masked with the line. A line break, or the first byte that is neither
/// white space nor a hex digit, ends it. A hex run right after the value
/// is masked with it: over-masking, accepted.
///
/// Linear: a scan stops at the first byte that is no space, tab or hex
/// digit, and every marker starts with `P`, so it never reads a byte past
/// the next marker, nor one an earlier marker's scan passed: each byte is
/// read by at most one scan per marker kind. Charged by the caller.
fn putty_value_end(text: &[u8], from: usize) -> usize {
    from + text[from..]
        .iter()
        .take_while(|b| b.is_ascii_hexdigit() || matches!(b, b' ' | b'\t'))
        .count()
}

/// Whether the closing marker at `marker` in `text` is a whole line
/// (bn-207fy, review cr-1pv26f): before it only white space back to the
/// start of the text, a line break or a part boundary (`bounds`); after it
/// only spaces and tabs up to the end of the text, a line break or a part
/// boundary. A letter, digit, base64 character, dash, quote or any other
/// byte attached on either side makes it no closing line, and so does a
/// part boundary inside it (a marker made of two parts is no line).
/// With `open_after` (a `PuTTY` `Private-MAC:` line, whose value follows
/// the marker) only the start of the line is judged.
fn pem_closing_line(
    text: &[u8],
    bounds: &[usize],
    marker: std::ops::Range<usize>,
    open_after: bool,
) -> bool {
    let bound = |i: usize| bounds.binary_search(&i).is_ok();
    let first_after = bounds.partition_point(|&b| b <= marker.start);
    if bounds.get(first_after).is_some_and(|&b| b < marker.end) {
        return false;
    }
    let mut i = marker.start;
    let before = loop {
        if i == 0 || bound(i) {
            break true;
        }
        match text[i - 1] {
            b'\n' | b'\r' => break true,
            b' ' | b'\t' | b'\x0c' => i -= 1,
            _ => break false,
        }
    };
    let mut j = marker.end;
    let after = open_after
        || loop {
            if j == text.len() || bound(j) {
                break true;
            }
            match text[j] {
                b'\n' | b'\r' => break true,
                b' ' | b'\t' => j += 1,
                _ => break false,
            }
        };
    before && after
}

/// The bytes before a cut that [`Redactor::cut_body_bytes`] withholds at
/// least (bn-3ds12): a floor under its rule ([`cut`]).
///
/// Each built-in format, and the `Bearer`/`Basic` rule, is a fixed head and
/// an open run (or a run that may end at the end of the text, as a PEM key
/// does), so the bytes of a match before a cut are themselves matched once
/// they are as long as the format's shortest match. The longest is an SSH2
/// key's head and the closing line it may have, 62 bytes (a PEM key's, 52);
/// next is a Google
/// API key (`AIza` and 35 more, 39 bytes). The floor is that, rounded up to
/// 64; the test `cut_window_covers_every_format` reads each pattern's
/// syntax. It is only a floor: what covers a secret of any length, in any
/// spelling the redactor reads, is the rule of [`cut`] (review cr-2teoo3).
pub const CUT_WINDOW: usize = 64;

/// What takes the place of the withheld tail of a body that is not whole
/// ([`Redactor::cut_body_bytes`], bn-3ds12).
///
/// The same words whether the capture or an export's read limit cut it;
/// the export's note says which.
pub const WITHHELD_NOT_WHOLE: &[u8] = b"[withheld: body not whole]";

/// A `Bearer` or `Basic` credential in text: the scheme word, white space
/// and at least 8 bytes of token.
const SCHEME_CREDENTIAL: &str = r"(?i)\b(bearer|basic)([ \t]+)[A-Za-z0-9._~+/=-]{8,}";

/// `sources` as one alternation.
fn alternation<'a>(sources: impl IntoIterator<Item = &'a str>) -> String {
    sources
        .into_iter()
        .map(|s| format!("(?:{s})"))
        .collect::<Vec<_>>()
        .join("|")
}

static PATTERNS: LazyLock<Patterns> = LazyLock::new(|| {
    // The patterns are constants; a failure to compile is a bug caught by the
    // tests, so the fallback never runs. It matches nothing.
    let re = |p: &str| Regex::new(p).unwrap_or_else(|_| never());
    Patterns {
        scheme_credential: re(SCHEME_CREDENTIAL),
        // bn-13yf round 12: any `;name=value` path parameter; the name is
        // judged by `is_sensitive_name`, the one list.
        path_param: re(r";([A-Za-z0-9_.-]+)=([^;/?#\s]*)"),
        formats: re(&alternation(FORMATS.iter().copied())),
        across: re(KEY_BEGIN),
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
    /// The added patterns, as written.
    patterns: Vec<String>,
    /// The built-in formats and the added patterns, one alternation; `None`
    /// with no added pattern ([`Patterns::formats`]).
    formats: Option<Regex>,
    clearance_identity: bool,
    ambiguous_request: bool,
    /// User information read as a URL parser reads it
    /// ([`Redactor::for_refusal`]), not by the masking word rule.
    parsed_userinfo: bool,
}

fn normalise(name: &[u8]) -> String {
    String::from_utf8_lossy(name)
        .trim()
        .to_ascii_lowercase()
        .replace('-', "_")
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

    /// For a request sent in raw payload mode (bn-1iab, the flow's
    /// `raw-payload` tag): its query or body may be deliberately ambiguous,
    /// so [`Redactor::request_target`] masks a doubtful query whole and
    /// [`Redactor::body_bytes`] a doubtful body whole, where the ordinary
    /// rules may keep the part before the first doubt. Selected from the flow,
    /// for its request only.
    #[must_use]
    pub const fn with_ambiguous_request(mut self) -> Self {
        self.ambiguous_request = true;
        self
    }

    /// The rules a refusal judges by (bn-2i78q): the same rules, but user
    /// information is read as a URL parser reads it
    /// ([`crate::url_credential`]: a password in a `scheme://` authority, as
    /// written or decoded once), not by the word rule that masking uses
    /// ([`mask_userinfo`]), which over-masks on purpose
    /// (`https://shop.test:8443/cart?email=a@b.c`). A caller that refuses,
    /// rejects or gates on "the rules would change this" uses these; one
    /// that shows or writes the text keeps [`Redactor::standard`].
    #[must_use]
    pub const fn for_refusal(mut self) -> Self {
        self.parsed_userinfo = true;
        self
    }

    /// Whether [`Redactor::with_ambiguous_request`] was asked for.
    #[must_use]
    pub const fn ambiguous_request(&self) -> bool {
        self.ambiguous_request
    }

    /// A request target redacted ([`Redactor::url`]). For an ambiguous
    /// request ([`Redactor::with_ambiguous_request`]) a query the reader
    /// reads cut or ambiguous (a raw `;`, a size cap) is masked whole.
    #[must_use]
    pub fn request_target(&self, target: &[u8]) -> Vec<u8> {
        let out = self.url(target);
        if !self.ambiguous_request {
            return out;
        }
        let Some(q) = target.iter().position(|&b| b == b'?') else {
            return out;
        };
        let end = target[q..]
            .iter()
            .position(|&b| b == b'#')
            .map_or(target.len(), |h| q + h);
        if !crate::shape::query_cut(&target[q + 1..end]) {
            return out;
        }
        // The redacted URL keeps its path up to the first `?`; everything
        // after it (the query and any fragment) is the mask.
        let cut = out.iter().position(|&b| b == b'?').unwrap_or(out.len());
        let mut masked = out[..cut].to_vec();
        masked.push(b'?');
        masked.extend_from_slice(MASK);
        masked
    }

    /// Adds a pattern whose matches are replaced by the mask.
    ///
    /// bn-2k90 (review th-1scs3c): every pattern is one alternative of one
    /// regex with the built-in formats, read in one pass, so a byte is
    /// masked once and no pattern reads another's mask.
    ///
    /// # Errors
    ///
    /// [`regex::Error`] for a pattern that does not compile, or one that
    /// can match the empty string (it would mask between every byte).
    pub fn with_pattern(mut self, pattern: &str) -> Result<Self, regex::Error> {
        let re = Regex::new(pattern)?;
        // An empty match at any place a probe of word and non-word bytes,
        // line ends and both ends offers (`a*`, `\b`, `^`, `$`).
        if re.find_iter(b"a\n -.A0_\xC3\xA9\n").any(|m| m.is_empty()) || re.is_match(b"") {
            return Err(regex::Error::Syntax(format!(
                "the pattern {pattern:?} can match the empty string"
            )));
        }
        self.patterns.push(pattern.to_owned());
        let all = alternation(
            FORMATS
                .iter()
                .copied()
                .chain(self.patterns.iter().map(String::as_str)),
        );
        self.formats = Some(Regex::new(&all)?);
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

    /// Whether `name` is sensitive as written or after any layer of
    /// percent-decoding (bn-2k90, review th-2hos8s): `to%6ben` is `token`,
    /// and so is `to%256ben`. A name still changing after [`MAX_NESTING`]
    /// layers is taken for a secret (fail closed). The one reading of an
    /// encoded name: URL pairs ([`Redactor::url`]), form pairs and every
    /// `name=value` or `name: value` the free-text scanner finds.
    #[must_use]
    pub fn is_sensitive_encoded_name(&self, name: &[u8]) -> bool {
        self.header_kind_encoded(name) != HeaderKind::NotSensitive
    }

    /// [`Redactor::header_kind`] over `name` as written and each layer of
    /// its percent-decoding: the strongest kind; [`HeaderKind::Word`] past
    /// [`MAX_NESTING`] layers.
    fn header_kind_encoded(&self, name: &[u8]) -> HeaderKind {
        let mut kind = self.header_kind(name);
        if !name.contains(&b'%') {
            return kind;
        }
        let mut current = name.to_vec();
        for _ in 0..MAX_NESTING {
            let next = percent_decode(&current, false);
            if next == current {
                return kind;
            }
            let k = self.header_kind(&next);
            if k.rank() > kind.rank() {
                kind = k;
            }
            current = next;
        }
        if percent_decode(&current, false) == current {
            kind
        } else if kind == HeaderKind::NotSensitive {
            HeaderKind::Word
        } else {
            kind
        }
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

    /// Masks every secret format in `text`, and any added pattern, the
    /// value of every sensitive name, and the secret of every
    /// `user:secret@host` token (bn-3jfd, [`mask_userinfo`]'s rule).
    ///
    /// Metered ([`work`], review th-1qvux3): past its work the text is
    /// masked whole.
    #[must_use]
    pub fn scrub(&self, text: &[u8]) -> Vec<u8> {
        work::metered(text.len(), || self.named_values(&self.formats(text)))
            .unwrap_or_else(|| MASK.to_vec())
    }

    /// The secret formats of [`Redactor::scrub`] (and the added patterns)
    /// masked in `text`, without the name rule: each match is bounded by
    /// its own format, not by the text around it.
    ///
    /// bn-2k90 (review th-1scs3c): the built-in formats and every added
    /// pattern are one alternation ([`Redactor::with_pattern`]), read in one
    /// pass over the text; an empty match is never replaced.
    ///
    /// bn-1d8ix: a JWT is found by the token search every token command
    /// uses (`token::select`'s one search: a token's shape as written,
    /// with no `eyJ` prefix assumed, and a token behind percent, base64 or
    /// JSON escapes, composed, to its bounds), not by a pattern. A token as
    /// written is masked from its header to the end of its signature; one
    /// behind an encoding takes the part of the text it is in (a word, a
    /// value, a quoted string). The ranges of both are found in the text
    /// as given and masked as one union, so each byte is masked at most
    /// once and no pattern reads another's mask. A text the search cannot
    /// read whole, or that still holds a token once masked, is masked
    /// whole: fail closed.
    fn formats(&self, text: &[u8]) -> Vec<u8> {
        if !work::charge(work::SCAN + text.len()) {
            return MASK.to_vec();
        }
        let p = &*PATTERNS;
        let formats = self.formats.as_ref().unwrap_or(&p.formats);
        let Some((mut spans, judge)) = crate::token::select::record_spans(text) else {
            return MASK.to_vec();
        };
        spans.extend(
            formats
                .find_iter(text)
                .filter(|m| !m.is_empty())
                .map(|m| m.range()),
        );
        // bn-207fy (review cr-1pv26f): a private key closes only at a whole
        // closing line of its kind; the format's pattern closes at any
        // `-----END ... PRIVATE KEY-----` and, with no closing line and a
        // quote after it, matches nothing. The one closing rule, with no
        // stop at a quote (bn-g2eoi), masked with the pattern's matches as
        // one union.
        if memchr::memmem::find(text, b" BEGIN ").is_some()
            || memchr::memmem::find(text, b"-BEGIN ").is_some()
            || memchr::memmem::find(text, b"PuTTY-User-Key-File-").is_some()
        {
            let Some(keys) = pem_spans(text, &[], &pem_openings(text)) else {
                return MASK.to_vec();
            };
            spans.extend(keys.into_iter().map(|k| k.start..k.end.min(text.len())));
        }
        let cur = crate::token::select::masked(text, &spans, MASK);
        if !spans.is_empty() && judge.holds(&cur) {
            return MASK.to_vec();
        }
        p.scheme_credential
            .replace_all(&cur, |c: &Captures<'_>| {
                let mut out = c[1].to_vec();
                out.extend_from_slice(&c[2]);
                out.extend_from_slice(MASK);
                out
            })
            .into_owned()
    }

    /// `text` with the value after every sensitive name masked: the one
    /// name rule ([`Redactor::is_sensitive_name`]) over the one tokenizer
    /// ([`scan`], bn-13yf round 14): a key bare or quoted (decoded; one that
    /// hides its name is sensitive), the one separator rule, a value quoted
    /// to its closing quote ([`closing_quote`]) or the end, escaped-quoted,
    /// or one bare word ([`End::Word`]).
    ///
    /// th-27rme1: every key is read on its own and the values of the
    /// sensitive ones are masked as their union ([`scan::union`]): a key
    /// inside another key or inside a value hides nothing.
    #[allow(clippy::too_many_lines)] // One pass: keys, spans, the union.
    fn named_values(&self, text: &[u8]) -> Vec<u8> {
        type Span = (
            std::ops::Range<usize>,
            std::ops::Range<usize>,
            Vec<u8>,
            Option<bool>,
        );
        if !work::charge(work::SCAN + text.len()) {
            return MASK.to_vec();
        }
        // The mask of a bare value that ends at `end`, under a `"` key
        // (`Some(escaped)`) or not: under a `"` key a string (an escaped
        // key's an escaped string, `\"k\": \"[REDACTED]\"`: the string that
        // shows it goes on), so JSON stays JSON, unless a quote follows.
        let bare_mask = |json: Option<bool>, end: usize| {
            let quote_after = matches!(text.get(end), Some(b'"' | b'\''));
            match json {
                Some(escaped) if !quote_after => {
                    let quote: &[u8] = if escaped { b"\\\"" } else { b"\"" };
                    [quote, MASK, quote].concat()
                }
                _ => MASK.to_vec(),
            }
        };
        let reader = scan::Reader::new(text);
        // th-yscks1: what is kept per value is charged to the reader's
        // memory (the span, the slack of the list it is in, and what the
        // union allocates for it); past its budget the reader reads the
        // rest of the text as one secret.
        let span_bytes = 2 * std::mem::size_of::<Span>()
            + std::mem::size_of::<(std::ops::Range<usize>, std::ops::Range<usize>)>()
            + scan::UNION_PER_SPAN;
        let mut spans: Vec<Span> = Vec::new();
        // bn-2k90 (review th-1qvux3): the end of the last field value. A
        // field value runs to the end of its lines, so a key inside it is
        // masked with it, as one region (the bare mask): its own field
        // mask is never built, and each byte is masked by a field once.
        let mut field_end = 0;
        for key in reader.keys() {
            if !work::charge(work::PART) {
                spans.push((0..text.len(), 0..text.len(), MASK.to_vec(), None));
                break;
            }
            // bn-2k90 (review th-2hos8s): a percent-encoded name is judged
            // decoded, as a URL pair's is.
            if !key.is_sensitive(|n| self.is_sensitive_encoded_name(n.as_bytes())) {
                continue;
            }
            // bn-13yf round 16: the one header-kind decision. A field
            // (`Authorization: Digest a=1, b=2`, `Cookie: a=1; b=2`, over
            // continued lines) is masked by the one field masker; a key that
            // hides its name is one value (JSON stays JSON).
            let kind = key
                .name
                .as_deref()
                .map_or(HeaderKind::Word, |n| self.header_kind_encoded(n.as_bytes()));
            if kind.is_field() {
                let Some(found) = reader.value(&key, End::Field) else {
                    continue;
                };
                let v = &text[found.range.clone()];
                if found.range.start < field_end {
                    // Inside the last field value: one region with it.
                    field_end = field_end.max(found.range.end);
                    spans.push((found.range, found.extent, MASK.to_vec(), None));
                    continue;
                }
                field_end = found.range.end;
                if !work::charge(v.len()) {
                    spans.push((0..text.len(), 0..text.len(), MASK.to_vec(), None));
                    break;
                }
                let masked = mask_field(kind, v, MASK);
                if masked != v {
                    // th-29jt70: past the budget, the rest of the text from
                    // this value on is withheld (fail closed).
                    if !reader.hold(span_bytes + masked.capacity()) {
                        let rest = found.range.start..text.len();
                        spans.push((rest.clone(), rest, MASK.to_vec(), None));
                        break;
                    }
                    spans.push((found.range, found.extent, masked, None));
                }
                continue;
            }
            let Some(found) = reader.value(&key, End::Word) else {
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
            // bn-oex6 (th-18kb3v): no value is taken for withheld because
            // it holds or starts with a mask: the whole value is masked, and
            // a mask masks to itself (idempotent).
            if json_literal {
                continue;
            }
            // A bare value under a quoted key (JSON) is masked as a string,
            // so JSON stays JSON. bn-oex6: not one read inside a wrapper
            // (`"k":[v`, no JSON scalar): quotes there would be read as a
            // new value on a second pass.
            // bn-oex6 (th-18kb3v): only under a `"` key (JSON), and not
            // before a quote (`'k'=[REDACTED]'`): quotes there would be
            // read as a new value on a second pass.
            let wrapped = value.start > reader.value_start(&key);
            let json_key = key.quote == Some(b'"');
            let json = json_key.then_some(key.escaped);
            let written = if !value_quoted && !wrapped {
                bare_mask(json, value.end)
            } else {
                MASK.to_vec()
            };
            // th-29jt70: past the budget, the rest of the text from this
            // value on is withheld (fail closed).
            if !reader.hold(span_bytes + written.capacity()) {
                let rest = value.start..text.len();
                spans.push((rest.clone(), rest, MASK.to_vec(), None));
                break;
            }
            spans.push((value, found.extent, written, json));
        }
        let ranges: Vec<_> = spans
            .iter()
            .map(|(r, e, _, _)| (r.clone(), e.clone()))
            .collect();
        let mut out = Vec::with_capacity(text.len());
        let mut last = 0;
        // bn-3jfd, th-29jt70: the secret of every `user:secret@host` token,
        // wherever it stands, read by the same reader (its work counted with
        // the keys') as a stream, merged with the values' regions in one
        // pass: nothing is kept or sorted per secret.
        let secrets: Box<dyn Iterator<Item = std::ops::Range<usize>> + '_> = if self.parsed_userinfo
        {
            // Two readings, the text as written and decoded once.
            if !work::charge(2 * text.len()) {
                return MASK.to_vec();
            }
            Box::new(crate::url_credential::passwords(text))
        } else {
            Box::new(reader.userinfo_secrets())
        };
        scan::merged(&scan::union(&ranges), secrets, |region, first, count| {
            out.extend_from_slice(&text[last..region.start]);
            match first.map(|first| &spans[first]) {
                Some((_, _, written, _)) if count == 1 => out.extend_from_slice(written),
                // th-27rme1: values that overlap are one, masked as the
                // first key's bare value is, as a second pass reads it.
                Some((_, _, _, json)) => out.extend_from_slice(&bare_mask(*json, region.end)),
                None if count == 1 => out.extend_from_slice(MASK),
                None => out.extend_from_slice(&bare_mask(None, region.end)),
            }
            last = region.end;
        });
        out.extend_from_slice(&text[last..]);
        out
    }

    /// Redacts a URL, an origin-form target or a bare query string.
    ///
    /// bn-20fp: a URL is read by its own grammar: scheme, authority, path
    /// segments with their `;name=value` parameters, query pairs and
    /// fragment, and each value ends at its URL delimiter. Text that is not
    /// a URL keeps the free-text rules (fail closed).
    ///
    /// Metered ([`work`], review th-1qvux3): past its work the URL is
    /// masked whole.
    #[must_use]
    pub fn url(&self, url: &[u8]) -> Vec<u8> {
        work::metered(url.len(), || self.url_at(url, 0)).unwrap_or_else(|| MASK.to_vec())
    }

    /// Text given as a URL that the URL grammar cannot read as one (white space, a
    /// quote, a byte a URL is not written with, a `://` inside its path):
    /// the URL rules where they find their places, then the whole text
    /// through [`Redactor::scrub`], whose values end only at the free-text
    /// delimiters (fail closed: a value may take what follows it).
    fn text_url_at(&self, url: &[u8], depth: u8) -> Vec<u8> {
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
                // bn-3jfd: the one reading of `user:secret` (free text too).
                match scan::userinfo_secret(user) {
                    Some(secret) => {
                        out.extend_from_slice(&user[..secret.start]);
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
            // A raw `;` may split pairs on some servers (th-34bbbf): the
            // whole query is masked.
            if tail[1..end].contains(&b';') {
                out.extend_from_slice(MASK);
            } else {
                out.extend_from_slice(&self.pairs_at(&tail[1..end], false, depth));
            }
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
            if !work::charge(work::PART + piece.len()) {
                record::fail();
                out.extend_from_slice(MASK);
                break;
            }
            if let Some(eq) = piece.iter().position(|&b| b == b'=') {
                let name = percent_decode(&piece[..eq], plus);
                out.extend_from_slice(&piece[..=eq]);
                let sensitive =
                    self.is_sensitive_name(&name) || self.is_sensitive_encoded_name(&name);
                // Review th-3tvs3p: the pair's decoded name and the
                // decision, for the structure check of a macro step.
                if depth == 0 {
                    record::decisions(&[b"F:", &name], &[sensitive]);
                }
                if sensitive {
                    out.extend_from_slice(MASK);
                } else {
                    out.extend_from_slice(&self.nested(&piece[eq + 1..], plus, depth));
                }
            } else {
                // Review th-2318ys: a pair with no `=` is named by itself,
                // decoded, and marked as having no value.
                if depth == 0 && record::active() {
                    record::note(&[b"F:", &percent_decode(piece, plus), b"!no-value"]);
                }
                out.extend_from_slice(&self.nested(piece, plus, depth));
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
        if !work::charge(work::PIPELINE + value.len()) {
            return MASK.to_vec();
        }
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
            if decoded.len() > MAX_NESTED || !work::charge(decoded.len()) {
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
        let plain = self.strip_userinfo(&decoded);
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
    ///
    /// Metered ([`work`], review th-1qvux3): past its work the value is
    /// masked whole.
    #[must_use]
    pub fn header_value(&self, name: &[u8], value: &[u8]) -> Option<Vec<u8>> {
        work::metered(value.len(), || self.header_value_read(name, value))
            .unwrap_or_else(|| Some(MASK.to_vec()))
    }

    fn header_value_read(&self, name: &[u8], value: &[u8]) -> Option<Vec<u8>> {
        let n = normalise(name);
        let new = match n.as_str() {
            "user_agent" if self.clearance_identity => MASK.to_vec(),
            hint if self.clearance_identity
                && (hint == "sec_ch_ua" || hint.starts_with("sec_ch_ua_")) =>
            {
                MASK.to_vec()
            }
            other if URL_HEADERS.contains(&other) => self.url(value),
            // bn-13yf round 16: the one header-kind decision and field masker.
            _ => match self.header_kind(name) {
                HeaderKind::NotSensitive => self.scrub(value),
                HeaderKind::Word => MASK.to_vec(),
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
    ///
    /// bn-1atnd (review th-3n036y): free text can hold a URL, a query or a
    /// pair that an error message quotes with its separator written as an
    /// encoding (`password%3Dx`, `password%253Dx`, `%70assword=x`,
    /// `password\u003dx`, `password&#61;x`). [`Redactor::scrub`] reads the
    /// text as written, so the text is also read in each view a consumer may
    /// decode it to: percent (and `+`), HTML character references and `\u`
    /// escapes (to ASCII), composed, to [`TEXT_LAYERS`] rounds. A text that
    /// decodes to nothing different is scrubbed as written. Otherwise the
    /// text as written is scrubbed (what that masks, it masks in place) and
    /// the result is decoded and scrubbed again: when that masks anything,
    /// an encoding hid it from the first read, and the whole text is masked.
    /// The decoded views have no offset map back to the text as written, so
    /// the rule asks only whether the redactor still masks something, never
    /// what it looks like or whether a word of it stands elsewhere. A text
    /// that holds a secret an encoding hides next to a plain one is masked
    /// whole, and so is a text that needs more rounds.
    #[must_use]
    pub fn text(&self, text: &str) -> String {
        let masked = || String::from_utf8_lossy(MASK).into_owned();
        let scrubbed = self.scrub(text.as_bytes());
        let kept = || String::from_utf8_lossy(&scrubbed).into_owned();
        let Some(view) = text_view(text.as_bytes()) else {
            return masked();
        };
        if view == text.as_bytes() {
            return kept();
        }
        // What the as-written read kept, decoded: anything the redactor
        // still masks in it was hidden by an encoding, whatever it looks
        // like and wherever else it stands.
        match text_view(&scrubbed) {
            Some(left) if self.scrub(&left) == left => kept(),
            _ => masked(),
        }
    }

    /// Redacts body bytes by their content type, then by secret format.
    ///
    /// Metered ([`work`], review th-1qvux3), both reads of a markup body
    /// under one meter: past its work the body is masked whole.
    #[must_use]
    pub fn body_bytes(&self, headers: &Headers, bytes: &[u8]) -> Vec<u8> {
        work::metered(bytes.len(), || self.body_bytes_read(headers, bytes)).unwrap_or_else(|| {
            if bytes.is_empty() {
                Vec::new()
            } else {
                MASK.to_vec()
            }
        })
    }

    /// Redacts the bytes of a body that is not whole (bn-3ds12): cut at
    /// capture (truncated at the cap, interrupted, or still arriving) or
    /// cut by a read bound. The bytes past the cut are gone, so a secret
    /// that straddles the cut cannot be matched: `user:pass@host` that lost
    /// its `@`, or half an AWS key, is left as it is by [`Self::body_bytes`].
    ///
    /// So a tail is withheld and [`WITHHELD_NOT_WHOLE`] put in its place,
    /// and the bytes before it are redacted as [`Self::body_bytes`] does
    /// (review cr-2teoo3, round 3). The tail starts at the earliest place
    /// from which some detector of the redactor could still match if more
    /// bytes followed, in every view the redactor reads (the bytes as they
    /// are, decoded character references, form and percent decoding, the
    /// token search's base64 and JSON views), mapped back to the stored
    /// bytes; and at least [`CUT_WINDOW`] bytes back. The secret formats
    /// are judged by one anchored DFA built from the redactor's own
    /// patterns; the token search, user information, escapes cut in two
    /// and open markup by rules of their own. The rule is applied again to
    /// the bytes kept until nothing is live at their end. [`cut`] says how
    /// each detector answers, and which need no answer.
    ///
    /// One rule for every export of a cut body: the HAR, `curl`, `HTTPie`
    /// and raw exports with redaction, and the findings export with
    /// `--bodies`, all redact a message body through
    /// `teapot_store::export::redact`, which calls this for every body that
    /// is not whole. A whole body is never given to it.
    #[must_use]
    pub fn cut_body_bytes(&self, headers: &Headers, bytes: &[u8]) -> Vec<u8> {
        let end = cut::tail_start(self, headers, bytes);
        let mut out = self.body_bytes(headers, &bytes[..end]);
        if end < bytes.len() {
            out.extend_from_slice(WITHHELD_NOT_WHOLE);
        }
        out
    }

    /// What the redactor's own readers read in `bytes` as a body under
    /// `headers` ([`record`], review th-3tvs3p): its route, each token and
    /// each decision, in order; `None` when the body is not read whole
    /// (masked whole, or from a doubt on, or past the work meter).
    #[must_use]
    pub fn body_record(&self, headers: &Headers, bytes: &[u8]) -> Option<record::Record> {
        work::metered(bytes.len(), || {
            record::recorded(|| match route_body(headers, bytes) {
                BodyRoute::Form => {
                    record::note(&[b"form"]);
                    self.pairs_at(bytes, true, 0);
                    true
                }
                BodyRoute::Multipart(boundary) => {
                    record::note(&[b"multipart"]);
                    self.multipart(bytes, &boundary);
                    true
                }
                BodyRoute::Json => {
                    record::note(&[b"json"]);
                    self.json(bytes, 0).1
                }
                BodyRoute::Xml => self.markup_read(bytes, markup::Markup::Xml),
                BodyRoute::Html => self.markup_read(bytes, markup::Markup::Html),
                BodyRoute::Mask => false,
            })
        })
        .flatten()
    }

    fn body_bytes_read(&self, headers: &Headers, bytes: &[u8]) -> Vec<u8> {
        // bn-1iab: a raw payload request's body that does not read whole
        // and unambiguous is masked whole.
        if self.ambiguous_request && !bytes.is_empty() && bytes != MASK {
            let read = crate::shape::body_analysis(headers, bytes);
            if read.doubtful || read.analysis.truncated {
                return MASK.to_vec();
            }
        }
        // bn-26rd (review th-370rrl): the body is routed by the parsed
        // media type alone (`type/subtype`), never by text in a parameter.
        let shaped = match route_body(headers, bytes) {
            BodyRoute::Form => self.pairs_at(bytes, true, 0),
            // The one strict reader. A body whose boundary or framing
            // cannot be proven is masked from the first doubt.
            BodyRoute::Multipart(boundary) => self.multipart(bytes, &boundary),
            // bn-oex6 (th-2bh6sf): a JSON-routed body is read by the one
            // JSON walker ([`Redactor::json`]), valid or not, however deep:
            // the whole-text scanner never runs over it, where it cannot
            // tell a structural quote from an escaped one.
            BodyRoute::Json => return self.json(bytes, 0).0,
            // bn-2k90: a declared XML or HTML body, by its strict reader
            // (each node scanned there); any doubt masks it whole.
            BodyRoute::Xml => return self.markup(bytes, markup::Markup::Xml),
            BodyRoute::Html => return self.markup(bytes, markup::Markup::Html),
            // A sole `Content-Type` that does not parse (or was cut, or
            // has a malformed parameter, or a multipart with no usable
            // boundary): no parser is proven, so none is guessed.
            BodyRoute::Mask => {
                return if bytes.is_empty() {
                    Vec::new()
                } else {
                    MASK.to_vec()
                };
            }
        };
        self.scrub(&shaped)
    }

    /// One JSON string token (with its quotes) as written back
    /// (bn-oex6): decoded, then a text that starts a JSON document (`{` or
    /// `[`) is redacted as one ([`Redactor::json`], to [`MAX_JSON_NESTING`]
    /// levels) and any other text is scrubbed ([`Redactor::scrub`]); written
    /// back as a JSON string, or as it was when nothing changed. Masked
    /// whole (fail closed): a string deeper than the cap, and one that
    /// starts a document that is not one whole JSON value (th-2bh6sf: never
    /// handed to the text scanner). `None` when `token` is no JSON string.
    fn json_string(&self, token: &[u8], depth: u8) -> Option<Vec<u8>> {
        let text = serde_json::from_slice::<String>(token).ok()?;
        let scrubbed = if text.trim_ascii_start().starts_with(['{', '[']) {
            if depth >= MAX_JSON_NESTING {
                return Some(QUOTED_MASK.to_vec());
            }
            let (inner, whole) = self.json(text.as_bytes(), depth + 1);
            if !whole {
                return Some(QUOTED_MASK.to_vec());
            }
            inner
        } else {
            self.scrub(text.as_bytes())
        };
        if scrubbed == text.as_bytes() {
            return Some(token.to_vec());
        }
        // Writing a `str` as JSON cannot fail.
        Some(
            serde_json::to_vec(&String::from_utf8_lossy(&scrubbed))
                .unwrap_or_else(|_| QUOTED_MASK.to_vec()),
        )
    }

    /// The one JSON walker (bn-oex6, th-2bh6sf, th-3696t2): `input` with
    /// the value of every sensitive key masked as the string mask (`null`,
    /// `true` and `false` kept), and every other string, key or value,
    /// written back by [`Redactor::json_string`]; and whether `input` was
    /// exactly one valid JSON value.
    ///
    /// A recogniser of the JSON grammar ([`JsonWalk`]) with its open
    /// containers on a stack of its own: no parse tree and no depth bound
    /// but the memory budget (th-yscks1, [`scan::memory_budget`]).
    /// Every token is checked against what may come next before it is
    /// written. At the first token in the wrong place or that is no JSON
    /// token (a stray byte, two values side by side, a missing `:` or `,`,
    /// a cut string, a second root), the rest of `input` is the string mask
    /// (fail closed), and a sensitive value cut by the end is masked. Valid
    /// JSON comes out valid.
    fn json(&self, input: &[u8], depth: u8) -> (Vec<u8>, bool) {
        let mut walk = JsonWalk::new(input.len());
        let mut i = 0;
        while let Some(&b) = input.get(i) {
            let Some(next) = walk.step(self, input, i, b, depth) else {
                walk.out.extend_from_slice(QUOTED_MASK);
                return (walk.out, false);
            };
            i = next;
        }
        if walk.masking.is_some() {
            walk.out.extend_from_slice(QUOTED_MASK);
            return (walk.out, false);
        }
        let whole = walk.expect == Expect::End;
        (walk.out, whole)
    }

    /// Whether a JSON key token (with its quotes) names a secret: decoded by
    /// the one key reader ([`scan::decode_key`]); one that does not decode
    /// cleanly is taken for a secret (bn-13yf round 14, fail closed).
    fn json_key_is_sensitive(&self, token: &[u8]) -> bool {
        let inner = token.strip_prefix(b"\"").unwrap_or(token);
        let inner = inner.strip_suffix(b"\"").unwrap_or(inner);
        scan::decode_key(inner, false).is_none_or(|n| self.is_sensitive_name(n.as_bytes()))
    }

    /// A `multipart/form-data` body, framed and read by the one strict
    /// reader (`crate::multipart`, bn-26rd). A part named by a sensitive name
    /// has its content masked. Framing or part headers the reader cannot
    /// prove a server reads the same way are not trusted: the body is masked
    /// from the first doubt to its end (no delimiter at all, a preamble,
    /// transport padding or an epilogue: all of it; no close delimiter: from
    /// the last part). Masked output reads back as the same masked
    /// output, so redacting twice changes nothing.
    fn multipart(&self, body: &[u8], boundary: &str) -> Vec<u8> {
        use crate::multipart::frame;
        let framed = frame(body, boundary, crate::multipart::MAX_PARTS);
        if record::active() {
            record::note(&[b"N:", &framed.parts.len().to_le_bytes()]);
            // Review th-3tvs3p: a body the reader does not frame whole is
            // not read whole (cut at the part cap, unterminated).
            if framed.first.is_none() || framed.close.is_none() || framed.cut || framed.ambiguous {
                record::fail();
            }
        }
        if framed.first.is_none() {
            return if body.is_empty() {
                Vec::new()
            } else {
                MASK.to_vec()
            };
        }
        // No preamble: the reader frames only a body that starts with its
        // first delimiter (bn-26rd, review th-1g2rmg).
        let mut out = Vec::new();
        let last = framed.parts.len().saturating_sub(1);
        for (n, part) in framed.parts.iter().enumerate() {
            out.extend_from_slice(&body[part.delim..part.start]);
            let unterminated = n == last && framed.close.is_none();
            let one = if unterminated {
                None
            } else {
                self.multipart_part(&body[part.start..part.end])
            };
            let Some(one) = one else {
                record::fail();
                out.extend_from_slice(MASK);
                return out;
            };
            out.extend_from_slice(&one);
        }
        let Some((at, _)) = framed.close else {
            return out;
        };
        // Only nothing or one CRLF follows the close: no epilogue.
        out.extend_from_slice(&body[at..]);
        out
    }

    /// One part: the text after the delimiter line, up to the next
    /// delimiter. `None` when its headers are not provable.
    fn multipart_part(&self, part: &[u8]) -> Option<Vec<u8>> {
        use crate::multipart::{disposition, disposition_fields, split_head};
        let (head, _) = split_head(part).ok()?;
        let Some((_, value)) = disposition(head).ok()? else {
            record::note(&[b"|"]);
            return Some(part.to_vec());
        };
        let fields = disposition_fields(value, 4096);
        if fields.doubtful() {
            return None;
        }
        let sensitive = fields
            .get("name")
            .is_some_and(|name| self.is_sensitive_name(&name.value));
        // Review th-3tvs3p: every field of the disposition, decoded, and
        // the decision.
        if record::active() {
            record::decisions(&[b"|"], &[sensitive]);
            for f in &fields.fields {
                record::note(&[b"D:", f.key.as_bytes(), b"=", &f.value]);
            }
        }
        if !sensitive {
            return Some(part.to_vec());
        }
        // The header block is rebuilt: a `filename`, or any other
        // parameter or header, may carry the secret as well, so only the
        // name is kept (bn-26rd, review th-2a6gtn). Masking it again gives
        // the same bytes.
        let mut out = b"Content-Disposition: form-data; name=\"".to_vec();
        if let Some(name) = fields.get("name") {
            for &b in &name.value {
                if b == b'"' || b == b'\\' {
                    out.push(b'\\');
                }
                out.push(b);
            }
        }
        out.extend_from_slice(b"\"\r\n\r\n");
        out.extend_from_slice(MASK);
        // The content ends before the CRLF that precedes the next delimiter.
        out.extend_from_slice(b"\r\n");
        Some(out)
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// How [`Redactor::body_bytes`] reads a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyRoute {
    /// `application/x-www-form-urlencoded`.
    Form,
    /// `multipart/form-data`, with its boundary.
    Multipart(String),
    /// `application/json` or a `+json` type, or no type, with a body that is
    /// one whole valid UTF-8 JSON value.
    Json,
    /// `application/xml`, `text/xml` or a `+xml` type other than XHTML, in
    /// UTF-8 ([`markup`], bn-2k90).
    Xml,
    /// `text/html`, in UTF-8 ([`markup`], bn-2k90).
    Html,
    /// Everything else that is not empty: plain text, XHTML, binary,
    /// unknown and absent types that are not JSON, and anything not proven.
    /// The body is masked whole.
    Mask,
}

/// The route of a body (bn-26rd, reviews th-370rrl, th-19tiyf): an allow
/// list. Only three kinds of body are read, and only when proven:
///
/// - [`BodyRoute::Form`]: the media type of the one `Content-Type` field,
///   parsed by the shared parser, is exactly
///   `application/x-www-form-urlencoded`.
/// - [`BodyRoute::Multipart`]: `multipart/form-data` with a usable boundary.
/// - [`BodyRoute::Json`]: `application/json` or a `+json` type with one
///   whole valid UTF-8 JSON value, or no `Content-Type` and a body that is
///   one.
/// - [`BodyRoute::Xml`] and [`BodyRoute::Html`] (bn-2k90): the gate's
///   [`crate::sniff::Readable::Xml`] or [`crate::sniff::Readable::Html`],
///   with no charset, UTF-8, or an ASCII charset over an ASCII body. Never
///   from the content: a body with no type, or text, is not read as markup.
///
/// Every other non-empty body is [`BodyRoute::Mask`]: text, XHTML,
/// binary, unknown and absent types that are not JSON, a type that does not
/// parse, a cut value, a malformed parameter list, a charset or encoding the
/// reader cannot read. Parameter text never selects a parser. The generic
/// text scanner is for parts that are not bodies (headers, URLs).
#[must_use]
pub fn route_body(headers: &Headers, bytes: &[u8]) -> BodyRoute {
    // The mask that stands for a whole body stays that (idempotence).
    if bytes == MASK || bytes.is_empty() {
        return BodyRoute::Mask;
    }
    // bn-26rd (review th-cvsov5): the one gate; a type it doubts is masked.
    let types: Vec<&[u8]> = headers.get_all(b"content-type").collect();
    match crate::sniff::readable_body(&types, bytes) {
        Ok(crate::sniff::Readable::Absent | crate::sniff::Readable::Json) => {
            if json_whole(bytes) {
                BodyRoute::Json
            } else {
                BodyRoute::Mask
            }
        }
        // bn-26rd (review th-34bbbf): some servers also split pairs at `;`.
        // A raw `;` (not `%3B`) makes the body ambiguous: masked whole.
        Ok(crate::sniff::Readable::Form) if !bytes.contains(&b';') => BodyRoute::Form,
        Ok(crate::sniff::Readable::Multipart(boundary)) => BodyRoute::Multipart(boundary),
        // bn-2k90 (review th-chj60z): a declared markup body past the
        // readers' cap is masked before any reader is chosen.
        Ok(crate::sniff::Readable::Xml | crate::sniff::Readable::Html)
            if bytes.len() > markup::MAX_MARKUP =>
        {
            BodyRoute::Mask
        }
        Ok(crate::sniff::Readable::Xml) if markup_charset(&types, bytes) => BodyRoute::Xml,
        Ok(crate::sniff::Readable::Html) if markup_charset(&types, bytes) => BodyRoute::Html,
        _ => BodyRoute::Mask,
    }
}

/// The one `Content-Type` of a markup body declares a charset its reader
/// reads ([`markup::charset_readable`]).
fn markup_charset(types: &[&[u8]], bytes: &[u8]) -> bool {
    let [one] = types else {
        return false;
    };
    crate::sniff::parse_content_type(one)
        .is_some_and(|ct| markup::charset_readable(ct.charset.as_deref(), bytes))
}

/// `bytes` is UTF-8 and, after optional white space, one whole JSON value
/// (the strict walker, [`Redactor::json`]).
fn json_whole(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok() && Redactor::standard().json(bytes, 0).1
}

/// What the JSON grammar lets come next ([`JsonWalk`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Expect {
    /// A value (the root, after a `:`, after a `,` in an array).
    Value,
    /// A value or `]` (after `[`).
    ValueOrClose,
    /// A key (after a `,` in an object).
    Key,
    /// A key or `}` (after `{`).
    KeyOrClose,
    /// The `:` after a key.
    Colon,
    /// A `,` or the open container's closer (after a value inside one).
    CommaOrClose,
    /// Only white space (after the root value).
    End,
}

/// The state of [`Redactor::json`]: what is written, the closers of the
/// open containers (on the heap), what may come next, whether the value
/// expected is a sensitive key's, and the stack height a masked container
/// value opened at.
struct JsonWalk {
    out: Vec<u8>,
    open: Vec<u8>,
    /// The bytes `open` may grow to (th-yscks1, [`scan::memory_budget`]);
    /// past it the rest of the input is masked (fail closed).
    budget: usize,
    expect: Expect,
    sensitive: bool,
    masking: Option<usize>,
}

impl JsonWalk {
    fn new(len: usize) -> Self {
        Self {
            out: Vec::with_capacity(len),
            open: Vec::new(),
            budget: scan::memory_budget(len),
            expect: Expect::Value,
            sensitive: false,
            masking: None,
        }
    }

    /// Writes `bytes` unless inside a masked value.
    fn emit(&mut self, bytes: &[u8]) {
        if self.masking.is_none() {
            self.out.extend_from_slice(bytes);
        }
    }

    /// What may come after a whole value.
    const fn after_value(&mut self) {
        self.expect = if self.open.is_empty() {
            Expect::End
        } else {
            Expect::CommaOrClose
        };
    }

    /// Reads the token at `i` (first byte `b`) against the grammar and
    /// writes it; the index past it, or `None` when it is out of place or
    /// no JSON token.
    fn step(&mut self, r: &Redactor, input: &[u8], i: usize, b: u8, depth: u8) -> Option<usize> {
        // Review th-196jzg: every token step is charged to the work meter.
        if !work::charge(work::PART) {
            return None;
        }
        let value_here = matches!(self.expect, Expect::Value | Expect::ValueOrClose);
        match b {
            b' ' | b'\t' | b'\n' | b'\r' => self.emit(&[b]),
            b'{' | b'[' if value_here => {
                let sensitive = std::mem::take(&mut self.sensitive);
                record::decisions(&[&[b]], &[sensitive]);
                if sensitive && self.masking.is_none() {
                    self.masking = Some(self.open.len());
                }
                self.emit(&[b]);
                let (closer, next) = if b == b'{' {
                    (b'}', Expect::KeyOrClose)
                } else {
                    (b']', Expect::ValueOrClose)
                };
                if self.open.len() == self.open.capacity() {
                    let more = self.open.capacity().max(8);
                    if self.open.capacity() + more > self.budget {
                        return None;
                    }
                    self.open.reserve_exact(more);
                }
                self.open.push(closer);
                self.expect = next;
            }
            b'}' | b']' => {
                let empty = if b == b'}' {
                    Expect::KeyOrClose
                } else {
                    Expect::ValueOrClose
                };
                let here = self.expect == Expect::CommaOrClose || self.expect == empty;
                if !here || self.open.last() != Some(&b) {
                    return None;
                }
                self.emit(&[b]);
                record::note(&[&[b]]);
                self.open.pop();
                if self.masking == Some(self.open.len()) {
                    self.masking = None;
                    self.out.extend_from_slice(QUOTED_MASK);
                }
                self.after_value();
            }
            b',' if self.expect == Expect::CommaOrClose => {
                self.emit(&[b]);
                self.expect = if self.open.last() == Some(&b'}') {
                    Expect::Key
                } else {
                    Expect::Value
                };
            }
            b':' if self.expect == Expect::Colon => {
                self.emit(&[b]);
                self.expect = Expect::Value;
            }
            b'"' if value_here || matches!(self.expect, Expect::Key | Expect::KeyOrClose) => {
                let end = json_string_end(input, i)?;
                let token = input.get(i..end)?;
                self.string(r, token, value_here, depth)?;
                return Some(end);
            }
            _ if value_here => {
                let (end, literal) = json_scalar_end(input, i)?;
                // The kind: a number, `true` or `false`, or `null`.
                let kind: &[u8] = match input.get(i..end)? {
                    b"null" => b"z",
                    _ if literal => b"b",
                    _ => b"n",
                };
                record::decisions(&[kind], &[self.sensitive]);
                if std::mem::take(&mut self.sensitive) && !literal {
                    self.emit(QUOTED_MASK);
                } else {
                    self.emit(input.get(i..end)?);
                }
                self.after_value();
                return Some(end);
            }
            _ => return None,
        }
        Some(i + 1)
    }

    /// Writes the string `token`, a value when `value` (else a key);
    /// `None` when it is no JSON string.
    fn string(&mut self, r: &Redactor, token: &[u8], value: bool, depth: u8) -> Option<()> {
        if value {
            record::decisions(&[b"s"], &[self.sensitive]);
        }
        if self.masking.is_some() || (value && self.sensitive) {
            serde_json::from_slice::<String>(token).ok()?;
            if std::mem::take(&mut self.sensitive) {
                self.emit(QUOTED_MASK);
            }
        } else {
            let written = r.json_string(token, depth)?;
            self.out.extend_from_slice(&written);
        }
        if value {
            self.after_value();
        } else {
            self.sensitive = self.masking.is_none() && r.json_key_is_sensitive(token);
            // Review th-3tvs3p: the key as the key reader decodes it, and
            // the decision.
            if record::active() {
                let inner = token
                    .get(1..token.len().saturating_sub(1))
                    .unwrap_or_default();
                let key = scan::decode_key(inner, false);
                record::decisions(
                    &[b"k:", key.as_deref().unwrap_or("\u{fffd}?").as_bytes()],
                    &[self.sensitive],
                );
            }
            self.expect = Expect::Colon;
        }
        Some(())
    }
}

/// The index just past the JSON string that starts at `start`; `None` when
/// it never closes.
fn json_string_end(input: &[u8], start: usize) -> Option<usize> {
    closing_quote(input, start + 1, b'"').map(|end| end + 1)
}

/// The count of ASCII digits at `at`.
fn digits(input: &[u8], at: usize) -> usize {
    input
        .iter()
        .skip(at)
        .take_while(|b| b.is_ascii_digit())
        .count()
}

/// The end of the JSON number or literal (`true`, `false`, `null`) at
/// `start`, and whether it is a literal; `None` when the bytes there are
/// none, or a number too large for `serde_json` (it reads them as `f64`).
fn json_scalar_end(input: &[u8], start: usize) -> Option<(usize, bool)> {
    for word in [&b"true"[..], b"false", b"null"] {
        if input.get(start..)?.starts_with(word) {
            return Some((start + word.len(), true));
        }
    }
    let mut j = start + usize::from(input.get(start) == Some(&b'-'));
    match input.get(j) {
        Some(b'0') => j += 1,
        Some(b'1'..=b'9') => j += digits(input, j),
        _ => return None,
    }
    if input.get(j) == Some(&b'.') {
        let n = digits(input, j + 1);
        if n == 0 {
            return None;
        }
        j += 1 + n;
    }
    if matches!(input.get(j), Some(b'e' | b'E')) {
        j += 1 + usize::from(matches!(input.get(j + 1), Some(b'+' | b'-')));
        let n = digits(input, j);
        if n == 0 {
            return None;
        }
        j += n;
    }
    let number: f64 = std::str::from_utf8(input.get(start..j)?)
        .ok()?
        .parse()
        .ok()?;
    number.is_finite().then_some((j, false))
}

/// `text` decoded as far as it goes: percent (and `+`), HTML character
/// references and JSON escapes, composed, to [`TEXT_LAYERS`] rounds. `None`
/// when it is still changing after them.
fn text_view(text: &[u8]) -> Option<Vec<u8>> {
    let mut view = text.to_vec();
    for round in 0.. {
        let mut next = percent_decode(&view, true);
        next = html::reference_view(&next).0;
        next = json_escape_view(&next);
        if next == view {
            break;
        }
        if round >= TEXT_LAYERS {
            return None;
        }
        view = next;
    }
    Some(view)
}

/// Rounds of decoding [`Redactor::text`] reads a text through.
const TEXT_LAYERS: usize = 4;

/// `text` with its `\uXXXX` escapes to an ASCII character decoded, under
/// any number of layers of backslashes (`\\u0041`); any other backslash is
/// left as written. A view for reading, never written back.
fn json_escape_view(text: &[u8]) -> Vec<u8> {
    let hex4 = |at: usize| -> Option<u32> {
        let digits = text.get(at..at + 4)?;
        digits
            .iter()
            .all(u8::is_ascii_hexdigit)
            .then(|| u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok())
            .flatten()
    };
    // The ASCII character whose escape starts at `at` (the `u`), and the
    // escape's width past it. Only ASCII is read: a name in another script
    // is the redactor's own business (it takes a name it cannot read for a
    // secret).
    let escape = |at: usize| -> Option<(u8, usize)> {
        (text.get(at) == Some(&b'u'))
            .then(|| hex4(at + 1))
            .flatten()
            .and_then(|code| u8::try_from(code).ok())
            .filter(u8::is_ascii)
            .map(|b| (b, 5))
    };
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if text[i] != b'\\' {
            out.push(text[i]);
            i += 1;
            continue;
        }
        // A run of backslashes (a layer of escaping each) and a `\u` escape.
        let mut at = i;
        while text.get(at) == Some(&b'\\') {
            at += 1;
        }
        if let Some((b, width)) = escape(at) {
            out.push(b);
            i = at + width;
        } else {
            out.extend_from_slice(&text[i..at]);
            i = at;
        }
    }
    out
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

    /// bn-1atnd (review th-3n036y): free text read in its decoded views.
    mod free_text {
        use super::*;

        #[test]
        fn an_encoded_credential_pair_is_masked() {
            let r = Redactor::standard();
            for text in [
                "Page.navigate failed: password%3DTopSecret123",
                "Page.navigate failed: password%253DTopSecret123",
                "Page.navigate failed: %70assword=TopSecret123",
                "Page.navigate failed: password\\u003dTopSecret123",
                "Page.navigate failed: password&#61;TopSecret123",
                "Page.navigate failed: password&#x3D;TopSecret123",
                "Page.navigate failed: password&amp;#61;TopSecret123",
                "Page.navigate failed: {\"password\":\"TopSecret123\"}",
                "Page.navigate failed: a=1&password%3dTopSecret123&b=2",
                "Page.navigate failed: password%3A+TopSecret123",
            ] {
                let out = r.text(text);
                assert!(!out.contains("TopSecret123"), "{text} -> {out}");
            }
        }

        /// Round 2 (th-3n036y.3): no rule may depend on what the secret
        /// looks like or on a word standing twice.
        #[test]
        fn an_encoded_pair_is_masked_whatever_its_value_looks_like() {
            let r = Redactor::standard();
            for text in [
                // A value of symbols only, and one that is all punctuation.
                "Page.navigate failed: password%3D%22%21%40%23%22",
                "Page.navigate failed: password%3D%21%40%23",
                "Page.navigate failed: password%3D%2F%2F%2F",
                "Page.navigate failed: password%3D%22%22%22%22",
                // A word that stands plain elsewhere in the text.
                "TopSecret123 password%3DTopSecret123",
                "password%3DTopSecret123 TopSecret123 TopSecret123",
                // An encoded secret next to a plain one.
                "token=PlainOne99 password%3DTopSecret123",
                "password%3DTopSecret123 and token=PlainOne99",
                "api_key=AAA111 then password%253Dp%2540ss",
            ] {
                let out = r.text(text);
                assert!(!out.contains("password%3D"), "{text} -> {out}");
                assert!(!out.contains("password%253D"), "{text} -> {out}");
                assert!(!out.contains("TopSecret123"), "{text} -> {out}");
                assert!(!out.contains("PlainOne99"), "{text} -> {out}");
                assert_eq!(r.text(&out), out, "second pass: {text}");
            }
        }

        #[test]
        fn ordinary_text_is_kept_and_a_second_pass_changes_nothing() {
            let r = Redactor::standard();
            for text in [
                "net::ERR_CONNECTION_RESET at https://example.test/a%20b?x=1",
                "timed out after 30s (50% done)",
                "a \\u00e9 and &amp; fine",
                "GET /search?q=a%20b%26c&page=2 failed with 500",
            ] {
                assert_eq!(r.text(text), text);
            }
            let once = r.text("failed: password%3DTopSecret123");
            assert_eq!(r.text(&once), once);
        }

        #[test]
        fn text_needing_too_many_layers_is_masked() {
            let r = Redactor::standard();
            let mut text = "password=TopSecret123".to_owned();
            for _ in 0..8 {
                text = text.replace('%', "%25").replace('=', "%3D");
            }
            assert!(!r.text(&text).contains("TopSecret123"));
        }
    }

    /// th-3696t2: the JSON walker reports `whole` for exactly the inputs
    /// `serde_json` reads as one value, and a second pass changes nothing.
    mod json_grammar {
        use super::*;
        use proptest::prelude::*;
        use serde_json::Value;

        /// The pieces the store's `tricky()` strategy is made of.
        fn tricky() -> impl Strategy<Value = String> {
            let piece = prop_oneof![
                Just("\""),
                Just("\\\""),
                Just("\\\\\""),
                Just("\":"),
                Just("\\\":"),
                Just("\\\"="),
                Just(":"),
                Just("="),
                Just("\\"),
                Just("\n"),
                Just(" "),
                Just(","),
                Just("{"),
                Just("}"),
                Just("["),
                Just("]"),
                Just("password"),
                Just("token"),
                Just("note"),
                Just("x"),
            ];
            proptest::collection::vec(piece, 1..8).prop_map(|p| p.concat())
        }

        fn value() -> impl Strategy<Value = Value> {
            let leaf = prop_oneof![
                Just(Value::Null),
                any::<bool>().prop_map(Value::from),
                any::<i32>().prop_map(Value::from),
                (-1e9f64..1e9).prop_map(Value::from),
                tricky().prop_map(Value::from),
                Just(Value::from("LEAK-oex6")),
            ];
            leaf.prop_recursive(4, 24, 4, |inner| {
                prop_oneof![
                    proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
                    proptest::collection::vec(
                        (
                            prop_oneof![
                                tricky(),
                                Just("password".to_owned()),
                                Just("note".to_owned())
                            ],
                            inner
                        ),
                        0..4
                    )
                    .prop_map(|kv| Value::Object(kv.into_iter().collect())),
                ]
            })
        }

        /// One adjacent-token mutation of `text`: a `,` or `:` dropped or
        /// doubled, a second value glued in, a second root, trailing
        /// garbage, a tricky piece spliced in, a byte range cut out; or none.
        fn mutate(text: &[u8], op: usize, at: usize, other: &[u8], piece: &[u8]) -> Vec<u8> {
            let marks: Vec<usize> = (0..text.len())
                .filter(|&i| matches!(text[i], b',' | b':'))
                .collect();
            let pos = if text.is_empty() {
                0
            } else {
                at % (text.len() + 1)
            };
            let mut out = text.to_vec();
            match op {
                0 | 1 if !marks.is_empty() => {
                    let m = marks[at % marks.len()];
                    if op == 0 {
                        out.remove(m);
                    } else {
                        out.insert(m, text[m]);
                    }
                }
                2 => {
                    out.splice(pos..pos, other.iter().copied());
                }
                3 => {
                    out.push(b' ');
                    out.extend_from_slice(other);
                }
                4 => out.extend_from_slice(piece),
                5 => {
                    out.splice(pos..pos, piece.iter().copied());
                }
                6 => {
                    let end = (pos + at % 7).min(out.len());
                    out.drain(pos..end);
                }
                _ => {}
            }
            out
        }

        proptest! {
            #[test]
            fn whole_is_serde_ok_and_a_second_pass_is_the_same(
                v in value(),
                w in value(),
                piece in tricky(),
                op in 0usize..8,
                at in any::<usize>(),
                pretty in any::<bool>(),
            ) {
                let text = if pretty {
                    serde_json::to_vec_pretty(&v)
                } else {
                    serde_json::to_vec(&v)
                }
                .expect("json");
                let other = serde_json::to_vec(&w).expect("json");
                let input = mutate(&text, op, at, &other, piece.as_bytes());
                let r = Redactor::standard();
                let (out, whole) = r.json(&input, 0);
                let ok = serde_json::from_slice::<Value>(&input).is_ok();
                prop_assert_eq!(
                    whole,
                    ok,
                    "input {:?} out {:?}",
                    String::from_utf8_lossy(&input),
                    String::from_utf8_lossy(&out)
                );
                if ok {
                    prop_assert!(serde_json::from_slice::<Value>(&out).is_ok());
                }
                prop_assert_eq!(r.json(&out, 0).0, out);
            }
        }
    }

    /// bn-oex6: the JSON path owns a JSON body, and still masks what the
    /// text fallback found in its strings: a pair in text, JSON shown in a
    /// string, JSON shown in that, a credential format; the body stays JSON.
    #[test]
    fn a_json_body_keeps_masking_inside_its_strings() {
        let value = serde_json::json!({
            "log": "user=bob password=PW1 next",
            "inner": "{\"password\":\"PW2\",\"a\":\"\\\"\"}",
            "deeper": "{\"x\":\"{\\\"api_key\\\":\\\"PW3\\\"}\"}",
            "auth": "Authorization: Bearer PW4",
            "Bearer PW5abcdefgh": 1,
            "quote": ["\"", "\n\":PW6"],
            "token": {"k": "PW7"},
            "doc": "{\"password\": [\"PW8\"], \"t\": \"[{\\\"secret\\\": {\\\"a\\\": \\\"PW9\\\"}}]\"}",
        });
        let r = Redactor::standard();
        for text in [
            serde_json::to_vec(&value).expect("json"),
            serde_json::to_vec_pretty(&value).expect("json"),
        ] {
            let out = r.body_bytes(&Headers::new(), &text);
            let back: serde_json::Value = serde_json::from_slice(&out)
                .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out)));
            let shown = back.to_string();
            for pw in ["PW1", "PW2", "PW3", "PW4", "PW5", "PW7", "PW8", "PW9"] {
                assert!(!shown.contains(pw), "{pw}: {shown}");
            }
            // Not a key: a string of a line break, a quote, a colon and text.
            assert_eq!(back["quote"], value["quote"]);
            assert_eq!(back["log"], "user=bob password=[REDACTED] next");
            assert_eq!(r.body_bytes(&Headers::new(), &out), out, "idempotent");
        }
    }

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

    /// bn-3jfd: the secret of a `user:secret@host` token is masked
    /// wherever it stands, with or without a scheme, by every free-text
    /// recorder of the core (scrub, `Redactor::text`, the recorder of
    /// messages, `mask_userinfo` alone, and the URL grammar's: a secret may
    /// hold a byte that splits a URL's parts); kept texts are kept, and a second
    /// pass changes nothing (the matrix: `scan::userinfo_cases`).
    #[test]
    fn every_userinfo_secret_in_free_text_is_masked() {
        type Record<'a> = Box<dyn Fn(&str) -> String + 'a>;
        let r = Redactor::standard();
        eprintln!("sample offset {}", scan::sample_offset());
        let recorders: [(&str, Record<'_>); 6] = [
            (
                "Redactor::url",
                Box::new(|t: &str| String::from_utf8_lossy(&r.url(t.as_bytes())).into_owned()),
            ),
            ("url_for_record", Box::new(url_for_record)),
            (
                "scrub",
                Box::new(|t: &str| String::from_utf8_lossy(&r.scrub(t.as_bytes())).into_owned()),
            ),
            ("Redactor::text", Box::new(|t: &str| r.text(t))),
            ("message_for_record", Box::new(message_for_record)),
            (
                "mask_userinfo",
                Box::new(|t: &str| {
                    String::from_utf8_lossy(&mask_userinfo(t.as_bytes())).into_owned()
                }),
            ),
        ];
        // Every recorder is read before the verdict: each one's counts show.
        let failed: Vec<String> = recorders
            .into_iter()
            .map(|(what, record)| (what, scan::userinfo_failures(true, record)))
            .filter(|(_, failures)| !failures.is_empty())
            .map(|(what, failures)| format!("{what}: {}", failures.report()))
            .collect();
        assert!(failed.is_empty(), "{}", failed.join("\n==\n"));
    }

    /// bn-14k3: the percent form of a marker (`%40`) and of the delimiters
    /// before it (`%2F`) read like the raw ones: the secret goes from a
    /// recorded URL wherever the text holds it, and what holds no user
    /// information is kept.
    #[test]
    fn a_percent_encoded_userinfo_marker_is_read_like_an_at() {
        let masked = |t: &str| String::from_utf8(mask_userinfo(t.as_bytes())).expect("utf8");
        for (input, want) in [
            // The bone's reproducer.
            (
                "https:%2F%2Falice:hunter2%40host/",
                "https:[REDACTED]%40host/",
            ),
            (
                "https:%2f%2falice:hunter2%40host/",
                "https:[REDACTED]%40host/",
            ),
            (
                "/relay/alice:hunter2%40host/x",
                "/relay/alice:[REDACTED]%40host/x",
            ),
            (
                "/relay/alice:hunter2%40host",
                "/relay/alice:[REDACTED]%40host",
            ),
            ("alice:hunter2%40Host", "alice:[REDACTED]%40Host"),
            // A second marker in the secret: the last one ends it.
            (
                "/r/alice:p%40ss:w@rd%40host/x",
                "/r/alice:[REDACTED]%40host/x",
            ),
            // th-2j54c8: an encoded colon, twice-encoded escapes, mixed case.
            (
                "https:%2F%2Falice%3Ahunter2%40host/x",
                "https:[REDACTED]%40host/x",
            ),
            // A `//` the text wrote not as `//` is no authority: the credential
            // is read as the run before the marker, from the first `:`.
            (
                "/relay/https:%2F%2Falice%3Ahunter2%40host/x",
                "/relay/https:[REDACTED]%40host/x",
            ),
            (
                "/relay/https:%2f%2falice%3ahunter2%40host/x",
                "/relay/https:[REDACTED]%40host/x",
            ),
            (
                "/relay/https:%252F%252Falice:hunter2%2540host/x",
                "/relay/https:[REDACTED]%2540host/x",
            ),
            (
                "/relay/https:%252F%252Falice%253Ahunter2%2540host/x",
                "/relay/https:[REDACTED]%2540host/x",
            ),
            // A delimiter before the marker, raw, encoded and as a backslash.
            (
                "http://alice:hunter2/ss%40host",
                "http://alice:[REDACTED]%40host",
            ),
            (
                "http://alice:hunter2%2Fss%40host",
                "http://alice:[REDACTED]%40host",
            ),
            (
                "http:%5C%5Calice:hunter2%5Css%40host",
                "http:[REDACTED]%40host",
            ),
            // A value still changing after the rounds: all of it is withheld.
            ("alice:hunter2%2525252540host", "[REDACTED]"),
            // A colon before a marker in one word is read as a credential
            // (round 4: over-masked on purpose); a query may hold an address.
            (
                "http://localhost:3000/@user",
                "http://localhost:[REDACTED]@user",
            ),
            (
                "https://app/login?email=a@b.c",
                "https://app/login?email=a@b.c",
            ),
            // The raw form is the token reader's, as before.
            ("/r/alice:hunter2@host/x", "/r/alice:[REDACTED]@host/x"),
            // A backslash and a query delimiter, raw and encoded, end a segment.
            (
                "/r/x%5Calice:hunter2%40host",
                "/r/x%5Calice:[REDACTED]%40host",
            ),
            (
                "/r/x%3Falice:hunter2%40host",
                "/r/x%3Falice:[REDACTED]%40host",
            ),
            // No colon before a marker: as it came.
            (
                "/users/alice%40example.test/x",
                "/users/alice%40example.test/x",
            ),
            ("at 12:30%40 the meeting", "at 12:[REDACTED]%40 the meeting"),
            ("/a/b%40", "/a/b%40"),
            ("/a?x=1&y=2#z", "/a?x=1&y=2#z"),
            ("", ""),
        ] {
            assert_eq!(masked(input), want, "{input}");
            // A second pass changes nothing.
            assert_eq!(masked(want), want, "{want}");
        }
    }

    /// bn-14k3: a recorded URL (audit rows, exports, stored flows, the
    /// TUI's log view) loses the secret of a percent-encoded `user:secret%40host`
    /// held in its path, query or fragment, as it loses a raw one.
    #[test]
    fn a_recorded_url_hides_a_percent_encoded_credential() {
        let r = Redactor::standard();
        for input in [
            "https://app.test/relay/https:%2F%2Falice:hunter2%40host/",
            "/relay/https:%2F%2Falice:hunter2%40host/x?a=1",
            "/relay?u=https:%2F%2Falice:hunter2%40host/",
            "/relay#https:%2F%2Falice:hunter2%40host/",
            "//alice:hunter2%40host/x",
            "https:%2F%2Falice:hunter2%40host/",
            // th-2j54c8: an encoded colon, escapes twice and three times
            // encoded, a delimiter before the marker.
            "/relay/https:%2F%2Falice%3Ahunter2%40host/x",
            "/relay/https:%2f%2falice%3ahunter2%40host/x",
            "/relay/https:%252F%252Falice:hunter2%2540host/x",
            "/relay/https:%252F%252Falice%253Ahunter2%2540host/x",
            "/relay/https:%25252F%25252Falice:hunter2%252540host/x",
            "/relay/https:%2F%2Falice:hunter2%2Fss%40host/x",
            "/relay/http:%5C%5Calice:hunter2%5Css%40host/x",
            "/relay/alice:hunter2%2525252540host/x",
            "http://alice:hunter2/ss%40host",
            "http://alice:hunter2/ss@host",
            "http://alice:hunter2%2Fss%40host",
            // th-2j54c8 (round 2): a delimiter, a digit run before a `/`,
            // white space and a quote that were decoded from escapes are data
            // in the user information, not the end of it.
            "/relay/https:%2F%2Falice%3Ahunter2%253Fx%40host/x",
            "/relay/https:%2F%2Falice%3Ahunter2%2523x%40host/x",
            "/relay/https:%2F%2Falice%3A123%252Fhunter2%40host/x",
            "/relay/https:%2F%2Falice%3A123%2Fhunter2%40host/x",
            "/relay/https:%2F%2Falice%3Ahunter2%2520x%40host/x",
            "/relay/https:%2F%2Falice%3Ahunter2%2522x%40host/x",
            "/relay/https:%2F%2Falice%3Ahunter2%2560x%40host/x",
            "/relay/https:%2F%2Falice%3Ahunter2%253Cx%40host/x",
            "alice%3Ahunter2%2520x%40host",
        ] {
            let recorded = url_for_record(input);
            assert!(!recorded.contains("hunter2"), "{input}: {recorded}");
            assert_eq!(url_for_record(&recorded), recorded, "idempotent: {input}");
            let url = String::from_utf8(r.url(input.as_bytes())).expect("utf8");
            assert!(!url.contains("hunter2"), "{input}: {url}");
            let text = r.text(input);
            assert!(!text.contains("hunter2"), "{input}: {text}");
            let scrubbed = String::from_utf8(r.scrub(input.as_bytes())).expect("utf8");
            assert!(!scrubbed.contains("hunter2"), "{input}: {scrubbed}");
            let message = message_for_record(input);
            assert!(!message.contains("hunter2"), "{input}: {message}");
        }
    }

    /// bn-14k3: reading through escapes costs the decoded copy and four bytes
    /// per escape, within the reader's memory budget: a large form body with
    /// one `%40` and no credential is kept as it is, not withheld whole.
    #[test]
    fn a_large_body_with_an_escape_is_read_not_withheld() {
        let mut body = String::from("username=alice&email=alice%40example.test");
        for i in 0..30_000 {
            use std::fmt::Write as _;
            write!(body, "&user{i}=x").expect("a string");
        }
        body.push_str("&next=/app/account");
        assert!(body.len() > 300_000);
        assert_eq!(mask_userinfo(body.as_bytes()), body.as_bytes());
        let r = Redactor::standard();
        assert_eq!(r.scrub(body.as_bytes()), body.as_bytes());
        // The same body with a credential in it loses the secret and keeps
        // the rest.
        let with = body.replace("alice%40example.test", "alice%3Ahunter2%40example.test");
        let got = String::from_utf8(mask_userinfo(with.as_bytes())).expect("utf8");
        assert!(!got.contains("hunter2"), "{}", &got[..80]);
        assert!(got.contains("&user29999=x&next=/app/account"));
    }

    /// bn-3jfd: the shapes, by hand: the secret masked and the rest kept.
    #[test]
    fn a_userinfo_secret_is_masked_and_the_rest_kept() {
        let r = Redactor::standard();
        for (input, want) in [
            (
                "proxy=bob:pw@10.0.0.1:3128",
                "proxy=bob:[REDACTED]@10.0.0.1:3128",
            ),
            (
                "git push bob:pw@git.example.com:org/repo",
                "git push bob:[REDACTED]@git.example.com:org/repo",
            ),
            (
                "ftp bob:a:b@[::1]:21 failed",
                "ftp bob:[REDACTED]@[::1]:21 failed",
            ),
            ("bob:p@ss@db.example.com", "bob:[REDACTED]@db.example.com"),
            ("(bob:pw@localhost)", "(bob:[REDACTED]@localhost)"),
            (
                "postgres://bob:pw@db/app",
                "postgres://bob:[REDACTED]@db/app",
            ),
            ("bob:pw@db:5432", "bob:[REDACTED]@db:5432"),
            ("bob:pw@db", "bob:[REDACTED]@db"),
            ("u:pw@redis", "u:[REDACTED]@redis"),
            ("a:b@c", "a:[REDACTED]@c"),
            (
                "proxy=u:pw@%65xample.com",
                "proxy=u:[REDACTED]@%65xample.com",
            ),
            ("u:pw@[v1.example]", "u:[REDACTED]@[v1.example]"),
            ("x:y@-host", "x:[REDACTED]@-host"),
            ("u:p@!x", "u:[REDACTED]@!x"),
            // A colon before a marker in one word is read as a credential
            // (round 4, over-read on purpose).
            ("ends at 9:15@", "ends at 9:[REDACTED]@"),
            ("time 10:00 @ example.com", "time 10:00 @ example.com"),
            ("at 12:30@ the meeting", "at 12:[REDACTED]@ the meeting"),
            ("mail alice@example.com", "mail alice@example.com"),
            ("git@github.com:org/repo.git", "git@github.com:org/repo.git"),
        ] {
            assert_eq!(r.text(input), want, "{input}");
            assert_eq!(r.text(want), want, "{want}: a second pass");
        }
    }

    /// th-29jt70: the production callers (`scrub`, `Redactor::text`,
    /// `mask_userinfo`) over the hostile user-information shapes take
    /// steps linear in the text: the scan's bytes and the merge's spans,
    /// counted apart from any budget ([`scan::steps`]), at 1k, 10k, 100k.
    #[test]
    fn redacting_hostile_user_information_is_linear() {
        type Run<'a> = &'a dyn Fn(&str);
        let r = Redactor::standard();
        for n in [1_000, 10_000, 100_000] {
            for (what, text) in scan::userinfo_hostile_shapes(n) {
                let len = text.len() as u64;
                let callers: [(&str, Run<'_>); 3] = [
                    ("scrub", &|t| drop(r.scrub(t.as_bytes()))),
                    ("Redactor::text", &|t| drop(r.text(t))),
                    ("mask_userinfo", &|t| drop(mask_userinfo(t.as_bytes()))),
                ];
                for (caller, run) in callers {
                    let before = scan::steps();
                    run(&text);
                    let counted = scan::steps() - before;
                    assert!(
                        counted <= 8 * len + 8,
                        "{caller}, {what} at {n}: {counted} steps for {len} bytes"
                    );
                }
            }
        }
    }

    /// bn-3jfd (th-2cwf26): the time `scrub` takes over 1 MiB of each
    /// hostile user-information shape, printed. A hand run, in release:
    /// `cargo test --release -p teapot-core scrub_time_of_userinfo_shapes
    /// -- --ignored --nocapture`.
    #[test]
    #[ignore = "a timing, run by hand in release"]
    fn scrub_time_of_userinfo_shapes() {
        for (what, text) in scan::userinfo_hostile_shapes(1 << 20) {
            let r = Redactor::standard();
            let start = std::time::Instant::now();
            let out = r.scrub(text.as_bytes());
            eprintln!(
                "{what}: {} bytes in {:?} ({} out)",
                text.len(),
                start.elapsed(),
                out.len()
            );
        }
    }

    /// bn-1d8ix: the `eyJ` pattern is gone and a JWT is found by the token
    /// search. Masking is no looser: every text the old pattern masked is
    /// masked still, as a table and as a property.
    mod jwt_search {
        use super::*;
        use proptest::prelude::*;

        /// The pattern the redactor used before bn-1d8ix.
        fn old() -> Regex {
            Regex::new(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
                .expect("compiles")
        }

        /// Whether `out` shows no segment of any match the old pattern
        /// makes in `text` (a header from its `eyJ`, the claims, a
        /// signature of 6 characters or more).
        fn masked_as_before(text: &[u8], out: &[u8]) -> Result<(), String> {
            let matches: Vec<&[u8]> = old().find_iter(text).map(|m| m.as_bytes()).collect();
            if matches.is_empty() {
                return Err("the old pattern masks nothing here".to_owned());
            }
            for m in matches {
                for (i, segment) in m.split(|&b| b == b'.').enumerate() {
                    if (i < 2 || segment.len() >= 6) && memchr::memmem::find(out, segment).is_some()
                    {
                        return Err(format!(
                            "{} shows in {}",
                            String::from_utf8_lossy(segment),
                            String::from_utf8_lossy(out)
                        ));
                    }
                }
            }
            Ok(())
        }

        const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLWJ5dGVz";

        #[test]
        fn every_text_the_old_pattern_masked_is_masked_still() {
            let many_e = format!("{}{JWT}", "e".repeat(70));
            let cases: Vec<String> = vec![
                JWT.to_owned(),
                format!("token {JWT} here"),
                format!("abc{JWT}"),
                format!("x_{JWT}"),
                format!("x-{JWT}-y"),
                format!("{JWT}.extra.more"),
                format!("a.b.{JWT}"),
                format!("v={JWT}&w=1"),
                format!("/p/{JWT}/q"),
                format!("/p?t={JWT}#f"),
                format!("{{\"a\":\"{JWT}\"}}"),
                format!("<b>{JWT}</b>"),
                format!("é {JWT} ü"),
                format!("{JWT} and {JWT}"),
                // Empty signature.
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.".to_owned(),
                // Claims cut short: not JSON, not a token the decoder reads.
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGlj.c2ln".to_owned(),
                // Segments base64 cannot decode whole (13 characters).
                "eyJxxxxxxxxxx.eyJyyyyyyyyyy.zzzz".to_owned(),
                // Junk after `eyJ`.
                "eyJ________.eyJ--------.sig".to_owned(),
                // A header past the starts the shape tries.
                many_e,
                // Padded signature, and one with `=` in it.
                format!("{JWT}=="),
                format!("{JWT}=x"),
            ];
            let r = Redactor::standard();
            for text in &cases {
                let out = r.scrub(text.as_bytes());
                if let Err(why) = masked_as_before(text.as_bytes(), &out) {
                    panic!("{text}: {why}");
                }
                // A URL and a header value too.
                let url = format!("https://h.test/a?q={text}");
                let out = r.url(url.as_bytes());
                if let Err(why) = masked_as_before(url.as_bytes(), &out) {
                    panic!("url {url}: {why}");
                }
            }
        }

        /// Shapes the old pattern did not see are masked too: no `eyJ`
        /// prefix (white space before the `{`), and a token behind
        /// base64, a JSON escape or percent.
        #[test]
        fn a_token_without_the_prefix_or_behind_an_encoding_is_masked() {
            use base64::Engine as _;
            use base64::engine::general_purpose::STANDARD;
            let r = Redactor::standard();
            let e = |b: &[u8]| crate::codec_text::b64::encode(b, true, 1 << 20).expect("small");
            let spaced = format!(
                "{}.{}.{}",
                e(br#" {"alg":"HS256"}"#),
                e(br#"{"sub":"bob-spaced"}"#),
                e(b"a-signature-of-enough-bytes")
            );
            assert!(!spaced.starts_with("eyJ"));
            let escaped: String = JWT.chars().fold(String::new(), |mut out, c| {
                let _ =
                    std::fmt::Write::write_fmt(&mut out, format_args!("\\u{:04x}", u32::from(c)));
                out
            });
            let percent: String = JWT.bytes().fold(String::new(), |mut out, b| {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("%{b:02X}"));
                out
            });
            for (text, want) in [
                (
                    format!("see {spaced} here"),
                    "see [REDACTED] here".to_owned(),
                ),
                (
                    format!("Basic-ish {} end", STANDARD.encode(JWT)),
                    // Padding is a part of its own, and shows nothing.
                    "Basic-ish [REDACTED]= end".to_owned(),
                ),
                (
                    format!(r#"cfg {{"t":"{escaped}"}}"#),
                    r#"cfg {"t":"[REDACTED]"}"#.to_owned(),
                ),
                (format!("/p/{percent}/q"), "/p/[REDACTED]/q".to_owned()),
            ] {
                let out = String::from_utf8(r.scrub(text.as_bytes())).expect("utf-8");
                assert_eq!(out, want, "{text}");
                // Idempotent.
                assert_eq!(
                    String::from_utf8(r.scrub(out.as_bytes())).expect("utf-8"),
                    out
                );
            }
            // Words whose first characters decode to `{` are not tokens.
            for plain in ["elsewhere.example.com", "see www.example.com/express.html"] {
                assert_eq!(r.scrub(plain.as_bytes()), plain.as_bytes());
            }
            // A large text stays within the redaction's work.
            let big: String = "QUJDREVGR0hJSktMTU5PUA ".repeat(200_000).chars().collect();
            let out = r.scrub(big.as_bytes());
            assert!(out.len() <= big.len() + 16);
        }

        fn segment() -> impl Strategy<Value = String> {
            "[A-Za-z0-9_-]{8,24}".prop_map(|s| format!("eyJ{s}"))
        }

        proptest! {
            #[test]
            fn the_old_patterns_matches_stay_masked(
                header in segment(),
                claims in segment(),
                signature in "[A-Za-z0-9_-]{0,40}",
                before in "[ -~]{0,12}",
                after in "[ -~]{0,12}",
            ) {
                let text = format!("{before}{header}.{claims}.{signature}{after}");
                prop_assume!(old().is_match(text.as_bytes()));
                let out = Redactor::standard().scrub(text.as_bytes());
                if let Err(why) = masked_as_before(text.as_bytes(), &out) {
                    prop_assert!(false, "{text}: {why}");
                }
            }
        }
    }

    /// bn-3ds12: the tail window of a body that is not whole.
    mod cut_window {
        use super::*;
        use regex_syntax::hir::{Hir, HirKind};

        /// The shortest match of the branch of `hir` that needs the most
        /// bytes: an alternation counts as its longest branch, not its
        /// shortest, so every format of one pattern is held to the bound.
        fn need(hir: &Hir) -> usize {
            match hir.kind() {
                HirKind::Alternation(subs) => subs.iter().map(need).max().unwrap_or(0),
                HirKind::Concat(subs) => subs.iter().map(need).sum(),
                HirKind::Repetition(r) => usize::try_from(r.min)
                    .map_or(usize::MAX, |min| min.saturating_mul(need(&r.sub))),
                HirKind::Capture(c) => need(&c.sub),
                _ => hir.properties().minimum_len().unwrap_or(0),
            }
        }

        #[test]
        fn cut_window_covers_every_format() {
            let mut most = 0;
            for pattern in FORMATS.iter().chain([&SCHEME_CREDENTIAL]) {
                let hir = regex_syntax::parse(pattern).expect("a built-in pattern parses");
                let n = need(&hir);
                assert!(
                    n <= CUT_WINDOW,
                    "{pattern} needs {n} bytes, more than CUT_WINDOW ({CUT_WINDOW})"
                );
                most = most.max(n);
            }
            // The bound's own documentation says what the longest is.
            assert_eq!(most, 62, "update CUT_WINDOW's documentation");
        }

        /// `text` as an HTML body cut at capture: the HTML reader reads a
        /// cut page (a cut JSON or plain body is masked whole anyway).
        fn cut(text: &str) -> String {
            let out =
                Redactor::standard().cut_body_bytes(&html(), format!("{PAGE}{text}").as_bytes());
            String::from_utf8(out).expect("text")
        }

        fn html() -> Headers {
            let mut headers = Headers::new();
            headers.push("Content-Type", "text/html; charset=utf-8");
            headers
        }

        const PAGE: &str = "<html><body><p>";

        const FILLER: &str = "the quick brown fox jumps over the lazy dog. ";

        const MARK: &str = "[withheld: body not whole]";

        /// The first 4-byte piece of any of `secrets` in `out`.
        fn piece(out: &str, secrets: &[&str]) -> Option<String> {
            secrets
                .iter()
                .flat_map(|s| s.as_bytes().windows(4))
                .find(|w| out.as_bytes().windows(4).any(|o| o == *w))
                .map(|w| String::from_utf8_lossy(w).into_owned())
        }

        #[test]
        fn the_tail_is_withheld_and_marked_and_a_whole_body_is_untouched() {
            let head = FILLER.repeat(8);
            let out = cut(&format!("{head}AKIAIOSFODNN7E"));
            assert!(out.ends_with(MARK), "{out}");
            assert!(!out.contains("AKIA") && !out.contains("ODNN"), "{out}");
            // The floor: at least the last CUT_WINDOW bytes go.
            let kept = format!("{PAGE}{}", &head[..head.len() + 14 - CUT_WINDOW]);
            assert!(out.starts_with(&kept), "{out}");
            let page = format!("{PAGE}{head}");
            let whole = Redactor::standard().body_bytes(&html(), page.as_bytes());
            assert_eq!(whole, page.as_bytes());
        }

        /// The trailing word: user information is read to a word's last
        /// `@`, so a word cut by the end is live from its start.
        #[test]
        fn the_trailing_word_is_withheld_however_long() {
            let password = "Sx7".repeat(100);
            let out = cut(&format!("{}see https://admin:{password}", FILLER.repeat(4)));
            assert!(out.ends_with(&format!("see {MARK}")), "{out}");
            // No `:` is needed: a word may get one past the cut.
            let word = "w".repeat(300);
            let out = cut(&format!("{FILLER}{word}"));
            assert!(out.ends_with(&format!("dog. {MARK}")), "{out}");
        }

        /// Review cr-2teoo3, th-3o24ad: a `:` spelled as a character
        /// reference, and a mask the formats made inside a password.
        #[test]
        fn a_user_information_secret_in_any_spelling_or_split_by_a_mask_is_withheld() {
            let password = "QXZJ".repeat(50);
            for colon in ["&#58;", "&#x3A;", "&#37;3A", "&#x25;3A", ":"] {
                let out = cut(&format!("https://admin{colon}{password}"));
                assert_eq!(piece(&out, &[&password]), None, "{colon}: {out}");
                assert!(out.ends_with(MARK), "{out}");
            }
            let password = "QXZJ".repeat(30);
            let out = cut(&format!("https://admin:{password}AKIAQXZJVKQXZJVKQXZJ"));
            assert_eq!(
                piece(&out, &[&password, "AKIAQXZJVKQXZJVKQXZJ"]),
                None,
                "{out}"
            );
        }

        /// Review cr-2teoo3, th-3fk913: an AWS key spelled with character
        /// references, cut one character short, is longer than the floor.
        #[test]
        fn a_format_prefix_spelled_longer_than_the_floor_is_withheld() {
            for q in ["&#81;", "&#x51;", "&#0081;"] {
                let spelled = format!("AKIA{}", q.repeat(15));
                assert!(spelled.len() > CUT_WINDOW);
                let out = cut(&spelled);
                assert_eq!(piece(&out, &[&spelled]), None, "{out}");
                // Whole, the redactor masks the key.
                let whole = format!("{PAGE}AKIA{}</p></body></html>", q.repeat(16));
                let whole = Redactor::standard().body_bytes(&html(), whole.as_bytes());
                assert_eq!(piece(&String::from_utf8_lossy(&whole), &["AKIA"]), None);
            }
        }

        /// Review cr-2teoo3, th-1h4icn: a JWT cut inside its claims has one
        /// dot, so the token search does not see a token.
        #[test]
        fn a_token_cut_in_its_claims_is_withheld() {
            let header = "eyJhbGciOiJIUzI1NiJ9";
            let claims = format!(r#"{{"secret":"{}"}}"#, "QXZJVK".repeat(24));
            let claims = base64_url(claims.as_bytes());
            assert!(claims.len() > 200);
            for at in [10, 36, 100, claims.len() - 1] {
                let out = cut(&format!("token {header}.{}", &claims[..at]));
                assert_eq!(piece(&out, &[header, &claims[..at]]), None, "{at}: {out}");
            }
        }

        fn base64_url(bytes: &[u8]) -> String {
            use base64::Engine as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
        }

        /// A PEM key cut on any of its lines: the format's DFA is alive from
        /// the opening line over every line, so it is withheld from there.
        /// A quote after the opening line stops the format (`[^"]`), but in
        /// a markup body the readers read the key across nodes, where a
        /// quote stops nothing (bn-207fy): the whole page masks every line,
        /// and so does the page cut on any line (review cr-2teoo3, round 3;
        /// the opening-mark rule of round 2 is gone).
        #[test]
        fn a_pem_key_cut_on_any_line_is_withheld() {
            let lines = [
                "MIIEowIBAAKCAQEAQXZJVKqxzjvk0123QXZJVKqxzjvk",
                "QXZJVKqxzjvkQXZJVKqxzjvkABCDEFQXZJVKqxzjvk01",
                "VKqxzjvkQXZJVKqxzjvk9876QXZJVKqxzjvkQXZJVKqx",
            ];
            let key = format!("-----BEGIN RSA PRIVATE KEY-----\n{}\n", lines.join("\n"));
            for (at, _) in key.char_indices().skip(40) {
                let out = cut(&key[..at]);
                assert_eq!(piece(&out, &lines), None, "{at}: {out}");
            }
            let quoted = key.replacen("KEY-----\n", "KEY-----\"\n", 1);
            let whole = format!("{PAGE}{quoted}</p></body></html>");
            let whole = Redactor::standard().body_bytes(&html(), whole.as_bytes());
            assert_eq!(piece(&String::from_utf8_lossy(&whole), &lines), None);
            for (at, _) in quoted.char_indices().skip(40) {
                let out = cut(&quoted[..at]);
                assert_eq!(piece(&out, &lines), None, "{at}: {out}");
            }
        }

        #[test]
        fn the_tail_never_starts_inside_a_character() {
            for pad in 0..4 {
                let text = format!("{}{}", "x ".repeat(pad), "é".repeat(100));
                let out = cut(&text);
                assert!(out.ends_with(MARK), "{out}");
            }
        }

        /// Review cr-2teoo3 round 2, th-2zbh3m: an apostrophe is a byte of
        /// user information (an RFC 3986 sub-delimiter), and a word is read
        /// to its `@` whatever stands in it, so a password cut before its
        /// `@` is withheld from the start of its word, wherever the
        /// apostrophe stands in it.
        #[test]
        fn a_password_with_an_apostrophe_cut_before_its_marker_is_withheld() {
            let a = "QXZJ".repeat(50);
            let b = "VKQX".repeat(50);
            for password in [format!("{a}'{b}"), format!("'{a}{b}"), format!("{a}{b}'")] {
                let url = format!("https://admin:{password}");
                let whole = format!("{PAGE}{url}@db.test</p></body></html>");
                let whole = Redactor::standard().body_bytes(&html(), whole.as_bytes());
                let whole = String::from_utf8_lossy(&whole);
                assert_eq!(piece(&whole, &[&a, &b]), None, "{whole}");
                for at in "https://admin:".len()..=url.len() {
                    let out = cut(&url[..at]);
                    assert_eq!(piece(&out, &[&a, &b]), None, "{at}: {out}");
                }
            }
        }

        /// Review cr-2teoo3 round 2, th-2zbh3m: a JWT in standard base64
        /// with white space the base64 view skips inside it, cut where its
        /// first 200 characters decode to the header and one dot only.
        #[test]
        fn a_base64_wrapped_token_split_by_white_space_is_withheld() {
            use base64::Engine as _;
            let header = "eyJhbGciOiJIUzI1NiJ9";
            let claims = format!(r#"{{"secret":"{}"}}"#, "QXZJVK".repeat(24));
            let claims = base64_url(claims.as_bytes());
            assert_eq!(claims.len(), 210);
            let token = format!("{header}.{claims}.c2ln");
            let e = base64::engine::general_purpose::STANDARD.encode(token);
            // The vertical tab is among the bytes the view skips, but the
            // HTML reader masks a page that holds one whole.
            for space in ["\t", "\n", "\x0c", "\r", " ", "\x0b"] {
                let wrapped = format!("{}{space}{}", &e[..100], &e[100..]);
                let whole = format!("{PAGE}{wrapped}</p></body></html>");
                let whole = Redactor::standard().body_bytes(&html(), whole.as_bytes());
                let whole = String::from_utf8_lossy(&whole);
                assert_eq!(piece(&whole, &[&e[..100]]), None, "{space:?}: {whole}");
                let out = cut(&format!("{}{space}{}", &e[..100], &e[100..200]));
                assert_eq!(piece(&out, &[&e[..200]]), None, "{space:?}: {out}");
                for at in (0..wrapped.len()).step_by(7) {
                    let out = cut(&wrapped[..at]);
                    assert_eq!(piece(&out, &[&e]), None, "{space:?} {at}: {out}");
                }
            }
        }

        /// A sample of each detector the cut rule answers for: every
        /// built-in format, `Bearer`, a token as written and in base64
        /// split by a line break, user information with an apostrophe and
        /// with its colon spelled as a reference. Each as its name, the
        /// text placed in a body, and the secret in it.
        fn samples() -> Vec<(&'static str, String, String)> {
            use base64::Engine as _;
            let s = "QXZJVKqxzjvk";
            let header = "eyJhbGciOiJIUzI1NiJ9";
            let claims = format!(r#"{{"secret":"{}"}}"#, "QXZJVK".repeat(12));
            let token = format!("{header}.{}.c2lnbmF0dXJl", base64_url(claims.as_bytes()));
            let e = base64::engine::general_purpose::STANDARD.encode(&token);
            let pem = format!(
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIB{s}{s}\n{s}{s}{s}\n-----END RSA PRIVATE KEY-----"
            );
            let one = |name, text: String| (name, text.clone(), text);
            vec![
                one("aws", "AKIAQXZJVKQXZJVKQXZJ".to_owned()),
                one("github", format!("ghp_{s}{s}{s}")),
                one("github pat", format!("github_pat_{s}_{s}")),
                one("slack", format!("xoxb-{s}-{s}")),
                one("stripe", format!("sk_live_{s}{s}")),
                one("webhook", format!("whsec_{s}{s}")),
                one("google", format!("AIza{s}{s}{s}")),
                one("pem", pem),
                ("bearer", format!("Bearer {s}{s}"), format!("{s}{s}")),
                one("token", token),
                one("base64 token", format!("{}\n{}", &e[..60], &e[60..])),
                (
                    "user information",
                    format!("https://admin:{s}'{s}@db.test/x"),
                    format!("{s}'{s}"),
                ),
                (
                    "spelled colon",
                    format!("https://admin&#58;{s}{s}@db.test/x"),
                    format!("{s}{s}"),
                ),
            ]
        }

        /// `text` percent-encoded but for letters, digits and `-_.`.
        fn form_encoded(text: &str) -> String {
            text.bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
                        char::from(b).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect()
        }

        /// Review cr-2teoo3 round 3: for every sample, in an HTML page and
        /// in a form, cut at every offset, no 4-byte piece of its secret
        /// that the whole-body redactor masks (and that stands nowhere else
        /// in the body) is in the redacted cut body.
        #[test]
        fn no_cut_of_any_detectors_secret_keeps_what_the_whole_body_masks() {
            let mut form = Headers::new();
            form.push("Content-Type", "application/x-www-form-urlencoded");
            let r = Redactor::standard();
            let mut checked = 0;
            for (name, text, secret) in samples() {
                let bodies = [
                    (
                        "html",
                        html(),
                        format!("{PAGE}see me "),
                        text.clone(),
                        " the end.</p></body></html>".to_owned(),
                    ),
                    (
                        "form",
                        form.clone(),
                        "a=1&note=see+me&v=".to_owned(),
                        form_encoded(&text),
                        "&b=2".to_owned(),
                    ),
                ];
                for (kind, headers, head, written, tail) in bodies {
                    let body = format!("{head}{written}{tail}");
                    let whole = r.body_bytes(&headers, body.as_bytes());
                    let elsewhere = format!("{head}{tail}");
                    let spellings = [secret.clone(), form_encoded(&secret)];
                    let pieces: BTreeSet<&[u8]> = spellings
                        .iter()
                        .flat_map(|s| s.as_bytes().windows(4))
                        .filter(|w| !elsewhere.as_bytes().windows(4).any(|o| o == *w))
                        .filter(|w| !whole.windows(4).any(|o| o == *w))
                        .collect();
                    if kind == "html" {
                        assert!(
                            pieces.len() > 4,
                            "{name}: the whole page masks it: {}",
                            String::from_utf8_lossy(&whole)
                        );
                    }
                    for stored in 1..=body.len() {
                        let out = r.cut_body_bytes(&headers, &body.as_bytes()[..stored]);
                        assert!(out.ends_with(WITHHELD_NOT_WHOLE), "{name} {kind} {stored}");
                        if let Some(w) = out.windows(4).find(|w| pieces.contains(w)) {
                            panic!(
                                "{name} in a {kind}, cut at {stored}: {:?} survives: {}",
                                String::from_utf8_lossy(w),
                                String::from_utf8_lossy(&out)
                            );
                        }
                        checked += 1;
                    }
                }
            }
            assert!(checked > 1000, "{checked}");
        }
    }
}

/// bn-207fy (review cr-1pv26f round 2): the PEM closing rule in free text
/// and JSON strings is the markup readers' one ([`pem_spans`]).
#[cfg(test)]
mod pem_closing_tests {
    use super::{Headers, Redactor};

    const BEGIN: &str = "-----BEGIN RSA PRIVATE KEY-----";
    const END: &str = "-----END RSA PRIVATE KEY-----";
    const A: &str = "QXZJVKqxzjvkQXZJ+/qxzjvkVKQX";
    const B: &str = "zjvkQXZJVKqx/+ZJVKqxzjvkQXZJ";

    fn scrub(text: &str) -> String {
        String::from_utf8(Redactor::standard().scrub(text.as_bytes())).expect("utf8")
    }

    fn survives(out: &str) -> bool {
        [A, B]
            .iter()
            .flat_map(|l| l.as_bytes().windows(4))
            .any(|w| out.as_bytes().windows(4).any(|o| o == w))
    }

    #[test]
    fn a_closing_marker_with_anything_attached_closes_nothing_in_free_text() {
        for close in [
            format!("{END}x"),
            format!("x{END}"),
            format!("{END}-"),
            format!("{END}+"),
            format!("{END} y"),
            "-----END EC PRIVATE KEY-----".to_owned(),
            "-----END RSA PRIVATE KEY".to_owned(),
        ] {
            let text = format!("key:\n{BEGIN}\n{A}\n{close}\n{B}\nthe end");
            let out = scrub(&text);
            assert!(!survives(&out), "{text:?}: {out:?}");
        }
        // No closing line, then a quote: masked to the end, as in markup
        // (bn-g2eoi; the pattern alone matched nothing here).
        let out = scrub(&format!("{BEGIN}\n{A}\n{B} he said \"hi\""));
        assert_eq!(out, "[REDACTED]");
        // A whole closing line ends the key; what follows is kept.
        for text in [
            format!("{BEGIN}\n{A}\n{END}\nkeep the tail"),
            format!("{BEGIN}\r\n{A}\r\n  {END} \t\r\nkeep the tail"),
        ] {
            let out = scrub(&text);
            assert!(!survives(&out), "{out:?}");
            assert!(out.ends_with("keep the tail"), "{out:?}");
        }
        // An opening line with anything attached starts a key.
        let out = scrub(&format!("x{BEGIN}y\n{A}\n{B}"));
        assert!(!survives(&out), "{out:?}");
    }

    #[test]
    fn a_closing_marker_with_anything_attached_closes_nothing_in_a_json_string() {
        let mut headers = Headers::new();
        headers.push("Content-Type", "application/json");
        let key = format!("{BEGIN}\n{A}\n{END}x\n{B}");
        let body = serde_json::json!({ "note": key, "other": "keep me" }).to_string();
        let out = Redactor::standard().body_bytes(&headers, body.as_bytes());
        let out = String::from_utf8(out).expect("utf8");
        assert!(!survives(&out), "{out}");
        let parsed: serde_json::Value = serde_json::from_str(&out).expect("still JSON");
        assert_eq!(parsed["other"], "keep me");
    }
}

/// bn-1lrko and bn-g2eoi: the private-key formats beyond PEM (PGP armor,
/// SSH2 and `PuTTY` files), and a key with no closing line in free text,
/// JSON strings and form values: every one read by the one rule of
/// [`pem_spans`].
#[cfg(test)]
mod key_format_tests {
    use super::{Headers, Redactor};
    use std::fmt::Write as _;

    const A: &str = "QXZJVKqxzjvkQXZJ+/qxzjvkVKQX";
    const B: &str = "zjvkQXZJVKqx/+ZJVKqxzjvkQXZJ";

    fn scrub(text: &str) -> String {
        String::from_utf8(Redactor::standard().scrub(text.as_bytes())).expect("utf8")
    }

    fn survives(out: &str) -> bool {
        [A, B]
            .iter()
            .flat_map(|l| l.as_bytes().windows(4))
            .any(|w| out.as_bytes().windows(4).any(|o| o == w))
    }

    /// Each non-PEM format: its opening line, its closing text, and a
    /// body in the file's own shape (the SSH2 and `PuTTY` comments hold
    /// double quotes).
    fn formats() -> Vec<(&'static str, String, &'static str)> {
        vec![
            (
                "pgp",
                format!("-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: x\n\n{A}\n{B}\n"),
                "-----END PGP PRIVATE KEY BLOCK-----",
            ),
            (
                "ssh2",
                format!("---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nComment: \"k\"\n{A}\n{B}\n"),
                "---- END SSH2 ENCRYPTED PRIVATE KEY ----",
            ),
            (
                "ssh2 plain",
                format!("---- BEGIN SSH2 PRIVATE KEY ----\nComment: \"k\"\n{A}\n{B}\n"),
                "---- END SSH2 PRIVATE KEY ----",
            ),
            (
                "putty",
                format!(
                    "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: \"k\"\nPublic-Lines: 1\n{A}\nPrivate-Lines: 1\n{B}\n"
                ),
                "Private-MAC: 0123abcd",
            ),
            (
                "putty v1",
                format!(
                    "PuTTY-User-Key-File-1: ssh-rsa\nEncryption: none\nComment: \"k\"\nPublic-Lines: 1\n{A}\nPrivate-Lines: 1\n{B}\n"
                ),
                "Private-Hash: 0123abcd",
            ),
        ]
    }

    #[test]
    fn a_pgp_ssh2_or_putty_key_is_masked_whole_and_what_follows_is_kept() {
        for (name, body, close) in formats() {
            let out = scrub(&format!("note:\n{body}{close}\nkeep the tail"));
            assert!(!survives(&out), "{name}: {out:?}");
            assert!(out.ends_with("\nkeep the tail"), "{name}: {out:?}");
            assert!(!out.contains("0123abcd"), "{name}: {out:?}");
        }
    }

    #[test]
    fn a_pgp_ssh2_or_putty_key_with_no_closing_line_runs_to_the_end() {
        for (name, body, _) in formats() {
            for text in [
                format!("x\n{body}"),
                format!("x\n{body}and \"quoted\" more {A}"),
            ] {
                let out = scrub(&text);
                assert!(!survives(&out), "{name}: {out:?}");
            }
        }
    }

    #[test]
    fn a_closing_marker_of_another_format_or_with_anything_attached_closes_nothing() {
        let pgp = format!("-----BEGIN PGP PRIVATE KEY BLOCK-----\n{A}\n");
        // A PEM closing line does not close a PGP block, nor the reverse.
        for text in [
            format!("{pgp}-----END PRIVATE KEY-----\n{B}"),
            format!("{pgp}-----END PGP PRIVATE KEY BLOCK-----x\n{B}"),
            format!("{pgp}-----END PGP PRIVATE KEY-----\n{B}"),
        ] {
            let out = scrub(&text);
            assert!(!survives(&out), "{out:?}");
        }
        let putty = format!("PuTTY-User-Key-File-2: ssh-rsa\n{A}\n");
        let out = scrub(&format!("{putty}x Private-MAC: 00\n{B}"));
        assert!(!survives(&out), "{out:?}");
    }

    #[test]
    fn a_putty_key_in_a_log_line_or_a_text_with_other_content_is_found() {
        let (_, body, close) = formats().remove(3);
        let out = scrub(&format!("before {body}{close}\nafter"));
        assert!(!survives(&out), "{out:?}");
        assert!(out.starts_with("before "), "{out:?}");
        assert!(out.ends_with("\nafter"), "{out:?}");
    }

    #[test]
    fn a_key_with_no_closing_line_and_a_quote_later_is_masked_in_free_text() {
        const BEGIN: &str = "-----BEGIN RSA PRIVATE KEY-----";
        for text in [
            format!("{BEGIN}\n{A}\n{B} he said \"hi\" {A}"),
            format!("{BEGIN}\n{A}\n\"{B}\""),
            format!("log: {BEGIN} \"{A}\" {B}"),
        ] {
            let out = scrub(&text);
            assert!(!survives(&out), "{text:?}: {out:?}");
            assert!(!out.contains("BEGIN"), "{text:?}: {out:?}");
        }
    }

    #[test]
    fn a_key_with_no_closing_line_and_a_quote_later_is_masked_in_json_and_forms() {
        const BEGIN: &str = "-----BEGIN RSA PRIVATE KEY-----";
        let key = format!("{BEGIN}\n{A}\n{B} \"quoted\" {A}");
        let mut json = Headers::new();
        json.push("Content-Type", "application/json");
        let body = serde_json::json!({ "note": key, "other": "keep me" }).to_string();
        let out = Redactor::standard().body_bytes(&json, body.as_bytes());
        let out = String::from_utf8(out).expect("utf8");
        assert!(!survives(&out), "{out}");
        assert!(!out.contains("BEGIN"), "{out}");

        let mut form = Headers::new();
        form.push("Content-Type", "application/x-www-form-urlencoded");
        let enc = key.bytes().fold(String::new(), |mut s, b| {
            let _ = write!(s, "%{b:02X}");
            s
        });
        let body = format!("note={enc}&other=keep");
        let out = Redactor::standard().body_bytes(&form, body.as_bytes());
        let out = String::from_utf8(out).expect("utf8");
        assert!(!survives(&out), "{out}");
        assert!(!out.contains("BEGIN"), "{out}");
    }
}
