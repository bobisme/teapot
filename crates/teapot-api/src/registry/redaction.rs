//! bn-37b2: the recorded form of an argument that can carry part of a request.
//!
//! A [`Redaction`] class says what the audit log, a job's stored settings and
//! every other record of a command's arguments hold. The record keeps what was sent
//! where (method, host, path, header, cookie and parameter names) and never a
//! value a person typed.
//!
//! URLs go through the export redactor ([`teapot_core::redact::Redactor`]),
//! the same rules as the HAR and findings exports: one list of sensitive
//! names. Everything else that could be a value becomes a reference,
//! `{"sha256": "<hex>", "length": <bytes>}` (bn-hnd4's form).

use std::fmt::Write as _;

use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use teapot_core::redact::scan::{self, End};
use teapot_core::redact::{HeaderKind, Redactor, ascii_projection, mask_field};

use super::command::{Kept, Redaction};

/// The hex SHA-256 of `text`.
pub(crate) fn sha256_hex(text: &[u8]) -> String {
    Sha256::digest(text)
        .iter()
        .fold(String::with_capacity(64), |mut hex, b| {
            let _ = write!(hex, "{b:02x}");
            hex
        })
}

/// A part of a command line that was recorded before it is inserted (bn-3o32):
/// the one way a front end adds text of its own to a line
/// ([`CommandLine::reworded`](super::CommandLine::reworded)). It says whether
/// recording changed the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    text: String,
    changed: bool,
}

impl Recorded {
    /// A file path as the record keeps it: a secret-format component is
    /// masked, and a path with a control character is withheld whole.
    #[must_use]
    pub fn path(path: &str) -> Self {
        if path.chars().any(char::is_control) {
            return Self {
                text: WITHHELD.to_owned(),
                changed: true,
            };
        }
        let text = Redactor::standard().text(path);
        let changed = text != path;
        Self { text, changed }
    }

    /// The recorded text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether recording changed the text.
    #[must_use]
    pub const fn changed(&self) -> bool {
        self.changed
    }
}

/// A reference to `text`: `{"sha256": ..., "length": n}`.
#[must_use]
pub fn reference(text: &str) -> Value {
    json!({ "sha256": sha256_hex(text.as_bytes()), "length": text.len() })
}

/// The recorded form of a URL.
///
/// Scheme, host, port and path kept; user information removed; query
/// parameter names kept, their values through the export redactor (sensitive names and secret formats masked). Text that is
/// not a URL passes through the same redactor.
#[must_use]
pub fn url_for_record(url: &str) -> String {
    // bn-1nc4: the one URL recorder lives in the core, so the crawl's
    // evidence (`teapot_core::redact::RecordedUrl`) is recorded by it too.
    teapot_core::redact::url_for_record(url)
}

/// Free text that may hold URLs, as the record holds it (bn-td0z).
///
/// A failure message or a refusal's subject. Each word with a `://` is recorded as a
/// URL, the rest is kept. The creation sites record the URL before they
/// build a sentence; this is the guard where a sentence is stored.
#[must_use]
pub fn text_for_record(text: &str) -> String {
    text.split_inclusive(char::is_whitespace)
        .map(|word| {
            if word.contains("://") || word.starts_with("//") {
                let body = word.trim_end();
                format!("{}{}", url_for_record(body), &word[body.len()..])
            } else {
                word.to_owned()
            }
        })
        .collect()
}

/// `text` with the user information (a username alone, or `user:password`)
/// removed from every URL in it (bn-3o32): each `://` starts an authority
/// that ends at `/`, `?`, `#`, white space, a quote or a closing bracket, and
/// everything up to its last `@` goes. A URL is found wherever it stands, in
/// a filter term (`url:`, `host:`, quoted or not) as well as on its own.
fn without_userinfo(text: &str) -> String {
    String::from_utf8_lossy(&teapot_core::redact::strip_userinfo(text.as_bytes())).into_owned()
}

/// The recorded form of a flow filter.
///
/// Each word as a URL is recorded (user information removed, sensitive and secret-formatted
/// values masked), then the whole text through the secret-format redactor
/// (a `Bearer` credential spans two words).
#[must_use]
pub fn filter_for_record(filter: &str) -> String {
    use teapot_core::filter::lexer::{TokenKind, lex};
    // Every URL anywhere in the text loses its user information first.
    let cleaned = without_userinfo(filter);
    // The terms are the filter lexer's own (it splits at every white space
    // character, reads quotes and parentheses): the recorder and the parser
    // read a value with one lexer. A value that does not lex is withheld.
    let Ok(tokens) = lex(&cleaned) else {
        return WITHHELD.to_owned();
    };
    let mut out = String::with_capacity(cleaned.len());
    let mut at = 0;
    for token in tokens {
        if let TokenKind::Word { .. } = token.kind {
            out.push_str(&cleaned[at..token.span.start]);
            out.push_str(&url_for_record(&cleaned[token.span.start..token.span.end]));
            at = token.span.end;
        }
    }
    out.push_str(&cleaned[at..]);
    Redactor::standard().text(&out)
}

/// The recorded form of free text that may quote a typed value: an error
/// message, the advice an error carries, a job's end message (bn-13yf).
///
/// The text has no class of its own, so every rule that can apply does:
/// every URL in it loses its user information and the values of its
/// sensitive parameters ([`url_for_record`]); a `name=value` word under a
/// sensitive name loses its value (`token=`, `query:session_id=`); the
/// value after a credential header's name (`X-Api-Key: v`, `Authorization:
/// Basic v`) is withheld; and secret formats (an AWS key, a JWT, `Bearer`
/// credentials) are masked wherever they stand. The rest is kept, so the
/// message still reads. Idempotent.
///
/// A value of a class this text cannot recognise (a header value under a
/// neutral name, a body) must not reach it: the error that names such an
/// argument says its name and withholds its value, as a printed command
/// line does.
#[must_use]
pub fn message_for_record(text: &str) -> String {
    // A macro's reference to a session secret (`{{secret:alice.password}}`)
    // names the secret, it holds no value: no rule (the `secret: value`
    // secret format, a `secret:` parameter) may take the name for one.
    let cleaned = shield_secret_refs(&without_userinfo(text));
    let redactor = Redactor::standard();
    let mut out = String::with_capacity(cleaned.len());
    // bn-13yf: credential header values are found in the whole text first,
    // as field and value pairs (`Name: v`, `"Name" : "v"`, `'Name'='v'`),
    // before the text is split into words: a pair may span white space.
    let auth = auth_context(&cleaned);
    let mut at = 0;
    for pair in header_pairs(&redactor, &cleaned) {
        // bn-13yf round 16: the name and separator are kept as written (a
        // `Authorization=` word read as a query would withhold the scheme).
        let key = pair.key.max(at).min(pair.value.start);
        record_free(&redactor, &cleaned[at..key], auth, &mut out);
        out.push_str(&cleaned[key..pair.value.start]);
        write_header_value(pair.kind, &cleaned[pair.value.clone()], &mut out);
        at = pair.value.end;
    }
    record_free(&redactor, &cleaned[at..], auth, &mut out);
    redactor.text(&out).replace(SHIELDED_REF, "{{secret:")
}

/// `text` (no credential header value in it) written to `out`: every value
/// under a secret name withheld ([`secret_params`]), the words around them
/// recorded ([`record_words`]).
fn record_free(redactor: &Redactor, text: &str, auth: bool, out: &mut String) {
    let mut held = String::with_capacity(text.len());
    let mut at = 0;
    for value in secret_params(redactor, text, auth) {
        held.push_str(&text[at..value.start]);
        held.push_str(WITHHELD);
        at = value.end;
    }
    held.push_str(&text[at..]);
    record_words(redactor, &held, out);
}

/// The words of `text` (no credential header value in it) written to `out`
/// as recorded: URLs and query-shaped words by their rules, the rest kept.
fn record_words(redactor: &Redactor, text: &str, out: &mut String) {
    let mut rest = text;
    while !rest.is_empty() {
        let gap = rest
            .find(|c: char| !c.is_whitespace())
            .unwrap_or(rest.len());
        out.push_str(&rest[..gap]);
        rest = &rest[gap..];
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let word = &rest[..end];
        rest = &rest[end..];
        if word.is_empty() {
            continue;
        }
        let mut lead = word.len()
            - word
                .trim_start_matches(['`', '"', '\'', '(', '[', '{', '<'])
                .len();
        if lead > 0 && word[lead - 1..].starts_with(WITHHELD) {
            lead -= 1;
        }
        let core_and_trail = &word[lead..];
        let mut core =
            core_and_trail.trim_end_matches(['`', '"', '\'', ')', ']', '}', '>', ',', ';', '.']);
        // A mask already in place keeps its closing bracket (idempotent).
        if core.ends_with(&WITHHELD[..WITHHELD.len() - 1])
            && core_and_trail[core.len()..].starts_with(']')
        {
            core = &core_and_trail[..=core.len()];
        }
        let trail = &core_and_trail[core.len()..];
        out.push_str(&word[..lead]);
        // A network-path reference (`//user@host/`, bn-td0z) is a URL too,
        // wherever the word stands (after a backtick, in a quote).
        if core.contains("://") || core.starts_with("//") || core.contains('?') {
            out.push_str(&url_for_record(core));
        } else if core.contains('=') && (!core.contains(['"', '\'', '`']) || core.contains('%')) {
            // `name=value&name2=value2` read as a query: each value under a
            // sensitive name masked. bn-oex6 (th-1p6cny): not a word with
            // quotes and no percent escape; the one tokenizer read its
            // pairs ([`secret_params`]), and a query reading takes a
            // value's opening quote into the mask and leaves its closing
            // one glued after it, which a second pass reads as more value.
            let as_query =
                String::from_utf8_lossy(&redactor.url(format!("?{core}").as_bytes())).into_owned();
            out.push_str(as_query.strip_prefix('?').unwrap_or(&as_query));
        } else {
            out.push_str(core);
        }
        out.push_str(trail);
    }
}

/// One credential header field and value pair found in a text: the byte
/// range of its value (inside its quotes when it has them).
struct HeaderPair {
    kind: HeaderKind,
    /// Where its name starts: the name and separator are written as they
    /// stand (`Authorization=` is no query word to mask).
    key: usize,
    value: std::ops::Range<usize>,
}

/// Every credential header field and value pair of `text`, in order (bn-13yf).
///
/// Policy only (bn-13yf round 14): the keys, separators and values are
/// read by teapot-core's one tokenizer ([`scan`]); this keeps the keys
/// that name a credential header (`Authorization`, `Cookie`, `X-Api-Key`,
/// any case; a quoted key that hides its name is taken for one) and reads
/// each value as a header field's ([`End::Field`]: to its closing quote, the
/// quote the field stands in, or the end of the field's lines; a quote never
/// closed runs to the end of the text, fail closed).
fn header_pairs(redactor: &Redactor, text: &str) -> Vec<HeaderPair> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let reader = scan::Reader::new(bytes);
    for key in reader.keys() {
        // bn-13yf round 14: a non-ASCII name is judged by the name it
        // imitates (`ascii_projection`, the one rule of teapot-core).
        let name = key.name.as_deref().map(|n| {
            if n.is_ascii() {
                n.to_owned()
            } else {
                ascii_projection(n)
            }
        });
        // bn-13yf round 16: teapot-core's one header-kind decision. A field
        // (`Authorization`, `Cookie`, `Set-Cookie`, their lookalikes and
        // suffix forms), or another sensitive name written as a header line
        // (`X-Api-Key: v`); a quoted key that hides its name is withheld
        // whole (fail closed).
        let kind = match name.as_deref() {
            None => HeaderKind::Word,
            Some(name) => match redactor.header_kind(name.as_bytes()) {
                kind if kind.is_field() => kind,
                HeaderKind::Word if reads_as_header_line(name) => HeaderKind::Word,
                _ => continue,
            },
        };
        if let Some(value) = reader.value(&key, End::Field) {
            // th-yscks1: what is kept per value is charged to the reader.
            reader.hold(
                2 * std::mem::size_of::<(HeaderPair, std::ops::Range<usize>)>()
                    + std::mem::size_of::<(std::ops::Range<usize>, std::ops::Range<usize>)>()
                    + scan::UNION_PER_SPAN,
            );
            found.push((
                HeaderPair {
                    kind,
                    key: key.start,
                    value: value.range.clone(),
                },
                value.extent,
            ));
        }
    }
    // In order, their union (th-27rme1, [`scan::union`]): one inside
    // another is dropped, and pairs that overlap are one, withheld whole.
    let spans: Vec<_> = found
        .iter()
        .map(|(p, extent)| (p.value.clone(), extent.clone()))
        .collect();
    scan::union(&spans)
        .into_iter()
        .map(|(region, first, count)| {
            let (first, _) = &found[first];
            HeaderPair {
                kind: if count == 1 {
                    first.kind
                } else {
                    HeaderKind::Word
                },
                key: first.key,
                value: region,
            }
        })
        .collect()
}

/// The names whose value is a credential only where an authentication
/// value is quoted (a Digest challenge or answer): `realm=`, `nonce=`.
const AUTH_PARAMS: &[&str] = &["realm", "nonce", "cnonce", "response", "opaque", "username"];

/// Whether `text` quotes an authentication value: a `Digest` scheme word,
/// or a `nonce` parameter.
fn auth_context(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .any(|w| w == "digest")
        || lower.contains("nonce=")
        || lower.contains("nonce\":")
}

/// The values of `text` under a secret name (bn-13yf, independent of any
/// header): `name=value` or `name: value`, the name bare or quoted, the
/// value bare (to white space, `,`, `;`, `&` or a bracket) or quoted (to its
/// unescaped closing quote, or the end of the text). A secret name is one
/// the redactor's sensitive-name rules match (`token`, `password`,
/// `signature`, `credential`, `client_secret`, `api_key`, ...), or an
/// [`AUTH_PARAMS`] name where `auth` (the text quotes an authentication
/// value). A value that is a mask already masks to itself.
fn secret_params(redactor: &Redactor, text: &str, auth: bool) -> Vec<std::ops::Range<usize>> {
    let bytes = text.as_bytes();
    let auth_param = |name: &str| auth && AUTH_PARAMS.iter().any(|p| name.eq_ignore_ascii_case(p));
    let mut found = Vec::new();
    let reader = scan::Reader::new(bytes);
    for key in reader.keys() {
        // A key that hides its name is secret (fail closed).
        if !key.is_sensitive(|name| redactor.is_sensitive_name(name.as_bytes()) || auth_param(name))
        {
            continue;
        }
        // bn-13yf: one predicate for every form (`k=v`, `k: v`, `"k": v`):
        // a bare `name: value` that reads as prose (`the session: alice`)
        // is withheld too, fail closed. bn-oex6 (th-18kb3v): a value that
        // starts with a mask is masked whole like any other (a mask masks
        // to itself).
        if let Some(value) = reader.value(&key, End::Word) {
            // th-yscks1: what is kept per value is charged to the reader.
            reader.hold(
                2 * std::mem::size_of::<(std::ops::Range<usize>, std::ops::Range<usize>)>()
                    + scan::UNION_PER_SPAN,
            );
            found.push((value.range, value.extent));
        }
    }
    // th-27rme1: their union; no value hides another.
    scan::union(&found)
        .into_iter()
        .map(|(region, _, _)| region)
        .collect()
}

/// The value of a credential header written to `out` by its kind.
fn write_header_value(kind: HeaderKind, value: &str, out: &mut String) {
    // bn-13yf round 16: teapot-core's one field masker.
    out.push_str(&String::from_utf8_lossy(&mask_field(
        kind,
        value.as_bytes(),
        WITHHELD.as_bytes(),
    )));
}

/// What `{{secret:` becomes while the secret formats run: the rule reads
/// `secret` followed by `:` or `=`, and a private-use character between
/// them is neither.
const SHIELDED_REF: &str = "{{secret\u{e000}:";

/// `text` with each `{{secret:NAME}}` (a name of letters, digits, `_`, `.`
/// and `-`) shielded from the secret formats.
fn shield_secret_refs(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("{{secret:") {
        let after = &rest[at + "{{secret:".len()..];
        let name_len = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
            .unwrap_or(after.len());
        out.push_str(&rest[..at]);
        if name_len > 0 && after[name_len..].starts_with("}}") {
            out.push_str(SHIELDED_REF);
        } else {
            out.push_str("{{secret:");
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Whether a sensitive name of [`HeaderKind::Word`] is written as a header
/// line (`X-Api-Key: v`, `X-Session-Token: v`): dashed, letters, digits,
/// `-` and `_` only. A bare word (`session:`) is prose, not a header: its
/// value is one word ([`secret_params`]).
fn reads_as_header_line(name: &str) -> bool {
    !name.is_empty()
        && name.contains('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `text` recorded for a message, then cut to `max` characters.
///
/// bn-13yf: recording ([`message_for_record`]) comes first, then the cut
/// (with `...`). A cut can split a URL's user information from its `@` or
/// an AWS key from its pattern, and the rules would no longer see them.
#[must_use]
pub fn clipped_for_record(text: &str, max: usize) -> String {
    let recorded = message_for_record(text);
    match recorded.char_indices().nth(max) {
        Some((end, _)) => format!("{}...", &recorded[..end]),
        None => recorded,
    }
}

/// The recorded form of the words of one filter (a filter is one
/// text however many command-line words carry it: `bearer TOKEN` is two).
///
/// The words are joined with spaces, recorded as one text
/// ([`filter_for_record`]) and split back. When recording changed the word
/// count, the record is one element. `true` when anything changed.
#[must_use]
pub fn filter_words_for_record(words: &[String]) -> (Vec<String>, bool) {
    let joined = words.join(" ");
    let recorded = filter_for_record(&joined);
    if recorded == joined {
        return (words.to_vec(), false);
    }
    let parts: Vec<String> = recorded.split(' ').map(str::to_owned).collect();
    if parts.len() == words.len() {
        (parts, true)
    } else {
        (vec![recorded], true)
    }
}

/// The record of an argument that declares no class (a name, a mode).
///
/// bn-13yf: kept, except that text is recorded as free text
/// ([`message_for_record`]), so a credential typed where a name goes (a
/// session or macro name that is a URL with user information) is never
/// recorded as typed. Objects, numbers and booleans as they are.
///
/// A list is one text (bn-13yf): a credential can span its elements
/// (`Bearer` and the token, a Digest answer word by word), so its text
/// elements joined with a space are recorded as one; when that changes
/// anything, every text element is withheld (the count kept). Otherwise
/// element by element.
#[must_use]
pub fn unclassed(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(message_for_record(text)),
        Value::Array(items) => {
            if let Some(joined) = joined_text(value)
                && message_for_record(&joined) != joined
            {
                return withheld_text(value);
            }
            Value::Array(items.iter().map(unclassed).collect())
        }
        other => other.clone(),
    }
}

/// bn-1fva: the names a project holds that the record may keep.
///
/// For an argument of [`Kept`] class: its sessions (read from the session
/// store) and its registered check ids (read from the check registry). The
/// engine builds one per call from its stores; with none
/// ([`Known::EMPTY`]) only the reserved and fixed words are kept.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Known {
    sessions: Vec<teapot_core::session::SessionName>,
    checks: Vec<String>,
}

impl Known {
    /// Nothing known: a session or check name is recorded as its size.
    pub const EMPTY: Self = Self {
        sessions: Vec::new(),
        checks: Vec::new(),
    };

    /// The project's sessions, as the session store names them.
    #[must_use]
    pub fn with_sessions(
        mut self,
        names: impl IntoIterator<Item = teapot_core::session::SessionName>,
    ) -> Self {
        self.sessions.extend(names);
        self
    }

    /// The ids of the registered checks, as the check registry names them.
    #[must_use]
    pub fn with_checks(mut self, ids: impl IntoIterator<Item = String>) -> Self {
        self.checks.extend(ids);
        self
    }

    /// The store's name of the session `text` names: `anon` and `none` as
    /// they are, a valid session name the project has as the store writes
    /// it; `None` for anything else.
    fn session(&self, text: &str) -> Option<&str> {
        if matches!(text, "anon" | "none") {
            return Some(if text == "anon" { "anon" } else { "none" });
        }
        let name = teapot_core::session::SessionName::new(text).ok()?;
        self.sessions
            .iter()
            .find(|known| **known == name)
            .map(teapot_core::session::SessionName::as_str)
    }

    /// The check id or family `text` names, when it is a registered id or
    /// the part of one before a `.` (the same bytes); `None` otherwise.
    fn check<'a>(&self, text: &'a str) -> Option<&'a str> {
        self.checks
            .iter()
            .any(|id| {
                id == text
                    || id
                        .strip_prefix(text)
                        .is_some_and(|rest| rest.starts_with('.'))
            })
            .then_some(text)
    }

    /// `text` as an argument of class `kept` is recorded: each element the
    /// class keeps is written as the known name, any other element as its
    /// size alone ([`withheld_size`]).
    #[must_use]
    pub(crate) fn record(&self, kept: Kept, text: &str) -> String {
        let one = |word: &str| -> Option<String> {
            match kept {
                Kept::Session | Kept::SessionList => self.session(word).map(str::to_owned),
                Kept::CheckIds => self.check(word).map(str::to_owned),
                Kept::WordList(words) => {
                    words.iter().find(|w| **w == word).map(|w| (*w).to_owned())
                }
            }
        };
        let whole = |word: &str| one(word).unwrap_or_else(|| withheld_size(word));
        match kept {
            // One name: a comma is not split (no session name holds one).
            Kept::Session => whole(text),
            Kept::SessionList | Kept::CheckIds | Kept::WordList(_) => {
                text.split(',').map(whole).collect::<Vec<_>>().join(",")
            }
        }
    }
}

/// An argument value of no class as the record keeps it (bn-13yf round 10).
///
/// Each text is its size alone ([`withheld_size`]), each element of a list
/// and each value of an object one by one; numbers, booleans and null are
/// as they are.
#[must_use]
pub fn unclassed_size(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(withheld_size(text)),
        Value::Array(items) => Value::Array(items.iter().map(unclassed_size).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), unclassed_size(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// A text the record keeps as its size alone: `[REDACTED N bytes]`.
#[must_use]
pub fn withheld_size(text: &str) -> String {
    format!("[REDACTED {} bytes]", text.len())
}

/// The text of an argument value: a text, or the text elements of a list
/// joined with a space; `None` when it holds no text.
#[must_use]
pub fn joined_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Array(items) => {
            let texts: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
            (!texts.is_empty()).then(|| texts.join(" "))
        }
        _ => None,
    }
}

/// `value` with every text in it withheld ([`WITHHELD`]): a text, or each
/// text element of a list (the count kept).
#[must_use]
pub fn withheld_text(value: &Value) -> Value {
    match value {
        Value::String(_) => Value::String(WITHHELD.to_owned()),
        Value::Array(items) => Value::Array(items.iter().map(withheld_text).collect()),
        other => other.clone(),
    }
}

/// The class a script command's argument gets from its name (bn-6keo
/// commands declare no class): the names the registry test lists for
/// built-in commands.
#[must_use]
pub fn class_by_name(name: &str) -> Option<Redaction> {
    let lower = name.to_ascii_lowercase().replace('-', "_");
    match lower.as_str() {
        "header" | "headers" => Some(Redaction::Header),
        "cookie" | "cookies" => Some(Redaction::Cookie),
        "body" | "data" | "request" | "response" | "payload" | "payloads" => Some(Redaction::Body),
        "set" => Some(Redaction::Set),
        // bn-3o32: a filter, a query or a match is a filter, never `kept`.
        "filter" | "filters" | "query" | "match" | "where" => Some(Redaction::Filter),
        "url" | "urls" | "target" | "targets" | "origin" | "seeds" | "seed" => Some(Redaction::Url),
        _ => None,
    }
}

/// What a line prints in place of a value the audit log records as a
/// reference.
pub(crate) const WITHHELD: &str = "[REDACTED]";

/// `text` as `class` records it, for a command line (bn-3o32): the one rule
/// every value that goes into a printed line passes through, the same
/// classes the audit log applies ([`apply`]). A class that records a
/// reference prints [`WITHHELD`] in the value's place (a header keeps its
/// name, a setting its point, a cookie its names).
#[must_use]
pub(crate) fn text_for_line(class: Redaction, text: &str) -> String {
    match class {
        Redaction::Kept => text.to_owned(),
        Redaction::Url => url_for_record(text),
        Redaction::Filter => filter_for_record(text),
        Redaction::Body if is_source(text) => text.to_owned(),
        Redaction::Body | Redaction::RuleArgs | Redaction::Program | Redaction::Words => {
            WITHHELD.to_owned()
        }
        Redaction::Header => match text.split_once(':') {
            Some((name, _)) => format!("{}: {WITHHELD}", name.trim()),
            None => WITHHELD.to_owned(),
        },
        Redaction::Set => match text.split_once('=') {
            Some((point, value)) if is_source(value) && value != "-" => {
                format!("{point}={value}")
            }
            Some((point, _)) => format!("{point}={WITHHELD}"),
            None => WITHHELD.to_owned(),
        },
        Redaction::Cookie => text
            .split(';')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|pair| match pair.split_once('=') {
                Some((name, _)) => format!("{}={WITHHELD}", name.trim()),
                None => WITHHELD.to_owned(),
            })
            .collect::<Vec<_>>()
            .join("; "),
    }
}

/// A file (`@FILE`, not the literal `@@...`) or standard input (`-`): not
/// the bytes, kept.
fn is_source(text: &str) -> bool {
    text == "-" || (text.starts_with('@') && !text.starts_with("@@"))
}

/// `value` as `class` records it, where the class needs the command's other
/// arguments (`siblings`): [`Redaction::RuleArgs`] reads `kind` and
/// `remove`. Every other class is [`apply`].
#[must_use]
pub fn apply_in(class: Redaction, value: &Value, siblings: &Map<String, Value>) -> Value {
    match class {
        Redaction::RuleArgs => rule_args(value, siblings),
        _ => apply(class, value),
    }
}

/// Each word of `value` a reference; null stays null.
fn words(value: &Value) -> Value {
    match value {
        Value::Null => Value::Null,
        Value::Array(items) => Value::Array(items.iter().map(word_reference).collect()),
        other => word_reference(other),
    }
}

fn word_reference(value: &Value) -> Value {
    match value {
        Value::String(text) => reference(text),
        other => reference(&other.to_string()),
    }
}

/// `run -- <program> <words…>`: the program kept, every later word a
/// reference. Anything but a list is a reference.
fn program(value: &Value) -> Value {
    let Value::Array(items) = value else {
        return words(value);
    };
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        match item {
            Value::String(name) if i == 0 && !name.chars().any(char::is_whitespace) => {
                out.push(Value::String(name.clone()));
            }
            other => out.push(word_reference(other)),
        }
    }
    Value::Array(out)
}

/// `rules add <kind> <filter> <args…>`: each kind's words as that kind
/// takes them (see [`Redaction::RuleArgs`]). The stored rule keeps its
/// values; this is only the record of the command.
fn rule_args(value: &Value, siblings: &Map<String, Value>) -> Value {
    let Value::Array(items) = value else {
        return words(value);
    };
    let kind = siblings.get("kind").and_then(Value::as_str).unwrap_or("");
    let remove = siblings.get("remove").and_then(Value::as_bool) == Some(true);
    let first = |item: &Value| -> Value {
        let Value::String(text) = item else {
            return word_reference(item);
        };
        match kind {
            "map-remote" => Value::String(url_for_record(text)),
            "map-local" => Value::String(text.clone()),
            "set-header" if text.contains(':') => text_form(Redaction::Header, text),
            "set-header" if remove => json!({ "name": text.trim() }),
            // block takes no words, replace's are a pattern and a
            // replacement, an unknown kind says nothing: references.
            _ => reference(text),
        }
    };
    Value::Array(
        items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                if i == 0 {
                    first(item)
                } else {
                    word_reference(item)
                }
            })
            .collect(),
    )
}

/// `value` as `class` records it. A list is recorded element by element;
/// null stays null. [`Redaction::RuleArgs`] needs the command's other
/// arguments ([`apply_in`]); with none, every word is a reference.
#[must_use]
pub fn apply(class: Redaction, value: &Value) -> Value {
    match class {
        Redaction::RuleArgs => return rule_args(value, &Map::new()),
        Redaction::Program => return program(value),
        Redaction::Words => return words(value),
        _ => {}
    }
    // bn-3o32: the words of a filter are one text.
    if class == Redaction::Filter
        && let Value::Array(items) = value
        && items.iter().all(Value::is_string)
    {
        let words: Vec<String> = items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        return Value::Array(
            filter_words_for_record(&words)
                .0
                .into_iter()
                .map(Value::String)
                .collect(),
        );
    }
    match value {
        Value::Null => Value::Null,
        Value::Array(items) => Value::Array(items.iter().map(|v| apply(class, v)).collect()),
        Value::String(text) => text_form(class, text),
        // A number or a boolean holds no URL, header or cookie; for a value
        // class it is still only a reference.
        Value::Bool(_) | Value::Number(_) => match class {
            Redaction::Kept | Redaction::Url | Redaction::Filter => value.clone(),
            _ => reference(&value.to_string()),
        },
        Value::Object(_) => match class {
            Redaction::Kept => value.clone(),
            _ => reference(&value.to_string()),
        },
    }
}

fn text_form(class: Redaction, text: &str) -> Value {
    match class {
        Redaction::Kept => Value::String(text.to_owned()),
        Redaction::Url => Value::String(url_for_record(text)),
        Redaction::Filter => Value::String(filter_for_record(text)),
        Redaction::Body if is_source(text) => Value::String(text.to_owned()),
        // Word classes are handled whole by `apply`; never reached here.
        Redaction::Body | Redaction::RuleArgs | Redaction::Program | Redaction::Words => {
            reference(text)
        }
        Redaction::Header => match text.split_once(':') {
            Some((name, value)) => {
                json!({ "name": name.trim(), "value": reference(value.trim()) })
            }
            None => reference(text),
        },
        Redaction::Set => match text.split_once('=') {
            Some((point, value)) => {
                let value = if is_source(value) && value != "-" {
                    Value::String(value.to_owned())
                } else {
                    reference(value)
                };
                json!({ "point": point, "value": value })
            }
            None => reference(text),
        },
        Redaction::Cookie => Value::Array(
            text.split(';')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(|pair| {
                    let mut m = Map::new();
                    match pair.split_once('=') {
                        Some((name, value)) => {
                            m.insert("name".into(), Value::String(name.trim().to_owned()));
                            m.insert("value".into(), reference(value.trim()));
                        }
                        None => {
                            m.insert("value".into(), reference(pair));
                        }
                    }
                    Value::Object(m)
                })
                .collect(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(text: &str) -> Value {
        reference(text)
    }

    #[test]
    fn a_header_keeps_its_name_and_any_value_becomes_a_reference() {
        assert_eq!(
            apply(Redaction::Header, &json!("X-Api-Key: K1")),
            json!({"name": "X-Api-Key", "value": r("K1")})
        );
        // A name no list knows: the value is a reference all the same.
        assert_eq!(
            apply(Redaction::Header, &json!("X-Nothing-Special: plain")),
            json!({"name": "X-Nothing-Special", "value": r("plain")})
        );
        // A list of headers, a removal, and text with no colon.
        assert_eq!(
            apply(
                Redaction::Header,
                &json!(["Authorization: Bearer abc", "X-Gone:", "odd"])
            ),
            json!([
                {"name": "Authorization", "value": r("Bearer abc")},
                {"name": "X-Gone", "value": r("")},
                r("odd")
            ])
        );
        let text = apply(Redaction::Header, &json!("X-Api-Key: K1")).to_string();
        assert!(!text.contains("K1"), "{text}");
    }

    #[test]
    fn a_body_is_a_reference_and_a_file_or_stdin_is_kept() {
        assert_eq!(
            apply(Redaction::Body, &json!("password=K3")),
            r("password=K3")
        );
        assert_eq!(
            apply(Redaction::Body, &json!("@item.json")),
            json!("@item.json")
        );
        assert_eq!(apply(Redaction::Body, &json!("-")), json!("-"));
        assert_eq!(apply(Redaction::Body, &json!("@@literal")), r("@@literal"));
    }

    #[test]
    fn a_set_keeps_the_point_and_references_the_value() {
        assert_eq!(
            apply(
                Redaction::Set,
                &json!(["json:user.password=hunter2", "query:page=@pages.txt"])
            ),
            json!([
                {"point": "json:user.password", "value": r("hunter2")},
                {"point": "query:page", "value": "@pages.txt"}
            ])
        );
        assert_eq!(apply(Redaction::Set, &json!("no-equals")), r("no-equals"));
    }

    #[test]
    fn a_url_keeps_where_and_names_and_loses_user_info_and_secret_values() {
        let got =
            url_for_record("https://bob:pw1@app.example.test:8443/a/b?api_key=K2&q=hello#top");
        assert_eq!(
            got,
            "https://app.example.test:8443/a/b?api_key=[REDACTED]&q=hello#top"
        );
        // User information with no password is removed too.
        assert_eq!(url_for_record("http://tok@h/p"), "http://h/p");
        // A secret format in a parameter whose name says nothing.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc";
        assert!(!url_for_record(&format!("http://h/p?x={jwt}")).contains(jwt));
        // Not a URL: a flow id, a host and port, a mode with a URL inside.
        assert_eq!(apply(Redaction::Url, &json!("412")), json!("412"));
        assert_eq!(
            apply(Redaction::Url, &json!("192.0.2.10:443")),
            json!("192.0.2.10:443")
        );
        assert_eq!(
            apply(Redaction::Url, &json!("upstream:http://u:p@proxy:3128")),
            json!("upstream:http://proxy:3128")
        );
    }

    #[test]
    fn a_cookie_keeps_names_and_references_values() {
        assert_eq!(
            apply(Redaction::Cookie, &json!("sid=abc; theme=dark")),
            json!([{"name": "sid", "value": r("abc")}, {"name": "theme", "value": r("dark")}])
        );
    }

    #[test]
    fn a_non_string_value_is_never_kept_by_a_value_class() {
        assert_eq!(apply(Redaction::Header, &json!(42)), r("42"));
        assert_eq!(
            apply(Redaction::Body, &json!({"k": "v"})),
            r(r#"{"k":"v"}"#)
        );
        assert_eq!(apply(Redaction::Url, &json!(412)), json!(412));
        assert_eq!(apply(Redaction::Kept, &json!(7)), json!(7));
        assert_eq!(apply(Redaction::Set, &Value::Null), Value::Null);
    }

    fn rule(kind: &str, args: &Value, remove: bool) -> Value {
        let siblings = json!({"kind": kind, "remove": remove});
        let Value::Object(siblings) = siblings else {
            unreachable!()
        };
        apply_in(Redaction::RuleArgs, args, &siblings)
    }

    #[test]
    fn rule_arguments_are_recorded_by_the_rules_kind() {
        // set-header: the name kept, the value a reference whatever the name.
        assert_eq!(
            rule("set-header", &json!(["Authorization: Bearer S1"]), false),
            json!([{"name": "Authorization", "value": r("Bearer S1")}])
        );
        // set-header --remove: a name alone, kept.
        assert_eq!(
            rule("set-header", &json!(["X-Debug"]), true),
            json!([{"name": "X-Debug"}])
        );
        // A bare word without --remove is refused by the engine; recorded as
        // a reference all the same.
        assert_eq!(rule("set-header", &json!(["S2"]), false), json!([r("S2")]));
        // replace: the pattern and the replacement are references.
        assert_eq!(
            rule("replace", &json!(["S3", "S4"]), false),
            json!([r("S3"), r("S4")])
        );
        // map-remote: a URL as Url records it.
        assert_eq!(
            rule(
                "map-remote",
                &json!(["http://u:S5@h:8080/p?token=S6"]),
                false
            ),
            json!(["http://h:8080/p?token=[REDACTED]"])
        );
        // map-local: the file kept.
        assert_eq!(
            rule("map-local", &json!(["fixtures/a.json"]), false),
            json!(["fixtures/a.json"])
        );
        // block takes no words; a word given anyway is a reference, as is
        // every word after the first of any kind and every word of a kind
        // the record does not know.
        assert_eq!(rule("block", &json!(["S7"]), false), json!([r("S7")]));
        assert_eq!(
            rule("map-local", &json!(["f", "S8"]), false),
            json!(["f", r("S8")])
        );
        assert_eq!(rule("later-kind", &json!(["S9"]), false), json!([r("S9")]));
        assert_eq!(
            apply(Redaction::RuleArgs, &json!(["a: b"])),
            json!([r("a: b")])
        );
        // Not a list: a reference; absent stays absent.
        assert_eq!(rule("set-header", &json!("X: S1"), false), r("X: S1"));
        assert_eq!(rule("replace", &Value::Null, false), Value::Null);
    }

    #[test]
    fn a_command_line_keeps_the_program_and_references_every_later_word() {
        assert_eq!(
            apply(
                Redaction::Program,
                &json!(["curl", "-H", "Authorization: Bearer S1", "https://h/p"])
            ),
            json!([
                "curl",
                r("-H"),
                r("Authorization: Bearer S1"),
                r("https://h/p")
            ])
        );
        // A first word with white space is not a program name.
        assert_eq!(
            apply(Redaction::Program, &json!(["curl -u bob:S2"])),
            json!([r("curl -u bob:S2")])
        );
        assert_eq!(apply(Redaction::Program, &json!([])), json!([]));
        assert_eq!(apply(Redaction::Program, &json!("curl S3")), r("curl S3"));
        assert_eq!(apply(Redaction::Program, &json!([7])), json!([r("7")]));
        // Free words: every one a reference.
        assert_eq!(
            apply(Redaction::Words, &json!(["https://h/p?token=S4", "x"])),
            json!([r("https://h/p?token=S4"), r("x")])
        );
    }

    #[test]
    fn script_argument_names_get_the_built_in_classes() {
        assert_eq!(class_by_name("Header"), Some(Redaction::Header));
        assert_eq!(class_by_name("url"), Some(Redaction::Url));
        assert_eq!(class_by_name("body"), Some(Redaction::Body));
        assert_eq!(class_by_name("limit"), None);
    }

    /// The weakest class each value kind may be recorded by: an argument
    /// that accepts a filter is recorded by the filter rule (which also
    /// cleans the URLs in its terms), one that accepts a URL by the URL rule
    /// or the filter rule.
    fn needed(kind: &str) -> Option<&'static [Redaction]> {
        match kind {
            "FILTER" => Some(&[Redaction::Filter]),
            "URL" => Some(&[Redaction::Url, Redaction::Filter]),
            _ => None,
        }
    }

    #[test]
    fn no_argument_that_takes_a_url_or_a_filter_is_classed_weaker() {
        let mut weak = Vec::new();
        for info in crate::commands::all().expect("the registry") {
            for arg in info.args() {
                for kind in arg.value_name.split('|') {
                    let Some(ok) = needed(kind.trim()) else {
                        continue;
                    };
                    if !arg.redaction.is_some_and(|c| ok.contains(&c)) {
                        weak.push(format!(
                            "{} --{} ({}): {:?}",
                            info.name(),
                            arg.long,
                            arg.value_name,
                            arg.redaction
                        ));
                    }
                }
            }
        }
        assert!(
            weak.is_empty(),
            "an argument that accepts a URL or a FILTER must be classed `url` or `filter` (a filter by `filter`): {weak:#?}"
        );
    }

    #[test]
    fn every_url_in_a_value_loses_its_user_information_a_username_alone_too() {
        for (text, clean) in [
            (
                "url:http://public.example/* or url:http://sensitive-user@private.example/*",
                "url:http://public.example/* or url:http://private.example/*",
            ),
            (
                "url:\"http://sensitive-user@private.example/a b\" host:x.test",
                "url:\"http://private.example/a b\" host:x.test",
            ),
            (
                "url:http://a:pw@one.test/?next=http://sensitive-user@two.test/",
                "url:http://one.test/?next=http://two.test/",
            ),
        ] {
            let got = filter_for_record(text);
            assert_eq!(got, clean, "{text}");
            assert!(
                !got.contains("sensitive-user") && !got.contains("pw@"),
                "{got}"
            );
        }
        assert_eq!(
            url_for_record("http://sensitive-user@private.example/p"),
            "http://private.example/p"
        );
        // A plain flow id and a plain URL are not changed.
        assert_eq!(filter_for_record("42"), "42");
        assert_eq!(url_for_record("http://h.test/a"), "http://h.test/a");
    }

    /// bn-3o32: the recorder splits terms with the filter lexer, which reads
    /// every white space character as a boundary: a later URL term after a
    /// tab, a carriage return, a newline or a Unicode space is a term of its
    /// own, recorded by the URL rules.
    #[test]
    fn terms_are_split_at_every_white_space_the_lexer_splits_at() {
        for gap in ["\t", "\r", "\n", "\u{2003}", "\u{00a0}", " \t "] {
            for name in ["session_id", "signature", "api_key"] {
                let text = format!(
                    "url:http://a.test/?q=x{gap}url:http://b.test/?{name}=OPAQUEmarker9{gap}host:c.test"
                );
                let got = filter_for_record(&text);
                assert!(!got.contains("OPAQUEmarker9"), "{gap:?} {name}: {got:?}");
                assert!(
                    got.contains("host:c.test") && got.contains("q=x"),
                    "{got:?}"
                );
            }
        }
        // A username alone after such a gap too.
        let got = filter_for_record("url:http://a.test/\u{2003}url:http://U-only@b.test/");
        assert_eq!(got, "url:http://a.test/\u{2003}url:http://b.test/");
        // A value that does not lex is withheld, not recorded as it stands.
        assert_eq!(filter_for_record("url:\"http://a.test/?token=X"), WITHHELD);
    }

    /// bn-13yf: free text quoting a typed value keeps its words and loses
    /// the credentials: user information (a username alone too), values
    /// under sensitive names inside and outside a URL, a credential
    /// header's value, and secret formats under any name.
    #[test]
    fn a_message_loses_every_credential_it_quotes_and_keeps_its_words() {
        let akia = "AKIAM13YFMARKQ7Z3X9W";
        for (text, gone) in [
            (
                "`http://bob:M1pw@h.test/a?token=M2tok&q=1` is not a URL teapot can send to: user information (user@host) is not sent".to_owned(),
                vec!["M1pw", "bob", "M2tok"],
            ),
            ("no session named http://M3user@h.test/".to_owned(), vec!["M3user"]),
            (format!("unexpected word `ref={akia}`"), vec![akia]),
            ("--set query:session_id=M4sid: unknown".to_owned(), vec!["M4sid"]),
            ("bad value token=M5tok, see help".to_owned(), vec!["M5tok"]),
            ("--header 'X-Api-Key: M6key' is refused".to_owned(), vec!["M6key"]),
            ("--header Authorization: Basic M7b".to_owned(), vec!["M7b"]),
            ("see \"http://u:M8pw@h.test/x\"".to_owned(), vec!["M8pw"]),
            ("path /a?api_key=M9k&x=1 is wrong".to_owned(), vec!["M9k"]),
            ("{{secret:M10val with no end".to_owned(), vec!["M10val"]),
            ("`//bob:M11pw@h.test/x?token=M12t` is bad".to_owned(), vec!["M11pw", "bob", "M12t"]),
            ("redirected to //M13user@h.test/ now".to_owned(), vec!["M13user"]),
            ("(see '//M14user@h.test/')".to_owned(), vec!["M14user"]),
        ] {
            let got = message_for_record(&text);
            for marker in gone {
                assert!(!got.contains(marker), "{text:?} -> {got:?}");
            }
            assert_eq!(message_for_record(&got), got, "idempotent: {got:?}");
        }
        // The words that carry no credential stay as they were.
        for kept in [
            "there is no session named alice; nothing was sent",
            "macro `login` has steps 1 to 3",
            "flow 412 is not a WebSocket flow",
            "`http://h.test/a?q=1` is not in scope",
            "step 2 uses {{secret:alice.password}}, and h is not an origin",
            "--set json:items[0].qty=2: no such key",
            "Usage: teapot flows list [OPTIONS] [FILTER]...\n\nFor more information, try '--help'.",
        ] {
            assert_eq!(message_for_record(kept), kept);
        }
        // bn-13yf round 8: one predicate for every form: `session` is a
        // sensitive name, so prose that reads as `session: value` is
        // withheld too (fail closed beats pretty).
        assert_eq!(
            message_for_record("the session: alice"),
            "the session: [REDACTED]"
        );
        assert_eq!(
            message_for_record("http://bob:pw@h.test/?token=T&q=1 failed"),
            "http://h.test/?token=[REDACTED]&q=1 failed"
        );
    }

    /// bn-13yf: a credential header is found at the first colon of a word,
    /// with no white space after it, in any case, quoted as JSON or not;
    /// a cookie keeps its name and a `Set-Cookie` its attributes
    /// (TESTMARKER-13yf-header-no-space).
    #[test]
    fn a_credential_header_with_no_space_loses_its_value() {
        for (text, gone) in [
            ("flows show 1 Cookie:sid=N1ck", vec!["N1ck"]),
            ("Set-Cookie:sid=N2sc;Path=/", vec!["N2sc"]),
            ("Authorization:N3au is refused", vec!["N3au"]),
            ("authorization:Basic N4b", vec!["N4b"]),
            ("PROXY-AUTHORIZATION:Bearer N5p", vec!["N5p"]),
            ("X-Api-Key:N6k", vec!["N6k"]),
            ("x-session-token:N7t,", vec!["N7t"]),
            ("COOKIE:a=N8a; b=N9b", vec!["N8a", "N9b"]),
            ("cookie: a=N10a; b=N11b", vec!["N10a", "N11b"]),
            (r#"{"Cookie":"sid=N12j"}"#, vec!["N12j"]),
            (
                r#"{"Cookie": "sid=N13j; other=N14o"}"#,
                vec!["N13j", "N14o"],
            ),
            (r#"{"Authorization":"N15j"}"#, vec!["N15j"]),
            ("`Cookie:N16bare`", vec!["N16bare"]),
        ] {
            let got = message_for_record(text);
            for marker in gone {
                assert!(!got.contains(marker), "{text:?} -> {got:?}");
            }
            assert_eq!(message_for_record(&got), got, "idempotent: {got:?}");
        }
        assert_eq!(
            message_for_record("Set-Cookie:sid=N17;Path=/;HttpOnly; Max-Age=60"),
            "Set-Cookie:sid=[REDACTED];Path=/;HttpOnly; Max-Age=60"
        );
        assert_eq!(
            message_for_record("flows show 1 Cookie:sid=N18; lang=en then more"),
            "flows show 1 Cookie:sid=[REDACTED]; lang=[REDACTED]"
        );
        assert_eq!(
            message_for_record("Authorization:Basic N19 failed"),
            "Authorization:Basic [REDACTED]"
        );
        // A word with a colon that names no credential header is kept.
        for kept in [
            "host:h.test is out of scope",
            "step 3: no match",
            "url:http://h.test/a",
        ] {
            assert_eq!(message_for_record(kept), kept);
        }
    }

    /// bn-13yf: an `Authorization` value keeps its scheme and loses every
    /// word and parameter after it, to the end of the line, of the quote it
    /// stands in, or of the text (TESTMARKER-13yf-auth-params).
    #[test]
    fn an_authorization_value_loses_every_parameter_after_its_scheme() {
        let digest = r#"Digest username="A1u", realm="A2r", nonce="A3n", uri="/a", response="A4p", qop=auth, nc=00000001, cnonce="A5c""#;
        let markers = ["A1u", "A2r", "A3n", "A4p", "A5c", "00000001"];
        let aws = "AWS4-HMAC-SHA256 Credential=A6k/20261203/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=A7s";
        for (text, gone, rest) in [
            (format!("Authorization: {digest}"), &markers[..], ""),
            (format!("Authorization:{digest}"), &markers[..], ""),
            // bn-13yf round 10: a line that is no new field continues the
            // value (fail closed); a new field ends it.
            (
                format!("bad header Authorization: {digest}\nnext line"),
                &["A1u", "A5c", "next line"][..],
                "",
            ),
            (
                format!("bad header Authorization: {digest}\nAccept: x"),
                &markers[..],
                "\nAccept: x",
            ),
            (
                format!("--header 'Proxy-Authorization: {digest}' is refused"),
                &markers[..],
                "' is refused",
            ),
            (
                format!(
                    "{{\"Authorization\":\"{}\",\"x\":1}}",
                    digest.replace('"', "\\\"")
                ),
                &markers[..],
                "\",\"x\":1}",
            ),
            (
                format!("Authorization: {aws}"),
                &["A6k", "A7s", "x-amz-date"][..],
                "",
            ),
            (
                "authorization: Negotiate A8t A9t A10t".to_owned(),
                &["A8t", "A9t", "A10t"][..],
                "",
            ),
            (
                "Authorization: A11t, A12t".to_owned(),
                &["A11t", "A12t"][..],
                "",
            ),
        ] {
            let got = message_for_record(&text);
            for marker in gone {
                assert!(!got.contains(marker), "{text:?} -> {got:?}");
            }
            assert!(got.ends_with(rest), "{text:?} -> {got:?}");
            assert_eq!(message_for_record(&got), got, "idempotent: {got:?}");
        }
        assert_eq!(
            message_for_record(&format!("Authorization: {digest}")),
            "Authorization: Digest [REDACTED]"
        );
        assert_eq!(
            message_for_record(&format!("Authorization:{aws}")),
            "Authorization:AWS4-HMAC-SHA256 [REDACTED]"
        );
        let got = unclassed(&serde_json::json!(format!("Authorization: {digest}")));
        let text = got.to_string();
        for marker in markers {
            assert!(!text.contains(marker), "{text}");
        }
    }

    /// bn-13yf: a credential header and its value are one field and value
    /// pair however they are written: compact or pretty JSON, a space before
    /// the colon, single quotes, `=` after a quoted name, an escaped quote in
    /// the value; a quote that never closes withholds to the end of the text
    /// (TESTMARKER-13yf-header-pair).
    #[test]
    fn a_credential_header_pair_is_found_in_any_shape() {
        let digest = r#"Digest username=\"P1u\", realm=\"P2r\", nonce=\"P3n\", uri=\"/a\", response=\"P4p\""#;
        let digest_plain = "Digest username=P1u, realm=P2r, nonce=P3n, response=P4p";
        let sigv4 = "AWS4-HMAC-SHA256 Credential=P5k/20261203/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=P6s";
        let markers = ["P1u", "P2r", "P3n", "P4p", "P5k", "P6s", "x-amz-date"];
        let cases = [
            format!(r#"{{"Authorization":"{digest}","x":1}}"#),
            format!(r#"{{"Authorization" : "{digest_plain}"}}"#),
            format!(r#"{{"Authorization": "{digest_plain}"}}"#),
            format!("{{\n  \"Authorization\": \"{digest}\",\n  \"x\": 1\n}}"),
            format!("{{\n  \"Proxy-Authorization\" :\t\"{sigv4}\"\n}}"),
            format!("Authorization : {digest_plain}"),
            format!("Authorization :{sigv4}"),
            format!("'Authorization': '{digest_plain}' then"),
            format!("'authorization'='{sigv4}'"),
            format!("unexpected word `Authorization : {digest_plain}` here"),
            r#"{"Authorization": "Digest realm=\"P2r\\\" nonce=P3n\", response=\"P4p\"", "y": "kept"}"#
                .to_owned(),
            format!(r#"{{"Authorization": "{digest_plain}"#),
            format!("`Authorization: {sigv4}"),
            r#""X-Api-Key" : "P1u P2r""#.to_owned(),
            // JSON shown inside a quoted, escaped string (a Debug name), whole
            // and cut inside its value.
            format!(r#"session name "{{\"Authorization\" : \"{digest_plain}\"}}" is not valid"#),
            format!(r#"session name "{{\"Authorization\":\"{digest_plain}" is not valid"#),
            format!(r#"name "\"Proxy-Authorization: {sigv4}\" x" is bad"#),
            // An escaped quote inside the value, shown inside a quoted string.
            format!(
                "{:?}",
                r#"{"Authorization": "Digest realm=\"P2r\" nonce=P3n, response=\"P4p\"", "y": 1}"#
            ),
            r#"{"Cookie" : "a=P1u; b=P2r", "Set-Cookie": "s=P3n; Path=/"}"#.to_owned(),
        ];
        for text in &cases {
            let got = message_for_record(text);
            for marker in markers {
                assert!(!got.contains(marker), "{text:?} -> {got:?}");
            }
            assert_eq!(message_for_record(&got), got, "idempotent: {got:?}");
        }
        assert_eq!(
            message_for_record(&format!(
                r#"{{"Authorization" : "{digest_plain}", "x": 1}}"#
            )),
            r#"{"Authorization" : "Digest [REDACTED]", "x": 1}"#
        );
        assert_eq!(
            message_for_record(&format!(
                "{{\n  \"Authorization\": \"{sigv4}\",\n  \"x\": 1\n}}"
            )),
            "{\n  \"Authorization\": \"AWS4-HMAC-SHA256 [REDACTED]\",\n  \"x\": 1\n}"
        );
        assert_eq!(
            message_for_record(&format!(
                r#"session name "{{\"Authorization\" : \"{digest_plain}\"}}" is not valid"#
            )),
            r#"session name "{\"Authorization\" : \"Digest [REDACTED]\"}" is not valid"#
        );
        // A quote that never closes: withheld to the end of the text,
        // whole (th-1p6cny: a part not proven closed).
        assert_eq!(
            message_for_record(&format!("{{\"Authorization\": \"{digest_plain}\nmore P1u")),
            "{\"Authorization\": [REDACTED]"
        );
    }

    /// bn-13yf: every layer that compares a name with a list reads a quoted
    /// key decoded, never as written, and takes a key that does not decode
    /// cleanly for a secret one. A new layer goes in `layers` and meets the
    /// same corpus (TESTMARKER-13yf-every-layer).
    #[test]
    fn every_layer_reads_a_quoted_key_decoded() {
        type Layer<'a> = &'a dyn Fn(&str) -> Vec<std::ops::Range<usize>>;
        let r = Redactor::standard();
        let headers = |t: &str| -> Vec<std::ops::Range<usize>> {
            header_pairs(&r, t).into_iter().map(|p| p.value).collect()
        };
        let params = |t: &str| secret_params(&r, t, false);
        let layers: [(&str, Layer<'_>); 2] =
            [("header_pairs", &headers), ("secret_params", &params)];
        let caught = |layer: Layer<'_>, text: &str| {
            layer(text).iter().any(|v| text[v.clone()].contains("V1"))
        };
        // Each key spelled with its escapes: a `\u` for its first letter
        // (lower hex) and for a later one (upper hex), in double quotes,
        // single quotes, and JSON shown inside a quoted string.
        let spellings = |key: &str| -> Vec<String> {
            let mut chars: Vec<char> = key.chars().collect();
            let first = format!("\\u{:04x}{}", chars[0] as u32, &key[1..]);
            let last = chars.pop().expect("a letter");
            let later = format!("{}\\u{:04X}", chars.iter().collect::<String>(), last as u32);
            let mut out = Vec::new();
            for name in [key.to_owned(), first, later] {
                out.push(format!(r#"{{"{name}": "V1", "x": 1}}"#));
                out.push(format!(r#"{{"{name}" :"V1"}}"#));
                out.push(format!("'{name}': 'V1'"));
                out.push(format!("{:?}", format!(r#"{{"{name}": "V1"}}"#)));
                // bn-13yf round 8: any JSON white space, across lines,
                // between the key, the separator and the value.
                out.push(format!("{{\"{name}\"\n:\n\"V1\"}}"));
                out.push(format!("{{\"{name}\"\r\n:\r\n\"V1\"}}"));
                out.push(format!("{{\"{name}\"\t:\t\"V1\"}}"));
                out.push(format!("{{\n  \"{name}\":\n    \"V1\"\n}}"));
                out.push(format!("'{name}'\n=\n'V1'"));
                out.push(format!("{:?}", format!("{{\"{name}\"\n:\n\"V1\"}}")));
            }
            out
        };
        let corpus = [
            "password",
            "token",
            "secret",
            "api_key",
            "Authorization",
            "Cookie",
        ];
        let mut caught_keys = Vec::new();
        for (layer_name, layer) in layers {
            for key in corpus {
                if !caught(layer, &format!(r#"{{"{key}": "V1"}}"#)) {
                    continue;
                }
                caught_keys.push((layer_name, key));
                for text in spellings(key) {
                    assert!(caught(layer, &text), "{layer_name} misses {text}");
                }
            }
            lookalikes_are_read_as_their_name(layer_name, &|t| caught(layer, t));
            // A key that does not decode cleanly is secret in every layer.
            for name in [
                r"pass\qword",
                r"to\ud800ken",
                r"na\u200bme",
                r"na\u00ADme",
                r"na\u0001me",
                r"x\u00",
            ] {
                let text = format!(r#"{{"{name}": "V1"}}"#);
                assert!(caught(layer, &text), "{layer_name} misses {text}");
            }
            // A key over the cap is secret in every layer, sensitive word or
            // none, across lines too: never skipped.
            for name in [format!("password{}", "x".repeat(300)), "plain".repeat(60)] {
                for text in [
                    format!(r#"{{"{name}": "V1"}}"#),
                    format!("{{\"{name}\"\n:\n\"V1\"}}"),
                    format!("{:?}", format!(r#"{{"{name}": "V1"}}"#)),
                ] {
                    assert!(caught(layer, &text), "{layer_name} misses {text}");
                }
            }
        }
        // Each layer reads the keys it is for: the headers, and every name.
        for key in ["Authorization", "Cookie"] {
            assert!(
                caught_keys.contains(&("header_pairs", key)),
                "{caught_keys:?}"
            );
        }
        for key in corpus {
            assert!(
                caught_keys.contains(&("secret_params", key)),
                "{caught_keys:?}"
            );
        }
        // And through the recorder: no spelling leaves its value.
        for key in corpus {
            for text in spellings(key) {
                let got = message_for_record(&text.replace("V1", "OPAQUE-V1"));
                assert!(!got.contains("OPAQUE-V1"), "{text} -> {got}");
            }
        }
    }

    /// bn-13yf round 14, for [`every_layer_reads_a_quoted_key_decoded`]:
    /// a lookalike of a name the layer reads is read as that name; a
    /// different non-ASCII name is not.
    fn lookalikes_are_read_as_their_name(layer_name: &str, caught: &dyn Fn(&str) -> bool) {
        // bn-13yf round 14: a key that decodes to a lookalike of a
        // secret name (Cyrillic letters, an emoji inside) is judged by
        // the name it imitates: secret in every layer.
        for (plain, name) in [
            ("password", r"pa\u0455sword"),
            ("token", r"t\u043eken"),
            ("token", r"tok\ud83d\ude00en"),
            ("Authorization", r"Authorizati\u043en"),
            ("Cookie", r"C\u043eokie"),
        ] {
            if !caught(&format!(r#"{{"{plain}": "V1"}}"#)) {
                continue;
            }
            let text = format!(r#"{{"{name}": "V1"}}"#);
            assert!(caught(&text), "{layer_name} misses {text}");
        }
        // A different non-ASCII name is another name: its value is
        // kept (the lookalike rule widens no further).
        for name in [r"\u0438\u043c\u044f", "na\u{e9}me", "caf\u{e9}"] {
            let text = format!(r#"{{"{name}": "V1"}}"#);
            assert!(!caught(&text), "{layer_name} widens to {text}");
        }
    }

    /// bn-13yf: a quoted field name is read with its JSON escapes decoded
    /// (`\u` at any position, either case of hex); a name whose escapes do
    /// not decode cleanly, or decode to a control or non-ASCII character,
    /// is taken for a credential header (TESTMARKER-13yf-escaped-name).
    #[test]
    fn an_escaped_header_name_is_decoded_or_fails_closed() {
        let value = "Digest realm=E1r, nonce=E2n, response=E3p";
        let markers = ["E1r", "E2n", "E3p"];
        for name in [
            r"Authorization",
            r"authorization",
            r"Authorization",
            r"Authorization",
            r"Authorization",
            r"AUTHORIZATION",
            r"Proxy-Authorization",
            r"Cookie",
            r"X-Api-Key",
            // Lookalikes (bn-13yf round 14: judged by the name they
            // imitate): a Cyrillic `o`, fullwidth letters, an emoji inside.
            r"Authorizati\u043en",
            r"\uFF21uthorization",
            r"Auth\ud83d\ude00orization",
            // An invisible character: a name that hides a character is not
            // read.
            r"Auth\u200borization",
            r"Authorization\ufeff",
            // An unpaired surrogate, an escape JSON has not got, a cut one.
            r"Auth\ud83dorization",
            r"Auth\x6frization",
            r"Auth\u06",
            // A control character.
            r"Authoriz\u0000ation",
        ] {
            for text in [
                format!(r#"{{"{name}" : "{value}", "x": 1}}"#),
                format!(r#"{{"{name}":"{value}"}}"#),
                format!("'{name}': '{value}'"),
                format!("{:?}", format!(r#"{{"{name}": "{value}"}}"#)),
            ] {
                let got = message_for_record(&text);
                for marker in markers {
                    assert!(!got.contains(marker), "{text:?} -> {got:?}");
                }
                assert_eq!(message_for_record(&got), got, "idempotent: {got:?}");
            }
        }
        // Decoded to Authorization: the scheme is kept.
        assert_eq!(
            message_for_record(&format!(r#"{{"Authorization" : "{value}"}}"#)),
            r#"{"Authorization" : "Digest [REDACTED]"}"#
        );
        // bn-13yf round 14: a different non-ASCII name (its projection
        // names no credential header) keeps its value.
        for name in [r"\u0438\u043c\u044f", r"caf\u00e9", r"\u540d\u524d"] {
            let text = format!(r#"{{"{name}": "keep-me"}}"#);
            assert_eq!(message_for_record(&text), text);
        }
        // A quoted name with an escape that decodes to a neutral name is kept.
        assert_eq!(
            message_for_record(r#"{"name": "alice"}"#),
            r#"{"name": "alice"}"#
        );
    }

    /// bn-13yf: a value under a secret name is withheld wherever it stands,
    /// with no header around it: Digest parameters where an authentication
    /// value is quoted, `SigV4` `Credential` and `Signature`, `OAuth`
    /// signatures and tokens, secrets and passwords, as `key=value` or
    /// `key: value`, quoted or not (TESTMARKER-13yf-secret-params).
    #[test]
    fn a_secret_parameter_is_withheld_with_no_header_around_it() {
        for (text, gone) in [
            (
                r#"bad value Digest username="S1u", realm="S2 r", nonce="S3n", uri="/a", response="S4p", opaque="S5o", qop=auth, nc=00000001, cnonce="S6c""#,
                &["S1u", "S2 r", "S3n", "S4p", "S5o", "S6c"][..],
            ),
            (
                "realm=S2r, nonce=S3n, response=S4p",
                &["S2r", "S3n", "S4p"][..],
            ),
            (
                "AWS4-HMAC-SHA256 Credential=S7k/20261203/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=S8s",
                &["S7k", "S8s"][..],
            ),
            ("oauth_signature=S9s&oauth_token=S10t", &["S9s", "S10t"][..]),
            (
                r#"{"client_secret": "S11c", "refresh_token":"S12r"}"#,
                &["S11c", "S12r"][..],
            ),
            ("password: S13p and id_token: S14i", &["S13p", "S14i"][..]),
            (
                "'access_token'='S15a' SIG=S16s apikey=S17k",
                &["S15a", "S16s", "S17k"][..],
            ),
            // Shown inside a quoted string, and cut inside a value.
            (
                r#"name "Digest username=\"S18u\", realm=\"S19r\"" is bad"#,
                &["S18u", "S19r"][..],
            ),
            (r#"name "Digest username=\"S20u..." is bad"#, &["S20u"][..]),
        ] {
            let got = message_for_record(text);
            for marker in gone {
                assert!(!got.contains(marker), "{text:?} -> {got:?}");
            }
            assert_eq!(message_for_record(&got), got, "idempotent: {got:?}");
        }
        assert_eq!(
            message_for_record("Digest realm=\"S2r\", nonce=S3n, qop=auth"),
            "Digest realm=\"[REDACTED]\", nonce=[REDACTED], qop=auth"
        );
        // Outside an authentication value, these names are prose.
        for kept in [
            "the response: 200",
            "no realm named main",
            "username alice is not known",
        ] {
            assert_eq!(message_for_record(kept), kept);
        }
    }

    /// bn-13yf: an argument with no class is recorded as a message, so a
    /// credential header typed with no space never reaches the audit log
    /// (TESTMARKER-13yf-unclassed-header).
    #[test]
    fn an_unclassed_argument_loses_a_no_space_credential_header() {
        let got = unclassed(&serde_json::json!([
            "Cookie:sid=U1ck",
            "Set-Cookie:sid=U2sc;Path=/",
            "Authorization:U3au",
            "X-Api-Key:U4k",
        ]));
        let text = got.to_string();
        for marker in ["U1ck", "U2sc", "U3au", "U4k"] {
            assert!(!text.contains(marker), "{text}");
        }
        // A list is one text: a change withholds every element, the count
        // kept.
        assert_eq!(
            got,
            json!([WITHHELD, WITHHELD, WITHHELD, WITHHELD]),
            "{text}"
        );
        // A list with nothing to record is kept element by element.
        let kept = json!(["alpha", "beta", 3]);
        assert_eq!(unclassed(&kept), kept);
    }

    /// bn-13yf: a credential split across the elements of a list with no
    /// class (`Bearer` and its token, a Digest answer word by word) is
    /// withheld whole (TESTMARKER-13yf-unclassed-list).
    /// TESTMARKER-13yf-one-predicate: every name of the Redactor's own
    /// exact-name list, read from the list (so the sets cannot drift), is
    /// withheld as `k=v`, `k: v` and `"k": "v"`, spelled with `_` or `-`.
    #[test]
    fn every_sensitive_name_is_withheld_in_every_form() {
        for name in teapot_core::redact::sensitive_exact_names() {
            for spelled in [name.to_string(), name.replace('_', "-")] {
                for text in [
                    format!("{spelled}=W13val"),
                    format!("{spelled}: W13val"),
                    format!("bad line {spelled}: W13val here"),
                    format!("{{\"{spelled}\": \"W13val\"}}"),
                ] {
                    let got = message_for_record(&text);
                    assert!(!got.contains("W13val"), "{text} -> {got}");
                }
            }
        }
    }

    /// bn-13yf round 9: a quoted key with JSON white space across lines
    /// around its separator, a value on the next line, and a key over the
    /// cap (sensitive word or none): every value withheld by the recorder
    /// (TESTMARKER-13yf-wide-key).
    #[test]
    fn a_quoted_key_across_lines_or_over_the_cap_loses_its_value() {
        let long_secret = format!("password{}", "x".repeat(300));
        let long_plain = "plain".repeat(60);
        for text in [
            "{\"password\"\n:\n\"W9a\"}".to_owned(),
            "{\"token\"\r\n:\r\n\"W9a\"}".to_owned(),
            "{\"password\"\t:\t\"W9a\"}".to_owned(),
            "{\n  \"token\":\n    \"W9a\"\n}".to_owned(),
            "{\"password\":\nW9a}".to_owned(),
            format!("{{\"{long_secret}\": \"W9a\"}}"),
            format!("{{\"{long_plain}\": \"W9a\"}}"),
            format!("{{\"{long_plain}\"\n:\n\"W9a\"}}"),
            format!("{:?}", "{\"password\"\n:\n\"W9a\"}"),
            format!("{:?}", format!("{{\"{long_plain}\": \"W9a\"}}")),
        ] {
            let got = message_for_record(&text);
            assert!(!got.contains("W9a"), "{text:?} -> {got}");
        }
    }

    /// bn-13yf round 10: a credential header value continues across its
    /// line break (LF, CRLF, indented or not) up to a line that starts a
    /// new field or is blank (TESTMARKER-13yf-header-continued).
    #[test]
    fn a_credential_header_value_continues_on_the_next_line() {
        for text in [
            "Authorization: Bearer\nZ10tok",
            "Authorization: Bearer\r\nZ10tok",
            "Authorization: Bearer\n    Z10tok",
            "Authorization: Basic\nZ10tok",
            "Authorization: Basic\r\n\tZ10tok",
            "Proxy-Authorization: Bearer\nZ10tok",
            "Cookie:\nsid=Z10tok",
            "Authorization: Digest username=\"u\",\n  response=\"Z10tok\"",
        ] {
            let got = message_for_record(text);
            assert!(!got.contains("Z10tok"), "{text:?} -> {got}");
        }
        // The next field, and the text after a blank line, are kept.
        let got = message_for_record("Authorization: Bearer\nZ10tok\nAccept: text/html");
        assert!(
            !got.contains("Z10tok") && got.contains("Accept: text/html"),
            "{got}"
        );
        let got = message_for_record("Authorization: Bearer\nZ10tok\n\nsee the docs");
        assert!(
            !got.contains("Z10tok") && got.contains("see the docs"),
            "{got}"
        );
    }

    #[test]
    fn an_unclassed_list_is_recorded_as_one_text() {
        for list in [
            json!(["Bearer", "OPAQUE-TOKEN-W1"]),
            json!([
                "Digest",
                "username=W2u,",
                "realm=W3r,",
                "nonce=W4n,",
                "response=W5p"
            ]),
            json!(["http://W6user:W7pass@h.test/", "x"]),
            json!(["Authorization:", "Basic", "W8b"]),
        ] {
            let got = unclassed(&list);
            let n = list.as_array().map_or(0, Vec::len);
            assert_eq!(got, json!(vec![WITHHELD; n]), "{list}");
        }
    }

    /// bn-13yf: a value cut for a message is recorded first, so a cut never
    /// separates user information from its `@` nor an AWS key from its
    /// pattern.
    #[test]
    fn a_clipped_value_is_recorded_before_it_is_cut() {
        let long_user = format!("http://{}M1cut@h.test/", "u".repeat(60));
        let got = clipped_for_record(&long_user, 40);
        assert!(!got.contains('u'.to_string().repeat(10).as_str()), "{got}");
        assert!(!got.contains("M1cut"), "{got}");
        let key = "AKIAM13YFMARKQ7Z3X9W";
        let got = clipped_for_record(&format!("ref={key}"), 12);
        assert!(!got.contains("AKIAM13Y"), "{got}");
        assert_eq!(clipped_for_record("short", 10), "short");
        assert_eq!(clipped_for_record("abcdef", 3), "abc...");
    }

    #[test]
    fn a_project_path_is_recorded_before_it_is_added_to_a_line() {
        let clean = Recorded::path("/work/proj");
        assert!(!clean.changed() && clean.as_str() == "/work/proj");
        let secret = Recorded::path("/work/AKIAM3MARKQ7Z3X9W2V4/p");
        assert!(secret.changed() && !secret.as_str().contains("AKIAM3MARKQ7Z3X9W2V4"));
        let newline = Recorded::path("/work/a\nb");
        assert!(newline.changed() && newline.as_str() == WITHHELD);
    }

    /// bn-td0z: a `Location` that sends a person back after sign-in carries
    /// the URL it came from, percent-encoded, in a value of its own.
    #[test]
    fn a_url_nested_in_a_query_value_is_recorded_too() {
        let got = url_for_record(
            "/login?next=/a%3Ftoken%3DM2tok-1%26ref%3DAKIAM3MARKQ7Z3X9W2V4%26page%3D2&x=1",
        );
        assert!(
            !got.contains("M2tok-1") && !got.contains("AKIAM3MARKQ7Z3X9W2V4"),
            "{got}"
        );
        assert!(got.contains("page%3D2") && got.ends_with("&x=1"), "{got}");
        // Nothing to redact in it: as it was.
        assert_eq!(
            url_for_record("/login?next=/a%3Fpage%3D2"),
            "/login?next=/a%3Fpage%3D2"
        );
    }

    /// bn-td0z: every marker, plain and percent-encoded once, twice and
    /// three times in a query value, is recorded; a value past the bound is
    /// masked.
    #[test]
    fn nested_encoded_credentials_are_recorded_at_every_depth() {
        fn enc(text: &str) -> String {
            text.bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() {
                        char::from(b).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect()
        }
        let markers = [
            "M1user-5b9e3a7c1d",
            "M2token-2c8f6a4e0b",
            "AKIAM3MARKQ7Z3X9W2V4",
            "zq8Lw2vT0pOpaqueMarker",
        ];
        let inners = [
            "https://bob:M1user-5b9e3a7c1d@app.test/".to_owned(),
            "https://zq8Lw2vT0pOpaqueMarker@app.test/".to_owned(),
            "/a?token=M2token-2c8f6a4e0b".to_owned(),
            "AKIAM3MARKQ7Z3X9W2V4".to_owned(),
            "x&token=M2token-2c8f6a4e0b".to_owned(),
        ];
        for inner in &inners {
            let mut value = inner.clone();
            for layers in 1..=3 {
                value = enc(&value);
                let got = url_for_record(&format!("/login?next={value}&k=1"));
                for m in markers {
                    assert!(!got.contains(m), "{layers} layers of {inner}: {got}");
                    assert!(!got.contains(&enc(m)), "{layers} layers of {inner}: {got}");
                }
                assert!(got.ends_with("&k=1"), "{got}");
            }
            // Four layers: past the bound.
            let got = url_for_record(&format!("/login?next={}", enc(&value)));
            assert_eq!(got, "/login?next=[REDACTED]", "{inner}");
        }
    }

    #[test]
    fn text_for_record_records_the_urls_of_a_sentence() {
        let got =
            text_for_record("answered 401 at http://bob:M1pw@h.test/a?token=M2tok to it; stopped");
        assert!(!got.contains("M1pw") && !got.contains("M2tok"), "{got}");
        assert!(
            got.starts_with("answered 401 at http://h.test/a?token=")
                && got.ends_with(" to it; stopped"),
            "{got}"
        );
    }

    #[test]
    fn a_network_path_reference_is_recorded_like_a_url() {
        for input in [
            "//bob:M1pw@other.test/x?token=M2tok#f",
            "//M3user@other.test/x",
            "/login?next=%2F%2Fbob%3AM1pw%40other.test%2Fx%3Ftoken%3DM2tok",
            "/login?next=%252F%252FM3user%2540other.test%252F",
        ] {
            let got = url_for_record(input);
            for m in ["M1pw", "M2tok", "M3user"] {
                assert!(!got.contains(m), "{input}: {got}");
            }
        }
        assert_eq!(
            url_for_record("//bob:M1pw@other.test/x?a=1#f"),
            "//other.test/x?a=1#f"
        );
        let sentence = text_for_record("redirected to //bob:M1pw@other.test/x?token=M2tok now");
        assert!(
            !sentence.contains("M1pw") && !sentence.contains("M2tok"),
            "{sentence}"
        );
        assert!(sentence.ends_with(" now"), "{sentence}");
    }

    #[test]
    fn a_raw_url_in_a_query_or_fragment_value_is_recorded() {
        for input in [
            "/login?next=//bob:M1pw@other.test/x?token=M2tok",
            "/login?next=//M3user@other.test/x",
            "/login?q=1&to=https://M3user@other.test/x",
            "/p#//bob:M1pw@other.test/x",
            "/p?a=1#//M3user@other.test/",
        ] {
            let got = url_for_record(input);
            for m in ["M1pw", "M2tok", "M3user"] {
                assert!(!got.contains(m), "{input}: {got}");
            }
        }
        assert_eq!(url_for_record("/a//b@c/d?x=1"), "/a//b@c/d?x=1");
    }
}
