//! bn-2sga: the one recorder of free text (moved here from `teapot-api`'s
//! `registry::redaction`, bn-13yf), so the core's recorded evidence
//! ([`super::RecordedText`]) and every message the API records share it.
//!
//! [`message_for_record`] is the entry point. [`header_pairs`] and
//! [`secret_params`] are its layers, public so the API's tests can hold each
//! to the same corpus.

use super::scan::{self, End};
use super::{HeaderKind, Redactor, ascii_projection, mask_field, strip_userinfo, url_for_record};

/// What a withheld value becomes: the export mask.
const WITHHELD: &str = "[REDACTED]";

/// `text` with the user information removed from every URL in it.
fn without_userinfo(text: &str) -> String {
    String::from_utf8_lossy(&strip_userinfo(text.as_bytes())).into_owned()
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
pub struct HeaderPair {
    /// How its value is read.
    pub kind: HeaderKind,
    /// Where its name starts: the name and separator are written as they
    /// stand (`Authorization=` is no query word to mask).
    pub key: usize,
    /// The byte range of its value.
    pub value: std::ops::Range<usize>,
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
#[must_use]
pub fn header_pairs(redactor: &Redactor, text: &str) -> Vec<HeaderPair> {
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
            // th-29jt70: past the budget, the rest of the text from this
            // value on is withheld (fail closed).
            let held = reader.hold(
                2 * std::mem::size_of::<(HeaderPair, std::ops::Range<usize>)>()
                    + std::mem::size_of::<(std::ops::Range<usize>, std::ops::Range<usize>)>()
                    + scan::UNION_PER_SPAN,
            );
            let (range, extent) = if held {
                (value.range, value.extent)
            } else {
                (
                    value.range.start..bytes.len(),
                    value.range.start..bytes.len(),
                )
            };
            found.push((
                HeaderPair {
                    kind: if held { kind } else { HeaderKind::Word },
                    key: key.start,
                    value: range,
                },
                extent,
            ));
            if !held {
                break;
            }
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

/// The values of `text` under a secret name (bn-13yf).
///
/// Independent of any header: `name=value` or `name: value`, the name bare or quoted, the
/// value bare (to white space, `,`, `;`, `&` or a bracket) or quoted (to its
/// unescaped closing quote, or the end of the text). A secret name is one
/// the redactor's sensitive-name rules match (`token`, `password`,
/// `signature`, `credential`, `client_secret`, `api_key`, ...), or an
/// [`AUTH_PARAMS`] name where `auth` (the text quotes an authentication
/// value). A value that is a mask already masks to itself.
#[must_use]
pub fn secret_params(redactor: &Redactor, text: &str, auth: bool) -> Vec<std::ops::Range<usize>> {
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
            // th-29jt70: past the budget, the rest of the text from this
            // value on is withheld (fail closed).
            if !reader.hold(
                2 * std::mem::size_of::<(std::ops::Range<usize>, std::ops::Range<usize>)>()
                    + scan::UNION_PER_SPAN,
            ) {
                let rest = value.range.start..bytes.len();
                found.push((rest.clone(), rest));
                break;
            }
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
