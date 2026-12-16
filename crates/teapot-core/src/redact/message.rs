//! bn-2sga: the one recorder of free text (moved here from `teapot-api`'s
//! `registry::redaction`, bn-13yf), so the core's recorded evidence
//! ([`super::RecordedText`]) and every message the API records share it.
//!
//! [`message_for_record`] is the entry point. [`header_pairs`] and
//! [`secret_params`] are its layers, public so the API's tests can hold each
//! to the same corpus.
//!
//! # What is a value (bn-1mmnk)
//!
//! A value is text the message gives to a name. Every rule here that reads a
//! name before a colon or an `=` reads one: a credential header field
//! (`Cookie: a=1; b=2` as a cookie list, `Authorization: Basic v` to the end
//! of the field), a sensitive name written as a header line (`X-Api-Key: v`,
//! to the end of the field), any other sensitive name (`token=v`,
//! `session: v`, one word), a query-shaped word (`a=1&token=v`), and the
//! core's name rule ([`Redactor::text`]). Text cannot tell prose after a
//! sensitive name from a value (`the api-key: option` and `the api-key:
//! k3y`), so prose there is withheld (fail closed).
//!
//! A selector names a place and gives nothing, so none of those rules reads
//! it. A selector is teapot's own point grammar, recognised whole by
//! [`selectors`] or not at all (review cr-2pd8ut):
//!
//! - **Where.** Only at a word start: the start of the text or after white
//!   space, never inside a word or a value (a URL, a query, a JSON string,
//!   a cookie list, after `,` `=` `&` `?` `;` `/` or a quote). Either
//!   `--at`, then `=` or spaces, then the spec bare or in double quotes; or
//!   a point id (`p1:cookie:sid`). The rest of its word is closing
//!   punctuation only (`,` `.` `)` `?` `!`; after a closing quote also `:`
//!   `;`). A bare spec followed by `:` or `;` is no selector: the colon may
//!   start a header line (`--at header:authorization: Basic v`), the `;` a
//!   cookie list.
//! - **What.** The spec is one the point parser ([`Spec::parse`], the one
//!   `--at` uses, which reads a `p1:` id by the id's own grammar) accepts
//!   whole: a chain the parser refuses (`cookie:x>base64`, two
//!   encodings in a row, two steps with no encoding) is no selector.
//! - **Which bytes.** It is written back as it stood: the `--at` flag, its
//!   `=` or spaces and quotes, location and encoding words, and the names
//!   and paths the parser read as names. The parser takes a hand-written
//!   name as plain text (`cookie:sid=v` is the cookie `sid=v`), so a spec
//!   with a byte that ends a value in any reading (`=` `;` `&` `?` `%`,
//!   white space, a quote, a backslash, non-ASCII), or a `:` past each
//!   step's location (`header:authorization:Basic`), is no selector: what
//!   is written back is a name, never a value.
//!
//! A selector is held whole, with its `--at`, so where it stands as a value
//! (`token: --at cookie:x`, a quoted JSON value, a header field's value) it
//! is withheld with it; a mark that comes back glued to the text before it
//! makes the text read with no selector. The secret formats (a JWT, an AWS
//! key) are still masked in a selector, and user information is removed
//! before any of this.
//!
//! The error builders cite a spec in this grammar (`--at {spec:?}`,
//! `p1:` ids); a mark the builder passes would not reach the job end
//! messages, the macro texts, clap's errors and the other callers that
//! record plain text, so the grammar is the one mechanism. An error that
//! cites another name the user typed (a cookie, a header, a flag) puts no
//! colon after it (bn-3ih89): `the value of --cookie is not valid: ...`,
//! not `--cookie: ...`, whose reason the rules above withhold.
//!
//! [`hold_selectors`] is the one reading of selectors for every masker of
//! free text: this recorder and the TUI's log view (bn-3ih89).

use std::ops::Range;

use super::scan::{self, End};
use super::{HeaderKind, Redactor, ascii_projection, mask_field, strip_userinfo, url_for_record};
use crate::points::spec::{MAX_SPEC_LEN, Spec};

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
    hold_selectors(&cleaned, |marked| record(&redactor, marked))
        .unwrap_or_else(|| record(&redactor, &cleaned))
}

/// `text` masked by `mask` with each selector of it ([`selectors`]) held
/// out of `mask`'s rules, then written back (bn-1mmnk, bn-3ih89).
///
/// A selector is written back as it stood, with only the secret formats and
/// the secret of a `user:secret@host` token masked in it (module docs "What
/// is a value").
///
/// The one reading of selectors for every masker of free text: this
/// recorder ([`message_for_record`]) and the TUI's log view (bn-3ih89). Each
/// selector becomes a place mark (private-use characters, none of them a
/// name, a separator, a quote or white space to any rule) while `mask`
/// runs, so a selector where a value stands (`token: --at cookie:x`, a
/// quoted value, a header field) is masked with that value and is gone.
///
/// `None` when no selector is held, and the caller masks the text with no
/// selector: there is none, the text already holds a mark's character (fail
/// closed), or the marks did not come back whole, once each and at a word
/// start (a mark glued to the text before it was read inside a word).
pub fn hold_selectors(text: &str, mask: impl FnOnce(&str) -> String) -> Option<String> {
    if text.contains(is_mark_char) {
        return None;
    }
    let spans = selectors(text);
    if spans.is_empty() {
        return None;
    }
    let mut marked = String::with_capacity(text.len());
    let mut held = Vec::with_capacity(spans.len());
    let mut at = 0;
    for (i, span) in spans.into_iter().enumerate() {
        marked.push_str(&text[at..span.start]);
        push_mark(i, &mut marked);
        held.push(&text[span.clone()]);
        at = span.end;
    }
    marked.push_str(&text[at..]);
    unmark(&Redactor::standard(), &mask(&marked), &held)
}

/// [`message_for_record`] over `cleaned` (user information removed, secret
/// references shielded): the name rules, then the secret formats.
fn record(redactor: &Redactor, cleaned: &str) -> String {
    let mut out = String::with_capacity(cleaned.len());
    // bn-13yf: credential header values are found in the whole text first,
    // as field and value pairs (`Name: v`, `"Name" : "v"`, `'Name'='v'`),
    // before the text is split into words: a pair may span white space.
    let auth = auth_context(cleaned);
    let mut at = 0;
    for pair in header_pairs(redactor, cleaned) {
        // bn-13yf round 16: the name and separator are kept as written (a
        // `Authorization=` word read as a query would withhold the scheme).
        let key = pair.key.max(at).min(pair.value.start);
        record_free(redactor, &cleaned[at..key], auth, &mut out);
        out.push_str(&cleaned[key..pair.value.start]);
        write_header_value(pair.kind, &cleaned[pair.value.clone()], &mut out);
        at = pair.value.end;
    }
    record_free(redactor, &cleaned[at..], auth, &mut out);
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
        // bn-1mmnk: a mark is written as it is; the text around it in the
        // word is read as a word of its own.
        let mut piece = word;
        while let Some(open) = piece.find(MARK_OPEN) {
            record_word(redactor, &piece[..open], out);
            let close = piece[open..]
                .find(MARK_CLOSE)
                .map_or(piece.len(), |c| open + c + MARK_CLOSE.len_utf8());
            out.push_str(&piece[open..close]);
            piece = &piece[close..];
        }
        record_word(redactor, piece, out);
    }
}

/// One word of [`record_words`] (no white space, no place mark) written to
/// `out`: a URL or a query-shaped word by its rules, the rest kept.
fn record_word(redactor: &Redactor, word: &str, out: &mut String) {
    if word.is_empty() {
        return;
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
        let Some(kind) = header_line_kind(redactor, key.name.as_deref()) else {
            continue;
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

/// How free text gives the value of a key named `name` (decoded; `None` for
/// a quoted key that hides its name): as a header field's, to the end of
/// the field, or (`None`) not at all.
///
/// bn-13yf round 16: teapot-core's one header-kind decision. A field
/// (`Authorization`, `Cookie`, `Set-Cookie`, their lookalikes and suffix
/// forms) by its kind; another sensitive name written as a header line
/// (`X-Api-Key: v`) and a key that hides its name as [`HeaderKind::Word`],
/// withheld whole (fail closed). bn-13yf round 14: a non-ASCII name is
/// judged by the name it imitates ([`ascii_projection`]). The recorder's
/// pairs ([`header_pairs`]) and the TUI's log view read it (bn-3ih89).
#[must_use]
pub fn header_line_kind(redactor: &Redactor, name: Option<&str>) -> Option<HeaderKind> {
    let Some(name) = name else {
        return Some(HeaderKind::Word);
    };
    let projected;
    let name = if name.is_ascii() {
        name
    } else {
        projected = ascii_projection(name);
        &projected
    };
    match redactor.header_kind(name.as_bytes()) {
        kind if kind.is_field() => Some(kind),
        HeaderKind::Word if reads_as_header_line(name) => Some(HeaderKind::Word),
        _ => None,
    }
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

/// What opens a place mark: a selector held out of the name rules
/// ([`message_for_record`]). Private-use characters, none of them a name, a
/// separator, a quote or white space to any rule.
const MARK_OPEN: char = '\u{e001}';
/// What closes a place mark.
const MARK_CLOSE: char = '\u{e002}';
/// The digit 0 of a mark's number; 1 to 9 follow.
const MARK_ZERO: u32 = 0xe010;

/// Whether `c` is one a place mark is written with.
const fn is_mark_char(c: char) -> bool {
    matches!(c, '\u{e001}'..='\u{e01f}')
}

/// The place mark of the selector numbered `n` written to `out`.
fn push_mark(n: usize, out: &mut String) {
    out.push(MARK_OPEN);
    for d in n.to_string().bytes() {
        out.extend(char::from_u32(MARK_ZERO + u32::from(d - b'0')));
    }
    out.push(MARK_CLOSE);
}

/// `recorded` with each place mark written back as its selector, the secret
/// formats and the secret of a `user:secret@host` token masked in it. A mark withheld with a value is gone, and so is
/// its selector. `None` when a mark did not come through whole or comes
/// twice: the caller reads the text again with no selector.
///
/// Bounded by construction: each step takes a whole mark off the front of
/// what is left, and each selector is written at most once, so the result
/// is at most `recorded` and the held selectors (their formats masked) long.
fn unmark(redactor: &Redactor, recorded: &str, held: &[&str]) -> Option<String> {
    let mut out = String::with_capacity(recorded.len());
    let mut written = vec![false; held.len()];
    let mut rest = recorded;
    while let Some(at) = rest.find(is_mark_char) {
        out.push_str(&rest[..at]);
        // A selector stands at a word start only: a mark glued to what is
        // before it was read inside a word.
        if !(out.is_empty() || out.ends_with(char::is_whitespace)) {
            return None;
        }
        let mut chars = rest[at..].char_indices();
        if chars.next()?.1 != MARK_OPEN {
            return None;
        }
        let mut n = 0usize;
        let end = loop {
            let (i, c) = chars.next()?;
            if c == MARK_CLOSE {
                break at + i + c.len_utf8();
            }
            let d = (c as u32).checked_sub(MARK_ZERO).filter(|d| *d < 10)?;
            n = n.checked_mul(10)?.checked_add(d as usize)?;
        };
        let selector = held.get(n)?;
        if std::mem::replace(written.get_mut(n)?, true) {
            return None;
        }
        // The user information is removed before a recorded text is read
        // (a no-op there); the log view reads its text as it came.
        out.push_str(&String::from_utf8_lossy(
            &redactor.formats(&super::mask_userinfo(selector.as_bytes())),
        ));
        rest = &rest[end..];
    }
    out.push_str(rest);
    Some(out)
}

/// The byte ranges of the selectors in `text` (bn-1mmnk, module docs "What
/// is a value"): each `--at` with its spec, and each point id, in order.
///
/// A selector starts only at a word start (the start of the text or after
/// white space), never inside a word or a value, and the rest of its word
/// is closing punctuation. Its spec is one the point parser
/// ([`Spec::parse`]) accepts whole, written with name bytes only
/// ([`names_only`]).
#[must_use]
pub fn selectors(text: &str) -> Vec<Range<usize>> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let word_start = i == 0 || bytes[i - 1].is_ascii_whitespace();
        let end = if word_start {
            after_at_flag(text, i).or_else(|| point_id(text, i))
        } else {
            None
        };
        if let Some(end) = end {
            found.push(i..end);
            i = end;
        } else {
            i += 1;
        }
    }
    found
}

/// Where `--at SPEC` (or `--at=SPEC`, the spec bare or in double quotes)
/// that starts at `i` ends, when its spec is a selector.
fn after_at_flag(text: &str, i: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if !bytes[i..].starts_with(b"--at") {
        return None;
    }
    let mut k = i + "--at".len();
    match bytes.get(k)? {
        b'=' => k += 1,
        b' ' | b'\t' => {
            while matches!(bytes.get(k), Some(b' ' | b'\t')) {
                k += 1;
            }
        }
        _ => return None,
    }
    if bytes.get(k) == Some(&b'"') {
        // Bounded: a spec is at most `MAX_SPEC_LEN` bytes, so no search
        // runs further, and the whole scan stays linear in the text.
        let window = &bytes[k + 1..bytes.len().min(k + 2 + MAX_SPEC_LEN)];
        let close = k + 1 + window.iter().position(|&b| b == b'"')?;
        let end = close + 1;
        // After the closing quote, the message's own punctuation (`--at
        // "x": why`) and then white space: nothing glued to it.
        let tail = bytes[end..]
            .iter()
            .position(u8::is_ascii_whitespace)
            .map_or(bytes.len(), |n| end + n);
        let tail_ok = tail - end <= 2
            && bytes[end..tail]
                .iter()
                .all(|b| matches!(b, b':' | b';' | b',' | b'.' | b')' | b'?' | b'!'));
        (tail_ok && is_selector(&text[k + 1..close], false)).then_some(end)
    } else {
        bare(text, k, false)
    }
}

/// Where a point id (`p1:cookie:sid`) that starts at `i` ends.
fn point_id(text: &str, i: usize) -> Option<usize> {
    text.as_bytes()[i..]
        .starts_with(b"p1:")
        .then(|| bare(text, i, true))?
}

/// Where a bare spec that starts at `k` ends: its word runs to white space,
/// and only closing punctuation may follow the spec in it (not `:` or `;`:
/// a bare spec followed by one may start a header line or a cookie list).
///
/// Bounded: a word longer than a spec and its punctuation can be is no
/// selector, so the search reads at most [`BARE_MOST`] bytes.
fn bare(text: &str, k: usize, id: bool) -> Option<usize> {
    let bytes = text.as_bytes();
    let window = &bytes[k..bytes.len().min(k + BARE_MOST + 1)];
    let word_end = match window.iter().position(u8::is_ascii_whitespace) {
        Some(n) => k + n,
        None if k + window.len() == bytes.len() => bytes.len(),
        None => return None,
    };
    let mut end = word_end;
    while end > k && matches!(bytes[end - 1], b',' | b'.' | b')' | b'?' | b'!') {
        end -= 1;
    }
    (end > k && is_selector(&text[k..end], id)).then_some(end)
}

/// Most bytes of a bare selector's word: a spec and closing punctuation.
const BARE_MOST: usize = MAX_SPEC_LEN + 16;

/// Whether `spec` is a selector: written with name bytes only, and accepted
/// whole by the point parser (`--at`'s own, which reads a `p1:` id by the
/// id's grammar); with `id`, a point id.
fn is_selector(spec: &str, id: bool) -> bool {
    names_only(spec, id) && (!id || spec.starts_with("p1:")) && Spec::parse(spec).is_ok()
}

/// Whether `spec` holds only bytes a name may hold that end no value: ASCII
/// letters, digits and punctuation, but not white space, a control or
/// non-ASCII byte, `=`, `;`, `&`, `?`, `%`, a quote, a backtick or a
/// backslash, and no `:` but the one after each step's location (and a point
/// id's `p1:`). The parser takes a hand-written name as plain text
/// (`cookie:sid=v` is the cookie `sid=v`, `header:authorization:` the header
/// `authorization:`), so a name that may hold or start a value is never
/// written back in clear.
fn names_only(spec: &str, id: bool) -> bool {
    let bytes_ok = spec.bytes().all(|b| {
        b.is_ascii_graphic()
            && !matches!(
                b,
                b'=' | b';' | b'&' | b'?' | b'%' | b'"' | b'\'' | b'`' | b'\\'
            )
    });
    bytes_ok
        && spec.split('>').enumerate().all(|(n, step)| {
            let colons = step.bytes().filter(|&b| b == b':').count();
            colons <= 1 + usize::from(id && n == 0)
        })
}

/// One row of the selector table ([`SELECTOR_CASES`], bn-1mmnk).
#[derive(Debug, Clone, Copy)]
pub struct SelectorCase {
    /// An error or advice text.
    pub text: &'static str,
    /// The values in it no surface may show. Empty: the text names only
    /// selectors and is recorded as it is.
    pub values: &'static [&'static str],
}

/// Both sides of what the message rules read (bn-1mmnk), for every surface
/// that records a message to hold to: a selector stays readable, a value is
/// withheld.
pub const SELECTOR_CASES: &[SelectorCase] = &[
    // Selectors: a point spec after `--at` and a point id, quoted or bare,
    // with the message's own text after; an edit that removes by name.
    SelectorCase {
        text: "fuzz start --at cookie:session needs a request with that cookie",
        values: &[],
    },
    SelectorCase {
        text: r#"--at: --at "cookie:session": a name holds no > or #"#,
        values: &[],
    },
    SelectorCase {
        text: r#"--at "cookie:session" matches no point of this request; did you mean p1:cookie:sessionid? (it has p1:cookie:sid, p1:header:x-api-key)"#,
        values: &[],
    },
    SelectorCase {
        text: r#"--at "header:x-api-key": the request has no header of that name"#,
        values: &[],
    },
    SelectorCase {
        text: r#"--at="header:api-key": the api-key header is read by name, so give the name the request has"#,
        values: &[],
    },
    SelectorCase {
        text: "teapot fuzz start 3 --at cookie:session>base64>json:$.role --payloads list",
        values: &[],
    },
    SelectorCase {
        text: "teapot oob mint --job 3 --point p1:cookie:session",
        values: &[],
    },
    SelectorCase {
        text: "edit 1 (--set cookie-:session); no cookie `session` to remove",
        values: &[],
    },
    // Values: the same names given a value, a value written where a
    // selector goes, and the forms the text cannot tell apart (fail closed).
    SelectorCase {
        text: "cookie: session=V1ck; lang=en",
        values: &["V1ck"],
    },
    SelectorCase {
        text: "flows show 1 Cookie:session=V2ck failed",
        values: &["V2ck"],
    },
    SelectorCase {
        text: "--at cookie:session=V3ck: a spec names a point and holds no value",
        values: &["V3ck"],
    },
    SelectorCase {
        text: "--set cookie:session=V4ck: no such cookie",
        values: &["V4ck"],
    },
    SelectorCase {
        text: "api-key: V5ak V5bk rejected",
        values: &["V5ak", "V5bk"],
    },
    SelectorCase {
        text: "X-Api-Key: sk_live_V6abcdefghijklmnop was refused",
        values: &["V6abcdefghijklmnop"],
    },
    SelectorCase {
        text: r#"--at "header:x-api-key: V7ak": not a header name"#,
        values: &["V7ak"],
    },
    // Prose after a sensitive name reads as its value: text cannot tell
    // `option` from a key (fail closed).
    SelectorCase {
        text: "the api-key: V8ak needs a value",
        values: &["V8ak"],
    },
    // A bare spec with a colon after it: the colon may start a header line.
    SelectorCase {
        text: "--at header:authorization: Basic V9x",
        values: &["V9x"],
    },
    SelectorCase {
        text: "--at cookie:session; lang=V10l",
        values: &["V10l"],
    },
    // A selector where a value stands is a value.
    SelectorCase {
        text: "token: --at cookie:V11ck",
        values: &["V11ck"],
    },
    // A secret format is masked in a selector too.
    SelectorCase {
        text: "--at cookie:eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJWMTIifQ.V12sig matches no point",
        values: &["V12sig", "eyJzdWIiOiJWMTIifQ"],
    },
    SelectorCase {
        text: "https://u:V13pw@h.test/ failed; --at cookie:sid",
        values: &["V13pw"],
    },
    SelectorCase {
        text: "--point p1:cookie:sid=V14ck",
        values: &["V14ck"],
    },
    SelectorCase {
        text: r#"{"Cookie": "session=V15ck"} --at cookie:session"#,
        values: &["V15ck"],
    }, // A selector stands only at a word start: never inside a URL, a
    // query, a JSON value, a cookie list or after a comma (review th-uka46t).
    SelectorCase {
        text: "https://h.test/?token=alpha,p1:cookie:V16secret",
        values: &["V16secret"],
    },
    SelectorCase {
        text: "https://h.test/x;token=alpha,p1:cookie:V16secret",
        values: &["V16secret"],
    },
    SelectorCase {
        text: "https://h.test/#token=alpha,p1:cookie:V16secret",
        values: &["V16secret"],
    },
    SelectorCase {
        text: "https://h.test/?x=ok;token=alpha,p1:cookie:V16secret",
        values: &["V16secret"],
    },
    SelectorCase {
        text: "token=alpha,p1:cookie:V16secret",
        values: &["V16secret"],
    },
    SelectorCase {
        text: "token=alpha,--at=cookie:V16secret",
        values: &["V16secret"],
    },
    SelectorCase {
        text: r#"token=alpha,--at="cookie:V16secret""#,
        values: &["V16secret"],
    },
    SelectorCase {
        text: "a=1&p1:cookie:V16secret",
        values: &["V16secret"],
    },
    SelectorCase {
        text: "x?p1:cookie:V16secret",
        values: &["V16secret"],
    },
    SelectorCase {
        text: "x;p1:cookie:V16secret",
        values: &["V16secret"],
    },
    SelectorCase {
        text: "x=p1:cookie:V16secret",
        values: &["V16secret"],
    },
    SelectorCase {
        text: "path/p1:cookie:V16secret",
        values: &["V16secret"],
    },
    SelectorCase {
        text: r#"{"token": "alpha,p1:cookie:V16secret"}"#,
        values: &["V16secret"],
    },
    SelectorCase {
        text: r#"{"token":"alpha --at cookie:V16secret"}"#,
        values: &["V16secret"],
    },
    SelectorCase {
        text: "Cookie: sid=alpha,p1:cookie:V16secret",
        values: &["V16secret"],
    },
    SelectorCase {
        text: "Cookie: sid=alpha; p1:cookie:V16secret",
        values: &["V16secret"],
    },
    SelectorCase {
        text: "Cookie: a=1 --at cookie:V16secret",
        values: &["V16secret"],
    },
    SelectorCase {
        text: "`--at cookie:V16secret`",
        values: &["V16secret"],
    },
    SelectorCase {
        text: r#""--at cookie:V16secret""#,
        values: &["V16secret"],
    },
    SelectorCase {
        text: "(--at cookie:V16secret)",
        values: &["V16secret"],
    },
    SelectorCase {
        text: r#"--at "cookie:x"token=V16secret"#,
        values: &["V16secret"],
    },
    SelectorCase {
        text: "--at cookie:x,token=V16secret",
        values: &["V16secret"],
    },
    SelectorCase {
        text: "p1:cookie:x,token=V16secret",
        values: &["V16secret"],
    },
    // A name with a colon past its location may start a header line.
    SelectorCase {
        text: "--at header:authorization:Basic V18x failed",
        values: &["V18x"],
    },
    SelectorCase {
        text: "p1:header:authorization:Basic V18x",
        values: &["V18x"],
    },
    // A chain the point parser refuses is no selector (review th-307vxc).
    SelectorCase {
        text: "--at cookie:V17secret>base64",
        values: &["V17secret"],
    },
    SelectorCase {
        text: "--at cookie:V17secret>text",
        values: &["V17secret"],
    },
    SelectorCase {
        text: "--at cookie:V17secret>jwt",
        values: &["V17secret"],
    },
    SelectorCase {
        text: "--at cookie:V17secret>text>base64",
        values: &["V17secret"],
    },
    SelectorCase {
        text: "--at cookie:V17secret>json:$.a",
        values: &["V17secret"],
    },
    SelectorCase {
        text: "--at cookie:V17secret>rot13>json:a",
        values: &["V17secret"],
    },
    SelectorCase {
        text: "--at cookie:V17secret>",
        values: &["V17secret"],
    },
    SelectorCase {
        text: "--at cookie:V17secret>>json:a",
        values: &["V17secret"],
    },
    SelectorCase {
        text: r#"--at "cookie:V17secret>base64": no point"#,
        values: &["V17secret"],
    },
    SelectorCase {
        text: "--at=cookie:V17secret>base64",
        values: &["V17secret"],
    },
    SelectorCase {
        text: "p1:cookie:V17secret>base64",
        values: &["V17secret"],
    },
    SelectorCase {
        text: "p1:cookie:V17secret>base64>json:a>text",
        values: &["V17secret"],
    },
    SelectorCase {
        text: "--at cookie:V17secret>base64>json:",
        values: &["V17secret"],
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    /// bn-1mmnk: every selector of a text comes back whole, in its place,
    /// once (the marks are read from the front of what is left).
    #[test]
    fn many_selectors_come_back_whole_and_in_order() {
        use std::fmt::Write as _;
        let mut text = String::new();
        for i in 0..2000 {
            let _ = write!(
                text,
                "--at \"cookie:s{i}\": no point; did you mean p1:header:x{i}? "
            );
        }
        assert_eq!(selectors(&text).len(), 4000);
        assert_eq!(message_for_record(&text), text);
    }

    /// bn-3ih89: an error that cites a name the user typed puts no colon
    /// after it, so its reason reads as prose; with the colon, the text
    /// cannot tell the reason from a value, and it is withheld (fail
    /// closed). The shapes of the error builders, as they write them.
    #[test]
    fn a_reason_after_a_typed_name_reads_as_prose() {
        for (now, before) in [
            (
                "a cookie is refused: the session's jar does not take the cookie session (the cookie is for another host)",
                "a cookie is refused: the session's jar does not take the cookie session: the cookie is for another host",
            ),
            (
                "the value of --show-secret is not valid: a switch takes none",
                "--show-secret: takes no value",
            ),
            (
                r#"the value of header "X-Api-Key" is not valid (failed to parse header value)"#,
                r#"invalid value for header "X-Api-Key": failed to parse header value"#,
            ),
            (
                r#"header name "Cookie" is not valid (invalid HTTP header name)"#,
                r#"invalid header name "Cookie": invalid HTTP header name"#,
            ),
            (
                "cannot open the file named in --secret (not found)",
                "cannot open the file named in --secret: not found",
            ),
        ] {
            assert_eq!(message_for_record(now), now);
            assert_ne!(message_for_record(before), before);
        }
    }

    /// bn-1mmnk: a mark that comes twice, out of range or cut is no mark:
    /// the text is read again with no selector.
    #[test]
    fn a_mark_not_whole_or_twice_is_refused() {
        let r = Redactor::standard();
        let mut twice = String::new();
        push_mark(0, &mut twice);
        push_mark(0, &mut twice);
        assert_eq!(unmark(&r, &twice, &["cookie:a"]), None);
        let mut out_of_range = String::new();
        push_mark(1, &mut out_of_range);
        assert_eq!(unmark(&r, &out_of_range, &["cookie:a"]), None);
        assert_eq!(unmark(&r, "a \u{e001}\u{e010} b", &["cookie:a"]), None);
        assert_eq!(unmark(&r, "a \u{e010} b", &["cookie:a"]), None);
        // Input that holds a mark's character is read with no selector.
        assert_eq!(
            message_for_record("\u{e001} --at cookie:session"),
            "\u{e001} --at cookie:[REDACTED]"
        );
    }

    /// bn-1mmnk: the reader of a selector reads a bounded window from each
    /// place it starts, so a text of many starts stays linear: a spec past
    /// its cap, or a quote that does not close within it, is no selector.
    #[test]
    fn a_selector_is_read_in_a_bounded_window() {
        let long = format!("--at cookie:{}", "a".repeat(BARE_MOST));
        assert_eq!(selectors(&long), Vec::<Range<usize>>::new());
        let fits = format!("--at cookie:{}", "a".repeat(MAX_SPEC_LEN - "cookie:".len()));
        assert_eq!(selectors(&fits), vec![0..fits.len()]);
        let unclosed = format!("--at \"cookie:a{}\"", " ".repeat(MAX_SPEC_LEN));
        assert_eq!(selectors(&unclosed), Vec::<Range<usize>>::new());
        // Many starts with nothing to find (the last word holds an `=`):
        // each read stops at its window.
        let starts = "--at \"".repeat(20_000) + &",p1:cookie:a".repeat(20_000) + "=";
        assert_eq!(selectors(&starts), Vec::<Range<usize>>::new());
    }
}
