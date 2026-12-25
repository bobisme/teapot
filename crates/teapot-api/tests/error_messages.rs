//! bn-13yf: an error message never holds a credential typed into the call.
//!
//! The guard is structural: `CommandError` keeps its message private and
//! records it in its one constructor (`CommandError::new`, which every other
//! way of making one goes through), so no error site can store a typed URL's
//! user information, a value under a sensitive name or a secret-formatted
//! value, however it builds its text. These tests hold that shape in place,
//! check each way in by behaviour, and refuse an error site that cuts typed
//! text before the record could see it whole.

use std::fs;
use std::path::{Path, PathBuf};

use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, ErrorClass, Failure, message_for_record,
};

const USER: &str = "M13yfUser-4c1e";
const PASS: &str = "M13yfPass-9a2b";
const TOKEN: &str = "M13yfToken-7d3f";
const KEY: &str = "AKIAM13YFGUARDQ7Z3X9";

fn typed() -> String {
    format!("`http://{USER}:{PASS}@h.test/a?token={TOKEN}&ref={KEY}` is wrong")
}

fn clean(what: &str, text: &str) {
    for m in [USER, PASS, TOKEN, KEY] {
        assert!(!text.contains(m), "{what} holds {m}: {text}");
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Typed(String);

impl Failure for Typed {
    fn class(&self) -> ErrorClass {
        ErrorClass::Usage
    }
    fn reason(&self) -> &'static str {
        "typed"
    }
}

#[test]
fn every_way_to_make_an_error_records_its_message() {
    let made = [
        ("new", CommandError::new(ErrorClass::Usage, "x", typed())),
        ("usage", CommandError::usage("x", typed())),
        ("system", CommandError::system("x", typed())),
        ("refused", CommandError::refused("x", typed())),
        (
            "with_reason",
            CommandError::with_reason(ErrorClass::Refused, "y".into(), "x", typed()),
        ),
        ("from a Failure", CommandError::from(Typed(typed()))),
        (
            "with_advice",
            CommandError::usage("x", "plain").with_advice(Advice::new(
                AdviceLevel::Info,
                "note",
                typed(),
            )),
        ),
    ];
    for (how, error) in made {
        clean(how, error.message());
        clean(how, &error.to_string());
        let envelope = serde_json::to_string(&error.to_envelope().value).expect("json");
        clean(how, &envelope);
        for advice in error.advice() {
            clean(how, &advice.message);
        }
        // What a front end reads back from the wire is recorded too.
        let back = CommandError::from_envelope(&error.to_envelope()).expect("an error");
        clean(how, back.message());
    }
    // The message still says what is wrong, and where.
    let e = CommandError::usage("x", typed());
    assert!(e.message().contains("h.test/a?token=") && e.message().ends_with("is wrong"));
}

/// The private message field of `CommandError` is set in exactly one place,
/// through the recorder: a new constructor or a setter that stores text as
/// it stands fails here.
#[test]
fn the_message_field_is_only_ever_set_through_the_recorder() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/registry/error.rs");
    let text = fs::read_to_string(src).expect("error.rs");
    let code = text.split("#[cfg(test)]").next().unwrap_or(&text);
    let at = code.find("pub struct CommandError {").expect("the type");
    let body = &code[at..code[at..].find("\n}\n").map_or(code.len(), |e| at + e)];
    assert!(
        body.contains("    message: String,") && !body.contains("pub message"),
        "CommandError's message must stay a private field: {body}"
    );
    let mut sets = Vec::new();
    for (i, line) in code.lines().enumerate() {
        let t = line.trim();
        // A field or parameter declaration names a type, not a value.
        let declares = t == "message: String," || t.starts_with("message: impl ");
        let assigns = (t.starts_with("message:") && !declares)
            || t.contains(".message =")
            || t.contains(".message.push");
        if assigns {
            sets.push((i + 1, t.to_owned()));
        }
    }
    // The error body written out reads the stored (recorded) message.
    let raw: Vec<_> = sets
        .iter()
        .filter(|(_, t)| {
            !t.contains("message_for_record(") && t != "message: self.message.clone(),"
        })
        .collect();
    assert!(
        raw.is_empty(),
        "a message is set without `message_for_record`: {raw:?}"
    );
    assert!(
        sets.iter()
            .filter(|(_, t)| t.contains("message_for_record("))
            .count()
            >= 3,
        "the constructor, the wire reader and the advice record: {sets:?}"
    );
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read dir").flatten() {
        let path = entry.path();
        if path.is_dir() {
            files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// `source` without its test-only items: each item under `#[cfg(test)]`
/// (a `use`, a function, a `mod tests { .. }` or `mod tests;`) is blanked,
/// its lines kept, so the code after it is still read and the lines still
/// count from the top.
fn code(source: &str) -> String {
    const MARK: &str = "#[cfg(test)]";
    let mut out = String::with_capacity(source.len());
    let mut rest = source;
    while let Some(at) = rest.find(MARK) {
        out.push_str(&rest[..at]);
        let item = &rest[at..];
        // The item ends at a `;` outside braces (`use a::b;`, `mod t;`) or
        // at the brace that closes its first one (a function, a module, a
        // `use a::{b, c}`).
        let mut depth = 0i32;
        let mut end = item.len();
        for (i, c) in item.char_indices().skip(MARK.len()) {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i + 1;
                        break;
                    }
                }
                ';' if depth == 0 => {
                    end = i + 1;
                    break;
                }
                _ => {}
            }
        }
        out.extend(item[..end].chars().filter(|&c| c == '\n'));
        rest = &item[end..];
    }
    out.push_str(rest);
    out
}

/// Each function of `code`: its name, the byte where `fn` starts and the
/// byte after its body (a declaration without a body is left out).
fn fn_spans(code: &str) -> Vec<(String, usize, usize)> {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out = Vec::new();
    for (start, _) in code.match_indices("fn ") {
        if code[..start].chars().next_back().is_some_and(ident) {
            continue;
        }
        let rest = &code[start + 3..];
        let name: String = rest.chars().take_while(|c| ident(*c)).collect();
        if name.is_empty() {
            continue;
        }
        // The body opens at the first `{` outside parentheses and brackets
        // (`-> [u32; 6]` holds a `;`); a `;` there first is a declaration.
        let mut nest = 0i32;
        let Some(open) = rest.char_indices().find_map(|(i, c)| {
            match c {
                '(' | '[' => nest += 1,
                ')' | ']' => nest -= 1,
                '{' | ';' if nest == 0 => return Some((i, c)),
                _ => {}
            }
            None
        }) else {
            continue;
        };
        let (open, '{') = open else { continue };
        let mut depth = 0i32;
        let mut end = rest.len();
        for (i, c) in rest[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        out.push((name, start, start + 3 + end));
    }
    out
}

/// The cuts of `code` (white space ignored): where a text may lose its end.
/// `.chars()` then `.take(N)` (with adapters between), `.char_indices()
/// .nth(N)`, `.truncate(N)`, a prefix slice `[..N]`, `.get(..N)` and
/// `.split_at(N)`. Each is the byte of `code` where the form starts.
fn cut_offsets(code: &str) -> Vec<usize> {
    let mut flat = String::with_capacity(code.len());
    let mut at = Vec::with_capacity(code.len());
    for (i, c) in code.char_indices() {
        if !c.is_whitespace() {
            flat.push(c);
            at.extend(std::iter::repeat_n(i, c.len_utf8()));
        }
    }
    let mut hits = Vec::new();
    for (i, _) in flat.match_indices(".chars()") {
        let after = &flat[i + ".chars()".len()..];
        if let Some(take) = after.find(".take(")
            && take < 80
            && !after[..take].contains(';')
        {
            hits.push(i);
        }
    }
    for form in [
        ".char_indices().nth(",
        ".truncate(",
        ".get(..",
        ".split_at(",
    ] {
        hits.extend(flat.match_indices(form).map(|(i, _)| i));
    }
    // `[..]` is the whole; `[..n]`, `[..MAX]`, `[..end]` a cut.
    hits.extend(
        flat.match_indices("[..")
            .filter(|(i, _)| !flat[i + 3..].starts_with(']'))
            .map(|(i, _)| i),
    );
    hits.sort_unstable();
    hits.dedup();
    hits.into_iter().map(|i| at[i]).collect()
}

/// `code` with its comments and the text of its string and character
/// literals blanked (new lines kept), so a `[..]` in a doc or an example is
/// no cut.
fn blank_literals(code: &str) -> String {
    let b = code.as_bytes();
    let mut out = String::with_capacity(code.len());
    let blank = |out: &mut String, text: &str| {
        out.extend(text.chars().map(|c| if c == '\n' { '\n' } else { ' ' }));
    };
    let mut i = 0;
    while i < b.len() {
        let rest = &code[i..];
        let end = if rest.starts_with("//") {
            rest.find('\n').map_or(code.len(), |e| i + e)
        } else if let Some(body) = rest.strip_prefix("/*") {
            body.find("*/").map_or(code.len(), |e| i + 2 + e + 2)
        } else if let Some(raw) = rest
            .strip_prefix("br")
            .or_else(|| rest.strip_prefix('r'))
            .filter(|r| r.starts_with('"') || r.starts_with("#\""))
            .filter(|_| {
                !code[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            })
        {
            let hashes = raw.chars().take_while(|&c| c == '#').count();
            let close = format!("\"{}", "#".repeat(hashes));
            let open = rest.len() - raw.len() + hashes + 1;
            rest[open..]
                .find(&close)
                .map_or(code.len(), |e| i + open + e + close.len())
        } else if rest.starts_with('"') {
            let mut j = 1;
            let rb = rest.as_bytes();
            while j < rb.len() && rb[j] != b'"' {
                j += if rb[j] == b'\\' { 2 } else { 1 };
            }
            i + (j + 1).min(rest.len())
        } else if rest.starts_with('\'') {
            // A character literal (`'"'`, `'\''`); a lifetime has no close.
            let rb = rest.as_bytes();
            let len = if rb.get(1) == Some(&b'\\') {
                rest[2..].find('\'').map(|e| e + 3)
            } else {
                rest.char_indices()
                    .nth(2)
                    .filter(|(_, c)| *c == '\'')
                    .map(|(e, _)| e + 1)
            };
            let Some(len) = len else {
                out.push('\'');
                i += 1;
                continue;
            };
            i + len
        } else {
            let c = rest.chars().next().unwrap_or(' ');
            out.push(c);
            i += c.len_utf8();
            continue;
        };
        blank(&mut out, &code[i..end]);
        i = end;
    }
    out
}

/// Every cut of `source` (its test-only items left out): the line of the
/// function that holds it (the innermost) and its name; `""` for a cut
/// outside any function.
fn cut_sites(source: &str) -> Vec<(usize, String)> {
    let code = blank_literals(&code(source));
    let spans = fn_spans(&code);
    let mut out: Vec<(usize, String)> = cut_offsets(&code)
        .into_iter()
        .map(|cut| {
            spans
                .iter()
                .filter(|(_, start, end)| (*start..*end).contains(&cut))
                .max_by_key(|(_, start, _)| *start)
                .map_or_else(
                    || (code[..cut].matches('\n').count() + 1, String::new()),
                    |(name, start, _)| (code[..*start].matches('\n').count() + 1, name.clone()),
                )
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Why a listed function's cut quotes no typed value (the shared reasons of
/// [`CUTS_ALLOWED`]).
const SLICE: &str = "slices bytes or text at an offset it measured or found (a delimiter, a \
     length read or written, a cursor, a rollback mark) and uses the parts; no message quotes \
     a typed value from it";
const CAP: &str = "bounds captured, stored or found data (a body, a header value, a page, a \
     URL or key it saw) to a fixed size for matching, storing or showing it as data";
const LIST: &str = "caps the length of a list, a page of rows or a buffer of items; no text is cut";
const COMPARE: &str = "cuts only what it compares or matches; nothing it cuts is shown";
const RECORDED: &str = "records the text (`message_for_record` or the redactor) before it \
     cuts, or is the redactor itself";
const NAME: &str = "cuts a name or label teapot makes or knows (a script or job label, a \
     secret name built from a parameter name, a dummy form value)";
const DATA: &str = "captured or stored data, or another program's output, shown as data in a \
     listing or a diff; never a quote of a typed argument";
const DISPLAY: &str = "fits text the TUI shows to its cells, a cap or a width; the text came \
     recorded or is captured data";
const LOG: &str = "caps a log line's length; the log masks it";
const FILE: &str = "the `truncate` option of a file it opens, not a text";

/// `(file, function, why)`: every function of production source that cuts
/// text (bn-13yf round 11: any cut, wherever it is, error or not). What it
/// cuts is data, a width, a fixed text or is recorded first; never a typed
/// value on its way into a message. A new entry needs a reason a reviewer
/// can check; a function that cuts a quote for a message uses
/// `cut_for_message` instead (it withholds a text that could hide a value).
///
/// Crawl judgement cuts must stay data cuts; `cut_for_message` there fails
/// open (the avoid matcher would read a mask, not the page's text).
const CUTS_ALLOWED: &[(&str, &str, &str)] = &[
    // bn-2c0uw: a template's placeholders, the numbers and words of its
    // expressions, and the steps of a JSON path; what a reason quotes goes
    // through `cut_for_message` (`nuclei::read::quote`).
    ("teapot-core/src/nuclei/expr.rs", "parse_in", SLICE),
    ("teapot-core/src/nuclei/expr.rs", "number", SLICE),
    ("teapot-core/src/nuclei/expr.rs", "word", SLICE),
    ("teapot-core/src/nuclei/expr.rs", "flow_one", SLICE),
    ("teapot-core/src/nuclei/read.rs", "json_path", SLICE),
    // bn-32o40: a browser visit's data: a binding call's argument cut to
    // --max-arg-bytes, and a dialog message, URL or ID the browser sent
    // bounded for the report; the clip of an error quote is recorded first.
    ("teapot-engine/src/crawl/browser/watch.rs", "cap", CAP),
    ("teapot-engine/src/crawl/browser/watch.rs", "cut_bytes", CAP),
    (
        "teapot-engine/src/commands/browser_visit.rs",
        "clip",
        RECORDED,
    ),
    // bn-1hvi: replaces a token's exact text at the offsets it found, and
    // cuts a secret into the pieces the literal masker holds (never shown).
    ("teapot-core/src/token/attack.rs", "replace_all", SLICE),
    ("teapot-core/src/token/attack.rs", "maskable", COMPARE),
    // bn-1hvi: splits an EC public point into its x and y halves.
    ("teapot-core/src/token/sign.rs", "public_jwk", SLICE),
    // bn-1hm9b: SAML parameters: splits a query at `&` and `=`, and the
    // target at `?`.
    ("teapot-core/src/token/saml.rs", "pairs", SLICE),
    ("teapot-core/src/token/saml.rs", "query_of", SLICE),
    ("teapot-core/src/token/saml.rs", "capped", LIST),
    // bn-2tajq: the start of a secret, to look for it in what is shown.
    (
        "teapot-engine/src/commands/token_attack.rs",
        "know",
        COMPARE,
    ),
    // bn-1hvi: the flow's method and path, recorded, then fitted to show.
    (
        "teapot-engine/src/commands/token_attack.rs",
        "shown",
        RECORDED,
    ),
    // bn-35go: splits a path template at the `{` and `}` it found.
    ("teapot-engine/src/crawl/from_api.rs", "fill_segment", SLICE),
    ("teapot-core/src/points/provenance.rs", "pair_name", SLICE),
    (
        "teapot-core/src/points/provenance.rs",
        "decodes_to",
        COMPARE,
    ),
    (
        "teapot-core/src/points/provenance.rs",
        "cookie_name",
        COMPARE,
    ),
    ("teapot-core/src/flow/headers.rs", "bytes", SLICE),
    ("teapot-core/src/codec/head.rs", "absolute_parts", SLICE),
    ("teapot-core/src/codec/head.rs", "scheme_len", SLICE),
    ("teapot-core/src/codec/head.rs", "is_authority", SLICE),
    ("teapot-core/src/codec/head.rs", "feed", SLICE),
    ("teapot-core/src/codec/body.rs", "read", SLICE),
    ("teapot-core/src/codec/reader.rs", "feed", SLICE),
    ("teapot-core/src/codec/serialize.rs", "write_head", SLICE),
    (
        "teapot-core/src/codec/serialize.rs",
        "split_absolute",
        SLICE,
    ),
    ("teapot-core/src/codec/chunked.rs", "step", SLICE),
    ("teapot-core/src/codec/chunked.rs", "trailer_bytes", SLICE),
    ("teapot-core/src/codec/chunked.rs", "parse_size_line", SLICE),
    ("teapot-core/src/authz/mod.rs", "location", CAP),
    ("teapot-core/src/authz/mod.rs", "binary_answer", CAP),
    ("teapot-core/src/authz/mod.rs", "capped", CAP),
    ("teapot-core/src/authz/mod.rs", "compare", CAP),
    ("teapot-core/src/authz/owner.rs", "is_envelope_key", COMPARE),
    ("teapot-core/src/authz/owner.rs", "is_flag_key", COMPARE),
    ("teapot-core/src/authz/owner.rs", "parse", CAP),
    (
        "teapot-core/src/scope/matcher.rs",
        "absolute_authority",
        SLICE,
    ),
    ("teapot-core/src/scope/suggest.rs", "rank", LIST),
    (
        "teapot-core/src/scope/entry.rs",
        "parse",
        "the scheme before `://`: no user information, no value can sit before it",
    ),
    ("teapot-core/src/challenge/mod.rs", "header_holds", CAP),
    ("teapot-core/src/challenge/mod.rs", "body_window", CAP),
    (
        "teapot-core/src/userinfo.rs",
        "decode_in_place",
        "decodes percent escapes in a copy of the text, to find where user information is; it shows nothing",
    ),
    ("teapot-core/src/session/origin.rs", "split_port", SLICE),
    ("teapot-core/src/session/mod.rs", "http_proxy_host", SLICE),
    (
        "teapot-core/src/session/mod.rs",
        "is_clearance_identity_header",
        SLICE,
    ),
    ("teapot-core/src/session/csrf.rs", "cut", SLICE),
    ("teapot-core/src/session/csrf.rs", "cut_bytes", CAP),
    ("teapot-core/src/session/csrf.rs", "set_cookie_pair", SLICE),
    ("teapot-core/src/session/csrf.rs", "pair_occurrences", SLICE),
    ("teapot-core/src/session/csrf.rs", "replace_pair", SLICE),
    ("teapot-core/src/session/csrf.rs", "substitute_found", SLICE),
    ("teapot-core/src/session/logged_out.rs", "judge", CAP),
    ("teapot-core/src/session/logged_out.rs", "body_text", CAP),
    ("teapot-core/src/session/logged_out.rs", "text", CAP),
    ("teapot-core/src/session/logged_out.rs", "with_prefix", CAP),
    ("teapot-core/src/edit/mod.rs", "clip", RECORDED),
    ("teapot-core/src/edit/mod.rs", "cut_or_withheld", RECORDED),
    ("teapot-core/src/edit/apply.rs", "no_such_field", LIST),
    ("teapot-core/src/edit/apply.rs", "clip_lossy", RECORDED),
    ("teapot-core/src/edit/json_path.rs", "prefix", SLICE),
    ("teapot-core/src/edit/json_path.rs", "replace", SLICE),
    ("teapot-core/src/edit/json_path.rs", "add", SLICE),
    ("teapot-core/src/edit/json_path.rs", "remove_one", SLICE),
    ("teapot-core/src/edit/json_path.rs", "missing_key", LIST),
    (
        "teapot-core/src/edit/json_path.rs",
        "nearest",
        "cuts only the texts it compares; it gives back one whole key of the document",
    ),
    ("teapot-core/src/edit/apply/fields.rs", "split", SLICE),
    ("teapot-core/src/edit/apply/fields.rs", "set_cookie", SLICE),
    (
        "teapot-core/src/edit/apply/fields.rs",
        "set_nth_pair",
        SLICE,
    ),
    ("teapot-core/src/cookie/mod.rs", "default_path", SLICE),
    (
        "teapot-core/src/cookie/mod.rs",
        "starts_with_ignore_case",
        SLICE,
    ),
    ("teapot-core/src/cookie/mod.rs", "from_cookies", SLICE),
    ("teapot-core/src/cookie/date.rs", "digits", SLICE),
    ("teapot-core/src/cookie/date.rs", "month_of", CAP),
    ("teapot-core/src/codec_text/b64.rs", "decode", SLICE),
    ("teapot-core/src/codec_text/html.rs", "reference", SLICE),
    ("teapot-core/src/codec_text/html.rs", "decode", SLICE),
    // bn-1u5ys: the one token recognizer reads at most MAX_FIND_TEXT of a
    // text and says so (`Candidates::cut`).
    ("teapot-core/src/codec_text/jwt.rs", "find", CAP),
    // bn-1645: the token workbench's search of a flow.
    ("teapot-core/src/token/select.rs", "find", CAP),
    // bn-2r2w: the one walk of a message's places splits the target at its
    // `?`; the search for a known token reads the first 1 MiB of a body.
    ("teapot-core/src/token/select.rs", "places", SLICE),
    ("teapot-core/src/token/select.rs", "left_in", CAP),
    // bn-1e7gs: the display's judge keeps the first MIN_PART characters of
    // each found token's signature as a needle to search for; never shown.
    ("teapot-core/src/token/select.rs", "learn", SLICE),
    // bn-2znx: the HMAC key-material check reads a DER length and an SSH
    // blob's name length and answers yes or no; nothing is quoted.
    ("teapot-core/src/token/sign.rs", "is_der_sequence", SLICE),
    ("teapot-core/src/token/sign.rs", "is_ssh_blob", SLICE),
    // bn-1r3d: the word-list reader splits its read buffer at the newline
    // it found and its line buffer at the length it wrote; no word is ever
    // quoted.
    ("teapot-core/src/token/crack.rs", "run", SLICE),
    ("teapot-core/src/token/crack.rs", "end_line", SLICE),
    ("teapot-core/src/sniff/detect.rs", "parse_content_type", CAP),
    ("teapot-core/src/sniff/detect.rs", "sniff", CAP),
    ("teapot-core/src/sniff/detect.rs", "document_charset", CAP),
    ("teapot-core/src/sniff/detect.rs", "markup", SLICE),
    ("teapot-core/src/sniff/detect.rs", "multipart", SLICE),
    ("teapot-core/src/sniff/pretty.rs", "push", SLICE),
    ("teapot-core/src/sniff/pretty.rs", "json_into", SLICE),
    ("teapot-core/src/sniff/pretty.rs", "markup", SLICE),
    ("teapot-core/src/sniff/pretty.rs", "tag_name", SLICE),
    (
        "teapot-core/src/names/canonical.rs",
        "spelled_canonically",
        SLICE,
    ),
    (
        "teapot-core/src/names/extract.rs",
        "target_authority",
        SLICE,
    ),
    ("teapot-core/src/correlate/resolve.rs", "alternatives", LIST),
    ("teapot-core/src/correlate/resolve.rs", "var_name", NAME),
    ("teapot-core/src/correlate/value.rs", "is_date", SLICE),
    (
        "teapot-core/src/correlate/extract.rs",
        "set_cookie_pair",
        SLICE,
    ),
    (
        "teapot-core/src/correlate/extract.rs",
        "set_cookie_exact",
        SLICE,
    ),
    ("teapot-core/src/correlate/extract.rs", "new", CAP),
    ("teapot-core/src/correlate/mod.rs", "correlate", CAP),
    ("teapot-core/src/correlate/search.rs", "key", SLICE),
    ("teapot-core/src/correlate/gather.rs", "split_scheme", SLICE),
    ("teapot-core/src/correlate/gather.rs", "regex_rule", SLICE),
    (
        "teapot-core/src/crawl/avoid.rs",
        "match_state",
        "bounds the query the state rules read; a longer query is refused by `incomplete`, so the cut never lets a URL through; withholding it would fail open",
    ),
    (
        "teapot-core/src/crawl/avoid.rs",
        "match_url_words",
        "bounds the path, query and fragment the avoid matcher reads; a longer one is refused by `incomplete`; withholding it would fail open",
    ),
    (
        "teapot-core/src/html/mod.rs",
        "judge_tail",
        "splits a page body at the byte offset of the kept part to judge the rest; both parts are read",
    ),
    (
        "teapot-core/src/html/mod.rs",
        "input_offset",
        "sums the replacement runs before a text offset; a slice of offsets, no text",
    ),
    (
        "teapot-core/src/html/names.rs",
        "push",
        "bounded label text the avoid matcher reads, the cut marked (`cut` refuses); withholding it would fail open",
    ),
    (
        "teapot-core/src/html/names.rs",
        "finish",
        "bounded label text the avoid matcher reads, the cut marked (`cut` refuses); withholding it would fail open",
    ),
    (
        "teapot-core/src/html/links.rs",
        "display_text",
        "a link's display text kept as page data; the avoid matcher reads `Names`, not this",
    ),
    (
        "teapot-core/src/crawl/avoid.rs",
        "split_words",
        "bounds the text the avoid matcher splits and returns that it cut (a cut text refuses); withholding it would fail open",
    ),
    (
        "teapot-core/src/crawl/shell.rs",
        "mentions_javascript",
        SLICE,
    ),
    (
        "teapot-core/src/crawl/frontier.rs",
        "judged_label",
        "bn-2sga: a data cut, the label the avoid matcher has always read (judgement); the kept label is a RecordedText",
    ),
    ("teapot-core/src/diff/json.rs", "cut", DATA),
    ("teapot-core/src/diff/body.rs", "decode_side", CAP),
    ("teapot-core/src/diff/text.rs", "line_floor", CAP),
    ("teapot-core/src/diff/text.rs", "diff_text", CAP),
    ("teapot-core/src/diff/text.rs", "display_line", DATA),
    ("teapot-core/src/filter/error.rs", "locate", SLICE),
    ("teapot-core/src/filter/error.rs", "nearest", COMPARE),
    ("teapot-core/src/filter/fields.rs", "scaled", SLICE),
    ("teapot-core/src/filter/lexer.rs", "field_prefix", SLICE),
    ("teapot-core/src/filter/eval.rs", "inline_body_text", CAP),
    ("teapot-core/src/filter/eval.rs", "cut", SLICE),
    ("teapot-core/src/filter/eval.rs", "find_target", SLICE),
    ("teapot-core/src/filter/eval.rs", "plain_matches", CAP),
    (
        "teapot-core/src/filter/eval.rs",
        "trim_ascii_end_matches",
        SLICE,
    ),
    ("teapot-core/src/baseline/classes.rs", "normalise", COMPARE),
    (
        "teapot-core/src/baseline/classes.rs",
        "http_date_fields",
        CAP,
    ),
    ("teapot-core/src/baseline/model.rs", "tag_name", COMPARE),
    ("teapot-core/src/baseline/model.rs", "segments", SLICE),
    (
        "teapot-core/src/baseline/model.rs",
        "is_volatile_key",
        COMPARE,
    ),
    ("teapot-core/src/baseline/model.rs", "render_key", DATA),
    ("teapot-core/src/baseline/model.rs", "path_key", SLICE),
    ("teapot-core/src/baseline/model.rs", "flatten", SLICE),
    ("teapot-core/src/baseline/model.rs", "array_prefixes", SLICE),
    ("teapot-core/src/baseline/model.rs", "parse", CAP),
    ("teapot-core/src/baseline/model.rs", "compare", DATA),
    ("teapot-core/src/baseline/model.rs", "varying", DATA),
    ("teapot-core/src/findings.rs", "encode", SLICE),
    ("teapot-core/src/noise/mod.rs", "static_type", CAP),
    ("teapot-core/src/scan.rs", "send_context", SLICE),
    ("teapot-core/src/scan.rs", "path_span", SLICE),
    ("teapot-core/src/scan.rs", "send_directory", SLICE),
    ("teapot-core/src/baseline.rs", "varying", LIST),
    ("teapot-core/src/decode/limits.rs", "drain_prefix", SLICE),
    (
        "teapot-core/src/decode/chain.rs",
        "decode_chain_preview",
        CAP,
    ),
    ("teapot-core/src/html/forms.rs", "text_of", CAP),
    ("teapot-core/src/html/forms.rs", "dummy", NAME),
    ("teapot-core/src/html/mod.rs", "parse", SLICE),
    ("teapot-core/src/html/links.rs", "refresh_url", CAP),
    ("teapot-core/src/html/query.rs", "node_text", CAP),
    ("teapot-core/src/html/query.rs", "serialize", CAP),
    ("teapot-core/src/html/sink.rs", "add_attrs_if_missing", LIST),
    ("teapot-core/src/fuzz/rules.rs", "apply", CAP),
    ("teapot-core/src/fuzz/rules.rs", "cut", SLICE),
    // bn-1ikr: the one capped line reader (and so the payload reader) reads
    // into its buffer up to the length it was given; no line is ever quoted.
    ("teapot-core/src/capped_lines.rs", "refill", SLICE),
    ("teapot-core/src/points/write/direct.rs", "splice", SLICE),
    (
        "teapot-core/src/points/write/encode.rs",
        "after_captured",
        SLICE,
    ),
    ("teapot-core/src/points/write/direct.rs", "of", SLICE),
    (
        "teapot-core/src/points/write/direct.rs",
        "whole_segment",
        SLICE,
    ),
    (
        "teapot-core/src/points/write/direct.rs",
        "filename_range",
        CAP,
    ),
    ("teapot-core/src/points/write/direct.rs", "find_cookie", CAP),
    ("teapot-core/src/points/nested.rs", "json_leaves", LIST),
    ("teapot-core/src/points/nested.rs", "splice", CAP),
    ("teapot-core/src/points/xml.rs", "name_at", CAP),
    ("teapot-core/src/points/xml.rs", "text", SLICE),
    ("teapot-core/src/points/xml.rs", "decode", CAP),
    ("teapot-core/src/points/xml.rs", "decode_into", SLICE),
    ("teapot-core/src/points/extract.rs", "cap", CAP),
    ("teapot-core/src/points/extract.rs", "head", CAP),
    ("teapot-core/src/points/extract.rs", "segments", LIST),
    (
        "teapot-core/src/points/extract.rs",
        "strip_session_id",
        SLICE,
    ),
    ("teapot-core/src/points/extract.rs", "cookies", SLICE),
    ("teapot-core/src/points/id.rs", "bound", CAP),
    ("teapot-core/src/points/id.rs", "valid", SLICE),
    ("teapot-core/src/discover/json.rs", "key_path", CAP),
    ("teapot-core/src/discover/sitemap.rs", "tag_name", SLICE),
    (
        "teapot-core/src/discover/sitemap.rs",
        "decode_entities",
        SLICE,
    ),
    ("teapot-core/src/discover/mod.rs", "capped", CAP),
    ("teapot-core/src/discover/robots.rs", "rule_prefix", SLICE),
    (
        "teapot-core/src/discover/classify.rs",
        "starts_with_ci",
        SLICE,
    ),
    (
        "teapot-core/src/redact.rs",
        "cut_for_message",
        "the message cutter itself: short text whole, a long one withheld when a cut could hide a value",
    ),
    ("teapot-core/src/redact.rs", "strip_userinfo", RECORDED),
    // bn-3ds12: withholds the tail of a body that is not whole and redacts
    // the rest; the redactor itself, and it only removes bytes.
    ("teapot-core/src/redact.rs", "cut_body_bytes", RECORDED),
    ("teapot-core/src/redact/cut.rs", "tail_start", RECORDED),
    // bn-3ds12: the views of the cut rule slice at a place they measured
    // (a partial escape, a word's start); no message.
    ("teapot-core/src/redact/cut.rs", "live_start", SLICE),
    ("teapot-core/src/redact/cut.rs", "trailing_word", SLICE),
    (
        "teapot-core/src/token/select.rs",
        "token_could_start",
        SLICE,
    ),
    ("teapot-core/src/redact/html.rs", "reference_view", SLICE),
    ("teapot-core/src/redact.rs", "text_url_at", RECORDED),
    ("teapot-core/src/redact.rs", "request_target", RECORDED),
    // bn-2k90: the markup readers slice at offsets they found (a BOM, a
    // name's end, a reference's `;`, a `data-` prefix); no message.
    ("teapot-core/src/redact/html.rs", "run", SLICE),
    ("teapot-core/src/redact/html.rs", "decode", SLICE),
    ("teapot-core/src/redact/html.rs", "legacy_prefix", SLICE),
    (
        "teapot-core/src/redact/markup.rs",
        "autocomplete_sensitive",
        SLICE,
    ),
    ("teapot-core/src/redact/xml.rs", "run", SLICE),
    // bn-2k90 (review th-zea803): the structure readers of a rendered
    // macro step slice at delimiters they found; no message.
    ("teapot-core/src/macros/shape.rs", "url", SLICE),
    ("teapot-core/src/redact/xml.rs", "name", SLICE),
    ("teapot-core/src/redact/xml.rs", "decode", SLICE),
    (
        "teapot-core/src/redact/markup.rs",
        "attribute_sensitive",
        SLICE,
    ),
    ("teapot-core/src/redact/url.rs", "authority", RECORDED),
    ("teapot-core/src/redact/url.rs", "param", RECORDED),
    ("teapot-core/src/redact/url.rs", "sensitive_pair", RECORDED),
    ("teapot-core/src/redact/url.rs", "url_pairs", RECORDED),
    ("teapot-core/src/redact.rs", "pairs_at", RECORDED),
    ("teapot-core/src/redact.rs", "mask_field", RECORDED),
    (
        "teapot-core/src/redact/recorded.rs",
        "cut",
        "bn-1nc4: the one cut of a URL kept as evidence (crawl refusals and skips, the page a link was found on, the browser boundary's hits, the report's lists): recorded first (`url_for_record` on the whole URL), then cut by bytes on a character boundary; a prefix of recorded text holds nothing the whole did not",
    ),
    (
        "teapot-core/src/redact/recorded.rs",
        "cut_chars",
        "bn-2sga: the cut of page text kept as evidence by characters: recorded first (`message_for_record` on the whole text), then cut; a prefix of recorded text holds nothing the whole did not",
    ),
    (
        "teapot-core/src/redact/scan.rs",
        "wrapper_char",
        "slices one character at an offset it measured to compare it with the wrapper set; nothing it cuts is shown",
    ),
    (
        "teapot-core/src/redact/scan.rs",
        "spellings",
        "builds key spellings for the redaction tests from a name it is given; no message",
    ),
    ("teapot-core/src/shape/path.rs", "template", CAP),
    ("teapot-core/src/shape/path.rs", "strip_session_id", SLICE),
    ("teapot-core/src/shape/path.rs", "split_extension", SLICE),
    ("teapot-core/src/shape/mod.rs", "split_target", SLICE),
    ("teapot-core/src/shape/mod.rs", "body_kind", CAP),
    ("teapot-core/src/shape/mod.rs", "word", CAP),
    ("teapot-core/src/shape/params.rs", "cap", CAP),
    ("teapot-core/src/shape/params.rs", "pair_name", SLICE),
    ("teapot-core/src/shape/params.rs", "pairs", CAP),
    (
        "teapot-core/src/multipart.rs",
        "strict_multipart_boundary",
        COMPARE,
    ),
    ("teapot-core/src/multipart.rs", "next_delimiter", SLICE),
    ("teapot-core/src/multipart.rs", "split_head", SLICE),
    ("teapot-core/src/multipart.rs", "disposition", SLICE),
    ("teapot-core/src/multipart.rs", "disposition_fields", SLICE),
    (
        "teapot-core/src/sniff/detect.rs",
        "xml_declaration_doubtful",
        SLICE,
    ),
    ("teapot-core/src/sniff/detect.rs", "looks_wide", SLICE),
    ("teapot-core/src/shape/params.rs", "split_pair", SLICE),
    ("teapot-core/src/shape/params.rs", "cap_bytes", CAP),
    ("teapot-core/src/minimise.rs", "shown", DATA),
    ("teapot-store/src/macros/mod.rs", "line_column", SLICE),
    ("teapot-store/src/macros/literal.rs", "field_near", CAP),
    (
        "teapot-store/src/macros/literal.rs",
        "cookie_segment",
        SLICE,
    ),
    (
        "teapot-store/src/macros/literal.rs",
        "is_exempt_pair",
        SLICE,
    ),
    ("teapot-store/src/macros/literal.rs", "mask_template", SLICE),
    ("teapot-store/src/sitemap.rs", "cut", SLICE),
    ("teapot-store/src/sitemap.rs", "parse_samples", LIST),
    ("teapot-store/src/import/har.rs", "clean", DATA),
    ("teapot-store/src/import/har.rs", "location", SLICE),
    ("teapot-store/src/import/har.rs", "decode_base64", CAP),
    ("teapot-store/src/import/har.rs", "text_bytes", SLICE),
    ("teapot-store/src/fuzz.rs", "clip", SLICE),
    ("teapot-store/src/writer/blob_store.rs", "unstage", LIST),
    ("teapot-store/src/export/har.rs", "request_cookies", SLICE),
    ("teapot-store/src/export/har.rs", "response_cookies", SLICE),
    ("teapot-store/src/export/har.rs", "form_params", SLICE),
    ("teapot-store/src/export/url.rs", "query_pairs", SLICE),
    (
        "teapot-store/src/export/findings/markdown.rs",
        "line",
        SLICE,
    ),
    (
        "teapot-store/src/export/findings/mod.rs",
        "body_json",
        SLICE,
    ),
    ("teapot-store/src/export/redact.rs", "start_line", SLICE),
    ("teapot-store/src/export/redact.rs", "head_field", SLICE),
    ("teapot-store/src/backup.rs", "copy_stream", SLICE),
    ("teapot-store/src/blob.rs", "write", CAP),
    ("teapot-store/src/blob.rs", "read", SLICE),
    ("teapot-store/src/blob.rs", "hash_reader", SLICE),
    ("teapot-store/src/index/extract.rs", "body_text", CAP),
    ("teapot-store/src/index.rs", "add_flow", SLICE),
    ("teapot-store/src/index.rs", "read_flows", LIST),
    ("teapot-store/src/lock.rs", "acquire_named", FILE),
    ("teapot-store/src/config/sessions.rs", "resolve", SLICE),
    ("teapot-store/src/query.rs", "websocket_messages", LIST),
    ("teapot-store/src/query.rs", "decoded_window", LIST),
    ("teapot-store/src/query/load.rs", "split_der", SLICE),
    ("teapot-store/src/query/load.rs", "live_pieces", SLICE),
    ("teapot-api/src/registry/argv.rs", "suggest", SLICE),
    ("teapot-api/src/registry/argv.rs", "command_in", SLICE),
    ("teapot-api/src/registry/argv.rs", "cursor", SLICE),
    ("teapot-api/src/registry/schema.rs", "derive_args", SLICE),
    ("teapot-api/src/registry/envelope.rs", "fill", SLICE),
    (
        "teapot-core/src/redact/message.rs",
        "record_words",
        RECORDED,
    ),
    ("teapot-core/src/redact/message.rs", "record_word", RECORDED),
    (
        "teapot-core/src/redact/message.rs",
        "shield_secret_refs",
        RECORDED,
    ),
    // bn-1mmnk: writes each selector back at the mark it found, with the
    // secret formats read in it.
    ("teapot-core/src/redact/message.rs", "unmark", SLICE),
    (
        "teapot-api/src/registry/redaction.rs",
        "clipped_for_record",
        "records the text, then cuts the recorded form",
    ),
    ("teapot-api/src/socket/server.rs", "read_frame", SLICE),
    ("teapot-api/src/socket/server.rs", "run_request", SLICE),
    ("teapot-api/src/socket/client.rs", "read_frame", SLICE),
    // bn-1n7m: writes at most PIPE_BUF bytes to the ssh pipe; the caller writes the rest.
    ("teapot-api/src/socket/client.rs", "write", SLICE),
    ("teapot-api/src/commands/guide.rs", "command_of", SLICE),
    // bn-1n7m: a command's words split at `--`, and its own words cut from
    // the prose after them; each word is quoted whole, none is cut.
    ("teapot-api/src/shell.rs", "remote_line", SLICE),
    ("teapot-api/src/shell.rs", "remote_command", SLICE),
    (
        "teapot-api/src/commands/clients.rs",
        "bind_selection",
        SLICE,
    ),
    ("teapot-engine/src/gate/decide.rs", "carries_ipv4", SLICE),
    ("teapot-engine/src/gate/scope.rs", "host_value", SLICE),
    ("teapot-engine/src/dispatch.rs", "handle", LIST),
    ("teapot-engine/src/authz/mod.rs", "shown", DATA),
    ("teapot-engine/src/authz/mod.rs", "decoded", CAP),
    (
        "teapot-engine/src/macros/run.rs",
        "literal_destination",
        SLICE,
    ),
    ("teapot-engine/src/macros/run.rs", "clip", RECORDED),
    (
        "teapot-engine/src/macros/run.rs",
        "names_with_references",
        SLICE,
    ),
    ("teapot-engine/src/macros/record.rs", "clip", RECORDED),
    ("teapot-engine/src/macros/record.rs", "token_range", SLICE),
    (
        "teapot-engine/src/macros/record.rs",
        "secret_base",
        "a secret name made from a parameter name: letters, digits, `-` and `_`",
    ),
    ("teapot-engine/src/challenge/mod.rs", "decode_prefix", CAP),
    // bn-1x3zm: splits what the HTTP adapter wrote at the end of the checked
    // head, and a body at its declared length or chunk size; no message
    // quotes a part.
    ("teapot-engine/src/upstream/impersonate.rs", "take", SLICE),
    ("teapot-engine/src/upstream/impersonate.rs", "write", SLICE),
    ("teapot-engine/src/obs/mask.rs", "fmt", SLICE),
    ("teapot-engine/src/obs/mask.rs", "path", SLICE),
    ("teapot-engine/src/obs/log_file.rs", "too_long", LOG),
    ("teapot-engine/src/obs/stderr_mask.rs", "pass_masked", SLICE),
    (
        "teapot-engine/src/checks/passive.rs",
        "run_registered_checks",
        LIST,
    ),
    (
        "teapot-engine/src/clearance/mod.rs",
        "apply_cookie_header",
        SLICE,
    ),
    ("teapot-engine/src/ca/authority.rs", "common_name", CAP),
    ("teapot-engine/src/capture/flow.rs", "cut", SLICE),
    ("teapot-engine/src/prefixed.rs", "poll_read", SLICE),
    ("teapot-engine/src/websocket/frames.rs", "push", SLICE),
    ("teapot-engine/src/websocket/frames.rs", "feed_step", SLICE),
    ("teapot-engine/src/websocket/deflate.rs", "step", SLICE),
    ("teapot-engine/src/websocket/deflate.rs", "message", SLICE),
    (
        "teapot-engine/src/websocket/frames.rs",
        "push_unmasked",
        SLICE,
    ),
    ("teapot-engine/src/websocket/relay.rs", "interrupted", SLICE),
    ("teapot-engine/src/websocket/relay.rs", "take_read", SLICE),
    // th-1zo9xx: wire bytes after a WebSocket Close, never sent.
    (
        "teapot-engine/src/websocket/relay.rs",
        "discard_after_close",
        SLICE,
    ),
    (
        "teapot-engine/src/websocket/relay.rs",
        "record_failed_injection",
        SLICE,
    ),
    ("teapot-engine/src/stream.rs", "poll_client_gone", SLICE),
    ("teapot-engine/src/leads/mod.rs", "raise_rows", SLICE),
    // bn-3907: caps the description and flow text the diff shows as data
    // (a path, an origin, a parameter), already redacted, to a fixed size.
    ("teapot-engine/src/commands/api_diff.rs", "cut", DATA),
    ("teapot-engine/src/leads/mod.rs", "publish_lead_flows", LIST),
    (
        "teapot-engine/src/enforce/launcher.rs",
        "check_version",
        DATA,
    ),
    (
        "teapot-engine/src/allocator/dedicated.rs",
        "job_reference_prefix",
        SLICE,
    ),
    ("teapot-engine/src/setup_page.rs", "split_absolute", SLICE),
    ("teapot-engine/src/setup_page.rs", "clean_path", SLICE),
    // bn-1wcr: the setup listener reads one request head and splits its line.
    ("teapot-engine/src/setup_listener.rs", "read_head", SLICE),
    ("teapot-engine/src/setup_listener.rs", "request_line", SLICE),
    // bn-2id7: `proxy qr` splits the setup URL into address and secret to
    // check it; the error names the part, never the URL.
    ("teapot/src/qr.rs", "check_url", SLICE),
    // bn-1wcr: the mask of a literal secret is written over the match it found.
    ("teapot-core/src/redact/literal.rs", "fill", SLICE),
    (
        "teapot-core/src/redact/literal.rs",
        "pending_prefix",
        COMPARE,
    ),
    ("teapot-engine/src/crawl/http/mod.rs", "step", SLICE),
    ("teapot-engine/src/crawl/browser/explore.rs", "clip", DATA),
    ("teapot-engine/src/crawl/browser/explore.rs", "link", CAP),
    (
        "teapot-engine/src/crawl/browser/driver.rs",
        "cap",
        "the element, link and route fields of a crawled page, kept as captured data",
    ),
    (
        "teapot-engine/src/crawl/browser/driver.rs",
        "form_request",
        "caps the list of a form's pairs and marks it `too_large` (refused); no text is cut",
    ),
    // bn-s7kt3: the findings cleaner cuts only text it scrubbed whole
    // (`clean::kept`: a text too long to scrub whole is withheld, never cut
    // first; a cut a second scrub would change is withheld too).
    ("teapot-engine/src/findings/clean.rs", "cut", SLICE),
    ("teapot-engine/src/connect.rs", "port_of", SLICE),
    ("teapot-engine/src/connect.rs", "peek", SLICE),
    (
        "teapot-engine/src/connect.rs",
        "refuse_first_request",
        SLICE,
    ),
    (
        "teapot-engine/src/pipeline/headers_phase.rs",
        "destination_of",
        SLICE,
    ),
    (
        "teapot-engine/src/pipeline/driver.rs",
        "buffered_record",
        SLICE,
    ),
    ("teapot-engine/src/pipeline/driver.rs", "connected", SLICE),
    (
        "teapot-engine/src/pipeline/driver.rs",
        "stream_request_chunk",
        SLICE,
    ),
    (
        "teapot-engine/src/pipeline/driver.rs",
        "release_prefix",
        SLICE,
    ),
    (
        "teapot-engine/src/pipeline/driver.rs",
        "start_response_stream",
        SLICE,
    ),
    (
        "teapot-engine/src/pipeline/driver.rs",
        "write_buffered_response",
        SLICE,
    ),
    (
        "teapot-engine/src/pipeline/driver.rs",
        "response_stream",
        SLICE,
    ),
    (
        "teapot-engine/src/pipeline/driver.rs",
        "stream_response_chunk",
        SLICE,
    ),
    (
        "teapot-engine/src/pipeline/driver.rs",
        "reply_and_finish",
        SLICE,
    ),
    ("teapot-engine/src/h2/raw.rs", "push", SLICE),
    ("teapot-engine/src/h2/raw.rs", "read_from", SLICE),
    ("teapot-engine/src/h2/upstream.rs", "written", SLICE),
    ("teapot-engine/src/h2/driver.rs", "start", SLICE),
    (
        "teapot-engine/src/h2/driver.rs",
        "write_client_preface",
        SLICE,
    ),
    (
        "teapot-engine/src/h2/driver.rs",
        "fail_client_preface_write",
        "the written part of the fixed HTTP/2 client preface: no typed text",
    ),
    ("teapot-engine/src/h2/driver.rs", "debug_bytes", SLICE),
    (
        "teapot-engine/src/scan/probe/context.rs",
        "error_signs",
        CAP,
    ),
    ("teapot-engine/src/scan/probe.rs", "decoded", CAP),
    (
        "teapot-engine/src/scan/probe.rs",
        "header_reflections",
        DATA,
    ),
    ("teapot-engine/src/relay/h2.rs", "update_capture", LIST),
    ("teapot-engine/src/relay/http1.rs", "first_byte", SLICE),
    ("teapot-engine/src/relay/http1.rs", "request_input", SLICE),
    ("teapot-engine/src/relay/http1.rs", "response_input", SLICE),
    ("teapot-engine/src/relay/http1.rs", "send", SLICE),
    ("teapot-engine/src/relay/http1.rs", "record_settled", LIST),
    ("teapot-engine/src/relay/http1/sent.rs", "settle", LIST),
    ("teapot-engine/src/relay/http1/sent.rs", "cut_head", LIST),
    (
        "teapot-engine/src/relay/http1/upload.rs",
        "write_or_read",
        SLICE,
    ),
    ("teapot-engine/src/relay/client_watch.rs", "watched", SLICE),
    ("teapot-engine/src/minimise/mod.rs", "decoded", CAP),
    (
        "teapot-engine/src/minimise/mod.rs",
        "same_status_and_body",
        CAP,
    ),
    // bn-irhh0: cuts a finding note's newest line after the redactor masked it.
    (
        "teapot-engine/src/commands/findings.rs",
        "cut_line",
        RECORDED,
    ),
    ("teapot-engine/src/sessions/registry.rs", "target_path", CAP),
    ("teapot-engine/src/sessions/capture.rs", "secret_name", NAME),
    (
        "teapot-engine/src/sessions/capture/redirect.rs",
        "without_query_pairs",
        SLICE,
    ),
    (
        "teapot-engine/src/sessions/capture/redirect.rs",
        "raw_pairs",
        SLICE,
    ),
    (
        "teapot-engine/src/sessions/capture/redirect.rs",
        "multipart_problem",
        SLICE,
    ),
    (
        "teapot-engine/src/sessions/capture/redirect.rs",
        "name_parameters",
        SLICE,
    ),
    (
        "teapot-engine/src/sessions/capture/redirect.rs",
        "part_head_allowed",
        SLICE,
    ),
    (
        "teapot-engine/src/sessions/capture/redirect.rs",
        "disposition_file",
        SLICE,
    ),
    (
        "teapot-engine/src/sessions/capture/redirect.rs",
        "part_type_allowed",
        SLICE,
    ),
    (
        "teapot-engine/src/sessions/capture/redirect.rs",
        "charsets_read",
        SLICE,
    ),
    ("teapot-engine/src/sessions/csrf.rs", "page_url", CAP),
    ("teapot-engine/src/sessions/csrf.rs", "decoded", CAP),
    ("teapot-engine/src/sessions/csrf.rs", "source_label", NAME),
    ("teapot-engine/src/sessions/login.rs", "pause", DATA),
    ("teapot-engine/src/sessions/expiry.rs", "path_of", CAP),
    ("teapot-engine/src/sessions/expiry.rs", "compared_rule", CAP),
    ("teapot-engine/src/lua/runner.rs", "job_label", NAME),
    ("teapot-engine/src/lua/ops/http.rs", "label_safe", NAME),
    ("teapot-engine/src/lua/ops/flows.rs", "list", LIST),
    ("teapot-engine/src/lua/ops/check.rs", "decoded", CAP),
    ("teapot-engine/src/lua/ops/findings.rs", "list", LIST),
    ("teapot-engine/src/lua/health.rs", "replace", SLICE),
    ("teapot-engine/src/fuzz/mod.rs", "decoded", CAP),
    (
        "teapot-engine/src/fuzz/content.rs",
        "directory_of_target",
        SLICE,
    ),
    ("teapot-engine/src/fuzz/build.rs", "header_names", SLICE),
    ("teapot-engine/src/passthrough.rs", "read_hello", SLICE),
    ("teapot-engine/src/browser/cdp.rs", "read_loop", SLICE),
    ("teapot-engine/src/browser/launch.rs", "from_parts", SLICE),
    ("teapot-engine/src/browser/own_traffic.rs", "path_of", SLICE),
    (
        "teapot-engine/src/browser/own_traffic.rs",
        "initiator_host",
        SLICE,
    ),
    (
        "teapot-engine/src/browser/own_traffic.rs",
        "strip_prefix_ignore_case",
        SLICE,
    ),
    ("teapot-engine/src/socks/mod.rs", "read_frame", LIST),
    (
        "teapot-engine/src/commands/scripts_trust/diff.rs",
        "shown",
        "a line of Lua source in a trust diff",
    ),
    ("teapot-engine/src/commands/crawl.rs", "clip", RECORDED),
    (
        "teapot-engine/src/commands/flows.rs",
        "filter_error",
        "splits the filter around the error span and keeps all three parts; the whole message goes through `filter_for_record` before use",
    ),
    (
        "teapot-engine/src/commands/flows.rs",
        "short_type",
        "a content type's short name (`json`, `html`) for a column",
    ),
    ("teapot-engine/src/commands/flows.rs", "list", LIST),
    ("teapot-engine/src/commands/flows.rs", "head_value", SLICE),
    (
        "teapot-engine/src/commands/flows.rs",
        "decoding_text",
        "the decoder's own reason a stored body was not decoded",
    ),
    (
        "teapot-engine/src/commands/flows.rs",
        "as_the_flow_saw_it",
        LIST,
    ),
    ("teapot-engine/src/commands/sitemap.rs", "cut", SLICE),
    ("teapot-engine/src/commands/sitemap.rs", "feed", SLICE),
    ("teapot-engine/src/commands/sitemap.rs", "node_row", CAP),
    // bn-3hnr: the unseen rows that fit the reply.
    ("teapot-engine/src/commands/sitemap.rs", "unseen_rows", LIST),
    // bn-3hnr: `api import` (the hosts listed) and core::api_doc (an API
    // description is read as data: titles, names and examples are capped to
    // store and show them; the readers slice at offsets they find).
    ("teapot-engine/src/commands/api_import.rs", "result", LIST),
    ("teapot-core/src/api_doc/normal.rs", "clip", CAP),
    ("teapot-core/src/api_doc/normal.rs", "label", CAP),
    ("teapot-core/src/api_doc/normal.rs", "substitute", SLICE),
    ("teapot-core/src/api_doc/postman.rs", "value", SLICE),
    ("teapot-core/src/api_doc/postman.rs", "split", SLICE),
    ("teapot-core/src/api_doc/tree.rs", "is_float", SLICE),
    // bn-2u1k: core::api_infer caps the sessions and media types it keeps,
    // slices templates at the braces it finds, and rolls a JSON path back to
    // the mark it took.
    // bn-13a6o: `Evidence::add` slices its flow ids.
    ("teapot-core/src/api_infer/mod.rs", "add", SLICE),
    ("teapot-core/src/api_infer/mod.rs", "clip", CAP),
    ("teapot-core/src/api_infer/mod.rs", "erase", SLICE),
    ("teapot-core/src/api_infer/mod.rs", "path_items", SLICE),
    ("teapot-core/src/api_infer/schema.rs", "visit_seq", SLICE),
    ("teapot-core/src/api_infer/schema.rs", "visit_map", SLICE),
    (
        "teapot-engine/src/commands/authz_matrix.rs",
        "cut_prefix",
        "a path prefix before a `*`, kept only when every character is a path character (no `@`, `:`, `=`)",
    ),
    ("teapot-engine/src/commands/authz_matrix.rs", "build", LIST),
    (
        "teapot-engine/src/commands/flows_diff/render.rs",
        "clip",
        "a diff of two captured bodies, shown as captured data",
    ),
    ("teapot-engine/src/commands/pass.rs", "playpen_doctor", DATA),
    (
        "teapot-engine/src/commands/ca.rs",
        "write_certificate",
        FILE,
    ),
    ("teapot-engine/src/commands/fuzz.rs", "clip", RECORDED),
    (
        "teapot-engine/src/commands/scripts.rs",
        "offline_rows",
        LIST,
    ),
    (
        "teapot-engine/src/commands/flows_minimise.rs",
        "shown",
        RECORDED,
    ),
    // bn-2bvs: the path and method shown, recorded first; the answer body
    // cut to what the differ compares.
    (
        "teapot-engine/src/commands/params_discover.rs",
        "shown",
        RECORDED,
    ),
    // bn-1hvi: moved from params discover (and token attack) to the send
    // both share; bounds an answer's body for comparing it.
    ("teapot-engine/src/job_send.rs", "decoded", COMPARE),
    ("teapot-engine/src/commands/leads.rs", "list_reply", LIST),
    ("teapot-engine/src/commands/findings.rs", "wrap", SLICE),
    ("teapot-engine/src/commands/findings.rs", "list_in", LIST),
    ("teapot-engine/src/commands/findings.rs", "grouped", LIST),
    ("teapot-engine/src/commands/macros.rs", "esc", RECORDED),
    (
        "teapot-engine/src/commands/params.rs",
        "clipped",
        "observed parameter values of captured traffic, shown as data by `params list`",
    ),
    ("teapot-engine/src/commands/params.rs", "list", LIST),
    (
        "teapot-engine/src/commands/rules.rs",
        "clip",
        "the summary of a stored rule in `rules list`, the operator's own configuration",
    ),
    ("teapot-engine/src/commands/doctor.rs", "drain", SLICE),
    ("teapot-engine/src/commands/scan.rs", "clip", RECORDED),
    ("teapot-engine/src/commands/scan.rs", "planned_of", LIST),
    (
        "teapot-engine/src/commands/config.rs",
        "replace_word",
        COMPARE,
    ),
    ("teapot-engine/src/commands/config.rs", "apply", SLICE),
    ("teapot-engine/src/commands/jobs.rs", "esc", RECORDED),
    ("teapot-engine/src/commands/scripts_trust.rs", "row", DATA),
    (
        "teapot-engine/src/commands/flows_diff.rs",
        "context_lines",
        DATA,
    ),
    (
        "teapot-engine/src/commands/flows_race.rs",
        "shown",
        RECORDED,
    ),
    (
        "teapot-engine/src/commands/macros_record.rs",
        "esc",
        RECORDED,
    ),
    ("teapot-engine/src/commands/intercept.rs", "leaf", SLICE),
    (
        "teapot-engine/src/commands/macros_check.rs",
        "origin_of",
        SLICE,
    ),
    ("teapot-engine/src/commands/flows_values.rs", "values", LIST),
    ("teapot-engine/src/commands/clients.rs", "prepare", SLICE),
    (
        "teapot-engine/src/commands/findings_repro.rs",
        "shown",
        RECORDED,
    ),
    (
        "teapot-engine/src/commands/findings_repro.rs",
        "authority",
        SLICE,
    ),
    ("teapot-engine/src/commands/requests.rs", "parse_url", SLICE),
    ("teapot-engine/src/approval.rs", "modify", FILE),
    ("teapot-engine/src/replay/mod.rs", "prepare_framed", SLICE),
    ("teapot-engine/src/replay/raw.rs", "record_of", SLICE),
    ("teapot-engine/src/replay/send.rs", "take", SLICE),
    ("teapot-engine/src/replay/send.rs", "exchange_http1", SLICE),
    ("teapot-engine/src/replay/send.rs", "record_outbound", SLICE),
    ("teapot-engine/src/replay/send.rs", "read_response", SLICE),
    (
        "teapot-engine/src/replay/send.rs",
        "resolve_location",
        SLICE,
    ),
    ("teapot-engine/src/jobs/lanes.rs", "status", LIST),
    ("teapot/src/printed.rs", "command", SLICE),
    // bn-3czy: the bytes read, `buf[..n]`, copied on as they came.
    // bn-2gse: `oob unmatched` shows at most `--bytes` of a kept request's
    // first bytes (captured data), escaped.
    ("teapot/src/oob.rs", "escaped", CAP),
    ("teapot/src/engine_pipe.rs", "first_frame", SLICE),
    ("teapot/src/engine_pipe.rs", "copy_in", SLICE),
    ("teapot/src/engine_pipe.rs", "copy_out", SLICE),
    // bn-w1ky2: splits what the engine sent at the welcome's line end, to
    // add the pipe's field to the welcome and pass the rest on unchanged.
    ("teapot/src/engine_pipe.rs", "announce", SLICE),
    // bn-1n7m: keeps the last 16 KiB of ssh's standard error, another
    // program's output; the message quotes it only through `clipped_for_record`.
    // bn-1kh7c: `Drain::start` reads ssh's own log the same way.
    ("teapot/src/remote.rs", "start", DATA),
    ("teapot/src/format/escape.rs", "unicode_escape", SLICE),
    ("teapot/src/format/text.rs", "table", SLICE),
    ("teapot/src/format/text.rs", "blocks", SLICE),
    ("teapot/src/main.rs", "script_commands", RECORDED),
    ("teapot/src/cli.rs", "compact_globals", SLICE),
    ("teapot/src/cli.rs", "fit_columns", SLICE),
    ("teapot-lua/src/flow/edit.rs", "restore", LIST),
    ("teapot-lua/src/flow/edit.rs", "of", SLICE),
    ("teapot-lua/src/flow/read.rs", "split_target", SLICE),
    ("teapot-lua/src/flow/read.rs", "absolute_rest", SLICE),
    ("teapot-lua/src/flow/read.rs", "parse_pairs", SLICE),
    ("teapot-lua/src/flow/read.rs", "charset", SLICE),
    ("teapot-lua/src/api/check.rs", "claim", SLICE),
    ("teapot-lua/src/api/on.rs", "body_text", CAP),
    ("teapot-lua/src/api/lead.rs", "pieces", SLICE),
    ("teapot-lua/src/api/log.rs", "join", LOG),
    ("teapot-lua/src/api/check_ctx.rs", "bounded_headers", CAP),
    ("teapot-lua/src/lint/lex.rs", "symbol", SLICE),
    ("teapot-lua/src/lint/calls.rs", "registered_name", NAME),
    ("teapot-lua/src/templates.rs", "command_prefix", SLICE),
    ("teapot-lua/src/hook/mod.rs", "split_location", SLICE),
    ("teapot-lua/src/check/mod.rs", "split_position", SLICE),
    ("teapot-tui/src/views/flows/body.rs", "summary", DISPLAY),
    (
        "teapot-tui/src/views/flows/body.rs",
        "completeness",
        DISPLAY,
    ),
    ("teapot-tui/src/views/flows/body.rs", "capped", LIST),
    ("teapot-tui/src/views/flows/large_body.rs", "range", SLICE),
    (
        "teapot-tui/src/views/flows/large_body.rs",
        "header",
        DISPLAY,
    ),
    (
        "teapot-tui/src/views/flows/large_body.rs",
        "warning",
        DISPLAY,
    ),
    ("teapot-tui/src/views/flows/hex.rs", "row", SLICE),
    ("teapot-tui/src/views/flows/message.rs", "draw_tabs", SLICE),
    ("teapot-tui/src/views/flows/copy.rs", "view", DISPLAY),
    ("teapot-tui/src/views/sitemap/mod.rs", "cut", DISPLAY),
    ("teapot-tui/src/views/sitemap/mod.rs", "children_of", LIST),
    ("teapot-tui/src/views/scripts.rs", "apply", LIST),
    ("teapot-tui/src/views/scripts.rs", "fit", DISPLAY),
    // bn-y6tby: the one wrap of the CLI's text output and the TUI; the text
    // it wraps was escaped (and recorded where it was made) first.
    ("teapot-tui/src/render_backend/cols.rs", "wrap", DISPLAY),
    ("teapot-tui/src/views/leads/draw.rs", "value_text", DISPLAY),
    ("teapot-tui/src/views/leads/draw.rs", "wrap", DISPLAY),
    ("teapot-tui/src/views/leads/mod.rs", "take_page", LIST),
    (
        "teapot-tui/src/views/findings/draw.rs",
        "value_text",
        DISPLAY,
    ),
    ("teapot-tui/src/views/findings/draw.rs", "wrap", DISPLAY),
    ("teapot-tui/src/views/findings/mod.rs", "line_of_row", SLICE),
    ("teapot-tui/src/views/findings/mod.rs", "take_page", LIST),
    ("teapot-tui/src/views/sessions/load.rs", "read_macros", LIST),
    ("teapot-tui/src/views/sessions/load.rs", "read_steps", LIST),
    ("teapot-tui/src/views/sessions/mod.rs", "take_matrix", LIST),
    ("teapot-tui/src/views/jobs/load.rs", "cut", DISPLAY),
    ("teapot-tui/src/views/jobs/load.rs", "read_results", LIST),
    ("teapot-tui/src/views/jobs/draw.rs", "short", DISPLAY),
    ("teapot-tui/src/views/jobs/draw.rs", "wrap", DISPLAY),
    ("teapot-tui/src/views/jobs/draw.rs", "draw_detail", LIST),
    ("teapot-tui/src/views/jobs/draw.rs", "draw_race", DISPLAY),
    ("teapot-tui/src/views/jobs/mod.rs", "take_page", LIST),
    ("teapot-tui/src/shell/toasts.rs", "shorten_middle", DISPLAY),
    (
        "teapot-tui/src/shell/session_state.rs",
        "briefs_of",
        DISPLAY,
    ),
    ("teapot-tui/src/shell/session_offer.rs", "arrival", LIST),
    (
        "teapot-tui/src/shell/scope_offer.rs",
        "suggestion_filter",
        DISPLAY,
    ),
    ("teapot-tui/src/shell/header.rs", "apply_status", DISPLAY),
    ("teapot-tui/src/shell/header.rs", "session_item", DISPLAY),
    ("teapot-tui/src/render_backend/input.rs", "column_of", SLICE),
    (
        "teapot-tui/src/render_backend/palette.rs",
        "handle",
        DISPLAY,
    ),
    (
        "teapot-tui/src/render_backend/palette.rs",
        "set_query",
        DISPLAY,
    ),
    ("teapot-tui/src/render_backend/tree.rs", "layout", SLICE),
    (
        "teapot-tui/src/render_backend/chrome.rs",
        "toast_stack",
        SLICE,
    ),
    ("teapot-tui/src/overlays/completion.rs", "apply", SLICE),
    ("teapot-tui/src/overlays/completion.rs", "complete", SLICE),
    (
        "teapot-tui/src/overlays/websocket_intercept.rs",
        "pretty_json",
        SLICE,
    ),
    ("teapot-tui/src/overlays/diff/build.rs", "clip", DISPLAY),
    ("teapot-tui/src/overlays/request_editor.rs", "draw", SLICE),
    ("teapot-tui/src/overlays/request_editor.rs", "view", SLICE),
    ("teapot-tui/src/overlays/tour/items.rs", "origin", SLICE),
    ("teapot-tui/src/overlays/intercept.rs", "view", SLICE),
    ("teapot-tui/src/app/attach.rs", "newest", LIST),
    ("teapot-tui/src/app/attach.rs", "load_pages", LIST),
    ("teapot-impersonate/src/backend.rs", "token_major", SLICE),
    ("teapot-impersonate/src/backend.rs", "trim_ows", SLICE),
    // bn-3bhm: a read-back page's target split at the `#` and `?` found.
    ("teapot-engine/src/scan/readback.rs", "origin_form", SLICE),
    ("teapot-engine/src/scan/readback.rs", "path_of", SLICE),
    // bn-a4rr: the oob client reads the server's answer head at the blank
    // line it found and the status at its fixed place; the server's minted
    // time is its data, capped to the store's column bound. (bn-bpe4: an
    // interaction's listed fields are no longer cut: one past its column is
    // refused.)
    ("teapot-engine/src/oob.rs", "read_answer", SLICE),
    ("teapot-engine/src/commands/oob.rs", "mint_label", CAP),
    // bn-bpe4: a blind finding keeps each interaction's text fields cut to
    // their own bounds (bytes as written in JSON), so the kept list stays
    // bounded; only text already scrubbed whole is cut (`kept_text`, by the
    // cleaner's one rule `clean::kept`, review th-zpzef8, bn-s7kt3), and the
    // cut fields are named in `shortened`.
    ("teapot-engine/src/oob_blind.rs", "json_cut", CAP),
    // bn-3mc2: a failed start's refusal is its final line, found by its
    // newline in the end of the capture; the parts are whole lines, and one
    // over the bound is withheld whole, never cut.
    (
        "teapot-engine/src/commands/proxy.rs",
        "startup_refusal",
        SLICE,
    ),
];

/// [`cut_sites`] of every guarded source, [`CUTS_ALLOWED`] left out:
/// `file:line fn`.
fn unlisted_cuts() -> Vec<String> {
    let mut bad = Vec::new();
    for path in guarded_sources() {
        let text = fs::read_to_string(&path).expect("read");
        let shown = path.display().to_string();
        for (line, name) in cut_sites(&text) {
            let listed = CUTS_ALLOWED
                .iter()
                .any(|(f, n, _)| shown.ends_with(f) && *n == name);
            if !listed {
                bad.push(format!("{shown}:{line} `{name}`"));
            }
        }
    }
    bad
}

/// bn-13yf round 11: a cut may split user information from its `@` or an
/// AWS key from its pattern before the recorder sees it, and an error site
/// is not always one a pattern can find (a macro's `ok_or_else` that makes
/// an `UnknownName`). So every cut of production source is refused unless
/// its function is listed with the reason it cuts no typed value.
#[test]
fn every_text_cut_in_production_source_is_listed() {
    let bad = unlisted_cuts();
    assert!(
        bad.is_empty(),
        "text is cut where no list says why; quote a typed value with \
         `cut_for_message` (or record it first: `clipped_for_record`), or list a \
         function that cuts data, not a message, in CUTS_ALLOWED with the reason \
         (bn-13yf):\n{}",
        bad.join("\n")
    );
}

/// Every entry of [`CUTS_ALLOWED`] names a function that still exists and
/// still cuts, once.
#[test]
fn every_listed_function_still_cuts() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut stale = Vec::new();
    for (i, (file, name, why)) in CUTS_ALLOWED.iter().enumerate() {
        assert!(!why.is_empty(), "{file} `{name}` has no reason");
        assert!(
            !CUTS_ALLOWED[..i]
                .iter()
                .any(|(f, n, _)| f == file && n == name),
            "{file} `{name}` is listed twice"
        );
        let path = crates.join(file);
        let text = fs::read_to_string(&path).unwrap_or_else(|_| panic!("{file} exists"));
        if !cut_sites(&text).iter().any(|(_, n)| n == name) {
            stale.push(format!("{file} `{name}`"));
        }
    }
    assert!(
        stale.is_empty(),
        "these listed functions no longer cut; drop them from CUTS_ALLOWED:\n{}",
        stale.join("\n")
    );
}

/// TESTMARKER-13yf-guard-any-cut: a cut is seen in any function, whatever
/// it makes: an error of a type with no `Error` in its name made in a
/// macro's `ok_or_else`, a helper, a `.truncate`, a slice, `.get(..n)`,
/// `.split_at`, a chain over lines. `cut_for_message` is not a cut, a test
/// module is not read, and a nested function holds its own cut.
#[test]
fn the_guard_sees_every_cut_form_in_any_function() {
    let in_macro = "macro_rules! names {\n    ($name:ident) => {\n        impl FromStr for $name {\n            type Err = UnknownName;\n            fn from_str(text: &str) -> Result<Self, Self::Err> {\n                Self::ALL.iter().copied().find(|v| v.as_str() == text).ok_or_else(|| UnknownName {\n                    name: text.chars().take(32).collect(),\n                })\n            }\n        }\n    };\n}\n";
    assert_eq!(cut_sites(in_macro), vec![(5, "from_str".to_owned())]);
    let forms = [
        "fn a(t: &str) -> String {\n    t.chars()\n        .filter(|c| !c.is_control())\n        .take(9)\n        .collect()\n}\n",
        "fn a(t: &str) -> String {\n    let mut s = t.to_owned();\n    s.truncate(9);\n    s\n}\n",
        "fn a(t: &str) -> &str {\n    &t[..9]\n}\n",
        "fn a(t: &str) -> Option<&str> {\n    t.get(..9)\n}\n",
        "fn a(t: &str) -> &str {\n    t.split_at(9).0\n}\n",
        "fn a(t: &str) -> usize {\n    t.char_indices().nth(9).map_or(0, |(i, _)| i)\n}\n",
    ];
    for form in forms {
        assert_eq!(cut_sites(form), vec![(1, "a".to_owned())], "{form}");
    }
    let fine = "fn a(t: &str) -> String {\n    cut_for_message(t, 9)\n}\nfn b(t: &str) -> &str {\n    &t[..]\n}\n";
    let literal = "/// `t[..9]`\nfn a() -> &'static str {\n    // t.truncate(9)\n    let _ = '\"';\n    r#\"{\"a\":[...]}\"#;\n    \"x[..9] \\\" .get(..2)\"\n}\n";
    assert_eq!(
        cut_sites(literal),
        Vec::<(usize, String)>::new(),
        "{literal}"
    );
    assert_eq!(cut_sites(fine), Vec::<(usize, String)>::new());
    let array = "fn a(b: &[u8]) -> Option<[u32; 6]> {\n    b.get(..3).map(|_| [0; 6])\n}\n";
    assert_eq!(cut_sites(array), vec![(1, "a".to_owned())]);
    let nested = "fn outer(t: &str) -> String {\n    fn inner(t: &str) -> String {\n        t.chars().take(9).collect()\n    }\n    inner(t)\n}\n";
    assert_eq!(cut_sites(nested), vec![(2, "inner".to_owned())]);
    let test_module = "#[cfg(test)]\nmod tests {\n    fn g(t: &str) -> String {\n        t.chars().take(9).collect()\n    }\n}\nfn h() {}\n";
    assert_eq!(cut_sites(test_module), Vec::<(usize, String)>::new());
    let after_import = "#[cfg(test)]\nuse std::fmt::Write as _;\n\nfn g(t: &str) -> String {\n    t.chars().take(9).collect()\n}\n";
    assert_eq!(cut_sites(after_import), vec![(4, "g".to_owned())]);
    assert_eq!(
        code(test_module).lines().count(),
        test_module.lines().count()
    );
}

/// The source files the error guards read: every source of every crate
/// whose errors reach a message (the core's typed failures, the store's,
/// the engine's, the API and the CLI), test files left out. No directory is
/// left out; a function that cuts text is listed by itself, with its reason
/// ([`CUTS_ALLOWED`]).
fn guarded_sources() -> Vec<PathBuf> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut all = Vec::new();
    for dir in [
        "teapot-core/src",
        "teapot-store/src",
        "teapot-api/src",
        "teapot-engine/src",
        "teapot/src",
        // bn-13yf round 10: the Lua API's errors become command errors, and
        // the TUI shows them.
        "teapot-lua/src",
        "teapot-tui/src",
        // The engine's impersonating transport: its errors reach a command.
        "teapot-impersonate/src",
    ] {
        files(&crates.join(dir), &mut all);
    }
    all.retain(|p| {
        let shown = p.display().to_string();
        !(shown.contains("/tests/") || shown.ends_with("/tests.rs") || shown.ends_with("_tests.rs"))
    });
    assert!(all.len() > 400, "the scan saw the sources: {}", all.len());
    all
}

#[test]
fn the_recorder_is_the_one_the_audit_log_uses_for_urls() {
    // A message keeps what a recorded URL keeps.
    let url = format!("http://{USER}:{PASS}@h.test/a?token={TOKEN}&q=1");
    assert_eq!(
        message_for_record(&url),
        teapot_api::registry::url_for_record(&url)
    );
}

/// bn-1nc4: every URL the crawl and its jobs keep as evidence (a skipped or
/// refused candidate, the page it was found on, a route, the report's
/// avoided links, login redirects, logged-out answer, the browser's pages)
/// is a [`RecordedUrl`]: recorded whole by the one URL recorder, then cut;
/// read back, it is kept only with its provenance (else withheld).
/// A field of another type does not compile here, and nothing outside the
/// recorder can make one from raw text (its field is private; reading one
/// back records it again). The browser boundary's hits and the explorer's
/// page reports hold the same type (`teapot-engine`, `jobs::boundary` and
/// `crawl::browser::explore`).
#[test]
fn crawl_evidence_urls_are_recorded_urls_made_only_by_the_recorder() {
    use teapot_api::commands::crawl::{
        Avoided, AvoidedAction, BrowserCrawl, LoggedOutSeen, LoginRedirect,
    };
    use teapot_core::crawl::{Route, SkipExample, Why};
    use teapot_core::redact::RecordedUrl;
    #[allow(clippy::too_many_arguments, reason = "one of each evidence type")]
    fn kept<'a>(
        skip: &'a SkipExample,
        why: &'a Why,
        route: &'a Route,
        avoided: &'a Avoided,
        redirect: &'a LoginRedirect,
        out: &'a LoggedOutSeen,
        action: &'a AvoidedAction,
        browser: &'a BrowserCrawl,
    ) -> Vec<&'a RecordedUrl> {
        let mut all = vec![
            &skip.url,
            &route.url,
            &avoided.url,
            &redirect.from,
            &redirect.location,
            &out.url,
            &action.page,
        ];
        all.extend(why.parent.as_ref());
        all.extend(avoided.found_on.as_ref());
        all.extend(&browser.never_quiet);
        all
    }
    let _ = kept;
    // Text read back with no stated provenance is withheld whole, never
    // taken as is or recorded again (`CrawlReport::read` states it).
    let read: Avoided = serde_json::from_value(serde_json::json!({
        "method": "GET",
        "url": format!("http://bob:{PASS}@h.test/a?token={TOKEN}"),
        "rule": "delete",
        "found_on": format!("http://h.test/p;jsessionid={TOKEN}"),
    }))
    .expect("an avoided link");
    let shown = serde_json::to_string(&read).expect("json");
    assert!(!shown.contains(PASS) && !shown.contains(TOKEN), "{shown}");
    assert_eq!(
        read.url.as_str(),
        teapot_core::redact::WITHHELD_EVIDENCE,
        "{shown}"
    );
    // Only the recorder makes one.
    let made: Vec<String> = guarded_sources()
        .into_iter()
        .filter(|p| !p.ends_with("redact/recorded.rs"))
        .filter(|p| code(&fs::read_to_string(p).expect("read")).contains("RecordedUrl("))
        .map(|p| p.display().to_string())
        .collect();
    assert!(
        made.is_empty(),
        "a RecordedUrl is made outside the recorder: {made:?}"
    );
}

/// bn-2sga: every page text the crawl and its jobs keep or show (a link's
/// text, a button's or element's label, an element's selector, a JSON key
/// path, a refused request's subject) is a [`RecordedText`]: recorded whole
/// by the one free-text recorder, then cut; read back, kept only with its
/// provenance. A field of another type does not compile here; the
/// explorer's own report types are held the same way in `teapot-engine`
/// (`crawl::browser::explore`, `page_text_is_recorded_text`). Nothing
/// outside the recorder makes one from raw text, and no crawl evidence
/// struct names a page text as a plain `String`.
#[test]
fn crawl_page_text_is_recorded_text_made_only_by_the_recorder() {
    use teapot_api::commands::crawl::{AvoidedAction, RefusedSeen};
    use teapot_core::crawl::{FoundAt, Why};
    use teapot_core::redact::RecordedText;
    fn kept<'a>(
        why: &'a Why,
        at: &'a FoundAt,
        action: &'a AvoidedAction,
        refused: &'a RefusedSeen,
    ) -> Vec<&'a RecordedText> {
        let mut all = vec![&action.selector, &action.label, &refused.what];
        all.extend(why.label.as_ref());
        if let FoundAt::Key(key) = at {
            all.push(key);
        }
        all
    }
    let _ = kept;
    // Text read back with no stated provenance is withheld whole.
    let read: AvoidedAction = serde_json::from_value(serde_json::json!({
        "page": "",
        "selector": format!("a[href=\"http://{USER}:{PASS}@h.test/\"]"),
        "label": format!("token={TOKEN}"),
        "rule": "delete",
    }))
    .expect("an avoided action");
    let shown = serde_json::to_string(&read).expect("json");
    assert!(
        !shown.contains(PASS) && !shown.contains(TOKEN) && !shown.contains(USER),
        "{shown}"
    );
    // Only the recorder makes one.
    let sources = guarded_sources();
    let made: Vec<String> = sources
        .iter()
        .filter(|p| !p.ends_with("redact/recorded.rs"))
        .filter(|p| code(&fs::read_to_string(p).expect("read")).contains("RecordedText("))
        .map(|p| p.display().to_string())
        .collect();
    assert!(
        made.is_empty(),
        "a RecordedText is made outside the recorder: {made:?}"
    );
    // No evidence struct of the crawl and its jobs keeps a page text as a
    // plain string. The driver's own element (`driver.rs`) is the raw input
    // the matcher reads, never kept: it is not listed.
    let evidence = [
        "teapot-core/src/crawl/mod.rs",
        "teapot-core/src/crawl/frontier.rs",
        "teapot-api/src/commands/crawl.rs",
        "teapot-engine/src/crawl/browser/explore.rs",
        "teapot-engine/src/crawl/browser/mod.rs",
        "teapot-engine/src/crawl/http/mod.rs",
        "teapot-engine/src/jobs/budget.rs",
        "teapot-engine/src/jobs/boundary.rs",
    ];
    // `pub label: String`, `pub(crate) note: Option<String>`, ...
    let plain_text_field = |line: &str| -> bool {
        let Some(rest) = line.trim().strip_prefix("pub") else {
            return false;
        };
        let rest = rest.strip_prefix("(crate)").unwrap_or(rest).trim_start();
        let Some((name, ty)) = rest.split_once(':') else {
            return false;
        };
        let names = [
            "label", "selector", "what", "note", "error", "failure", "text", "title", "key",
        ];
        let mut ty = ty.trim().trim_end_matches(',');
        while let Some(inner) = ty
            .strip_prefix("Option<")
            .or_else(|| ty.strip_prefix("Vec<"))
        {
            ty = inner.strip_suffix('>').unwrap_or(inner);
        }
        names.iter().any(|n| name.trim().starts_with(n)) && ty == "String"
    };
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut plain = Vec::new();
    for file in evidence {
        let text = code(&fs::read_to_string(crates.join(file)).expect("read"));
        plain.extend(
            text.lines()
                .filter(|l| plain_text_field(l))
                .map(|l| format!("{file}: {}", l.trim())),
        );
    }
    // The scan sees such a field.
    assert!(plain_text_field("    pub label: String,"));
    assert!(plain_text_field("    pub(crate) note: Option<String>,"));
    assert!(!plain_text_field("    pub label: RecordedText,"));
    assert!(
        plain.is_empty(),
        "page text kept as a plain string: {plain:?}"
    );
}
