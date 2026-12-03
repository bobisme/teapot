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
use teapot_core::redact::Redactor;

use super::command::Redaction;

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
    let without = without_userinfo(url);
    String::from_utf8_lossy(&Redactor::standard().url(without.as_bytes())).into_owned()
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
