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
    let bytes = url.as_bytes();
    let mut without = Vec::with_capacity(bytes.len());
    if let Some(i) = bytes.windows(3).position(|w| w == b"://") {
        let after = i + 3;
        let end = bytes[after..]
            .iter()
            .position(|b| matches!(b, b'/' | b'?' | b'#'))
            .map_or(bytes.len(), |p| after + p);
        let authority = &bytes[after..end];
        without.extend_from_slice(&bytes[..after]);
        match authority.iter().rposition(|&b| b == b'@') {
            Some(at) => without.extend_from_slice(&authority[at + 1..]),
            None => without.extend_from_slice(authority),
        }
        without.extend_from_slice(&bytes[end..]);
    } else {
        without.extend_from_slice(bytes);
    }
    String::from_utf8_lossy(&Redactor::standard().url(&without)).into_owned()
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
        "url" | "urls" | "target" | "targets" | "origin" | "seeds" | "seed" => Some(Redaction::Url),
        _ => None,
    }
}

/// A file (`@FILE`, not the literal `@@...`) or standard input (`-`): not
/// the bytes, kept.
fn is_source(text: &str) -> bool {
    text == "-" || (text.starts_with('@') && !text.starts_with("@@"))
}

/// `value` as `class` records it. A list is recorded element by element;
/// null stays null.
#[must_use]
pub fn apply(class: Redaction, value: &Value) -> Value {
    match value {
        Value::Null => Value::Null,
        Value::Array(items) => Value::Array(items.iter().map(|v| apply(class, v)).collect()),
        Value::String(text) => text_form(class, text),
        // A number or a boolean holds no URL, header or cookie; for a value
        // class it is still only a reference.
        Value::Bool(_) | Value::Number(_) => match class {
            Redaction::Kept | Redaction::Url => value.clone(),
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
        Redaction::Body if is_source(text) => Value::String(text.to_owned()),
        Redaction::Body => reference(text),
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

    #[test]
    fn script_argument_names_get_the_built_in_classes() {
        assert_eq!(class_by_name("Header"), Some(Redaction::Header));
        assert_eq!(class_by_name("url"), Some(Redaction::Url));
        assert_eq!(class_by_name("body"), Some(Redaction::Body));
        assert_eq!(class_by_name("limit"), None);
    }
}
