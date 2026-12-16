//! Reading a value out of a response with an extract rule: the one
//! implementation of what each [`ExtractFrom`] reads (`core::macros`), used
//! to check every rule correlation emits and by [`super::extract_value`].

use std::borrow::Cow;

use crate::flow::Headers;
use crate::html::{Document, Limits, Selected, Url};
use crate::macros::{Extract, ExtractFrom, MAX_REGEX_SIZE};

/// Most bytes of a response body [`super::extract_value`] reads.
pub const EXTRACT_MAX_BODY: usize = 4 * 1024 * 1024;

/// The URL a body is parsed against: extraction never resolves links, so
/// any fixed URL does.
pub fn base_url() -> Option<Url> {
    Url::parse("http://correlate.invalid/").ok()
}

/// The `(name, value)` of a `Set-Cookie` value: the text before the first
/// `;`, split at the first `=`, both trimmed. `None` without `=` or with an
/// empty name.
pub fn set_cookie_pair(raw: &[u8]) -> Option<(String, String)> {
    let first = raw.split(|&b| b == b';').next().unwrap_or_default();
    let eq = first.iter().position(|&b| b == b'=')?;
    let name = String::from_utf8_lossy(&first[..eq]).trim().to_owned();
    let value = String::from_utf8_lossy(&first[eq + 1..]).trim().to_owned();
    (!name.is_empty()).then_some((name, value))
}

/// The value of the last `Set-Cookie` named `name` (case-sensitive).
pub fn set_cookie(headers: &Headers, name: &str) -> Option<String> {
    headers
        .get_all(b"set-cookie")
        .filter_map(set_cookie_pair)
        .filter(|(n, _)| n == name)
        .last()
        .map(|(_, v)| v)
}

/// The value of the first header named `name` (ASCII case-insensitive),
/// trimmed.
pub fn header(headers: &Headers, name: &str) -> Option<String> {
    headers
        .get(name.as_bytes())
        .map(|v| String::from_utf8_lossy(v).trim().to_owned())
}

/// A JSON value as an extract rule gives it: a string's text, anything
/// else as its JSON text.
pub fn json_text(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// What a CSS selector rule reads from one matched element.
pub fn selected_value(item: &Selected) -> String {
    item.attr("value")
        .or_else(|| item.attr("content"))
        .map_or_else(|| item.text.clone(), str::to_owned)
}

/// Compiles a regex rule's expression within the model's size bound.
pub fn compile(expr: &str) -> Option<regex::Regex> {
    regex::RegexBuilder::new(expr)
        .size_limit(MAX_REGEX_SIZE)
        .dfa_size_limit(MAX_REGEX_SIZE)
        .build()
        .ok()
}

/// What a regex rule reads: group 1 of the first match when the pattern
/// has a group, else the whole match.
pub fn regex_value(re: &regex::Regex, text: &str) -> Option<String> {
    let caps = re.captures(text)?;
    let m = if re.captures_len() > 1 {
        caps.get(1)?
    } else {
        caps.get(0)?
    };
    Some(m.as_str().to_owned())
}

/// bn-3gsw1: what an extract rule reads, exactly: the bytes and their
/// kind ([`View::exact`]).
///
/// Two readings are the same value only when both are equal: nothing is trimmed, decoded twice or turned into text, so
/// `"alice"` and `" alice "` differ, and so do the JSON number `1` and the
/// JSON string `"1"`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Exact {
    /// The kind: one of the `EXACT_*` tags.
    pub tag: u8,
    /// The bytes: a JSON string's decoded text, any other JSON value's own
    /// text as the body holds it, or the bytes a non-JSON rule read.
    pub bytes: Vec<u8>,
}

/// [`Exact::tag`]: bytes a header, cookie, selector or regex rule read.
pub const EXACT_TEXT: u8 = b't';
/// [`Exact::tag`]: a JSON string.
pub const EXACT_STRING: u8 = b's';
/// [`Exact::tag`]: a JSON number.
pub const EXACT_NUMBER: u8 = b'n';
/// [`Exact::tag`]: a JSON `true` or `false`.
pub const EXACT_BOOL: u8 = b'b';
/// [`Exact::tag`]: a JSON array.
pub const EXACT_ARRAY: u8 = b'a';
/// [`Exact::tag`]: a JSON object.
pub const EXACT_OBJECT: u8 = b'o';

/// The value of the last `Set-Cookie` named `name`, as the header holds
/// it: the bytes after the first `=` up to the first `;`, untrimmed. The
/// name is matched as [`set_cookie`] matches it.
fn set_cookie_exact(headers: &Headers, name: &str) -> Option<Vec<u8>> {
    headers
        .get_all(b"set-cookie")
        .filter_map(|raw| {
            let first = raw.split(|&b| b == b';').next().unwrap_or_default();
            let eq = first.iter().position(|&b| b == b'=')?;
            let found = String::from_utf8_lossy(&first[..eq]).trim().to_owned();
            (found == name).then(|| first[eq + 1..].to_vec())
        })
        .last()
}

/// A JSON pointer's reference token as an array index, as
/// `serde_json::Value::pointer` reads one: digits, no `+`, no leading zero.
fn json_index(token: &str) -> Option<usize> {
    if token.starts_with('+') || (token.starts_with('0') && token.len() != 1) {
        return None;
    }
    token.parse().ok()
}

/// The JSON value at `pointer` in `text`, exactly ([`Exact`]); `None` where
/// [`View::extract`] finds nothing, and for `null` (no value).
///
/// It walks the document as `serde_json::Value::pointer` does (a repeated
/// key: the last one), but keeps each value's own text, so a number is read
/// as the body writes it, never through a float.
fn json_exact(text: &str, pointer: &str) -> Option<Exact> {
    use serde_json::value::RawValue;
    use std::collections::HashMap;
    let mut at: &RawValue = serde_json::from_str(text).ok()?;
    if !pointer.is_empty() {
        let tokens = pointer.strip_prefix('/')?;
        for token in tokens.split('/') {
            let token = token.replace("~1", "/").replace("~0", "~");
            let inner = at.get();
            at = match inner.trim_start().as_bytes().first()? {
                b'{' => {
                    let map: HashMap<String, &RawValue> = serde_json::from_str(inner).ok()?;
                    *map.get(&token)?
                }
                b'[' => {
                    let list: Vec<&RawValue> = serde_json::from_str(inner).ok()?;
                    *list.get(json_index(&token)?)?
                }
                _ => return None,
            };
        }
    }
    let raw = at.get().trim();
    let (tag, bytes) = match raw.as_bytes().first()? {
        b'"' => (
            EXACT_STRING,
            serde_json::from_str::<String>(raw).ok()?.into_bytes(),
        ),
        b'{' => (EXACT_OBJECT, raw.as_bytes().to_vec()),
        b'[' => (EXACT_ARRAY, raw.as_bytes().to_vec()),
        b't' | b'f' => (EXACT_BOOL, raw.as_bytes().to_vec()),
        b'n' => return None,
        _ => (EXACT_NUMBER, raw.as_bytes().to_vec()),
    };
    Some(Exact { tag, bytes })
}

/// One response, read on demand: the body text, its JSON and its HTML are
/// each made at most once.
pub struct View<'a> {
    /// The headers.
    pub headers: &'a Headers,
    /// The body, at most the reader's bound.
    pub body: &'a [u8],
    text: std::cell::OnceCell<Cow<'a, str>>,
    json: std::cell::OnceCell<Option<serde_json::Value>>,
    html: std::cell::OnceCell<Option<Document>>,
}

impl<'a> View<'a> {
    /// A response's headers and body, the body cut to `max` bytes.
    pub fn new(headers: &'a Headers, body: &'a [u8], max: usize) -> Self {
        Self {
            headers,
            body: body.get(..max).unwrap_or(body),
            text: std::cell::OnceCell::new(),
            json: std::cell::OnceCell::new(),
            html: std::cell::OnceCell::new(),
        }
    }

    /// The body as text, invalid UTF-8 replaced.
    pub fn text(&self) -> &str {
        self.text.get_or_init(|| String::from_utf8_lossy(self.body))
    }

    /// The body as JSON, if it is JSON.
    pub fn json(&self) -> Option<&serde_json::Value> {
        self.json
            .get_or_init(|| serde_json::from_slice(self.body).ok())
            .as_ref()
    }

    /// The body as HTML.
    pub fn html(&self) -> Option<&Document> {
        self.html
            .get_or_init(|| {
                let limits = Limits {
                    max_bytes: self.body.len(),
                    ..Limits::DEFAULT
                };
                base_url().map(|url| Document::parse(self.body, &url, &limits))
            })
            .as_ref()
    }

    /// What `rule` reads here; `None` when it finds nothing (the runner's
    /// "an extract that finds nothing stops the run").
    pub fn extract(&self, rule: &Extract) -> Option<String> {
        match rule.from {
            ExtractFrom::SetCookie => set_cookie(self.headers, &rule.expr),
            ExtractFrom::Header => header(self.headers, &rule.expr),
            ExtractFrom::JsonPointer => self.json()?.pointer(&rule.expr).map(json_text),
            ExtractFrom::CssSelector => {
                let selection = self.html()?.select(&rule.expr).ok()?;
                selection.items.first().map(selected_value)
            }
            ExtractFrom::Regex => regex_value(&compile(&rule.expr)?, self.text()),
        }
    }

    /// bn-3gsw1: what `rule` reads here, exactly ([`Exact`]): where
    /// [`View::extract`] reads, without its trims, its lossy text or its
    /// JSON values made text. `None` when it finds nothing, or finds only
    /// an empty value or a JSON `null`.
    pub fn exact(&self, rule: &Extract) -> Option<Exact> {
        let text = |bytes: Vec<u8>| Exact {
            tag: EXACT_TEXT,
            bytes,
        };
        let found = match rule.from {
            ExtractFrom::SetCookie => set_cookie_exact(self.headers, &rule.expr).map(text),
            ExtractFrom::Header => self
                .headers
                .get(rule.expr.as_bytes())
                .map(|v| text(v.to_vec())),
            ExtractFrom::JsonPointer => {
                json_exact(std::str::from_utf8(self.body).ok()?, &rule.expr)
            }
            ExtractFrom::CssSelector => {
                let selection = self.html()?.select(&rule.expr).ok()?;
                selection
                    .items
                    .first()
                    .map(|item| text(selected_value(item).into_bytes()))
            }
            // A body that is not UTF-8 is not read: its lossy text would
            // make two different bytes one character.
            ExtractFrom::Regex => {
                regex_value(&compile(&rule.expr)?, std::str::from_utf8(self.body).ok()?)
                    .map(|v| text(v.into_bytes()))
            }
        }?;
        (!found.bytes.is_empty()).then_some(found)
    }
}
