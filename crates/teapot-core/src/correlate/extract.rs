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
}
