//! CSRF tokens.
//!
//! Plan 4, 9.3: discovery in responses (hidden inputs named like
//! csrf, xsrf, `_token`, `authenticity_token`,
//! `__RequestVerificationToken`; `<meta name=csrf-token>`; an `XSRF-TOKEN`
//! cookie echoed as `X-XSRF-TOKEN`; JSON leaves named like csrf) and
//! substitution of the latest value into an outgoing request (form field,
//! header, JSON leaf, query). HTML is read through `crate::html`.
//!
//! Pure: [`discover`] reads one response, [`CsrfState::learn`] keeps what it
//! found, [`carried`] lists the tokens a request carries and [`substitute`]
//! puts new values in their place. The engine (`teapot_engine::sessions`)
//! decides when (the session origin rule, the source fetch, one send at a
//! time); nothing here does I/O.
//!
//! # Names and keys
//!
//! A name is a token name ([`is_token_name`]) when, without case, it
//! contains `csrf` or `xsrf`, or is `_token`, `authenticity_token` or
//! `__RequestVerificationToken`, and does not end in `param`, `header` or
//! `name` (Rails' `<meta name=csrf-param>` and Spring's `_csrf_header` name
//! the field or header, they are not tokens). Every name maps to a key
//! ([`token_key`]): lower case, a leading `x-` dropped, only ASCII letters
//! and digits kept. One key is one token, whatever carries it: the hidden
//! field `csrf_token`, `<meta name="csrf-token">` and the header
//! `X-CSRF-Token` are all `csrftoken`, and the cookie `XSRF-TOKEN` and the
//! header `X-XSRF-TOKEN` are both `xsrftoken` (Angular's convention). So a
//! value learned from a response header replaces the one a form field
//! carries.
//!
//! # Where tokens are found ([`discover`])
//!
//! | Location | In a response | In a request ([`carried`]) |
//! |---|---|---|
//! | [`TokenLocation::Header`] | a header with a token name | a header with a token name |
//! | [`TokenLocation::Cookie`] | a `Set-Cookie` with a token name | never: cookies are the jar's |
//! | [`TokenLocation::Meta`] | `<meta name=... content=...>` | never |
//! | [`TokenLocation::Form`] | `<input name=... value=...>` (any type) | a field of an `application/x-www-form-urlencoded` body |
//! | [`TokenLocation::Json`] | a string leaf whose key is a token name (JSON bodies) | the same, in a JSON request body |
//! | [`TokenLocation::Query`] | never | a query parameter with a token name |
//!
//! A value is kept only when it is 1 to [`MAX_TOKEN_LEN`] bytes of visible
//! ASCII (`!` to `~`), so it is safe in a header, a query, a form and a JSON
//! string; anything else is ignored and counted.
//!
//! # Bounds (hostile pages)
//!
//! | What | Bound |
//! |---|---|
//! | body bytes read | [`MAX_SCAN_BYTES`] (the rest is not looked at) |
//! | HTML elements looked at per selector | [`MAX_ELEMENTS`], under `crate::html`'s own caps |
//! | JSON values visited, depth | [`MAX_JSON_NODES`], [`MAX_JSON_DEPTH`] |
//! | `Set-Cookie` and header lines looked at | [`MAX_LINES`] |
//! | tokens kept per response | [`MAX_PER_RESPONSE`] keys; the result says it was cut |
//! | tokens carried per request | [`MAX_PER_REQUEST`] |
//! | name, value | [`MAX_TOKEN_NAME_LEN`], [`MAX_TOKEN_LEN`] |
//! | tokens per session | [`MAX_CSRF_TOKENS`]: a new key past it evicts the oldest |
//! | source page URL | [`MAX_URL_LEN`] (longer: not recorded) |
//!
//! So a page with 10,000 hidden inputs costs one bounded parse and keeps at
//! most [`MAX_PER_RESPONSE`] tokens.
//!
//! # Values
//!
//! A value is a [`Secret`] from discovery to substitution: [`FoundToken`]
//! and [`CsrfToken`] print `Secret(<redacted>)`, and what [`substitute`]
//! returns ([`Replaced`], [`Replaced::tag`]) names the token and where it
//! sat, never the value.
//!
//! Owner: bn-1143 (M4, notes/m4-layout.md).

use std::collections::BTreeSet;

use serde_json::Value;
use time::OffsetDateTime;
use url::Url;

use super::{CsrfState, CsrfToken, MAX_CSRF_TOKENS, MAX_TOKEN_LEN, MAX_TOKEN_NAME_LEN, Secret};
use crate::edit::json_path::{self, JsonPath, Segment};
use crate::flow::{Headers, Request};
use crate::html::{Document, Limits};

/// Most body bytes [`discover`] and [`carried`] look at.
pub const MAX_SCAN_BYTES: usize = 1024 * 1024;
/// Most HTML elements looked at per selector.
pub const MAX_ELEMENTS: usize = 256;
/// Most JSON values visited in one body.
pub const MAX_JSON_NODES: usize = 100_000;
/// Deepest JSON nesting looked into.
pub const MAX_JSON_DEPTH: usize = 32;
/// Most header (or `Set-Cookie`) lines looked at in one message.
pub const MAX_LINES: usize = 256;
/// Most tokens (distinct keys) kept from one response.
pub const MAX_PER_RESPONSE: usize = 16;
/// Most token occurrences looked at in one request.
pub const MAX_PER_REQUEST: usize = 16;
/// Longest source page URL recorded with a token.
pub const MAX_URL_LEN: usize = 2048;

/// The longest flow tag (`teapot_store::annotate::TAG_MAX_BYTES`).
const MAX_TAG: usize = 64;

/// Where a token sits in a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TokenLocation {
    /// A form field (`<input>` in a page, a urlencoded body field).
    Form,
    /// `<meta name=... content=...>`.
    Meta,
    /// A header.
    Header,
    /// A `Set-Cookie` of a response.
    Cookie,
    /// A string leaf of a JSON body.
    Json,
    /// A query parameter of a request.
    Query,
}

impl TokenLocation {
    /// `form`, `meta`, `header`, `cookie`, `json` or `query`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Form => "form",
            Self::Meta => "meta",
            Self::Header => "header",
            Self::Cookie => "cookie",
            Self::Json => "json",
            Self::Query => "query",
        }
    }
}

/// True when `name` is a token name (module docs, "Names and keys").
#[must_use]
pub fn is_token_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_TOKEN_NAME_LEN {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if ["param", "header", "name"]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
    {
        return false;
    }
    lower.contains("csrf")
        || lower.contains("xsrf")
        || matches!(
            lower.as_str(),
            "_token" | "authenticity_token" | "__requestverificationtoken"
        )
}

/// The key of a token name (module docs, "Names and keys").
#[must_use]
pub fn token_key(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    let trimmed = lower.strip_prefix("x-").unwrap_or(&lower);
    trimmed
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect()
}

/// A value [`discover`] keeps: 1 to [`MAX_TOKEN_LEN`] bytes of visible ASCII.
fn good_value(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_TOKEN_LEN && value.bytes().all(|b| b.is_ascii_graphic())
}

/// `text` cut to at most `max` bytes on a character boundary.
fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// One token found in a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundToken {
    /// The name as the response wrote it.
    pub name: String,
    /// Its key ([`token_key`]).
    pub key: String,
    /// Where it was.
    pub location: TokenLocation,
    /// The value.
    pub value: Secret,
}

impl FoundToken {
    /// `<location>:<name>`, at most [`MAX_TOKEN_NAME_LEN`] bytes: the
    /// `source` of the stored [`CsrfToken`]. No value.
    #[must_use]
    pub fn source(&self) -> String {
        let prefix = self.location.as_str();
        let room = MAX_TOKEN_NAME_LEN - prefix.len() - 1;
        format!("{prefix}:{}", cut(&self.name, room))
    }
}

/// What [`discover`] found in one response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Discovered {
    /// One per key, in the order found (headers, cookies, meta, form
    /// fields, JSON), at most [`MAX_PER_RESPONSE`].
    pub tokens: Vec<FoundToken>,
    /// Values with a token name that were not kept (empty, too long, not
    /// visible ASCII).
    pub ignored: usize,
    /// A bound cut the search (more keys, more elements, a longer body).
    pub truncated: bool,
}

impl Discovered {
    fn add(&mut self, name: &str, location: TokenLocation, value: &str) {
        if !is_token_name(name) {
            return;
        }
        if !good_value(value) {
            self.ignored += 1;
            return;
        }
        let key = token_key(name);
        if key.is_empty() || self.tokens.iter().any(|t| t.key == key) {
            return;
        }
        if self.tokens.len() >= MAX_PER_RESPONSE {
            self.truncated = true;
            return;
        }
        self.tokens.push(FoundToken {
            name: name.to_owned(),
            key,
            location,
            value: Secret::new(value),
        });
    }
}

/// What a message body is read as, by its exact media type.
///
/// One `Content-Type` field decides (bn-26rd, reviews th-370rrl and
/// th-1m2n94): a parameter's text, a longer type that merely starts or contains the name
/// (`...urlencoded-evil`, `text/notjson`), two fields, a comma, a cut or
/// malformed value or a charset the scanners cannot read never picks a
/// reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyMedia {
    /// No `Content-Type`.
    Absent,
    /// Exactly `application/x-www-form-urlencoded`.
    Form,
    /// Exactly `application/json` or `+json`.
    Json,
    /// Exactly `text/html`.
    Html,
    /// Any other well-formed type.
    Other,
    /// Not one type that is read whole: nothing is discovered or replaced.
    Doubtful,
}

/// The [`BodyMedia`] of a message: the one body gate
/// ([`crate::sniff::readable_body`]) over every `Content-Type` field and the
/// body.
#[must_use]
pub fn body_media(headers: &Headers, body: &[u8]) -> BodyMedia {
    use crate::sniff::Readable;
    let types: Vec<&[u8]> = headers.get_all(b"content-type").collect();
    match crate::sniff::readable_body(&types, body) {
        Err(_) => BodyMedia::Doubtful,
        Ok(Readable::Absent) => BodyMedia::Absent,
        Ok(Readable::Form) => BodyMedia::Form,
        Ok(Readable::Json) => BodyMedia::Json,
        Ok(Readable::Html) => BodyMedia::Html,
        Ok(Readable::Multipart(_) | Readable::Xml | Readable::Other(_)) => BodyMedia::Other,
    }
}

fn cut_bytes(bytes: &[u8], max: usize) -> &[u8] {
    bytes.get(..max).unwrap_or(bytes)
}

/// The tokens in one response: its `headers`, and its `body` (decoded from
/// any content encoding; only the first [`MAX_SCAN_BYTES`] are read) as
/// fetched from `url`. Never fails, never panics, bounded (module docs).
#[must_use]
pub fn discover(url: &Url, headers: &Headers, body: &[u8]) -> Discovered {
    let mut found = Discovered::default();
    for (n, header) in headers.iter().enumerate() {
        if n >= MAX_LINES {
            found.truncated = true;
            break;
        }
        if header.is(b"set-cookie") {
            if let Some((name, value)) = set_cookie_pair(header.value()) {
                found.add(&name, TokenLocation::Cookie, &value);
            }
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            std::str::from_utf8(header.name()),
            std::str::from_utf8(header.value()),
        ) {
            found.add(name, TokenLocation::Header, value.trim());
        }
    }
    if body.is_empty() {
        return found;
    }
    if body.len() > MAX_SCAN_BYTES {
        found.truncated = true;
    }
    let body = cut_bytes(body, MAX_SCAN_BYTES);
    match body_media(headers, body) {
        BodyMedia::Json => json_tokens(body, &mut found),
        BodyMedia::Html => html_tokens(url, body, &mut found),
        BodyMedia::Absent if body.trim_ascii_start().first() == Some(&b'<') => {
            html_tokens(url, body, &mut found);
        }
        _ => {}
    }
    found
}

/// The `name=value` of a `Set-Cookie` line (quotes around the value
/// dropped); `None` when it has none.
fn set_cookie_pair(line: &[u8]) -> Option<(String, String)> {
    let first = line.split(|&b| b == b';').next()?;
    let eq = first.iter().position(|&b| b == b'=')?;
    let name = std::str::from_utf8(first[..eq].trim_ascii()).ok()?;
    let value = std::str::from_utf8(first[eq + 1..].trim_ascii()).ok()?;
    let value = value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value);
    Some((name.to_owned(), value.to_owned()))
}

/// The selectors for token-named inputs and meta tags. Substring matches
/// without case, so a page with thousands of other inputs does not push
/// the tokens past [`MAX_ELEMENTS`]; [`is_token_name`] decides after.
const INPUTS: &str = "input[name*=csrf i], input[name*=xsrf i], input[name=_token i], \
     input[name=authenticity_token i], input[name=__RequestVerificationToken i]";
const METAS: &str = "meta[name*=csrf i], meta[name*=xsrf i]";

fn html_tokens(url: &Url, body: &[u8], found: &mut Discovered) {
    let limits = Limits {
        max_bytes: MAX_SCAN_BYTES,
        max_selected: MAX_ELEMENTS,
        ..Limits::DEFAULT
    };
    let doc = Document::parse(body, url, &limits);
    if doc.cut().is_some() {
        found.truncated = true;
    }
    for (css, location, attr) in [
        (METAS, TokenLocation::Meta, "content"),
        (INPUTS, TokenLocation::Form, "value"),
    ] {
        // The selectors are constants that parse; an error finds nothing.
        let Ok(selection) = doc.select(css) else {
            continue;
        };
        found.truncated |= selection.truncated;
        for item in &selection.items {
            if let (Some(name), Some(value)) = (item.attr("name"), item.attr(attr)) {
                found.add(name, location, value.trim());
            }
        }
    }
}

/// Every string leaf of `value` whose key is a token name: `(path, key name,
/// value)`, depth-first in document order, within the JSON bounds.
fn json_leaves(
    value: &Value,
    truncated: &mut bool,
    accept: &dyn Fn(&str) -> bool,
) -> Vec<(JsonPath, String, String)> {
    let mut out = Vec::new();
    let mut stack: Vec<(&Value, Vec<Segment>)> = vec![(value, Vec::new())];
    let mut visited = 0_usize;
    while let Some((node, path)) = stack.pop() {
        visited += 1;
        if visited > MAX_JSON_NODES {
            *truncated = true;
            break;
        }
        if path.len() >= MAX_JSON_DEPTH {
            *truncated |= matches!(node, Value::Object(m) if !m.is_empty())
                || matches!(node, Value::Array(a) if !a.is_empty());
            continue;
        }
        match node {
            Value::Object(map) => {
                for (key, child) in map.iter().rev() {
                    if let Value::String(text) = child
                        && accept(key)
                    {
                        let mut p = path.clone();
                        p.push(Segment::Key(key.clone()));
                        out.push((JsonPath::new(p), key.clone(), text.clone()));
                        continue;
                    }
                    let mut p = path.clone();
                    p.push(Segment::Key(key.clone()));
                    stack.push((child, p));
                }
            }
            Value::Array(items) => {
                for (i, child) in items.iter().enumerate().rev() {
                    let mut p = path.clone();
                    p.push(Segment::Index(i));
                    stack.push((child, p));
                }
            }
            _ => {}
        }
    }
    out
}

fn json_tokens(body: &[u8], found: &mut Discovered) {
    // serde_json refuses nesting deeper than 128 before it recurses
    // further, so parsing is bounded by the body's size.
    let Ok(document) = serde_json::from_slice::<Value>(body) else {
        return;
    };
    for (_, name, value) in json_leaves(&document, &mut found.truncated, &is_token_name) {
        found.add(&name, TokenLocation::Json, &value);
    }
}

/// The URL recorded as a token's source page: no fragment, at most
/// [`MAX_URL_LEN`] bytes, else empty.
#[must_use]
pub fn source_url(url: &Url) -> String {
    let mut url = url.clone();
    url.set_fragment(None);
    let text = url.as_str();
    if text.len() <= MAX_URL_LEN {
        text.to_owned()
    } else {
        String::new()
    }
}

/// What [`CsrfState::learn`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LearnReport {
    /// Tokens stored (new, renewed or seen again).
    pub stored: usize,
    /// Older tokens evicted to make room ([`MAX_CSRF_TOKENS`]).
    pub evicted: usize,
}

impl CsrfState {
    /// Keeps every token of `found`, read from the page at `url` at `now`,
    /// as the latest value of its key: fresh (not spent), with `url` as its
    /// source page. A new key past [`MAX_CSRF_TOKENS`] evicts the token
    /// seen longest ago.
    pub fn learn(&mut self, found: &Discovered, url: &Url, now: OffsetDateTime) -> LearnReport {
        let mut report = LearnReport::default();
        let page = source_url(url);
        for token in &found.tokens {
            if !self.tokens.contains_key(&token.key) && self.tokens.len() >= MAX_CSRF_TOKENS {
                let oldest = self
                    .tokens
                    .iter()
                    .min_by(|a, b| a.1.seen_at.cmp(&b.1.seen_at).then(a.0.cmp(b.0)))
                    .map(|(k, _)| k.clone());
                if let Some(oldest) = oldest {
                    self.tokens.remove(&oldest);
                    report.evicted += 1;
                }
            }
            let stored = self.set(
                &token.key,
                CsrfToken {
                    value: token.value.clone(),
                    source: token.source(),
                    seen_at: now,
                    url: page.clone(),
                    spent: false,
                },
            );
            if stored.is_ok() {
                report.stored += 1;
            }
        }
        report
    }

    /// The value of `key` when it is fresh (seen and not handed to a send
    /// since).
    #[must_use]
    pub fn fresh(&self, key: &str) -> Option<&Secret> {
        self.tokens.get(key).filter(|t| !t.spent).map(|t| &t.value)
    }

    /// Hands the fresh value of `key` to one send: it is returned and the
    /// token is marked spent until a response gives a value again.
    pub fn take(&mut self, key: &str) -> Option<Secret> {
        let token = self.tokens.get_mut(key).filter(|t| !t.spent)?;
        token.spent = true;
        Some(token.value.clone())
    }

    /// bn-20g8: marks every tracked token spent (a login finished: apps
    /// rotate tokens when a user signs in). Returns how many were fresh.
    pub fn spend_all(&mut self) -> usize {
        let mut fresh = 0;
        for token in self.tokens.values_mut().filter(|t| !t.spent) {
            token.spent = true;
            fresh += 1;
        }
        fresh
    }

    /// The source page recorded for `key`, if any.
    #[must_use]
    pub fn source_page(&self, key: &str) -> Option<&str> {
        self.tokens
            .get(key)
            .map(|t| t.url.as_str())
            .filter(|u| !u.is_empty())
    }
}

/// A token occurrence in a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carried {
    /// The name as the request writes it (decoded for a query or form).
    pub name: String,
    /// Its key.
    pub key: String,
    /// Where it sits.
    pub location: TokenLocation,
}

/// bn-2maao: the request fields a caller wrote itself, which CSRF tracking
/// and a history refresh leave alone.
///
/// A name (matched without case) covers every occurrence of it, wherever it
/// sits. An occurrence covers one field only: a location, the name as the
/// request writes it, and which occurrence of that name at that location it
/// is, from 0 ([`history::RequestField::index`]). A numbered edit
/// (`form#2:csrf=C`) writes one occurrence, so the other fields of the name
/// are still refreshed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallerSet {
    names: BTreeSet<String>,
    occurrences: BTreeSet<(TokenLocation, String, usize)>,
}

impl CallerSet {
    /// Covers every occurrence of `name`.
    pub fn insert_name(&mut self, name: &str) {
        self.names.insert(name.to_ascii_lowercase());
    }

    /// Covers the `index`th occurrence (from 0) of `name` at `location`.
    pub fn insert_occurrence(&mut self, location: TokenLocation, name: &str, index: usize) {
        self.occurrences.insert((location, name.to_owned(), index));
    }

    /// Covers what `edit` writes: one occurrence for a numbered form or
    /// query edit, else the name it writes (`json:a.b` is `b`). False when
    /// it writes no named field (the path, the whole body).
    pub fn insert_edit(&mut self, edit: &crate::edit::Edit) -> bool {
        use crate::edit::Edit;
        match edit {
            Edit::FormNth { name, nth, .. } => {
                self.insert_occurrence(TokenLocation::Form, name, nth_index(*nth));
            }
            Edit::QueryNth { name, nth, .. } => {
                self.insert_occurrence(TokenLocation::Query, name, nth_index(*nth));
            }
            Edit::Json { path, .. } | Edit::JsonAdd { path, .. } | Edit::JsonRemove { path } => {
                let Some(key) = path
                    .segments()
                    .iter()
                    .rev()
                    .find_map(|segment| match segment {
                        Segment::Key(key) => Some(key.as_str()),
                        Segment::Index(_) => None,
                    })
                else {
                    return false;
                };
                self.insert_name(key);
            }
            Edit::Form { name, .. }
            | Edit::FormRemove { name }
            | Edit::Query { name, .. }
            | Edit::QueryRemove { name }
            | Edit::Cookie { name, .. }
            | Edit::CookieRemove { name }
            | Edit::Header { name, .. } => self.insert_name(name),
            _ => return false,
        }
        true
    }

    /// [`Self::insert_edit`] for every edit of `edits`.
    #[must_use]
    pub fn of_edits<'a>(edits: impl IntoIterator<Item = &'a crate::edit::Edit>) -> Self {
        let mut out = Self::default();
        for edit in edits {
            out.insert_edit(edit);
        }
        out
    }

    /// Adds everything `other` covers.
    pub fn extend(&mut self, other: &Self) {
        self.names.extend(other.names.iter().cloned());
        self.occurrences.extend(other.occurrences.iter().cloned());
    }

    /// True when every occurrence of `name` is the caller's (a cookie, a
    /// whole header, or a field written by name).
    #[must_use]
    pub fn writes_name(&self, name: &str) -> bool {
        self.names.contains(&name.to_ascii_lowercase())
    }

    /// True when the `index`th occurrence (from 0) of `carried`'s name at
    /// its location is the caller's.
    #[must_use]
    pub fn skips(&self, carried: &Carried, index: usize) -> bool {
        self.writes_name(&carried.name)
            || self
                .occurrences
                .contains(&(carried.location, carried.name.clone(), index))
    }

    /// True when it covers nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty() && self.occurrences.is_empty()
    }

    /// The names it covers whole (lower case).
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(String::as_str)
    }
}

impl<S: AsRef<str>> FromIterator<S> for CallerSet {
    /// Names, each covering every occurrence.
    fn from_iter<I: IntoIterator<Item = S>>(names: I) -> Self {
        let mut out = Self::default();
        for name in names {
            out.insert_name(name.as_ref());
        }
        out
    }
}

/// A numbered edit's `nth` (from 1) as an occurrence index (from 0).
fn nth_index(nth: std::num::NonZeroU32) -> usize {
    usize::try_from(nth.get() - 1).unwrap_or(usize::MAX)
}

/// Each occurrence of `carried` with its index: which occurrence of its name
/// at its location it is, from 0, in request order.
#[must_use]
pub fn indexed(carried: Vec<Carried>) -> Vec<(Carried, usize)> {
    let mut counts: std::collections::BTreeMap<(String, TokenLocation), usize> =
        std::collections::BTreeMap::new();
    carried
        .into_iter()
        .map(|c| {
            let seen = counts.entry((c.name.clone(), c.location)).or_insert(0);
            let index = *seen;
            *seen += 1;
            (c, index)
        })
        .collect()
}

/// [`substitute`], where `value_for` is also given which occurrence of its
/// name at its location each field is ([`indexed`]).
pub fn substitute_indexed(
    request: &mut Request,
    body: &mut Option<Vec<u8>>,
    mut value_for: impl FnMut(&Carried, usize, &Secret) -> Option<Secret>,
) -> Vec<Replaced> {
    let mut counts: std::collections::BTreeMap<(String, TokenLocation), usize> =
        std::collections::BTreeMap::new();
    substitute(request, body, |carried, current| {
        let seen = counts
            .entry((carried.name.clone(), carried.location))
            .or_insert(0);
        let index = *seen;
        *seen += 1;
        value_for(carried, index, current)
    })
}

/// A token [`substitute`] replaced: names, never the value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Replaced {
    /// The name as the request wrote it.
    pub name: String,
    /// Where it sat.
    pub location: TokenLocation,
}

impl Replaced {
    /// The flow tag that records the edit: `csrf:<location>:<name>`, a
    /// character outside the tag alphabet written `_`, at most 64 bytes.
    #[must_use]
    pub fn tag(&self) -> String {
        let name: String = self
            .name
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/' | '@' | '+' | '=')
                {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let tag = format!("csrf:{}:{name}", self.location.as_str());
        cut(&tag, MAX_TAG).to_owned()
    }
}

/// Where one occurrence sits, for the edit.
#[derive(Debug, Clone)]
enum Place {
    Header(usize),
    Query(usize),
    Form(usize),
    Json(JsonPath),
}

struct Occurrence {
    carried: Carried,
    current: Vec<u8>,
    place: Place,
}

/// `&`-separated pairs of `raw` (query or urlencoded form).
fn split_pairs(raw: &[u8]) -> Vec<&[u8]> {
    raw.split(|&b| b == b'&').collect()
}

fn form_decode(raw: &[u8], max: usize) -> Option<Vec<u8>> {
    if raw.len() > 3 * max {
        return None;
    }
    let text = std::str::from_utf8(raw).ok()?.replace('+', " ");
    crate::codec_text::percent::decode(&text, max).ok()
}

/// The pair occurrences of `raw` (`location` query or form).
fn pair_occurrences(
    raw: &[u8],
    location: TokenLocation,
    out: &mut Vec<Occurrence>,
    accept: &Accept<'_>,
) {
    for (i, pair) in split_pairs(raw).into_iter().enumerate() {
        if out.len() >= accept.max {
            return;
        }
        let (name, value) = pair
            .iter()
            .position(|&b| b == b'=')
            .map_or((pair, &b""[..]), |eq| (&pair[..eq], &pair[eq + 1..]));
        let Some(name) = form_decode(name, MAX_TOKEN_NAME_LEN)
            .and_then(|n| String::from_utf8(n).ok())
            .filter(|n| (accept.names)(n, location))
        else {
            continue;
        };
        let current = form_decode(value, MAX_TOKEN_LEN).unwrap_or_else(|| value.to_vec());
        let place = match location {
            TokenLocation::Query => Place::Query(i),
            _ => Place::Form(i),
        };
        out.push(Occurrence {
            carried: Carried {
                key: token_key(&name),
                name,
                location,
            },
            current,
            place,
        });
    }
}

/// Where the query of a request target starts (after `?`).
fn query_start(target: &[u8]) -> Option<usize> {
    target.iter().position(|&b| b == b'?').map(|q| q + 1)
}

/// Which names [`occurrences`] lists, and how many.
struct Accept<'a> {
    /// True for a name at a location that is a token.
    names: &'a dyn Fn(&str, TokenLocation) -> bool,
    /// Most occurrences.
    max: usize,
}

/// The token names only ([`is_token_name`]), at most [`MAX_PER_REQUEST`].
fn by_name(name: &str, _: TokenLocation) -> bool {
    is_token_name(name)
}

fn occurrences(request: &Request, body: Option<&[u8]>) -> Vec<Occurrence> {
    occurrences_by(
        request,
        body,
        &Accept {
            names: &by_name,
            max: MAX_PER_REQUEST,
        },
    )
}

fn occurrences_by(request: &Request, body: Option<&[u8]>, accept: &Accept<'_>) -> Vec<Occurrence> {
    let mut out = Vec::new();
    for (i, header) in request.headers.iter().enumerate() {
        if i >= MAX_LINES || out.len() >= accept.max {
            break;
        }
        if header.is(b"cookie") {
            continue;
        }
        let Ok(name) = std::str::from_utf8(header.name()) else {
            continue;
        };
        if (accept.names)(name, TokenLocation::Header) {
            out.push(Occurrence {
                carried: Carried {
                    name: name.to_owned(),
                    key: token_key(name),
                    location: TokenLocation::Header,
                },
                current: header.value().to_vec(),
                place: Place::Header(i),
            });
        }
    }
    if let Some(line) = &request.line {
        let target = &line.target.0;
        if let Some(start) = query_start(target) {
            pair_occurrences(
                cut_bytes(&target[start..], MAX_SCAN_BYTES),
                TokenLocation::Query,
                &mut out,
                accept,
            );
        }
    }
    let Some(body) = body.filter(|b| !b.is_empty() && b.len() <= MAX_SCAN_BYTES) else {
        return out;
    };
    let media = body_media(&request.headers, body);
    if media == BodyMedia::Form {
        pair_occurrences(body, TokenLocation::Form, &mut out, accept);
    } else if media == BodyMedia::Json
        && let Ok(document) = serde_json::from_slice::<Value>(body)
    {
        let mut truncated = false;
        let json_name = |name: &str| (accept.names)(name, TokenLocation::Json);
        for (path, name, value) in json_leaves(&document, &mut truncated, &json_name) {
            if out.len() >= accept.max {
                break;
            }
            out.push(Occurrence {
                carried: Carried {
                    key: token_key(&name),
                    name,
                    location: TokenLocation::Json,
                },
                current: value.into_bytes(),
                place: Place::Json(path),
            });
        }
    }
    out
}

/// The tokens `request` carries (its headers, its query, and its `body`
/// when it is a urlencoded form or JSON), at most [`MAX_PER_REQUEST`], in
/// that order. Cookies are not listed: the jar sends them.
#[must_use]
pub fn carried(request: &Request, body: Option<&[u8]>) -> Vec<Carried> {
    occurrences(request, body)
        .into_iter()
        .map(|o| o.carried)
        .collect()
}

/// The distinct keys of `carried`, in order.
#[must_use]
pub fn keys(carried: &[Carried]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    carried
        .iter()
        .filter(|c| seen.insert(c.key.clone()))
        .map(|c| c.key.clone())
        .collect()
}

/// Percent-encodes every byte outside `A-Z a-z 0-9 - . _ ~`.
fn percent_encode(value: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// `raw` with the value of pair `index` replaced by `value` (encoded).
fn replace_pair(raw: &[u8], index: usize, value: &str) -> Vec<u8> {
    let pairs = split_pairs(raw);
    let mut out = Vec::with_capacity(raw.len() + value.len());
    for (i, pair) in pairs.iter().enumerate() {
        if i > 0 {
            out.push(b'&');
        }
        if i == index {
            let name_end = pair.iter().position(|&b| b == b'=').unwrap_or(pair.len());
            out.extend_from_slice(&pair[..name_end]);
            out.push(b'=');
            out.extend_from_slice(percent_encode(value).as_bytes());
        } else {
            out.extend_from_slice(pair);
        }
    }
    out
}

/// Puts new values in place of the tokens `request` carries; never adds one.
///
/// For each occurrence (as [`carried`] lists them, with its current value,
/// decoded, lossy UTF-8) `value_for` gives the value it should have, or
/// `None` to leave it. An occurrence that already has that value is left as
/// it is. Only the bytes of the value change: the rest of
/// the target, the form and the JSON document is kept byte for byte (the
/// sender corrects `Content-Length`). Never adds a token. Returns what was
/// replaced, names only.
pub fn substitute(
    request: &mut Request,
    body: &mut Option<Vec<u8>>,
    value_for: impl FnMut(&Carried, &Secret) -> Option<Secret>,
) -> Vec<Replaced> {
    let found = occurrences(request, body.as_deref());
    substitute_found(request, body, found, value_for)
}

fn substitute_found(
    request: &mut Request,
    body: &mut Option<Vec<u8>>,
    found: Vec<Occurrence>,
    mut value_for: impl FnMut(&Carried, &Secret) -> Option<Secret>,
) -> Vec<Replaced> {
    let mut replaced = Vec::new();
    for occurrence in found {
        let current = Secret::new(String::from_utf8_lossy(&occurrence.current));
        let Some(value) = value_for(&occurrence.carried, &current) else {
            continue;
        };
        let value = value.expose_secret();
        if occurrence.current == value.as_bytes() || !good_value(value) {
            continue;
        }
        let done = match &occurrence.place {
            Place::Header(i) => request.headers.get_mut(*i).is_some_and(|h| {
                h.set_value(value);
                true
            }),
            Place::Query(i) => request.line.as_mut().is_some_and(|line| {
                let Some(start) = query_start(&line.target.0) else {
                    return false;
                };
                let mut target = line.target.0[..start].to_vec();
                target.extend(replace_pair(&line.target.0[start..], *i, value));
                line.target.0 = target;
                true
            }),
            Place::Form(i) => body.as_mut().is_some_and(|b| {
                *b = replace_pair(b, *i, value);
                true
            }),
            Place::Json(path) => body.as_mut().is_some_and(|b| {
                let text = Value::String(value.to_owned()).to_string();
                json_path::replace(b, path, text.as_bytes()).is_ok_and(|new| {
                    *b = new;
                    true
                })
            }),
        };
        if done {
            replaced.push(Replaced {
                name: occurrence.carried.name,
                location: occurrence.carried.location,
            });
        }
    }
    replaced
}

pub mod history;

#[cfg(test)]
mod tests;
