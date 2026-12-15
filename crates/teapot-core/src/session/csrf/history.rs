//! Tokens recognised from history, not from a name (bn-1vrq).
//!
//! Plan 4: tokens that change per response are recognised, and replays
//! refresh them. The name list of the parent module ([`is_token_name`])
//! finds `csrf_token`; it does not find `checkout_token`, `nonce` or
//! `form_build_id`. This module adds the other way: a field is a token when
//! the page a recorded response gave held the field's value, and the same
//! page, fetched again, holds another value under the same name. A field
//! that comes back unchanged (`next`, `item`, a hidden `action`) is a
//! control and is never touched.
//!
//! Pure, like the parent: nothing here does I/O. The engine
//! (`teapot_engine::commands::flows_replay`) finds the recorded page,
//! fetches it again (one send, scope and pass checked) and asks
//! [`rotated`] what changed.
//!
//! # The steps
//!
//! 1. [`request_fields`]: the fields of a request that could be a token:
//!    every form field, query parameter and JSON string leaf whose value
//!    [`looks_like_token`], and the headers named like a token.
//! 2. [`holds`]: a recorded page ([`page_fields`]) has such a field with
//!    the same name and the same value. That page is the source.
//! 3. [`rotated`]: the page fetched again ([`page_fields`] again) has the
//!    name with another value. The new value replaces the old, with
//!    [`substitute_fields`].
//!
//! # What is looked at
//!
//! [`page_fields`] reads the tokens [`discover`] finds, and every
//! `<input type=hidden>` (any name), within the parent module's bounds
//! ([`MAX_SCAN_BYTES`], [`MAX_ELEMENTS`]). A value is a [`Secret`] from
//! here on; nothing printed holds one.

use std::collections::BTreeSet;

use url::Url;

use super::{
    Accept, BodyMedia, Carried, MAX_ELEMENTS, MAX_SCAN_BYTES, Replaced, TokenLocation, body_media,
    cut_bytes, discover, good_value, is_token_name, occurrences_by, substitute_found, token_key,
};
use crate::flow::{Headers, Request};
use crate::html::{Document, Limits};
use crate::session::{MAX_TOKEN_LEN, Secret};

/// Most request fields [`request_fields`] lists.
pub const MAX_REQUEST_FIELDS: usize = 64;
/// Shortest value [`looks_like_token`] accepts.
pub const MIN_TOKEN_LEN: usize = 8;

/// A field of a recorded or fetched page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageField {
    /// The name as the page wrote it.
    pub name: String,
    /// Its key ([`token_key`]).
    pub key: String,
    /// Where it was.
    pub location: TokenLocation,
    /// The value.
    pub value: Secret,
}

/// A field of a request that could be a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestField {
    /// The name, key and place.
    pub carried: Carried,
    /// The value.
    pub value: Secret,
    /// Which occurrence of this name at this place it is, from 0, among
    /// every occurrence the request has (`a=1&a=2`: the second is 1).
    pub index: usize,
}

/// A field whose value changed between the recorded page and the fetched
/// one: names, the new value, and how it was recognised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    /// The name as the request wrote it.
    pub name: String,
    /// Where it sits in the request.
    pub location: TokenLocation,
    /// Which occurrence of the name at this place it is ([`RequestField::index`]).
    pub index: usize,
    /// The value that occurrence has now, which the recorded page held: only
    /// an occurrence with this index and this value is replaced.
    pub old: Secret,
    /// The value the fetched page holds now.
    pub value: Secret,
    /// True when the name is a token name ([`is_token_name`]); false when
    /// only the change recognised it.
    pub by_name: bool,
}

/// True when `value` has the shape of a token.
///
/// That is [`MIN_TOKEN_LEN`] to [`MAX_TOKEN_LEN`] bytes of letters, digits and `-_.~+=`, with at least
/// one digit. Words (`descending`), paths (`/app/`), dates with slashes and
/// short numbers do not.
#[must_use]
pub fn looks_like_token(value: &str) -> bool {
    (MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&value.len())
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'+' | b'=')
        })
        && value.bytes().any(|b| b.is_ascii_digit())
}

/// A header that could carry a token: a token name, or one with `token` or
/// `nonce` in it.
fn token_header(name: &str) -> bool {
    if is_token_name(name) {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    lower.contains("token") || lower.contains("nonce")
}

/// The fields of `request` that could be tokens.
///
/// Its headers, query and `body` (when it is a urlencoded form or JSON), at most [`MAX_REQUEST_FIELDS`], in the order
/// the parent's [`super::carried`] lists them. Cookies are never listed.
#[must_use]
pub fn request_fields(request: &Request, body: Option<&[u8]>) -> Vec<RequestField> {
    let names = |name: &str, location: TokenLocation| match location {
        TokenLocation::Header => token_header(name),
        _ => !name.is_empty() && name.len() <= crate::session::MAX_TOKEN_NAME_LEN,
    };
    let mut counts: std::collections::BTreeMap<(String, TokenLocation), usize> =
        std::collections::BTreeMap::new();
    occurrences_by(
        request,
        body,
        &Accept {
            names: &names,
            max: MAX_REQUEST_FIELDS,
        },
    )
    .into_iter()
    .filter_map(|o| {
        let seen = counts
            .entry((o.carried.name.clone(), o.carried.location))
            .or_insert(0);
        let index = *seen;
        *seen += 1;
        let value = String::from_utf8(o.current).ok()?;
        let listed = is_token_name(&o.carried.name);
        (listed && good_value(&value) || looks_like_token(&value)).then(|| RequestField {
            carried: o.carried,
            value: Secret::new(value),
            index,
        })
    })
    .collect()
}

/// The fields of a response that a form could send back.
///
/// The tokens [`discover`] finds and every `<input type=hidden>` occurrence
/// in document order (several values of one name are all kept), with `url`
/// the page they came from. Bounded; never fails.
#[must_use]
pub fn page_fields(url: &Url, headers: &Headers, body: &[u8]) -> Vec<PageField> {
    let mut out: Vec<PageField> = discover(url, headers, body)
        .tokens
        .into_iter()
        .map(|t| PageField {
            name: t.name,
            key: t.key,
            location: t.location,
            value: t.value,
        })
        .collect();
    let body = cut_bytes(body, MAX_SCAN_BYTES);
    let kind = body_media(headers, body);
    let html = kind == BodyMedia::Html
        || (kind == BodyMedia::Absent && body.trim_ascii_start().first() == Some(&b'<'));
    if !html || body.is_empty() {
        return out;
    }
    let limits = Limits {
        max_bytes: MAX_SCAN_BYTES,
        max_selected: MAX_ELEMENTS,
        ..Limits::DEFAULT
    };
    let doc = Document::parse(body, url, &limits);
    let Ok(selection) = doc.select("input[type=hidden i]") else {
        return out;
    };
    for item in &selection.items {
        let (Some(name), Some(value)) = (item.attr("name"), item.attr("value")) else {
            continue;
        };
        let value = value.trim();
        if value.len() > MAX_SOURCE_VALUE || !good_value(value) {
            continue;
        }
        let key = token_key(name);
        let value = Secret::new(value);
        // Every occurrence counts, token-named or not: two forms may hold
        // two values of one name. Only an identical pair is dropped.
        if out
            .iter()
            .any(|f| f.key == key && f.location == TokenLocation::Form && f.value == value)
        {
            continue;
        }
        if out.len() >= MAX_PAGE_FIELDS {
            break;
        }
        out.push(PageField {
            name: name.to_owned(),
            key,
            location: TokenLocation::Form,
            value,
        });
    }
    out
}

/// Most fields [`page_fields`] returns.
pub const MAX_PAGE_FIELDS: usize = 256;

/// Deepest JSON nesting [`page_fields_for`] looks into.
pub const MAX_SOURCE_JSON_DEPTH: usize = 8;
/// Most JSON values [`page_fields_for`] visits in one body.
pub const MAX_SOURCE_JSON_NODES: usize = 2000;
/// Longest string value [`page_fields_for`] takes from JSON or a header.
pub const MAX_SOURCE_VALUE: usize = 4096;

/// [`page_fields`], and the fields the request will send.
///
/// Wherever the response carries them under that name: a JSON string value at any depth
/// (bounded by [`MAX_SOURCE_JSON_DEPTH`], [`MAX_SOURCE_JSON_NODES`] and
/// [`MAX_SOURCE_VALUE`]) whose key is exactly the name, and a response
/// header of that name (without case) or of the same key. A value found
/// this way is used only by the value-change rule ([`holds`], [`rotated`]),
/// so a field that never changes is still not a token.
#[must_use]
pub fn page_fields_for(
    url: &Url,
    headers: &Headers,
    body: &[u8],
    wanted: &[RequestField],
) -> Vec<PageField> {
    let mut out = page_fields(url, headers, body);
    for (n, header) in headers.iter().enumerate() {
        if n >= super::MAX_LINES {
            break;
        }
        let (Ok(name), Ok(value)) = (
            std::str::from_utf8(header.name()),
            std::str::from_utf8(header.value()),
        ) else {
            continue;
        };
        let value = value.trim();
        let key = token_key(name);
        if value.len() <= MAX_SOURCE_VALUE
            && !value.is_empty()
            && wanted
                .iter()
                .any(|w| w.carried.name.eq_ignore_ascii_case(name) || w.carried.key == key)
        {
            out.push(PageField {
                name: name.to_owned(),
                key,
                location: TokenLocation::Header,
                value: Secret::new(value),
            });
        }
    }
    if body_media(headers, body) != BodyMedia::Json {
        return out;
    }
    let Ok(document) = serde_json::from_slice::<serde_json::Value>(cut_bytes(body, MAX_SCAN_BYTES))
    else {
        return out;
    };
    let mut stack = vec![(&document, 0_usize)];
    let mut visited = 0_usize;
    while let Some((node, depth)) = stack.pop() {
        visited += 1;
        if visited > MAX_SOURCE_JSON_NODES {
            break;
        }
        match node {
            serde_json::Value::Object(map) => {
                for (key, child) in map.iter().rev() {
                    match child {
                        serde_json::Value::String(text)
                            if text.len() <= MAX_SOURCE_VALUE
                                && wanted.iter().any(|w| w.carried.name == *key) =>
                        {
                            out.push(PageField {
                                name: key.clone(),
                                key: token_key(key),
                                location: TokenLocation::Json,
                                value: Secret::new(text.as_str()),
                            });
                        }
                        _ if depth < MAX_SOURCE_JSON_DEPTH => stack.push((child, depth + 1)),
                        _ => {}
                    }
                }
            }
            serde_json::Value::Array(items) if depth < MAX_SOURCE_JSON_DEPTH => {
                stack.extend(items.iter().rev().map(|c| (c, depth + 1)));
            }
            _ => {}
        }
    }
    out
}

/// True when `field` of the page is the slot `wanted` of the request: the
/// same name without case, or the same key (a `csrf-token` meta tag is the
/// `X-CSRF-Token` header).
fn same_slot(field: &PageField, wanted: &Carried) -> bool {
    field.name.eq_ignore_ascii_case(&wanted.name)
        || (!field.key.is_empty() && field.key == wanted.key)
}

/// The fields of `wanted` that the page `recorded` held with the same value:
/// the page was where the request got them.
#[must_use]
pub fn holds<'a>(recorded: &[PageField], wanted: &'a [RequestField]) -> Vec<&'a RequestField> {
    wanted
        .iter()
        .filter(|w| {
            recorded
                .iter()
                .any(|r| same_slot(r, &w.carried) && r.value == w.value)
        })
        .collect()
}

/// What [`plan`] decided.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// The occurrences to replace.
    pub rotations: Vec<Rotation>,
    /// Names (as the request wrote them) whose duplicate source values could
    /// not be paired with the request's occurrences: none of them is
    /// replaced.
    pub ambiguous: Vec<String>,
    /// Names (as the request wrote them) the recorded page held and the
    /// fresh page does not hold with a usable value (absent, empty, or not
    /// a token value the parent's rules accept): a page that should give the
    /// next token gave none (bn-3nsj review th-rs2cdl). None is replaced.
    pub missing: Vec<String>,
}

/// `values` without repeats, in order.
fn distinct(values: &[&Secret]) -> Vec<Secret> {
    let mut out: Vec<Secret> = Vec::new();
    for v in values {
        if !out.contains(v) {
            out.push((*v).clone());
        }
    }
    out
}

/// The occurrences of `wanted` that `recorded` held and `fresh` holds again
/// with another value.
///
/// A field the fresh page holds with the same value is not a token and is
/// left out; one it does not hold with a usable value is in
/// [`Plan::missing`].
///
/// Per name and place: one recorded value and one fresh value rotate every
/// occurrence that has the recorded value. When the page holds the name
/// several times (distinct values, in page order), the recorded and fresh
/// values are paired by order, and an occurrence takes the fresh value of
/// the recorded value it has; counts that differ leave the name in
/// [`Plan::ambiguous`] and rotate nothing. An occurrence with another value
/// is never touched.
#[must_use]
pub fn plan(wanted: &[RequestField], recorded: &[PageField], fresh: &[PageField]) -> Plan {
    let mut out = Plan::default();
    let mut groups: Vec<(&str, TokenLocation)> = Vec::new();
    for w in wanted {
        let g = (w.carried.name.as_str(), w.carried.location);
        if !groups.contains(&g) {
            groups.push(g);
        }
    }
    for (name, location) in groups {
        let group: Vec<&RequestField> = wanted
            .iter()
            .filter(|w| w.carried.name == name && w.carried.location == location)
            .collect();
        let probe = &group[0].carried;
        let old = distinct(
            &recorded
                .iter()
                .filter(|r| same_slot(r, probe))
                .map(|r| &r.value)
                .collect::<Vec<_>>(),
        );
        let new = distinct(
            &fresh
                .iter()
                .filter(|f| same_slot(f, probe) && good_value(f.value.expose_secret()))
                .map(|f| &f.value)
                .collect::<Vec<_>>(),
        );
        let matched: Vec<&&RequestField> =
            group.iter().filter(|w| old.contains(&w.value)).collect();
        if matched.is_empty() {
            continue;
        }
        if new.is_empty() {
            out.missing.push(name.to_owned());
            continue;
        }
        if old.len() != new.len() {
            out.ambiguous.push(name.to_owned());
            continue;
        }
        for w in matched {
            let at = old.iter().position(|o| *o == w.value).unwrap_or(0);
            let value = &new[at];
            if *value == w.value {
                continue;
            }
            out.rotations.push(Rotation {
                name: w.carried.name.clone(),
                location: w.carried.location,
                index: w.index,
                old: w.value.clone(),
                value: value.clone(),
                by_name: is_token_name(&w.carried.name),
            });
        }
    }
    out
}

/// [`plan`]'s rotations.
#[must_use]
pub fn rotated(
    wanted: &[RequestField],
    recorded: &[PageField],
    fresh: &[PageField],
) -> Vec<Rotation> {
    plan(wanted, recorded, fresh).rotations
}

/// Puts the values of `rotations` in the request; never adds a field.
///
/// An occurrence is replaced only when its index and its current value are
/// the ones the rotation matched. `skip` holds names (lower case) to leave
/// alone. Returns what was replaced.
pub fn substitute_fields(
    request: &mut Request,
    body: &mut Option<Vec<u8>>,
    rotations: &[Rotation],
    skip: &BTreeSet<String>,
) -> Vec<Replaced> {
    let names: BTreeSet<&str> = rotations.iter().map(|r| r.name.as_str()).collect();
    let accept = |name: &str, _: TokenLocation| names.contains(name);
    let found = occurrences_by(
        request,
        body.as_deref(),
        &Accept {
            names: &accept,
            max: MAX_REQUEST_FIELDS,
        },
    );
    let mut counts: std::collections::BTreeMap<(String, TokenLocation), usize> =
        std::collections::BTreeMap::new();
    substitute_found(request, body, found, |carried, current| {
        let seen = counts
            .entry((carried.name.clone(), carried.location))
            .or_insert(0);
        let index = *seen;
        *seen += 1;
        if skip.contains(&carried.name.to_ascii_lowercase()) {
            return None;
        }
        rotations
            .iter()
            .find(|r| {
                r.name == carried.name
                    && r.location == carried.location
                    && r.index == index
                    && r.old == *current
            })
            .map(|r| r.value.clone())
    })
}

#[cfg(test)]
mod tests;
