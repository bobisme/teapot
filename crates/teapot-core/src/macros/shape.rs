//! The structure of a rendered request part (bn-2k90, review th-zea803).
//!
//! A reference value is checked alone by its [`super::template::Guard`],
//! which cannot see a delimiter made of bytes from more than one piece (a
//! literal `\r\n-` then a value `-B`). So a step is also rendered twice
//! with every reference replaced by one of two inert placeholders that
//! differ ([`super::Template::render_placeholder`], review th-2318ys), and
//! the three renderings must have the same structure, read here:
//!
//! - the URL: its scheme and authority, the number of path segments, the
//!   query pair names (a pair with no `=` marked) and whether it has a
//!   fragment;
//! - a body: what the redactor's own readers read in it, with a recording
//!   on ([`crate::redact::record`], review th-3tvs3p): for a form, each
//!   pair's decoded name; for multipart, the parts and each disposition
//!   field, decoded; for JSON, every container, key (decoded by the key
//!   reader) and value kind; for HTML and XML, every tag, attribute name,
//!   comment and declaration. With each, the redactor's decision (masked
//!   or not), made on the decoded values.
//!
//! Structure that cannot be read is `None`.

use crate::flow::Headers;
use crate::redact::Redactor;

/// The structure of a request URL.
pub(super) fn url(bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let start = memchr::memmem::find(bytes, b"://").map_or(0, |i| i + 3);
    let rest_at = bytes
        .get(start..)?
        .iter()
        .position(|b| matches!(b, b'/' | b'?' | b'#'))
        .map_or(bytes.len(), |i| start + i);
    out.push([b"A:", bytes.get(..rest_at)?].concat());
    let rest = bytes.get(rest_at..)?;
    let (before_fragment, fragment) = match memchr::memchr(b'#', rest) {
        Some(i) => (rest.get(..i)?, true),
        None => (rest, false),
    };
    let (path, query) = match memchr::memchr(b'?', before_fragment) {
        Some(i) => (
            before_fragment.get(..i)?,
            Some(before_fragment.get(i + 1..)?),
        ),
        None => (before_fragment, None),
    };
    let segments = memchr::memchr_iter(b'/', path).count();
    out.push(format!("P:{segments}").into_bytes());
    if let Some(query) = query {
        out.push(b"?".to_vec());
        for pair in query.split(|&b| b == b'&' || b == b';') {
            // Review th-2318ys: a pair with no `=` is marked.
            let bare: &[u8] = if pair.contains(&b'=') {
                b""
            } else {
                b"!no-value"
            };
            out.push([b"Q:".as_slice(), &pair_name(pair), bare].concat());
        }
    }
    if fragment {
        out.push(b"#".to_vec());
    }
    Some(out)
}

/// The structure of a body under `headers`: what the redactor's own
/// readers read in it ([`Redactor::body_record`], review th-3tvs3p): the
/// route, every token, each decoded name and each redaction decision.
/// There is no second parser here. `None` for a body they do not read
/// whole.
pub(super) fn body(headers: &Headers, bytes: &[u8]) -> Option<crate::redact::record::Record> {
    Redactor::standard().body_record(headers, bytes)
}

/// A pair's name, percent-decoded (`+` as a space).
fn pair_name(pair: &[u8]) -> Vec<u8> {
    let name = pair.split(|&b| b == b'=').next().unwrap_or_default();
    crate::redact::percent_decode(name, true)
}
