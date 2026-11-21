//! Correlation's own reader of request headers (bn-25pv).
//!
//! `core::shape` lists only the request headers of
//! [`crate::shape::INTERESTING_HEADERS`] as parameters, and that list must
//! not grow: the parameter inventory (`params list`) and the site map store
//! what it reads. A server can hand a value to a script that sends it back in
//! any header it likes (the testbed checkout's `X-Checkout-Token`), so
//! correlation reads every other request header here, for itself only.
//!
//! A header is read when its name is an HTTP token of at most
//! [`MAX_NAME`] bytes, it is not one `core::shape` reads already (`Cookie`,
//! `Authorization` and the other interesting headers keep their handling
//! there), and it is not in [`NOT_CANDIDATES`]. Its value is read when it is
//! UTF-8 and at most [`MAX_VALUE`] bytes (a longer one is skipped, never
//! cut: a cut value is not the value sent). At most [`MAX_REQUEST_HEADERS`]
//! header fields of a request are looked at; past that the rest are not, and
//! the caller marks the result limited.
//!
//! Whether such a value is the server's is decided as for any other value
//! (module doc, "Which values"): a constant header that no response issued is
//! not reported unexplained, whatever its name (`resolve.rs`).

use crate::flow::Headers;
use crate::macros::template::is_tchar;
use crate::shape::{INTERESTING_HEADERS, Location, MAX_NAME, MAX_PARAMS, MAX_VALUE, Param};

/// Most header fields of one request looked at.
pub const MAX_REQUEST_HEADERS: usize = MAX_PARAMS;

/// Request headers (lower case) that never carry a value a server issued
/// for the client to send back, so correlation never reads them. Kept here
/// and nowhere else:
///
/// - hop-by-hop and connection management: `connection`, `keep-alive`,
///   `proxy-connection`, `proxy-authorization`, `proxy-authenticate`, `te`,
///   `trailer`, `transfer-encoding`, `upgrade`, `expect`;
/// - the target and the client: `host`, `user-agent`, `origin`, `referer`,
///   `via`, `forwarded`, `max-forwards`, `date`, `dnt`, `priority`,
///   `purpose`, `save-data`, `early-data`, `upgrade-insecure-requests`;
/// - content negotiation and caching: `accept`, `cache-control`, `pragma`,
///   `range`;
/// - `cookie` (read by `core::shape` as cookie pairs).
///
/// The prefixes in [`NOT_CANDIDATE_PREFIXES`] complete it. A pseudo header
/// (`:authority`) is never a token, so it is never read either.
pub const NOT_CANDIDATES: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "expect",
    "host",
    "user-agent",
    "origin",
    "referer",
    "via",
    "forwarded",
    "max-forwards",
    "date",
    "dnt",
    "priority",
    "purpose",
    "save-data",
    "early-data",
    "upgrade-insecure-requests",
    "accept",
    "cache-control",
    "pragma",
    "range",
    "cookie",
];

/// Name prefixes (lower case) of request headers never read.
///
/// With [`NOT_CANDIDATES`]: `accept-*` (negotiation), `content-*` (the body's
/// own description), `sec-*` (set by the browser, never by a page),
/// `if-*` (cache validators: a stale one costs only a full response),
/// `x-forwarded-*` (proxies).
pub const NOT_CANDIDATE_PREFIXES: &[&str] = &["accept-", "content-", "sec-", "if-", "x-forwarded-"];

/// Whether correlation reads a request header of this name (any case).
#[must_use]
pub fn is_candidate(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > MAX_NAME || !name.iter().copied().all(is_tchar) {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    let Ok(lower) = std::str::from_utf8(&lower) else {
        return false;
    };
    !INTERESTING_HEADERS.contains(&lower)
        && !NOT_CANDIDATES.contains(&lower)
        && !NOT_CANDIDATE_PREFIXES.iter().any(|p| lower.starts_with(p))
}

/// The headers of a request that correlation reads beyond `core::shape`'s,
/// as `header` parameters named in lower case, with their occurrence per
/// name; and whether [`MAX_REQUEST_HEADERS`] cut the list.
#[must_use]
pub fn params(headers: &Headers) -> (Vec<Param>, bool) {
    let mut out: Vec<Param> = Vec::new();
    for header in headers.iter().take(MAX_REQUEST_HEADERS) {
        if !is_candidate(header.name()) {
            continue;
        }
        let raw = header.value().trim_ascii();
        if raw.is_empty() || raw.len() > MAX_VALUE {
            continue;
        }
        let Ok(value) = std::str::from_utf8(raw) else {
            continue;
        };
        // A token is ASCII, so lower-casing keeps it UTF-8.
        let name = String::from_utf8_lossy(&header.name().to_ascii_lowercase()).into_owned();
        let occurrence = out.iter().filter(|p| p.name == name).count();
        out.push(Param {
            location: Location::Header,
            name: name.clone(),
            shape_name: name,
            value: value.to_owned(),
            json_path: None,
            segment: None,
            occurrence,
            value_range: None,
        });
    }
    (out, headers.iter().len() > MAX_REQUEST_HEADERS)
}
