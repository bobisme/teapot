//! The read-back pages of second-order checks (bn-3bhm, plan 9.2).
//!
//! A second-order check (`stored = true`, `scan start --stored`) stores a
//! marker on the target with `ctx:send`, then calls `ctx:readback` to look
//! for it on the pages that may display it. This module holds what the scan
//! knows of those pages and the scan's own cap; the operation itself is in
//! `crate::lua::ops::check` (it sends through the same admission and
//! session sender as `ctx:send`).
//!
//! # The pages
//!
//! [`ReadbackSet::load`] runs once, when the scan is planned, for each
//! origin (scheme, host, port) of a planned endpoint: the in-scope `GET`
//! flows of history to that origin that answered `2xx` with an HTML type,
//! teapot's own active flows left out, newest first, one per request
//! target (path and query), at most [`MAX_KNOWN`] of them. A target the
//! crawl's avoid rule refuses (`logout`, `delete`, a state switch:
//! `teapot_core::crawl::Avoid`) is never a page: reading it could change
//! the session or the site.
//!
//! A run reads, in this order and without repeats: the target of each of
//! its submissions' redirects that stays on the endpoint's origin; the
//! known page with the endpoint's own path; then the other known pages.
//! At most `teapot_core::scan::READBACK_PER_RUN` pages a run and
//! `teapot_core::scan::READBACK_PER_SCAN` a scan ([`ReadbackSet::take`]).
//!
//! # The request (review cr-1338pw)
//!
//! Every read-back request, for a redirect target or a known page, is
//! built by [`readback_get`]: a fresh `GET` of the page's target, in the
//! submissions' scope.
//!
//! * Every header of the run's own endpoint request, the trusted source its
//!   submissions were built from, so `Host`, `Cookie`, `Authorization`,
//!   `X-Tenant`, `X-Api-Key` and any other scope or credential header stay.
//!   Only the headers of [`READBACK_DROP`] are removed: the body and
//!   framing headers and the conditional and range headers, none of which
//!   ever carries scope. The session sender then applies the scan's session
//!   as it did to the submissions, so the page is read as the identity, in
//!   the tenant, that stored the value.
//! * From the page's own recorded request (after
//!   [`crate::replay::replay_source`], which strips a clearance flow's
//!   identity), only `Accept` and `Accept-Language` ([`FROM_PAGE`]), in
//!   place of the endpoint request's own. No other header of a page in
//!   history travels: never another user's bearer, cookie or tenant.
//!
//! No `If-*` or `Range` header is ever sent, so the answer is the whole
//! current page; and the operation counts a page read only for a whole
//! `200` answer.
//!
//! # Overrides are refused, not stripped (review cr-1338pw, round 4)
//!
//! A URL or method override header ([`READBACK_REFUSE`]: `X-Original-URL`,
//! `X-HTTP-Method-Override` and their kin) can route a `GET` to another
//! page or have it handled as a `POST`, and the same header can carry the
//! submission's scope (`X-Forwarded-Prefix: /alice`): no list can strip
//! one safely. So a read-back that would carry one is not sent. The check,
//! [`is_plain_get`], runs once, in the sender, on the request exactly as it
//! would be written: after the named session and every other hook
//! (`crate::replay::WireCheck::PlainGet`, set only for a read-back). A
//! refused page is unread, its reason ([`OVERRIDE_HEADER`], naming the
//! header) is in the `ctx:readback` result and the run's `endpoint_tests`
//! row, and the run is unevaluated, never clean.
//!
//! # One request, nothing else (review cr-1338pw, round 5)
//!
//! A read-back sends exactly one request, plus its own redirect hops (each
//! checked as above), and never causes any other: no helper acts for it
//! (`crate::replay::Send::helpers_allowed`, from the same
//! `WireCheck::PlainGet`). Where a helper would have been needed, the page
//! is unread with a reason naming it and the read-back is not retried:
//! [`NEEDS_CSRF_REFRESH`] (its CSRF token would need a source fetch; not
//! sent), [`LOGGED_OUT`] (answered logged out; no login), [`CHALLENGED`]
//! (blocked or challenged; no solve).
//!
//! A target that carries the run's marker ([`carries_marker`]: raw, or
//! after percent-decoding, compared case-insensitively) is never read: the
//! page would show the marker because the request asked for it, not because
//! it was stored. The decoding fails closed: a target still changing when
//! [`DECODE_ROUNDS`] run out counts as carrying the marker.
//!
//! # Never a clean negative
//!
//! Every page a run could have read and did not (a cap, a refusal, a
//! challenge, no whole `200` answer, more pages known than [`MAX_KNOWN`],
//! a known flow history lists and cannot load) is
//! counted `unread`. The scan writes the count in the run's
//! `endpoint_tests` row, and a row with `unread` above 0 is not a clean
//! evaluation (`teapot_store::run_baselines`): the work item is
//! unevaluated, so a CI gate never reads it as "nothing stored here".
//!
//! Owner: bn-3bhm.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU32, Ordering};

use teapot_core::crawl::Avoid;
use teapot_core::filter::Filter;
use teapot_core::flow::{Destination, Origin, Request, WireBytes};
use teapot_core::html::Url;
use teapot_core::scan::READBACK_PER_SCAN;
use teapot_store::query::{FlowReader, ListOptions};

/// Most known pages kept per origin.
pub const MAX_KNOWN: usize = 64;

/// Most flows of history read per origin to find them.
const MAX_LISTED: usize = 512;

/// An origin: scheme, lower-case host, port.
pub type OriginKey = (String, String, u16);

/// The origin of `dest`.
#[must_use]
pub fn origin_of(dest: &Destination) -> OriginKey {
    (
        dest.scheme.as_str().to_owned(),
        dest.host.to_ascii_lowercase(),
        dest.port,
    )
}

/// One page history knows.
#[derive(Debug, Clone)]
pub struct Page {
    /// Its request target in origin form (path and query).
    pub target: Vec<u8>,
    /// Its request as recorded, after [`crate::replay::replay_source`]:
    /// only its [`FROM_PAGE`] headers are sent again ([`readback_get`]).
    pub request: Request,
}

/// The pages of one origin.
#[derive(Debug, Clone, Default)]
pub struct Known {
    /// The pages, newest first.
    pub pages: Vec<Page>,
    /// More pages were known than are kept, or history was not read to its
    /// end: a run never reads them all.
    pub more: bool,
}

/// What a scan's second-order checks read back, and its cap.
#[derive(Debug)]
pub struct ReadbackSet {
    known: BTreeMap<OriginKey, Known>,
    left: AtomicU32,
}

impl ReadbackSet {
    /// A set with these pages and the full scan cap.
    #[must_use]
    pub const fn new(known: BTreeMap<OriginKey, Known>) -> Self {
        Self::with_cap(known, READBACK_PER_SCAN)
    }

    /// A set with these pages and `cap` reads in all (tests).
    #[must_use]
    pub const fn with_cap(known: BTreeMap<OriginKey, Known>, cap: u32) -> Self {
        Self {
            known,
            left: AtomicU32::new(cap),
        }
    }

    /// The pages of history to each origin of `origins` (module docs), read
    /// with `reader`. An origin whose history cannot be read has none, and
    /// is marked `more`, so its runs are unevaluated.
    #[must_use]
    pub fn load(reader: &FlowReader, origins: &BTreeSet<OriginKey>) -> Self {
        let avoid = Avoid::default();
        let mut known = BTreeMap::new();
        for origin in origins {
            known.insert(origin.clone(), pages_of(reader, origin, &avoid));
        }
        Self::new(known)
    }

    /// The pages known for `origin`.
    #[must_use]
    pub fn known(&self, origin: &OriginKey) -> Option<&Known> {
        self.known.get(origin)
    }

    /// Takes one read from the scan's cap; false when none is left.
    pub fn take(&self) -> bool {
        self.left
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok()
    }

    /// Reads left in the scan's cap.
    #[must_use]
    pub fn left(&self) -> u32 {
        self.left.load(Ordering::Acquire)
    }
}

fn pages_of(reader: &FlowReader, origin: &OriginKey, avoid: &Avoid) -> Known {
    let (scheme, _, port) = origin;
    let text = format!("method:get status:2xx type:html in:scope scheme:{scheme} port:{port}");
    let Ok(filter) = Filter::parse(&text) else {
        return Known {
            pages: Vec::new(),
            more: true,
        };
    };
    let Ok(page) = reader.list(
        &filter,
        &ListOptions {
            limit: MAX_LISTED,
            skip_origins: Origin::ACTIVE,
            ..ListOptions::default()
        },
    ) else {
        return Known {
            pages: Vec::new(),
            more: true,
        };
    };
    let mut out = Known {
        pages: Vec::new(),
        more: page.next.is_some() || page.scan.stopped.is_some(),
    };
    let mut seen = BTreeSet::new();
    for summary in &page.flows {
        // A flow history lists and cannot load is a page not read.
        let Ok(Some(flow)) = reader.get(summary.id) else {
            out.more = true;
            continue;
        };
        let Some(dest) = flow.destination.as_ref() else {
            continue;
        };
        if &origin_of(dest) != origin {
            continue;
        }
        let Some(line) = flow.request.line.as_ref() else {
            continue;
        };
        let Some(target) = origin_form(&line.target.0) else {
            continue;
        };
        if avoided(avoid, dest, &target) || !seen.insert(target.clone()) {
            continue;
        }
        if out.pages.len() == MAX_KNOWN {
            out.more = true;
            break;
        }
        out.pages.push(Page {
            target,
            request: crate::replay::replay_head(&flow),
        });
    }
    out
}

/// Whether the avoid rule refuses a GET of `target` at `dest` (a target
/// that is not a URL is refused too).
#[must_use]
pub fn avoided(avoid: &Avoid, dest: &Destination, target: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(target) else {
        return true;
    };
    Url::parse(&format!("{}{text}", base(dest))).map_or(true, |url| avoid.match_url(&url).is_some())
}

/// `scheme://host:port` of `dest`, an IPv6 address in brackets.
pub(crate) fn base(dest: &Destination) -> String {
    let host = if dest.host.contains(':') && !dest.host.starts_with('[') {
        format!("[{}]", dest.host)
    } else {
        dest.host.clone()
    };
    format!("{}://{host}:{}", dest.scheme.as_str(), dest.port)
}

/// The origin form (path and query, no fragment) of a request target in
/// origin or absolute form; `None` for any other form.
#[must_use]
pub fn origin_form(target: &[u8]) -> Option<Vec<u8>> {
    let cut = |t: &[u8]| -> Vec<u8> {
        let end = t.iter().position(|b| *b == b'#').unwrap_or(t.len());
        t[..end].to_vec()
    };
    if target.first() == Some(&b'/') {
        return Some(cut(target));
    }
    for scheme in [&b"http://"[..], b"https://"] {
        if target.len() >= scheme.len() && target[..scheme.len()].eq_ignore_ascii_case(scheme) {
            let rest = &target[scheme.len()..];
            let start = rest.iter().position(|b| matches!(b, b'/' | b'?' | b'#'));
            return Some(match start {
                None => b"/".to_vec(),
                Some(i) if rest[i] == b'/' => cut(&rest[i..]),
                Some(i) => {
                    let mut out = b"/".to_vec();
                    out.extend(cut(&rest[i..]));
                    out
                }
            });
        }
    }
    None
}

/// The path of an origin-form target (before its `?`), as text.
#[must_use]
pub fn path_of(target: &[u8]) -> String {
    let end = target
        .iter()
        .position(|b| *b == b'?')
        .unwrap_or(target.len());
    String::from_utf8_lossy(&target[..end]).into_owned()
}

/// Where a redirect's `location` points, as an origin-form target, when it
/// stays on `dest`'s origin; `from` is the target of the request it
/// answered (a relative location is read against it).
#[must_use]
pub fn redirect_target(dest: &Destination, from: &[u8], location: &[u8]) -> Option<Vec<u8>> {
    let location = std::str::from_utf8(location).ok()?.trim();
    if location.is_empty() || location.chars().any(char::is_control) {
        return None;
    }
    let from = std::str::from_utf8(&origin_form(from)?).ok()?.to_owned();
    let base_url = Url::parse(&format!("{}{from}", base(dest))).ok()?;
    let to = base_url.join(location).ok()?;
    let same = to.scheme() == dest.scheme.as_str()
        && to.port_or_known_default() == Some(dest.port)
        && to.host_str().is_some_and(|h| {
            h.trim_start_matches('[')
                .trim_end_matches(']')
                .eq_ignore_ascii_case(&dest.host)
        });
    if !same {
        return None;
    }
    let mut out = to.path().as_bytes().to_vec();
    if let Some(q) = to.query() {
        out.push(b'?');
        out.extend_from_slice(q.as_bytes());
    }
    Some(out)
}

/// A list of header names, matched case-insensitively.
#[derive(Debug, Clone, Copy)]
pub struct HeaderRule {
    /// Names matched whole.
    pub names: &'static [&'static [u8]],
    /// Names that begin with one of these.
    pub prefixes: &'static [&'static [u8]],
    /// Names that end with one of these.
    pub suffixes: &'static [&'static [u8]],
    /// Names that contain one of these.
    pub contains: &'static [&'static [u8]],
}

impl HeaderRule {
    /// Whether the rule names `name`, compared case-insensitively.
    #[must_use]
    pub fn matches(&self, name: &[u8]) -> bool {
        let name = name.to_ascii_lowercase();
        self.names.iter().any(|n| name == *n)
            || self.prefixes.iter().any(|p| name.starts_with(p))
            || self.suffixes.iter().any(|s| name.ends_with(s))
            || self
                .contains
                .iter()
                .any(|c| name.windows(c.len()).any(|w| w == *c))
    }
}

/// The headers of the run's endpoint request a read-back leaves out
/// ([`readback_get`]): only those that never carry scope.
///
/// It holds the body and framing headers, every `If-*` and `Range`. Every
/// other header stays: the endpoint request is the submissions' trusted
/// source, so its scope is theirs. An override header is not stripped but
/// refused ([`READBACK_REFUSE`]).
pub const READBACK_DROP: HeaderRule = HeaderRule {
    names: &[
        b"content-type",
        b"content-length",
        b"transfer-encoding",
        b"content-encoding",
        b"expect",
        b"range",
    ],
    prefixes: &[b"if-"],
    suffixes: &[],
    contains: &[],
};

/// The URL and method override headers: a read-back that would carry one
/// is not sent ([`is_plain_get`]; module docs, "Overrides are refused").
pub const READBACK_REFUSE: HeaderRule = HeaderRule {
    names: &[
        b"x-original-url",
        b"x-rewrite-url",
        b"x-override-url",
        b"x-forwarded-path",
        b"x-forwarded-prefix",
        b"x-http-method-override",
        b"x-http-method",
        b"x-method-override",
    ],
    prefixes: &[],
    suffixes: &[b"-method-override"],
    contains: &[b"original-url", b"rewrite-url"],
};

/// The reason a read-back that would carry a [`READBACK_REFUSE`] header is
/// refused: its page is unread.
pub const OVERRIDE_HEADER: &str = "readback-override-header";

/// The reason a read-back whose CSRF token would need a source-page fetch
/// is refused: a read-back causes no request but its own, so its page is
/// unread.
pub const NEEDS_CSRF_REFRESH: &str = "readback-needs-csrf-refresh";

/// The reason a read-back answered logged out is unread: no login or
/// retry runs for a read-back.
pub const LOGGED_OUT: &str = "readback-logged-out";

/// The reason a read-back answered blocked or challenged is unread: no
/// challenge switch, solve or retry runs for a read-back.
pub const CHALLENGED: &str = "readback-challenged";

/// The reason a read-back that is not a plain `GET` for any other cause
/// (another method, a body, a [`READBACK_DROP`] header, raw bytes) is
/// refused. [`readback_get`] never builds one.
pub const NOT_PLAIN: &str = "readback-not-plain";

/// The headers a read-back request takes from the page's own recorded
/// request: none that is a credential, a scope or changes what is answered.
pub const FROM_PAGE: [&[u8]; 2] = [b"accept", b"accept-language"];

/// The most rounds of percent-decoding [`carries_marker`] tries before it
/// fails closed.
pub const DECODE_ROUNDS: usize = 4;

/// The read-back `GET` of `target` (module docs, "The request").
///
/// `submission` is the run's endpoint request, `page` the recorded request
/// of the page read (for a redirect target, the endpoint request again).
/// Every header of `submission` is kept but those [`READBACK_DROP`] names
/// (body and framing, `If-*` and `Range`) and those the page's
/// [`FROM_PAGE`] headers replace. An override header is kept here, so the
/// sender's check refuses the read-back ([`is_plain_get`]).
#[must_use]
pub fn readback_get(submission: &Request, page: &Request, target: &[u8]) -> Request {
    let from_page = |name: &[u8]| page.headers.iter().any(|h| h.is(name));
    let mut headers = teapot_core::flow::Headers::default();
    for h in &submission.headers {
        let replaced = FROM_PAGE.iter().any(|n| h.is(n) && from_page(n));
        if !replaced && !READBACK_DROP.matches(h.name()) {
            headers.push(h.name().to_vec(), h.value().to_vec());
        }
    }
    for h in &page.headers {
        if FROM_PAGE.iter().any(|n| h.is(n)) {
            headers.push(h.name().to_vec(), h.value().to_vec());
        }
    }
    let mut request = submission.clone();
    if let Some(line) = request.line.as_mut() {
        line.method = WireBytes(b"GET".to_vec());
        line.target = WireBytes(target.to_vec());
    }
    request.headers = headers;
    request.body = None;
    request.trailers = None;
    request.raw_head = WireBytes::default();
    request.anomalies = Vec::new();
    request
}

/// Whether `request`, with `body`, is a plain `GET`: the method `GET`, no
/// body or trailers, no header [`READBACK_DROP`] or [`READBACK_REFUSE`]
/// names.
///
/// The sender runs it on a read-back exactly as it would be written, after
/// the session and every hook (`crate::replay::WireCheck::PlainGet`).
///
/// # Errors
///
/// [`OVERRIDE_HEADER`], naming the header, for a URL or method override;
/// [`NOT_PLAIN`] for anything else that is not a plain `GET`. Either way
/// nothing is sent.
pub fn is_plain_get(
    request: &Request,
    body: Option<&[u8]>,
) -> Result<(), crate::replay::HookRefusal> {
    use crate::replay::HookRefusal;
    if let Some(h) = request
        .headers
        .iter()
        .find(|h| READBACK_REFUSE.matches(h.name()))
    {
        let name = String::from_utf8_lossy(h.name());
        return Err(HookRefusal::new(
            OVERRIDE_HEADER,
            format!(
                "the read-back request carries {name}, a URL or method override that can route a GET to another page or have it handled as another method; it was not sent, so the page is unread and the run unevaluated"
            ),
        ));
    }
    let plain = request.line.as_ref().is_some_and(|l| l.method.0 == b"GET")
        && body.is_none_or(<[u8]>::is_empty)
        && request.body.is_none()
        && request.trailers.is_none()
        && !request
            .headers
            .iter()
            .any(|h| READBACK_DROP.matches(h.name()));
    if plain {
        Ok(())
    } else {
        Err(HookRefusal::new(
            NOT_PLAIN,
            "the read-back request is not a plain GET (another method, a body, or a conditional, range or framing header); it was not sent",
        ))
    }
}

/// Whether `target` carries a marker of the run whose letters are `nonce`.
///
/// The marker is `tps<nonce>`, every marker's prefix: raw, or after each
/// round of percent-decoding (`+` read as a space) until the target stops
/// changing, compared case-insensitively. It fails closed: a target still
/// changing after [`DECODE_ROUNDS`] rounds (an escape still left in it)
/// counts as carrying the marker. A run with no letters made no marker.
#[must_use]
pub fn carries_marker(target: &[u8], nonce: &str) -> bool {
    if nonce.is_empty() {
        return false;
    }
    let prefix = format!("tps{nonce}").into_bytes();
    let has = |t: &[u8]| {
        t.windows(prefix.len())
            .any(|w| w.eq_ignore_ascii_case(&prefix))
    };
    let mut text = target.to_vec();
    for _ in 0..DECODE_ROUNDS {
        if has(&text) {
            return true;
        }
        let decoded = percent_decode(&text);
        if decoded == text {
            return false;
        }
        text = decoded;
    }
    // The bound ran out: still changing is a marker that cannot be ruled out.
    has(&text) || percent_decode(&text) != text
}

/// One round of percent-decoding, `+` as a space; a `%` not followed by two
/// hex digits stays as it is.
fn percent_decode(text: &[u8]) -> Vec<u8> {
    let hex = |b: u8| {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        match text[i] {
            b'%' if i + 2 < text.len() => match (hex(text[i + 1]), hex(text[i + 2])) {
                (Some(a), Some(b)) => {
                    out.push(a * 16 + b);
                    i += 3;
                    continue;
                }
                _ => out.push(b'%'),
            },
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;
    use teapot_core::flow::Scheme;

    fn dest() -> Destination {
        Destination {
            scheme: Scheme::Http,
            host: "127.0.0.1".to_owned(),
            port: 8080,
        }
    }

    #[test]
    fn a_redirect_is_read_only_on_the_same_origin() {
        let d = dest();
        let to = |loc: &str| redirect_target(&d, b"/app/stored/xss/post", loc.as_bytes());
        assert_eq!(to("/app/board?x=1"), Some(b"/app/board?x=1".to_vec()));
        assert_eq!(to("board"), Some(b"/app/stored/xss/board".to_vec()));
        assert_eq!(
            to("http://127.0.0.1:8080/a#frag"),
            Some(b"/a".to_vec()),
            "an absolute URL to the same origin, the fragment dropped"
        );
        assert_eq!(to("http://127.0.0.1:8081/a"), None, "another port");
        assert_eq!(to("https://127.0.0.1:8080/a"), None, "another scheme");
        assert_eq!(to("http://evil.test/a"), None, "another host");
        assert_eq!(to("//evil.test/a"), None, "a scheme-relative URL elsewhere");
        assert_eq!(to(""), None);
        assert_eq!(to("/a\r\nx"), None, "control characters");
    }

    #[test]
    fn targets_in_absolute_form_become_origin_form() {
        assert_eq!(origin_form(b"/a?b#c"), Some(b"/a?b".to_vec()));
        assert_eq!(origin_form(b"http://h:1/x/y?z"), Some(b"/x/y?z".to_vec()));
        assert_eq!(origin_form(b"HTTPS://h"), Some(b"/".to_vec()));
        assert_eq!(origin_form(b"http://h?q"), Some(b"/?q".to_vec()));
        assert_eq!(origin_form(b"h:443"), None);
        assert_eq!(origin_form(b"*"), None);
        assert_eq!(path_of(b"/a/b?c=d"), "/a/b");
    }

    #[test]
    fn the_avoid_rule_keeps_a_logout_page_out() {
        let avoid = Avoid::default();
        assert!(avoided(&avoid, &dest(), b"/app/logout"));
        assert!(avoided(&avoid, &dest(), b"/account/delete?id=1"));
        assert!(!avoided(&avoid, &dest(), b"/app/stored/xss/board"));
    }

    #[test]
    fn the_scan_cap_is_taken_once_per_read_and_never_below_zero() {
        let set = ReadbackSet::with_cap(BTreeMap::new(), 2);
        assert!(set.take());
        assert!(set.take());
        assert!(!set.take(), "the cap is spent");
        assert_eq!(set.left(), 0);
        assert_eq!(ReadbackSet::new(BTreeMap::new()).left(), READBACK_PER_SCAN);
    }

    fn request(method: &str, target: &str, headers: &[(&str, &str)]) -> Request {
        use teapot_core::flow::{Body, Headers, HttpVersion, RequestLine, Timing};
        let timing: Timing = serde_json::from_str(
            r#"{"start":"2026-11-19T10:00:00Z","headers_done":null,"body_done":null}"#,
        )
        .expect("timing");
        let mut h = Headers::default();
        for (n, v) in headers {
            h.push(n.as_bytes().to_vec(), v.as_bytes().to_vec());
        }
        Request {
            line: Some(RequestLine {
                method: method.into(),
                target: target.into(),
                version: HttpVersion::Http11,
            }),
            headers: h,
            body: (method == "POST").then(|| Body::complete_bytes(b"q=1".to_vec())),
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing,
        }
    }

    #[test]
    fn a_read_back_get_carries_the_submissions_scope_and_nothing_of_the_pages() {
        let submission = request(
            "POST",
            "/app/x",
            &[
                ("Host", "h"),
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Content-Length", "3"),
                ("Transfer-Encoding", "chunked"),
                ("Content-Encoding", "gzip"),
                ("Expect", "100-continue"),
                ("Cookie", "sid=alice"),
                ("X-Tenant", "alice"),
                ("X-Api-Key", "k-alice"),
                ("If-Match", "\"v0\""),
                ("Range", "bytes=0-1"),
                ("Accept", "text/plain"),
            ],
        );
        // Bob's page in history: his bearer, conditions and a range.
        let page = request(
            "GET",
            "/app/board",
            &[
                ("Host", "h"),
                ("Authorization", "Bearer B"),
                ("Cookie", "sid=bob"),
                ("Accept", "text/html"),
                ("Accept-Language", "en"),
                ("If-None-Match", "\"v1\""),
                ("If-Modified-Since", "Tue, 01 Dec 2026 00:00:00 GMT"),
                ("Range", "bytes=0-99"),
                ("If-Range", "\"v1\""),
                ("X-Custom-Token", "t"),
                ("X-Tenant", "bob"),
            ],
        );
        let get = readback_get(&submission, &page, b"/app/board");
        let line = get.line.as_ref().expect("a line");
        assert_eq!(line.method.0, b"GET");
        assert_eq!(line.target.0, b"/app/board");
        let names: Vec<String> = get
            .headers
            .iter()
            .map(|h| String::from_utf8_lossy(h.name()).to_ascii_lowercase())
            .collect();
        assert_eq!(
            names,
            [
                "host",
                "cookie",
                "x-tenant",
                "x-api-key",
                "accept",
                "accept-language"
            ]
        );
        assert_eq!(get.headers.get(b"cookie"), Some(&b"sid=alice"[..]));
        assert_eq!(get.headers.get(b"x-tenant"), Some(&b"alice"[..]));
        assert_eq!(get.headers.get(b"x-api-key"), Some(&b"k-alice"[..]));
        assert_eq!(get.headers.get(b"accept"), Some(&b"text/html"[..]));
        assert!(
            get.headers.get(b"authorization").is_none(),
            "never Bob's bearer"
        );
        assert!(get.body.is_none() && get.trailers.is_none());
        // A redirect target: the endpoint request is both sources.
        let again = readback_get(&submission, &submission, b"/app/board");
        let names: Vec<String> = again
            .headers
            .iter()
            .map(|h| String::from_utf8_lossy(h.name()).to_ascii_lowercase())
            .collect();
        assert_eq!(names, ["host", "cookie", "x-tenant", "x-api-key", "accept"]);
    }

    /// The override class, by every rule.
    const OVERRIDES: [&str; 13] = [
        "X-Original-URL",
        "x-rewrite-url",
        "X-Override-URL",
        "X-Forwarded-Path",
        "X-Forwarded-Prefix",
        "X-HTTP-Method-Override",
        "X-HTTP-Method",
        "X-Method-Override",
        // The suffix rule.
        "X-Custom-Method-Override",
        "Method-Override-x-METHOD-OVERRIDE",
        // The contains rules.
        "X-Original-URL-Path",
        "My-Original-Url",
        "X-Proxy-Rewrite-URL-To",
    ];

    #[test]
    fn the_drop_list_holds_only_what_never_carries_scope_and_overrides_are_refused() {
        let dropped = [
            "If-Unmodified-Since",
            "if-match",
            "Range",
            "Content-Type",
            "content-length",
            "Transfer-Encoding",
            "Content-Encoding",
            "Expect",
        ];
        let neither = [
            "Host",
            "Cookie",
            "Authorization",
            "X-Tenant",
            "X-Api-Key",
            "Accept",
            "X-Method",
            "X-Forwarded-For",
            "X-Original-Host",
            "X-Url",
        ];
        for name in dropped {
            assert!(READBACK_DROP.matches(name.as_bytes()), "{name}");
            assert!(!READBACK_REFUSE.matches(name.as_bytes()), "{name}");
        }
        for name in OVERRIDES {
            assert!(READBACK_REFUSE.matches(name.as_bytes()), "{name}");
            assert!(!READBACK_DROP.matches(name.as_bytes()), "{name}");
        }
        for name in neither {
            assert!(!READBACK_DROP.matches(name.as_bytes()), "{name}");
            assert!(!READBACK_REFUSE.matches(name.as_bytes()), "{name}");
        }
        // The builder keeps the scope, X-Forwarded-Prefix too: only the
        // body, framing, If-* and Range go.
        let mut headers: Vec<(&str, &str)> = vec![("Host", "h"), ("X-Tenant", "alice")];
        headers.extend(dropped.iter().map(|n| (*n, "1")));
        headers.push(("X-Forwarded-Prefix", "/alice"));
        let submission = request("POST", "/comment", &headers);
        let get = readback_get(&submission, &submission, b"/board");
        let names: Vec<String> = get
            .headers
            .iter()
            .map(|h| String::from_utf8_lossy(h.name()).to_ascii_lowercase())
            .collect();
        assert_eq!(names, ["host", "x-tenant", "x-forwarded-prefix"]);
        // ... and the sender's check refuses it, naming the header.
        let refused = is_plain_get(&get, None).expect_err("an override");
        assert_eq!(refused.code, OVERRIDE_HEADER);
        assert!(
            refused.message.contains("X-Forwarded-Prefix"),
            "{}",
            refused.message
        );
    }

    #[test]
    fn only_a_plain_get_passes_the_senders_check() {
        let page = request("GET", "/board", &[("Host", "h")]);
        assert_eq!(is_plain_get(&page, None), Ok(()));
        assert_eq!(is_plain_get(&page, Some(b"")), Ok(()), "an empty body");
        let not_plain =
            |r: &Request, body: Option<&[u8]>| is_plain_get(r, body).expect_err("not plain").code;
        let post = request("POST", "/board", &[("Host", "h")]);
        assert_eq!(not_plain(&post, None), NOT_PLAIN, "a POST (with its body)");
        let mut bodyless_post = post;
        bodyless_post.body = None;
        assert_eq!(
            not_plain(&bodyless_post, None),
            NOT_PLAIN,
            "the method alone"
        );
        assert_eq!(not_plain(&page, Some(b"q=1")), NOT_PLAIN, "a body");
        let mut with_body = page.clone();
        with_body.body = request("POST", "/", &[]).body;
        assert_eq!(
            not_plain(&with_body, None),
            NOT_PLAIN,
            "a body on the request"
        );
        for name in ["If-None-Match", "Content-Length", "Range"] {
            let mut get = page.clone();
            get.headers.push(name.as_bytes().to_vec(), b"1".to_vec());
            assert_eq!(not_plain(&get, None), NOT_PLAIN, "{name}");
        }
        for name in OVERRIDES {
            let mut get = page.clone();
            get.headers.push(name.as_bytes().to_vec(), b"POST".to_vec());
            let refused = is_plain_get(&get, None).expect_err("an override");
            assert_eq!(refused.code, OVERRIDE_HEADER, "{name}");
            assert!(
                refused.message.contains(name),
                "{name}: {}",
                refused.message
            );
            assert!(
                !refused.message.contains("POST"),
                "no value: {}",
                refused.message
            );
        }
        let mut no_line = page;
        no_line.line = None;
        assert_eq!(not_plain(&no_line, None), NOT_PLAIN, "no request line");
    }

    #[test]
    fn a_target_that_carries_the_marker_is_found_raw_or_encoded() {
        let nonce = "qwertyuiop";
        let marker = "tpsqwertyuiopa";
        let enc_all = marker.bytes().fold(String::new(), |mut out, b| {
            let _ = write!(out, "%{b:02X}");
            out
        });
        let twice: String = enc_all.replace('%', "%25");
        for target in [
            format!("/view?q=%27%22%3E%3Ctp-{marker}%3E"),
            format!("/view/{marker}"),
            format!("/view?q={}", marker.to_ascii_uppercase()),
            format!("/view?q={enc_all}"),
            format!("/view?q={twice}"),
            format!("/view?q=x+{enc_all}"),
        ] {
            assert!(carries_marker(target.as_bytes(), nonce), "{target}");
        }
        for target in [
            "/view",
            "/view?q=tpsqwerty",
            "/view?q=%zz%",
            "/board?n=1",
            "/view?q=a+b%2Bc",
        ] {
            assert!(!carries_marker(target.as_bytes(), nonce), "{target}");
        }
        assert!(!carries_marker(b"/view/tps", ""), "no letters, no marker");
    }

    /// `text` percent-encoded once, every byte, then each `%` written as
    /// `%25` `more` more times.
    fn nested(text: &str, more: usize) -> String {
        let mut out = text.bytes().fold(String::new(), |mut out, b| {
            let _ = write!(out, "%{b:02X}");
            out
        });
        for _ in 0..more {
            out = out.replace('%', "%25");
        }
        out
    }

    #[test]
    fn a_target_still_decoding_when_the_rounds_run_out_fails_closed() {
        let nonce = "qwertyuiop";
        let marker = "tpsqwertyuiopa";
        // Within the bound the marker itself is found; past it, the escape
        // still left counts as the marker, whatever it encodes.
        for more in 0..12 {
            let query = format!("/view?q={}", nested(marker, more));
            assert!(carries_marker(query.as_bytes(), nonce), "{more}: {query}");
            let path = format!("/view/{}", nested(marker, more));
            assert!(carries_marker(path.as_bytes(), nonce), "{more}: {path}");
        }
        // The reviewer's sevenfold redirect: once, then six more.
        let seven = format!("/view?q={}", nested(&format!("'\"><tp-{marker}>"), 6));
        assert!(carries_marker(seven.as_bytes(), nonce));
        // Past the bound, an escape left is dropped even with no marker in it.
        let deep = format!("/view?q={}", nested("hello", DECODE_ROUNDS));
        assert!(carries_marker(deep.as_bytes(), nonce), "{deep}");
        // Within it, a target that decodes to something else is kept.
        let shallow = format!("/view?q={}", nested("hello", DECODE_ROUNDS - 2));
        assert!(!carries_marker(shallow.as_bytes(), nonce), "{shallow}");
    }
}
