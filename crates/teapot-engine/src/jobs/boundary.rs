//! The wire boundary of a browser crawl's avoidance (bn-2ixs).
//!
//! The crawler judges what it means to do; this judges what is sent, on the
//! job's listener, whoever asked (a form, a script's `fetch`) and after every
//! DOM event. Page script can change a form's action, method and entries
//! after any look the crawler had at it, so only the wire sees the request.
//!
//! Safe methods (`GET`, `HEAD`, `OPTIONS`): the URL is read against the
//! avoid words and the state rules (`url-too-long` past the matcher's bound,
//! `password-form` for a password-like parameter name). The exact seeds are
//! exempt: the person asked for them. A subresource (image, script, style,
//! font) is read by the state rules only, so `/img/delete.svg` still loads.
//!
//! Everything else is refused (`post-form`), `--include-destructive`
//! included, with one exception under `--forms all`: a `POST` that exactly
//! matches a submission the crawler approved. Right before it submits a
//! form the crawler reads the live form and records a [`FormApproval`] (the
//! exact action URL and the exact ordered `name=value` pairs, single use).
//! The request passes only if it is a navigation to a document or frame (the
//! `Sec-Fetch-Mode` and `Sec-Fetch-Dest` the browser sets and script cannot;
//! a missing one fails closed), its URL is an unused approval's, and its
//! body has exactly the approved pairs. Any late mutation fails as
//! `form-changed`. A body that cannot be read (streamed, or over the bound)
//! fails closed as `form-too-large`.

use std::sync::{Mutex, PoisonError};

use teapot_core::crawl::Avoid;
#[cfg(test)]
use teapot_core::crawl::{MAX_TEXT_BYTES, MAX_WORDS};
use teapot_core::discover::Url;
use teapot_core::multipart;
use teapot_core::redact::RecordedUrl;
use teapot_core::sniff;

/// Most hits kept.
const MAX_BOUNDARY_HITS: usize = 64;
/// Bytes of a hit's recorded URL kept.
const MAX_HIT_URL_BYTES: usize = 512;
/// Most approvals waiting for their request.
/// Destinations remembered as refused ([`StateBoundary::refuse`]).
const MAX_REFUSED: usize = 4096;
/// The rule once [`MAX_REFUSED`] was passed: every safe request is refused.
/// The rule once a page's links were not all judged.
const EVIDENCE_INCOMPLETE: &str = "link-evidence-incomplete";
const REFUSALS_FULL: &str = "refusals-full";
const MAX_APPROVALS: usize = 32;
/// Most body bytes read for a form.
pub const MAX_FORM_BYTES: usize = 64 * 1024;

/// A form submission the crawler approved: what the wire lets through once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormApproval {
    /// The exact action URL, without a fragment.
    pub url: String,
    /// The exact entries, in order.
    pub pairs: Vec<(String, String)>,
    /// `multipart/form-data` (else `application/x-www-form-urlencoded`).
    pub multipart: bool,
}

/// What the dial decision can see of a request's body.
#[derive(Debug, Clone, Copy)]
pub enum WireBody<'a> {
    /// The request has no body.
    Absent,
    /// The body, buffered whole.
    Held(&'a [u8]),
    /// A body that was streamed on: it cannot be read.
    Streamed,
}

/// The parts of a request the boundary reads.
#[derive(Debug, Clone, Copy)]
pub struct WireRequest<'a> {
    /// The method.
    pub method: &'a [u8],
    /// `Sec-Fetch-Dest` (script cannot set it).
    pub dest: Option<&'a [u8]>,
    /// `Sec-Fetch-Mode` (script cannot set it).
    pub mode: Option<&'a [u8]>,
    /// Every `Content-Type` field, in order (bn-26rd, review th-cvsov5):
    /// two fields or a comma is a form that changed.
    pub content_types: &'a [&'a [u8]],
    /// The body.
    pub body: WireBody<'a>,
}

/// The wire boundary of one browser crawl (module docs).
#[derive(Debug)]
pub struct StateBoundary {
    avoid: Avoid,
    exempt: Vec<String>,
    forms_all: bool,
    /// The requests refused, as evidence keeps them (bn-1nc4): each URL
    /// recorded whole, then cut to [`MAX_HIT_URL_BYTES`]; and the rule.
    hits: Mutex<Vec<(RecordedUrl, String)>>,
    approvals: Mutex<Vec<FormApproval>>,
    /// Destinations the crawl refused on a page (without fragment): a
    /// request for one is refused here whatever page asks for it.
    refused: Mutex<std::collections::BTreeMap<String, String>>,
    /// A refusal could not be remembered (the map was full): every safe
    /// request is then refused (`refusals-full`), so a forgotten refusal
    /// cannot let its destination through.
    refused_full: std::sync::atomic::AtomicBool,
    /// A page's links were not all judged: every safe request is refused
    /// (`link-evidence-incomplete`).
    evidence_incomplete: std::sync::atomic::AtomicBool,
}

impl StateBoundary {
    /// The rules of `avoid`, with these exempt URLs; `forms_all`: the crawl
    /// submits `POST` forms (`--forms all`).
    #[must_use]
    pub const fn new(avoid: Avoid, exempt: Vec<String>, forms_all: bool) -> Self {
        Self {
            avoid,
            exempt,
            forms_all,
            hits: Mutex::new(Vec::new()),
            approvals: Mutex::new(Vec::new()),
            refused: Mutex::new(std::collections::BTreeMap::new()),
            refused_full: std::sync::atomic::AtomicBool::new(false),
            evidence_incomplete: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// A page's links were not all judged (a cap cut the reading): from now
    /// on every safe request is refused as `link-evidence-incomplete`.
    pub fn set_evidence_incomplete(&self) {
        self.evidence_incomplete
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// `url` (as the page links to it) is a destination the crawl refused:
    /// any request for it is refused, whichever page asks.
    pub fn refuse(&self, url: &Url, rule: &str) {
        let mut url = url.clone();
        url.set_fragment(None);
        let fits = {
            let mut refused = self.refused.lock().unwrap_or_else(PoisonError::into_inner);
            let fits = refused.len() < MAX_REFUSED || refused.contains_key(url.as_str());
            if fits {
                refused.insert(url.into(), rule.to_owned());
            }
            fits
        };
        if !fits {
            self.refused_full
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Whether this crawl submits `POST` forms: the crawler records
    /// approvals only then.
    #[must_use]
    pub const fn forms_all(&self) -> bool {
        self.forms_all
    }

    /// Records a submission the crawler is about to make. The newest
    /// [`MAX_APPROVALS`] are kept.
    pub fn approve(&self, approval: FormApproval) {
        let mut all = self
            .approvals
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let approval = FormApproval {
            url: strip_fragment(&approval.url),
            pairs: approval
                .pairs
                .into_iter()
                .map(|(n, v)| (newlines(&n), newlines(&v)))
                .collect(),
            multipart: approval.multipart,
        };
        all.push(approval);
        if all.len() > MAX_APPROVALS {
            all.remove(0);
        }
    }

    /// The approvals not yet used.
    #[must_use]
    pub fn approvals(&self) -> Vec<FormApproval> {
        self.approvals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// True when a request to `method` might need its body read: a
    /// non-safe request of a crawl that submits `POST` forms.
    #[must_use]
    pub fn wants_body(&self, method: &[u8]) -> bool {
        self.forms_all && !is_safe(method)
    }

    /// The rule the request trips, noted as a hit; `None` when it is fine.
    #[must_use]
    pub fn judge(&self, url: &Url, request: &WireRequest<'_>) -> Option<String> {
        // A destination refused anywhere stays refused for every method, and
        // before an approval is consumed: a benign `POST` form sharing the
        // action of a destructive one is not let through by its approval.
        let rule = if is_safe(request.method) {
            self.rule(url, request).or_else(|| self.refused_rule(url))?
        } else {
            self.refused_rule(url).or_else(|| self.rule(url, request))?
        };
        {
            let mut hits = self.hits.lock().unwrap_or_else(PoisonError::into_inner);
            if hits.len() < MAX_BOUNDARY_HITS {
                // bn-1nc4: the rule was decided on the whole URL; the
                // evidence is the whole URL recorded, then cut.
                hits.push((
                    RecordedUrl::record_cut(url.as_str(), MAX_HIT_URL_BYTES),
                    rule.clone(),
                ));
            }
        }
        Some(rule)
    }

    /// A destination refused on any page is refused for every request that
    /// the matchers themselves call clean.
    ///
    /// No seed exemption applies here: the refusals, the full map and the
    /// incomplete evidence come before it (the exemption is only for opening
    /// a seed with a safe request, [`StateBoundary::rule`]).
    fn refused_rule(&self, url: &Url) -> Option<String> {
        if self
            .evidence_incomplete
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Some(EVIDENCE_INCOMPLETE.to_owned());
        }
        if self.refused_full.load(std::sync::atomic::Ordering::SeqCst) {
            return Some(REFUSALS_FULL.to_owned());
        }
        let mut key = url.clone();
        key.set_fragment(None);
        let refused = self.refused.lock().unwrap_or_else(PoisonError::into_inner);
        refused.get(key.as_str()).cloned()
    }

    fn rule(&self, url: &Url, request: &WireRequest<'_>) -> Option<String> {
        if !is_safe(request.method) {
            return self.unsafe_rule(url, request);
        }
        // A seed's exemption is for opening it, not for a `POST` a page
        // makes to its own address.
        if self.avoid.is_empty() || self.exempt.iter().any(|e| e == url.as_str()) {
            return None;
        }
        // The matchers refuse a URL they would cut (bytes, words): their
        // answer is `url-too-long` or `url-too-complex`, never clean.
        // A password control that appeared at submit time (a handler added
        // it, or `formdata` did): its name is on the wire.
        if let Some(rule) = url
            .query_pairs()
            .find_map(|(name, _)| self.avoid.match_password_name(&name))
        {
            return Some(rule.to_owned());
        }
        let own = request.dest.is_none_or(|d| {
            ["document", "iframe", "frame", "fencedframe", "empty", ""]
                .iter()
                .any(|k| d.eq_ignore_ascii_case(k.as_bytes()))
        });
        if own {
            self.avoid.match_url(url).map(str::to_owned)
        } else {
            self.avoid.match_state_url(url).map(str::to_owned)
        }
    }

    /// The one non-safe request a crawl lets through (module docs).
    fn unsafe_rule(&self, url: &Url, request: &WireRequest<'_>) -> Option<String> {
        let post_form = || Some("post-form".to_owned());
        if !self.forms_all || !request.method.eq_ignore_ascii_case(b"POST") {
            return post_form();
        }
        let navigation = request
            .mode
            .is_some_and(|m| m.eq_ignore_ascii_case(b"navigate"))
            && request.dest.is_some_and(|d| {
                ["document", "iframe", "frame"]
                    .iter()
                    .any(|k| d.eq_ignore_ascii_case(k.as_bytes()))
            });
        if !navigation {
            return post_form();
        }
        let body: &[u8] = match request.body {
            WireBody::Absent => &[],
            WireBody::Held(body) if body.len() <= MAX_FORM_BYTES => body,
            WireBody::Held(_) | WireBody::Streamed => return Some("form-too-large".to_owned()),
        };
        let changed = || Some("form-changed".to_owned());
        let key = strip_fragment(url.as_str());
        let Some(sent) = read_form(request.content_types, body) else {
            return changed();
        };
        let mut approvals = self
            .approvals
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(at) = approvals
            .iter()
            .position(|a| a.url == key && a.multipart == sent.multipart && a.pairs == sent.pairs)
        else {
            return changed();
        };
        // The second layer: a password-like name never goes, approved or not.
        if let Some(rule) = sent
            .pairs
            .iter()
            .find_map(|(name, _)| self.avoid.match_password_name(name))
        {
            return Some(rule.to_owned());
        }
        approvals.remove(at);
        None
    }

    /// The hits so far: `(url, rule)`, the URL recorded.
    #[must_use]
    pub fn hits(&self) -> Vec<(RecordedUrl, String)> {
        self.hits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

fn is_safe(method: &[u8]) -> bool {
    ["GET", "HEAD", "OPTIONS"]
        .iter()
        .any(|m| method.eq_ignore_ascii_case(m.as_bytes()))
}

fn strip_fragment(url: &str) -> String {
    url.split('#').next().unwrap_or_default().to_owned()
}

/// A browser sends a newline in a value as CRLF; the page reads LF.
fn newlines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// What a form body held.
struct Sent {
    multipart: bool,
    pairs: Vec<(String, String)>,
}

/// The entries of a `urlencoded` or `multipart` body; `None` for any other
/// type, a malformed body, or a file part.
fn read_form(content_types: &[&[u8]], body: &[u8]) -> Option<Sent> {
    // The one gate (bn-26rd, reviews th-cvsov5, th-15xpz8): two fields, a
    // comma, a type that does not parse, a cut or malformed one, a charset or
    // an encoding the readers cannot read is a form that changed.
    match sniff::readable_body(content_types, body).ok()? {
        sniff::Readable::Form => {
            // A raw `;` may separate pairs on some servers (th-34bbbf).
            if body.contains(&b';') {
                return None;
            }
            let pairs = body
                .split(|b| *b == b'&')
                .filter(|pair| !pair.is_empty())
                .map(|pair| {
                    let mut parts = pair.splitn(2, |b| *b == b'=');
                    let name = parts.next().unwrap_or_default();
                    let value = parts.next().unwrap_or_default();
                    (newlines(&decode(name)), newlines(&decode(value)))
                })
                .collect();
            Some(Sent {
                multipart: false,
                pairs,
            })
        }
        // The boundary is a parameter read by the shared strict reader; a
        // repeated, empty, over-long or malformed one is a changed form.
        sniff::Readable::Multipart(boundary) => Some(Sent {
            multipart: true,
            pairs: read_multipart(body, &boundary)?,
        }),
        _ => None,
    }
}

/// A form-urlencoded component: `+` is a space, `%XX` a byte.
fn decode(raw: &[u8]) -> String {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'+' => out.push(b' '),
            b'%' if raw.len() >= i + 3 => {
                let hex = std::str::from_utf8(&raw[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(byte) = hex {
                    out.push(byte);
                    i += 2;
                } else {
                    out.push(b'%');
                }
            }
            byte => out.push(byte),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The `(name, value)` of each part of a multipart body, read by the shared
/// strict reader (`teapot_core::multipart`): `None` when the framing or a
/// part header is not proven (a false close, no close, a folded or repeated
/// header, a repeated `name`), or when a part is a file.
fn read_multipart(body: &[u8], boundary: &str) -> Option<Vec<(String, String)>> {
    let framed = multipart::frame(body, boundary, multipart::MAX_PARTS);
    if !framed.whole() {
        return None;
    }
    let mut pairs = Vec::new();
    for part in &framed.parts {
        let bytes = &body[part.start..part.end];
        let (head, content_at) = multipart::split_head(bytes).ok()?;
        let (_, value) = multipart::disposition(head).ok()??;
        let fields = multipart::disposition_fields(value, 4096);
        if fields.doubtful() || fields.get("filename").is_some() {
            return None;
        }
        let name = String::from_utf8_lossy(&fields.get("name")?.value).into_owned();
        let content = &bytes[content_at..];
        let content = content.strip_suffix(b"\r\n").unwrap_or(content);
        let value = String::from_utf8_lossy(content).into_owned();
        pairs.push((newlines(&name), newlines(&value)));
    }
    Some(pairs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(text: &str) -> Url {
        Url::parse(text).expect("url")
    }

    /// One field, or none.
    fn read_form(content_type: Option<&[u8]>, body: &[u8]) -> Option<Sent> {
        let fields: Vec<&[u8]> = content_type.into_iter().collect();
        super::read_form(&fields, body)
    }

    fn boundary(forms_all: bool) -> StateBoundary {
        StateBoundary::new(Avoid::default(), vec![], forms_all)
    }

    fn post<'a>(body: &'a [u8], ctype: &'a [u8]) -> WireRequest<'a> {
        WireRequest {
            method: b"POST",
            dest: Some(b"document"),
            mode: Some(b"navigate"),
            content_types: Box::leak(Box::new([ctype])),
            body: WireBody::Held(body),
        }
    }

    fn get(dest: &[u8]) -> WireRequest<'_> {
        WireRequest {
            method: b"GET",
            dest: Some(dest),
            mode: Some(b"cors"),
            content_types: &[],
            body: WireBody::Absent,
        }
    }

    fn approval(pairs: &[(&str, &str)]) -> FormApproval {
        FormApproval {
            url: "http://a.test/f".to_owned(),
            pairs: pairs
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect(),
            multipart: false,
        }
    }

    /// bn-2ixs: a destination refused by one form is refused for a benign
    /// `POST` form that shares its action, approved or not, and the approval
    /// is not consumed.
    #[test]
    fn an_approved_post_to_a_refused_destination_is_refused() {
        let b = boundary(true);
        b.refuse(&url("http://a.test/f"), "delete");
        b.approve(approval(&[("q", "x")]));
        assert_eq!(
            b.judge(&url("http://a.test/f"), &post(b"q=x", FORM))
                .as_deref(),
            Some("delete")
        );
        assert_eq!(b.approvals().len(), 1, "the approval was not consumed");
        // Another destination with an approval still passes.
        let mut other = approval(&[("q", "x")]);
        other.url = "http://a.test/g".to_owned();
        b.approve(other);
        assert_eq!(b.judge(&url("http://a.test/g"), &post(b"q=x", FORM)), None);
    }

    fn seeded(forms_all: bool) -> StateBoundary {
        StateBoundary::new(
            Avoid::default(),
            vec!["http://a.test/f".to_owned()],
            forms_all,
        )
    }

    /// bn-2ixs: a seed's exemption is for opening it: a destination refused
    /// by a page is refused at the seed's address too (a `POST` to the seed
    /// by a benign form, approved or not, and a later visit).
    #[test]
    fn a_seed_is_not_exempt_from_a_recorded_refusal() {
        let b = seeded(true);
        // Opening the seed passes.
        assert_eq!(b.judge(&url("http://a.test/f"), &get(b"document")), None);
        b.refuse(&url("http://a.test/f"), "delete");
        b.approve(approval(&[("q", "x")]));
        assert_eq!(
            b.judge(&url("http://a.test/f"), &post(b"q=x", FORM))
                .as_deref(),
            Some("delete")
        );
        assert_eq!(b.approvals().len(), 1, "the approval was not consumed");
        assert_eq!(
            b.judge(&url("http://a.test/f"), &get(b"document"))
                .as_deref(),
            Some("delete")
        );
    }

    /// bn-2ixs: a refusal that did not fit refuses the seed's address too.
    #[test]
    fn a_seed_is_not_exempt_from_refusals_full() {
        let b = seeded(true);
        for n in 0..MAX_REFUSED {
            b.refuse(&url(&format!("http://a.test/x?n={n}")), "delete");
        }
        b.refuse(&url("http://a.test/one-too-many"), "delete");
        b.approve(approval(&[("q", "x")]));
        for req in [get(b"document"), post(b"q=x", FORM)] {
            assert_eq!(
                b.judge(&url("http://a.test/f"), &req).as_deref(),
                Some("refusals-full")
            );
        }
    }

    /// bn-2ixs: nothing goes once link evidence is incomplete, the seed's
    /// address included.
    #[test]
    fn a_seed_is_not_exempt_from_incomplete_evidence() {
        let b = seeded(true);
        assert_eq!(b.judge(&url("http://a.test/f"), &get(b"document")), None);
        b.set_evidence_incomplete();
        b.approve(approval(&[("q", "x")]));
        for req in [get(b"document"), post(b"q=x", FORM)] {
            assert_eq!(
                b.judge(&url("http://a.test/f"), &req).as_deref(),
                Some("link-evidence-incomplete")
            );
        }
    }

    /// A refusal that does not fit is never forgotten into a pass: every
    /// safe request is refused (`refusals-full`) once the map overflowed.
    #[test]
    fn a_full_refused_map_refuses_every_safe_request() {
        let b = boundary(false);
        for n in 0..MAX_REFUSED {
            b.refuse(&url(&format!("http://a.test/x?n={n}")), "delete");
        }
        // Full, but nothing lost yet: an unrefused address still passes and
        // a refused one is refused with its rule.
        assert_eq!(b.judge(&url("http://a.test/ok"), &get(b"document")), None);
        assert_eq!(
            b.judge(&url("http://a.test/x?n=3"), &get(b"document"))
                .as_deref(),
            Some("delete")
        );
        // One more does not fit.
        b.refuse(&url("http://a.test/one-too-many"), "delete");
        for target in ["http://a.test/ok", "http://a.test/one-too-many"] {
            assert_eq!(
                b.judge(&url(target), &get(b"document")).as_deref(),
                Some("refusals-full"),
                "{target}"
            );
        }
    }

    /// A page whose links were not all judged leaves nothing through.
    #[test]
    fn incomplete_link_evidence_refuses_every_safe_request() {
        let b = boundary(false);
        assert_eq!(b.judge(&url("http://a.test/ok"), &get(b"document")), None);
        b.set_evidence_incomplete();
        assert_eq!(
            b.judge(&url("http://a.test/ok"), &get(b"document"))
                .as_deref(),
            Some("link-evidence-incomplete")
        );
    }

    const FORM: &[u8] = b"application/x-www-form-urlencoded";

    #[test]
    fn an_approved_post_passes_once_and_its_replay_is_refused() {
        let b = boundary(true);
        b.approve(approval(&[("q", "hello world"), ("b", "2")]));
        let req = post(b"q=hello+world&b=2", FORM);
        assert_eq!(b.judge(&url("http://a.test/f"), &req), None);
        assert_eq!(
            b.judge(&url("http://a.test/f"), &req).as_deref(),
            Some("form-changed")
        );
    }

    /// bn-1iab: a form written in raw payload mode gets no exemption. The
    /// approval holds exactly the pairs an `&` splitter reads from the raw
    /// body, and the guard still refuses it as a changed form, because a raw
    /// `;` makes the body ambiguous. The default write of the same payload
    /// (`%3B`) passes the same approval: the raw `;` is the reason.
    #[test]
    fn a_raw_payload_form_is_refused_as_a_changed_form() {
        use teapot_core::flow::{Body, Headers, HttpVersion, Request, RequestLine, Timing};
        use teapot_core::points::write::{Options, Source, write};
        use teapot_core::points::{Options as PointOptions, points};

        let body = b"q=hello+world&b=2".to_vec();
        let mut headers = Headers::new();
        headers.push("Host", "a.test");
        headers.push("Content-Type", "application/x-www-form-urlencoded");
        headers.push("Content-Length", body.len().to_string());
        let request = Request {
            line: Some(RequestLine {
                method: "POST".into(),
                target: "/f".into(),
                version: HttpVersion::Http11,
            }),
            headers,
            body: Some(Body::complete_bytes(body.clone())),
            trailers: None,
            raw_head: teapot_core::flow::WireBytes::default(),
            anomalies: Vec::new(),
            timing: Timing::starting(time::macros::datetime!(2026-12-01 00:00 UTC)),
        };
        let found = points(&request, &body, &PointOptions::default());
        let point = found
            .iter()
            .find(|p| p.id.as_str() == "p1:form:b")
            .expect("the b point");
        let src = Source::new(&request, &body, &found);
        let written = |raw: bool| {
            let options = Options { jwt: false, raw };
            let outcome = write(&src, point, b"2;is_admin=true", &options, None);
            let edited = outcome.edited.expect("written");
            edited.body().map_or_default(<[u8]>::to_vec)
        };
        let raw = written(true);
        assert_eq!(raw, b"q=hello+world&b=2;is_admin=true");
        let pairs = [("q", "hello world"), ("b", "2;is_admin=true")];
        let b = boundary(true);
        b.approve(approval(&pairs));
        assert_eq!(
            b.judge(&url("http://a.test/f"), &post(&raw, FORM))
                .as_deref(),
            Some("form-changed")
        );
        let default = written(false);
        assert_eq!(default, b"q=hello+world&b=2%3Bis_admin=true");
        let b = boundary(true);
        b.approve(approval(&pairs));
        assert_eq!(
            b.judge(&url("http://a.test/f"), &post(&default, FORM)),
            None
        );
    }

    #[test]
    fn a_changed_value_an_added_pair_a_new_order_or_another_url_is_form_changed() {
        for (body, at) in [
            (&b"q=action%3Ddisable&b=2"[..], "http://a.test/f"),
            (b"q=hello+world&b=2&token=x", "http://a.test/f"),
            (b"b=2&q=hello+world", "http://a.test/f"),
            (b"q=hello+world", "http://a.test/f"),
            (b"q=hello+world&b=2", "http://a.test/other"),
        ] {
            let b = boundary(true);
            b.approve(approval(&[("q", "hello world"), ("b", "2")]));
            assert_eq!(
                b.judge(&url(at), &post(body, FORM)).as_deref(),
                Some("form-changed"),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn a_post_without_an_approval_or_not_a_form_navigation_is_post_form_or_form_changed() {
        let b = boundary(true);
        b.approve(approval(&[("q", "x")]));
        let u = url("http://a.test/f");
        assert_eq!(
            b.judge(&u, &post(b"q=y", FORM)).as_deref(),
            Some("form-changed")
        );
        for (method, dest, mode) in [
            (&b"POST"[..], &b"empty"[..], &b"cors"[..]),
            (b"DELETE", b"document", b"navigate"),
            (b"PUT", b"document", b"navigate"),
            (b"POST", b"image", b"no-cors"),
            (b"POST", b"document", b"cors"),
        ] {
            let req = WireRequest {
                method,
                dest: Some(dest),
                mode: Some(mode),
                content_types: &[FORM],
                body: WireBody::Held(b"q=x"),
            };
            assert_eq!(b.judge(&u, &req).as_deref(), Some("post-form"));
        }
        // Missing headers fail closed.
        let req = WireRequest {
            method: b"POST",
            dest: None,
            mode: None,
            content_types: &[FORM],
            body: WireBody::Held(b"q=x"),
        };
        assert_eq!(b.judge(&u, &req).as_deref(), Some("post-form"));
        // The approval was never used up by those.
        assert_eq!(b.judge(&u, &post(b"q=x", FORM)), None);
    }

    #[test]
    fn without_forms_all_or_with_avoidance_off_every_non_safe_request_is_refused() {
        for (forms_all, avoid) in [
            (false, Avoid::default()),
            (false, Avoid::none()),
            (true, Avoid::none()),
        ] {
            let b = StateBoundary::new(avoid, vec![], forms_all);
            b.approve(approval(&[("q", "x")]));
            let put = WireRequest {
                method: b"PUT",
                ..post(b"q=x", FORM)
            };
            assert_eq!(
                b.judge(&url("http://a.test/f"), &put).as_deref(),
                Some("post-form")
            );
            if !forms_all {
                assert_eq!(
                    b.judge(&url("http://a.test/f"), &post(b"q=x", FORM))
                        .as_deref(),
                    Some("post-form")
                );
            }
        }
        // Avoidance off still lets an approved POST through, once.
        let b = StateBoundary::new(Avoid::none(), vec![], true);
        b.approve(approval(&[("q", "x")]));
        assert_eq!(b.judge(&url("http://a.test/f"), &post(b"q=x", FORM)), None);
    }

    #[test]
    fn a_body_that_cannot_be_read_fails_closed() {
        let b = boundary(true);
        b.approve(approval(&[("q", "x")]));
        let u = url("http://a.test/f");
        let streamed = WireRequest {
            body: WireBody::Streamed,
            ..post(b"", FORM)
        };
        assert_eq!(b.judge(&u, &streamed).as_deref(), Some("form-too-large"));
        let big = vec![b'a'; MAX_FORM_BYTES + 1];
        assert_eq!(
            b.judge(&u, &post(&big, FORM)).as_deref(),
            Some("form-too-large")
        );
        let text = WireRequest {
            content_types: &[b"text/plain"],
            ..post(b"q=x", FORM)
        };
        assert_eq!(b.judge(&u, &text).as_deref(), Some("form-changed"));
    }

    #[test]
    fn a_multipart_post_matches_its_parts_and_a_file_part_never_does() {
        let ctype = b"multipart/form-data; boundary=XyZ";
        let body = b"--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nhi\r\nthere\r\n--XyZ\r\nContent-Disposition: form-data; name=\"e\"\r\n\r\n\r\n--XyZ--\r\n";
        let b = boundary(true);
        b.approve(FormApproval {
            multipart: true,
            ..approval(&[("q", "hi\nthere"), ("e", "")])
        });
        assert_eq!(b.judge(&url("http://a.test/f"), &post(body, ctype)), None);
        let file = b"--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nx\r\n--XyZ--\r\n";
        b.approve(FormApproval {
            multipart: true,
            ..approval(&[("f", "x")])
        });
        assert_eq!(
            b.judge(&url("http://a.test/f"), &post(file, ctype))
                .as_deref(),
            Some("form-changed")
        );
        // Urlencoded where multipart was approved is a change.
        b.approve(FormApproval {
            multipart: true,
            ..approval(&[("q", "1")])
        });
        assert_eq!(
            b.judge(&url("http://a.test/f"), &post(b"q=1", FORM))
                .as_deref(),
            Some("form-changed")
        );
    }

    /// bn-26rd (review th-15xpz8): a multipart body is read by the shared
    /// strict reader, so a false close, a decoy boundary parameter or a
    /// look-alike parameter name cannot make the guard read fewer or other
    /// fields than the server does.
    #[test]
    fn multipart_is_read_like_a_server_reads_it() {
        let ct = b"multipart/form-data; boundary=B";
        let safe = "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\n1\r\n";
        let pass = "--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nx\r\n";
        let pairs = |ct: &[u8], body: &str| read_form(Some(ct), body.as_bytes()).map(|s| s.pairs);
        let one = |n: &str, v: &str| vec![(n.to_owned(), v.to_owned())];
        // A good body.
        assert_eq!(
            pairs(ct, &format!("{safe}--B--\r\n")),
            Some(one("safe", "1"))
        );
        // `--B--junk` is not a close: the guard sees the later field too.
        let body = format!("{safe}--B--junk\r\n{pass}--B--\r\n");
        let got = pairs(ct, &body).expect("read");
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[1].0, "password");
        let b = boundary(true);
        b.approve(FormApproval {
            multipart: true,
            ..approval(&[("safe", "1")])
        });
        assert!(
            b.judge(&url("http://a.test/f"), &post(body.as_bytes(), ct))
                .is_some()
        );
        // Only a false close: no close at all.
        assert!(pairs(ct, &format!("{safe}--B--junk")).is_none());
        // A look-alike name: the exact `name` is the field.
        let body = "--B\r\nContent-Disposition: form-data; xname=\"safe\"; name=\"password\"\r\n\r\nx\r\n--B--\r\n";
        assert_eq!(pairs(ct, body), Some(one("password", "x")));
        // Repeated name, folded header, repeated disposition: refused.
        for body in [
            "--B\r\nContent-Disposition: form-data; name=\"safe\"; name=\"password\"\r\n\r\nx\r\n--B--\r\n",
            "--B\r\nContent-Disposition: form-data;\r\n name=\"password\"\r\n\r\nx\r\n--B--\r\n",
            "--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nx\r\n--B--\r\n",
        ] {
            assert!(pairs(ct, body).is_none(), "{body}");
        }
        // The boundary is the only parameter (a charset aside), once, and the
        // word occurs once (round 14, th-1g2rmg): `xboundary`, a note, a
        // second one are refused, and (round 15) so is a space around `=`.
        let good = format!("{safe}--B--\r\n");
        assert!(pairs(b"multipart/form-data; boundary = B", &good).is_none());
        assert_eq!(
            pairs(b"multipart/form-data; boundary=B; charset=utf-8", &good),
            Some(one("safe", "1"))
        );
        for bad in [
            &b"multipart/form-data; xboundary=Z; boundary = B"[..],
            b"multipart/form-data; notboundary=Z; boundary=B",
            b"multipart/form-data; note=\"boundary=Z\"; boundary=B",
            b"multipart/form-data; boundary=B; charset=\"BOUNDARY\"",
        ] {
            assert!(pairs(bad, &good).is_none(), "{bad:?}");
        }
        assert!(pairs(b"multipart/form-data; xboundary=B", &good).is_none());
        assert!(pairs(b"multipart/form-data; boundary=B; boundary=C", &good).is_none());
        assert!(pairs(b"multipart/form-data; boundary=", &good).is_none());
    }

    /// bn-26rd (review th-3c3rev, th-370rrl): a continued name or file name
    /// is no field the guard can name, and parameter text never picks the
    /// reader.
    #[test]
    fn continued_names_and_parameter_text_do_not_fool_the_guard() {
        let ct = b"multipart/form-data; boundary=B";
        for spec in [
            "name=\"note\"; name*0=\"pass\"; name*1=\"word\"",
            "name*0*=utf-8''pa; name*1*=ss",
            "name=\"note\"; filename*0=\"a\"",
            "name=\"note\"; names=\"x\"",
        ] {
            let body =
                format!("--B\r\nContent-Disposition: form-data; {spec}\r\n\r\nx\r\n--B--\r\n");
            assert!(read_form(Some(ct), body.as_bytes()).is_none(), "{spec}");
        }
        let good = b"--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\n1\r\n--B--\r\n";
        // A form marker in a parameter does not make a multipart body a form.
        let marked = b"multipart/form-data; boundary=B; note=\"application/x-www-form-urlencoded\"";
        // (Round 14, th-1g2rmg: a parameter beyond `boundary` and `charset`
        // is ambiguous, so this is a changed form.)
        assert!(read_form(Some(marked), good).is_none());
        // A longer type, an unterminated quote and a cut type are no form.
        assert!(read_form(Some(b"application/x-www-form-urlencoded-x"), b"a=b").is_none());
        assert!(read_form(Some(b"application/x-www-form-urlencoded; a=\"b"), b"a=b").is_none());
        assert!(read_form(Some(b"nonsense"), b"a=b").is_none());
    }

    /// bn-26rd (review th-r57qxj): an extended or look-alike boundary, and
    /// a charset the guard cannot read, make the form unreadable.
    #[test]
    fn an_extended_boundary_or_other_charset_is_a_changed_form() {
        let body = b"--Real\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--Real--\r\n";
        for ct in [
            &b"multipart/form-data; boundary=Real; boundary*=utf-8''Real"[..],
            b"multipart/form-data; boundary*=utf-8''Real; boundary=Real",
            b"multipart/form-data; boundary*0=\"Re\"; boundary*1=\"al\"",
            b"multipart/form-data; boundary=Real; x*=1",
            b"multipart/form-data; boundary=Real; boundary2=x",
        ] {
            assert!(read_form(Some(ct), body).is_none(), "{ct:?}");
        }
        assert!(read_form(Some(b"multipart/form-data; boundary=Real"), body).is_some());
    }

    /// bn-26rd (review th-3ib4u6): a backslash in a quoted boundary or in a
    /// disposition parameter makes the form unreadable.
    #[test]
    fn a_backslash_in_a_quoted_parameter_is_a_changed_form() {
        let nested = b"--BC\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\n--B\\C\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nx\r\n--B\\C--\r\n\r\n--BC--\r\n";
        for ct in [
            &br#"multipart/form-data; boundary="B\C""#[..],
            br#"multipart/form-data; boundary="B\"C""#,
            br"multipart/form-data; boundary=B\C",
        ] {
            assert!(read_form(Some(ct), nested).is_none(), "{ct:?}");
        }
        assert!(read_form(Some(br#"multipart/form-data; boundary="BC""#), nested).is_some());
        for d in [
            &br#"form-data; name="pass\word""#[..],
            br#"form-data; name="a"; filename="a\b""#,
        ] {
            let mut body = b"--B\r\nContent-Disposition: ".to_vec();
            body.extend_from_slice(d);
            body.extend_from_slice(b"\r\n\r\nv\r\n--B--\r\n");
            assert!(read_form(Some(b"multipart/form-data; boundary=B"), &body).is_none());
        }
    }

    /// bn-26rd (reviews th-pilve3, th-3gqlo0, th-34bbbf): bare LF delimiters,
    /// part headers outside the allow list and a raw `;` in a form make it a
    /// changed form.
    #[test]
    fn mixed_endings_part_headers_and_semicolons_are_a_changed_form() {
        let ct = Some(&b"multipart/form-data; boundary=B"[..]);
        let cases: [(&str, &str); 11] = [
            // th-pilve3: a delimiter after a bare LF (start, preamble, inside a part, after the close).
            (
                "lf frame first",
                "--B\nContent-Disposition: form-data; name=\"password\"\n\nSECRET\n--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\r\n--B--\r\n",
            ),
            (
                "lf in preamble",
                "pre\n--B\nContent-Disposition: form-data; name=\"password\"\n\nSECRET\n--B--\n--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\r\n--B--\r\n",
            ),
            (
                "lf inside a part",
                "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\n--B\nContent-Disposition: form-data; name=\"password\"\n\nSECRET\r\n--B--\r\n",
            ),
            (
                "lf after the close",
                "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\r\n--B--\r\nepilogue\n--B\nContent-Disposition: form-data; name=\"password\"\n\nSECRET\n--B--\n",
            ),
            // th-3gqlo0: part headers outside the allow list.
            (
                "quoted-printable",
                "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nBearer=20SECRET\r\n--B--\r\n",
            ),
            (
                "base64 part",
                "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Transfer-Encoding: base64\r\n\r\nU0VDUkVU\r\n--B--\r\n",
            ),
            (
                "utf-16 charset",
                "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Type: text/plain;charset=utf-16le\r\n\r\nSECRET\r\n--B--\r\n",
            ),
            (
                "extra header",
                "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nX-Extra: 1\r\n\r\nSECRET\r\n--B--\r\n",
            ),
            (
                "non-text field type",
                "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Type: application/json\r\n\r\nSECRET\r\n--B--\r\n",
            ),
            (
                "file with encoding",
                "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Transfer-Encoding: base64\r\n\r\nSECRET\r\n--B--\r\n",
            ),
            (
                "file with utf-16",
                "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain; charset=utf-16\r\n\r\nSECRET\r\n--B--\r\n",
            ),
        ];
        for (what, body) in cases {
            assert!(read_form(ct, body.as_bytes()).is_none(), "{what}");
        }
        let body = "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nok\r\n--B--\r\n";
        assert!(read_form(ct, body.as_bytes()).is_some());
        let form = Some(&b"application/x-www-form-urlencoded"[..]);
        assert!(read_form(form, b"safe=ok;is_admin=true").is_none());
        assert!(read_form(form, b"safe=ok%3Bis_admin%3Dtrue&b=2").is_some());
    }

    #[test]
    fn a_password_like_name_in_an_approved_body_is_still_refused() {
        let b = boundary(true);
        b.approve(approval(&[("PassWord", "x")]));
        assert_eq!(
            b.judge(&url("http://a.test/f"), &post(b"PassWord=x", FORM))
                .as_deref(),
            Some("password-form")
        );
    }

    #[test]
    fn a_url_past_the_matcher_bound_and_a_password_query_are_refused() {
        let b = boundary(false);
        let long = format!(
            "http://a.test/p?pad={}&q=delete",
            "a".repeat(MAX_TEXT_BYTES)
        );
        assert_eq!(
            b.judge(&url(&long), &get(b"empty")).as_deref(),
            Some("url-too-long")
        );
        let path = format!("http://a.test/{}delete", "a".repeat(MAX_TEXT_BYTES));
        assert_eq!(
            b.judge(&url(&path), &get(b"document")).as_deref(),
            Some("url-too-long")
        );
        assert_eq!(
            b.judge(&url("http://a.test/p?Password=x"), &get(b"document"))
                .as_deref(),
            Some("password-form")
        );
        assert_eq!(
            b.judge(&url("http://a.test/p?q=1"), &get(b"document")),
            None
        );
        // `delete` after word 2,048 and well before byte 16,384.
        let many = format!("{}delete", "a-".repeat(MAX_WORDS));
        assert!(many.len() < MAX_TEXT_BYTES);
        for dest in [&b"empty"[..], b"document", b"image"] {
            assert_eq!(
                b.judge(&url(&format!("http://a.test/safe?q={many}")), &get(dest))
                    .as_deref(),
                Some("url-too-complex")
            );
        }
        // Avoidance off: neither applies.
        let off = StateBoundary::new(Avoid::none(), vec![], false);
        assert_eq!(off.judge(&url(&long), &get(b"empty")), None);
    }

    #[test]
    fn a_url_encoded_name_is_decoded_and_a_multipart_name_read() {
        assert_eq!(decode(b"a%20b+c%zz"), "a b c%zz");
        assert_eq!(newlines("a\r\nb\rc"), "a\nb\nc");
        let sent = read_form(Some(FORM), b"a=1&b&=3&c=%41").expect("form");
        assert_eq!(
            sent.pairs,
            vec![
                ("a".to_owned(), "1".to_owned()),
                ("b".to_owned(), String::new()),
                (String::new(), "3".to_owned()),
                ("c".to_owned(), "A".to_owned())
            ]
        );
        assert!(read_form(Some(b"multipart/form-data"), b"x").is_none());
        assert!(read_form(Some(b"multipart/form-data; boundary=B"), b"--B\r\nbad").is_none());
    }

    /// bn-1nc4: a hit keeps its URL recorded whole, then cut: no
    /// credential (user information, a query, path or fragment parameter)
    /// survives, before the cut or across it, while the request is still
    /// refused and the hit still listed with its rule.
    #[test]
    fn a_hit_keeps_its_url_recorded_whole_before_it_is_cut() {
        const SECRET: &str = "SECRET1nc4";
        let cut = 512;
        let mut urls = Vec::new();
        for (head, tail) in [
            ("http://user:", format!("{SECRET}pass@a.test/f")),
            ("http://", format!("a.test/f?token={SECRET}&q=1")),
            ("http://", format!("a.test/f;jsessionid={SECRET}?q=1")),
            ("http://", format!("a.test/f#access_token={SECRET}&x=1")),
        ] {
            urls.push(format!("{head}{tail}"));
            // The secret across the cut: it starts four bytes before.
            let at = format!("{head}{tail}").find(SECRET).expect("secret");
            let pad = |n: usize| "p".repeat(n);
            let padded = if head.ends_with("user:") {
                format!("{head}{}{tail}", pad(cut - 4 - at))
            } else {
                // One more `/` before the padding.
                let rest = &tail["a.test".len()..];
                format!("{head}a.test/{}{rest}", pad(cut - 5 - at))
            };
            assert_eq!(padded.find(SECRET), Some(cut - 4), "{padded}");
            urls.push(padded);
        }
        let b = boundary(false);
        for u in &urls {
            assert_eq!(
                b.judge(&url(u), &post(b"q=x", FORM)).as_deref(),
                Some("post-form"),
                "{u}"
            );
        }
        // The hit evidence is recorded text, by its type.
        let hits: Vec<(RecordedUrl, String)> = b.hits();
        assert_eq!(hits.len(), urls.len(), "{hits:?}");
        for (kept, rule) in &hits {
            assert_eq!(rule, "post-form");
            assert!(kept.len() <= cut, "{kept}");
            assert!(kept.contains("a.test"), "{kept}");
            for leak in ["SEC", "pass@", "user:"] {
                assert!(!kept.contains(leak), "a hit keeps {leak:?}: {kept}");
            }
        }
    }

    /// bn-26rd (review th-cvsov5, round 12): every `Content-Type` field is
    /// judged; a comma anywhere, or two fields, is a form that changed.
    #[test]
    fn two_fields_or_a_comma_in_a_content_type_is_a_changed_form() {
        let multi: &[u8] = b"multipart/form-data; boundary=B";
        let mp = "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\n1\r\n--B--\r\n";
        let b = boundary(true);
        let mut approved = approval(&[("safe", "1")]);
        approved.multipart = true;
        // The control: one field, read and let through.
        b.approve(approved.clone());
        let one = WireRequest {
            content_types: &[multi],
            body: WireBody::Held(mp.as_bytes()),
            ..post(b"", FORM)
        };
        assert_eq!(b.judge(&url("http://a.test/f"), &one), None);
        let hostile: [&[&[u8]]; 4] = [
            // The reviewer's one-field case.
            &[b"multipart/form-data; boundary=B; x=y, application/x-www-form-urlencoded"],
            &[b"multipart/form-data; boundary=B; note=\"a,b\""],
            // Two fields, multipart then urlencoded, and the reverse.
            &[multi, FORM],
            &[FORM, multi],
        ];
        for fields in hostile {
            b.approve(approved.clone());
            let req = WireRequest {
                content_types: fields,
                body: WireBody::Held(mp.as_bytes()),
                ..post(b"", FORM)
            };
            assert_eq!(
                b.judge(&url("http://a.test/f"), &req).as_deref(),
                Some("form-changed"),
                "{fields:?}"
            );
            assert!(super::read_form(fields, mp.as_bytes()).is_none());
        }
        // A urlencoded body under two fields.
        let two: &[&[u8]] = &[FORM, FORM];
        assert!(super::read_form(two, b"a=b").is_none());
        assert!(super::read_form(&[FORM], b"a=b").is_some());
    }

    /// bn-26rd (review th-3hxv48, round 12): 32 parameters and an 8 KiB
    /// part header block are read; one more of either is a changed form.
    #[test]
    fn the_parameter_and_part_header_caps_are_exact_for_the_guard() {
        // 32 parameters are read, 33 are not (a form type: a multipart type
        // may carry only a boundary and a charset).
        let ct = |n: usize| format!("application/x-www-form-urlencoded{}", "; p=1".repeat(n));
        let read = |ct: &str, body: &str| super::read_form(&[ct.as_bytes()], body.as_bytes());
        assert!(read(&ct(32), "a=b").is_some());
        assert!(read(&ct(33), "a=b").is_none());
        let ct = |_: usize| "multipart/form-data; boundary=B".to_owned();
        let head = |len: usize| {
            let base = "Content-Disposition: form-data; name=\"safe\"\r\nContent-Type: text/plain";
            format!(
                "--B\r\n{base}{}\r\n\r\n1\r\n--B--\r\n",
                " ".repeat(len - base.len())
            )
        };
        let max = multipart::MAX_PART_HEAD;
        assert!(read(&ct(1), &head(max)).is_some());
        assert!(read(&ct(1), &head(max + 1)).is_none());
    }

    mod gate_table {
        use super::*;
        include!("../../../teapot-core/src/sniff/hostile_bodies.in");

        /// bn-26rd round 13 (th-cvsov5): the guard reads a form or multipart
        /// body through the one gate only.
        #[test]
        fn every_hostile_type_and_body_is_a_changed_form_and_every_clean_one_is_read() {
            for (what, types, body) in hostile_bodies() {
                let fields: Vec<&[u8]> = types.iter().map(Vec::as_slice).collect();
                assert!(super::super::read_form(&fields, &body).is_none(), "{what}");
                let b = boundary(true);
                b.approve(approval(&[("password", "SECRET")]));
                let req = WireRequest {
                    content_types: &fields,
                    body: WireBody::Held(&body),
                    ..post(b"", FORM)
                };
                assert_eq!(
                    b.judge(&url("http://a.test/f"), &req).as_deref(),
                    Some("form-changed"),
                    "{what}"
                );
            }
            for (kind, (what, types, body)) in clean_bodies() {
                let fields: Vec<&[u8]> = types.iter().map(Vec::as_slice).collect();
                let read = super::super::read_form(&fields, &body);
                assert_eq!(read.is_some(), kind != CleanKind::Json, "{what}");
            }
        }
    }

    mod php_cases {
        include!("../../../teapot-core/src/sniff/php_cases.in");

        /// bn-26rd round 14 (th-1g2rmg, th-s9c2x4): the guard reads the
        /// strictest boundary and disposition only.
        /// Round 15 (th-1g2rmg): only the canonical shape is read.
        #[test]
        fn only_the_canonical_multipart_shape_is_read() {
            for (what, ct, body) in hostile_raw() {
                assert!(
                    super::super::read_form(&[ct.as_bytes()], body.as_bytes()).is_none(),
                    "{what}"
                );
            }
            for (what, ct, body, _) in real_clients() {
                assert!(
                    super::super::read_form(&[ct.as_bytes()], body.as_bytes())
                        .is_some_and(|s| s.multipart),
                    "{what}"
                );
            }
        }

        #[test]
        fn an_ambiguous_boundary_or_disposition_is_a_changed_form() {
            for (what, ct) in boundary_cases() {
                assert!(
                    super::super::read_form(&[ct.as_bytes()], NESTED_BODY.as_bytes()).is_none(),
                    "{what}"
                );
            }
            assert!(
                super::super::read_form(&[PLAIN_TYPE.as_bytes()], PLAIN_BODY.as_bytes())
                    .is_some_and(|s| s.multipart)
            );
            let ct: &[&[u8]] = &[b"multipart/form-data; boundary=B"];
            for (what, spec) in disposition_cases() {
                let body = disposition_body(&spec);
                assert!(
                    super::super::read_form(ct, body.as_bytes()).is_none(),
                    "{what}"
                );
            }
            for spec in ["name=\"otp\"", "name=otp"] {
                let body = disposition_body(spec);
                assert!(
                    super::super::read_form(ct, body.as_bytes()).is_some(),
                    "{spec}"
                );
            }
        }
    }
}
