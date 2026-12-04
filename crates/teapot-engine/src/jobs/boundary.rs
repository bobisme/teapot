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
use teapot_core::redact::RecordedUrl;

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
    /// `Content-Type`.
    pub content_type: Option<&'a [u8]>,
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
        let Some(sent) = read_form(request.content_type, body) else {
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
fn read_form(content_type: Option<&[u8]>, body: &[u8]) -> Option<Sent> {
    let ctype = String::from_utf8_lossy(content_type?).into_owned();
    let lower = ctype.to_ascii_lowercase();
    if lower.starts_with("application/x-www-form-urlencoded") {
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
        return Some(Sent {
            multipart: false,
            pairs,
        });
    }
    if lower.starts_with("multipart/form-data") {
        let at = lower.find("boundary=")?;
        let raw = ctype[at + 9..].split(';').next()?.trim().trim_matches('"');
        let pairs = read_multipart(body, raw.as_bytes())?;
        return Some(Sent {
            multipart: true,
            pairs,
        });
    }
    None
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

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// The `(name, value)` of each part of a multipart body; `None` when it is
/// malformed or has a file part.
fn read_multipart(body: &[u8], boundary: &[u8]) -> Option<Vec<(String, String)>> {
    let mut delimiter = b"--".to_vec();
    delimiter.extend_from_slice(boundary);
    let mut closing = b"\r\n".to_vec();
    closing.extend_from_slice(&delimiter);
    let mut rest = &body[find(body, &delimiter)? + delimiter.len()..];
    let mut pairs = Vec::new();
    loop {
        if rest.starts_with(b"--") {
            return Some(pairs);
        }
        rest = rest.strip_prefix(b"\r\n")?;
        let end = find(rest, &closing)?;
        let part = &rest[..end];
        rest = &rest[end + closing.len()..];
        let split = find(part, b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(&part[..split]).into_owned();
        let value = String::from_utf8_lossy(&part[split + 4..]).into_owned();
        let mut name = None;
        for line in head.split("\r\n") {
            let lower = line.to_ascii_lowercase();
            if !lower.starts_with("content-disposition:") {
                continue;
            }
            if lower.contains("filename") {
                return None;
            }
            let at = lower.find("name=\"")?;
            let tail = &line[at + 6..];
            name = Some(tail[..tail.find('"')?].to_owned());
        }
        pairs.push((newlines(&name?), newlines(&value)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(text: &str) -> Url {
        Url::parse(text).expect("url")
    }

    fn boundary(forms_all: bool) -> StateBoundary {
        StateBoundary::new(Avoid::default(), vec![], forms_all)
    }

    fn post<'a>(body: &'a [u8], ctype: &'a [u8]) -> WireRequest<'a> {
        WireRequest {
            method: b"POST",
            dest: Some(b"document"),
            mode: Some(b"navigate"),
            content_type: Some(ctype),
            body: WireBody::Held(body),
        }
    }

    fn get(dest: &[u8]) -> WireRequest<'_> {
        WireRequest {
            method: b"GET",
            dest: Some(dest),
            mode: Some(b"cors"),
            content_type: None,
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
                content_type: Some(FORM),
                body: WireBody::Held(b"q=x"),
            };
            assert_eq!(b.judge(&u, &req).as_deref(), Some("post-form"));
        }
        // Missing headers fail closed.
        let req = WireRequest {
            method: b"POST",
            dest: None,
            mode: None,
            content_type: Some(FORM),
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
            content_type: Some(b"text/plain"),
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
}
