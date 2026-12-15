//! Where `params discover` puts its candidates (bn-2bvs), sans-io.
//!
//! The slot of each class in the reference request, the names it already has (never
//! overwritten), the names no candidate header may have, what a candidate
//! adds, the room a batch has, and the edits of one probe.
//!
//! | Class | Slot | Needs |
//! |---|---|---|
//! | `query` | the target's query (`Edit::Query`) | nothing |
//! | `body` | a urlencoded field (`Edit::Form`) or a top-level JSON member (`Edit::JsonAdd`) | a whole body of that type |
//! | `header` | a request header (`Edit::Header`) | nothing |
//! | `cookie` | a pair of the `Cookie` header (`Edit::Cookie`) | nothing |
//!
//! A body of any other type (multipart, XML, text, none), or a JSON body
//! that is not an object, refuses the body class: a field is never added to
//! a body that was not of that type.
//!
//! # Room
//!
//! A batch adds at most [`plan::MAX_BATCH_BYTES`]. A query batch also keeps
//! the start line under the codec's own limit
//! (`codec::limits::DEFAULT_MAX_START_LINE_BYTES`), a header or cookie batch
//! the head under `DEFAULT_MAX_HEAD_BYTES` and `DEFAULT_MAX_HEADER_LINES`,
//! each with a margin for what the session sender adds.

use std::collections::BTreeSet;

use teapot_core::codec::limits::{
    DEFAULT_MAX_HEAD_BYTES, DEFAULT_MAX_HEADER_LINES, DEFAULT_MAX_START_LINE_BYTES,
};
use teapot_core::codec::serialize::{FRAMING_HEADERS, HOP_BY_HOP};
use teapot_core::edit::{Edit, EditList, JsonPath, Segment};
use teapot_core::flow::{Headers, Request};
use teapot_core::param_candidates::Candidate;
use teapot_core::points::PointClass;
use teapot_core::redact::percent_decode;

use super::plan;

/// Bytes kept free in the start line for what the sender may change.
const LINE_MARGIN: usize = 256;
/// Bytes kept free in the head for the session's own headers and cookies.
const HEAD_MARGIN: usize = 2048;
/// Header lines kept free for the same.
const LINES_MARGIN: usize = 16;

/// Where a class's candidates go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// A query parameter.
    Query,
    /// A field of a urlencoded body.
    Form,
    /// A member of a JSON object body.
    Json,
    /// A request header.
    Header,
    /// A cookie.
    Cookie,
}

impl Slot {
    /// The word in the result.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Form => "form",
            Self::Json => "json",
            Self::Header => "header",
            Self::Cookie => "cookie",
        }
    }
}

/// Why a class cannot be run on this request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    /// The reason word.
    pub reason: &'static str,
    /// In words.
    pub message: &'static str,
}

/// Refusal reason words.
pub mod refusals {
    /// The body class on a request with no body.
    pub const NO_BODY: &str = "no-body";
    /// The body class on a body that is not urlencoded or JSON.
    pub const UNSUPPORTED_BODY: &str = "unsupported-body";
    /// A JSON body that is not an object, or does not parse.
    pub const JSON_NOT_OBJECT: &str = "json-not-object";
    /// No room left in the request for one candidate.
    pub const NO_ROOM: &str = "no-room";
    /// A class `params discover` does not take.
    pub const UNSUPPORTED_CLASS: &str = "unsupported-class";
    /// The edit language cannot build a probe of the class: a coded body
    /// that does not decode, or does not decode whole, among others.
    pub const UNEDITABLE_BODY: &str = "uneditable-body";
    /// A probe of the class cannot be built for another reason.
    pub const UNBUILDABLE: &str = "unbuildable";
    /// The cookie class with a named or anonymous session: the session
    /// replaces the whole `Cookie` field, so no candidate would be sent.
    pub const SESSION_OWNS_COOKIES: &str = "session-owns-cookies";
    /// The cookie class on a host a clearance record is active for: the
    /// record sets cookies of its own names on every send there.
    pub const CLEARANCE_OWNS_COOKIES: &str = "clearance-owns-cookies";
}

fn essence(headers: &Headers) -> Option<String> {
    let value = headers.get(b"content-type")?;
    let text = String::from_utf8_lossy(value);
    Some(
        text.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase(),
    )
}

/// The slot of `class` in `request`, whose decoded body is `body` (`None`
/// for no body).
///
/// # Errors
///
/// [`Refusal`] for the body class on a body it cannot take.
pub fn slot(class: PointClass, request: &Request, body: Option<&[u8]>) -> Result<Slot, Refusal> {
    match class {
        PointClass::Query => Ok(Slot::Query),
        PointClass::Header => Ok(Slot::Header),
        PointClass::Cookie => Ok(Slot::Cookie),
        PointClass::Body => {
            let Some(body) = body.filter(|b| !b.is_empty()) else {
                return Err(Refusal {
                    reason: refusals::NO_BODY,
                    message: "the request has no body: body fields are added only to a urlencoded or JSON body it already has",
                });
            };
            let media = essence(&request.headers).unwrap_or_default();
            if media == "application/x-www-form-urlencoded" {
                return Ok(Slot::Form);
            }
            if media.ends_with("/json") || media.ends_with("+json") {
                return match serde_json::from_slice::<serde_json::Value>(body) {
                    Ok(serde_json::Value::Object(_)) => Ok(Slot::Json),
                    _ => Err(Refusal {
                        reason: refusals::JSON_NOT_OBJECT,
                        message: "the JSON body is not an object, so it has no member to add beside",
                    }),
                };
            }
            Err(Refusal {
                reason: refusals::UNSUPPORTED_BODY,
                message: "the body is neither application/x-www-form-urlencoded nor JSON (its Content-Type says which): body fields are added only to one of those",
            })
        }
        PointClass::Path | PointClass::Ambient => Err(Refusal {
            reason: refusals::UNSUPPORTED_CLASS,
            message: "only query, body, header and cookie take hidden names",
        }),
    }
}

fn target(request: &Request) -> &[u8] {
    request
        .line
        .as_ref()
        .map_or(&[][..], |l| l.target.as_bytes())
}

fn pair_names(text: &[u8], out: &mut BTreeSet<String>) {
    for pair in text.split(|&b| b == b'&') {
        let name = pair.split(|&b| b == b'=').next().unwrap_or_default();
        out.insert(String::from_utf8_lossy(&percent_decode(name, true)).into_owned());
    }
}

/// The names `slot` already has in `request` (and `body`, decoded).
///
/// With `fixed` (what the session sends): a candidate with one of them is never
/// sent, so no existing value is overwritten. Header names are lower case;
/// the others exact (query and form names percent-decoded).
#[must_use]
pub fn existing(
    slot: Slot,
    request: &Request,
    body: Option<&[u8]>,
    fixed: &[String],
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    match slot {
        Slot::Query => {
            let t = target(request);
            let t = t.split(|&b| b == b'#').next().unwrap_or_default();
            if let Some(at) = t.iter().position(|&b| b == b'?') {
                pair_names(&t[at + 1..], &mut out);
            }
        }
        Slot::Form => pair_names(body.unwrap_or_default(), &mut out),
        Slot::Json => {
            if let Ok(serde_json::Value::Object(map)) =
                serde_json::from_slice::<serde_json::Value>(body.unwrap_or_default())
            {
                out.extend(map.keys().cloned());
            }
        }
        Slot::Header => {
            for h in &request.headers {
                out.insert(String::from_utf8_lossy(h.name()).to_ascii_lowercase());
            }
            out.extend(fixed.iter().map(|n| n.to_ascii_lowercase()));
            return out;
        }
        Slot::Cookie => {
            for value in request.headers.get_all(b"cookie") {
                for pair in value.split(|&b| b == b';') {
                    let name = pair.split(|&b| b == b'=').next().unwrap_or_default();
                    out.insert(String::from_utf8_lossy(name.trim_ascii()).into_owned());
                }
            }
        }
    }
    out.extend(fixed.iter().cloned());
    out
}

/// Whether `name` already is in the slot (`existing` gave `have`).
#[must_use]
pub fn is_existing(slot: Slot, have: &BTreeSet<String>, name: &str) -> bool {
    if slot == Slot::Header {
        have.contains(&name.to_ascii_lowercase())
    } else {
        have.contains(name)
    }
}

/// Whether a header of this name is never added: a hop-by-hop header
/// (`codec::serialize::HOP_BY_HOP`) or one that says where the request goes
/// or how its body is framed (`FRAMING_HEADERS`), any case.
#[must_use]
pub fn refused_header(name: &str) -> bool {
    let lower = name.as_bytes();
    HOP_BY_HOP
        .iter()
        .chain(FRAMING_HEADERS)
        .any(|h| lower.eq_ignore_ascii_case(h))
}

/// Why a candidate is not sent ([`screen`]), as the result names it.
pub mod skips {
    /// A hop-by-hop or framing header ([`super::refused_header`]).
    pub const FRAMING: &str = "framing-header";
    /// Browser identity a clearance record sets on a send to a cleared host
    /// (`User-Agent`, `Sec-CH-UA`, `Sec-CH-UA-*`): the marker could be
    /// replaced there.
    pub const CLEARANCE_IDENTITY: &str = "clearance-identity";
    /// The session sends it (a header or cookie of the session).
    pub const SESSION: &str = "session";
    /// The request has it there already: its value is never overwritten.
    pub const EXISTING: &str = "existing";
    /// Alone over the room a batch has.
    pub const TOO_LARGE: &str = "too-large";
}

/// [`screen`]'s answer: the candidates to send, in their order, with their
/// costs, and each one left out with its reason ([`skips`]).
#[derive(Debug)]
pub struct Screened<'a> {
    /// The candidates to send.
    pub kept: Vec<&'a Candidate>,
    /// [`cost`] of each kept one.
    pub costs: Vec<usize>,
    /// Each one left out: its reason and name, in candidate order.
    pub skipped: Vec<(&'static str, &'a str)>,
}

/// Which `candidates` go in `slot`, and why each other one is left out.
///
/// Never a framing or hop-by-hop header, a header a clearance record sets,
/// a name the session sends (`fixed`), a name the request has there
/// (`have`, from [`existing`]) or one over `room` bytes alone. So no hook of the send changes a candidate's value:
/// the session's cookies and headers (`fixed`), the clearance identity, and
/// CSRF tracking (each probe's names are `set_by_caller`).
#[must_use]
pub fn screen<'a>(
    slot: Slot,
    candidates: impl IntoIterator<Item = &'a Candidate>,
    have: &BTreeSet<String>,
    fixed: &BTreeSet<String>,
    room: usize,
) -> Screened<'a> {
    let mut out = Screened {
        kept: Vec::new(),
        costs: Vec::new(),
        skipped: Vec::new(),
    };
    for c in candidates {
        let name = c.name.as_str();
        let cost = cost(slot, name);
        let skip = if slot == Slot::Header && refused_header(name) {
            Some(skips::FRAMING)
        } else if slot == Slot::Header
            && teapot_core::session::is_clearance_identity_header(name.as_bytes())
        {
            Some(skips::CLEARANCE_IDENTITY)
        } else if is_existing(slot, fixed, name) {
            Some(skips::SESSION)
        } else if is_existing(slot, have, name) {
            Some(skips::EXISTING)
        } else if cost > room {
            Some(skips::TOO_LARGE)
        } else {
            None
        };
        if let Some(reason) = skip {
            out.skipped.push((reason, name));
        } else {
            out.kept.push(c);
            out.costs.push(cost);
        }
    }
    out
}

/// What one candidate adds to the request, at most.
#[must_use]
pub const fn cost(slot: Slot, name: &str) -> usize {
    let n = name.len();
    let m = plan::MARKER_LEN;
    match slot {
        // `&name=marker`, the name percent-encoded at worst.
        Slot::Query | Slot::Form => 3 * n + m + 2,
        // `, "name": "marker"`, every byte of the name escaped at worst.
        Slot::Json => 2 * n + m + 8,
        // `Name: marker\r\n`.
        Slot::Header => n + m + 4,
        // `; name=marker`.
        Slot::Cookie => n + m + 3,
    }
}

fn start_line(request: &Request) -> usize {
    request
        .line
        .as_ref()
        .map_or(0, |l| l.method.as_bytes().len() + l.target.as_bytes().len())
        + " HTTP/1.1\r\n ".len()
}

fn head(request: &Request) -> usize {
    start_line(request)
        + request
            .headers
            .iter()
            .map(|h| h.name().len() + h.value().len() + 4)
            .sum::<usize>()
        + 2
}

/// The room one batch of `slot` has in `request`: added bytes and names.
#[must_use]
pub fn room(slot: Slot, request: &Request, batch: usize) -> (usize, usize) {
    let bytes = match slot {
        Slot::Query => {
            DEFAULT_MAX_START_LINE_BYTES.saturating_sub(start_line(request) + LINE_MARGIN)
        }
        Slot::Header | Slot::Cookie => {
            DEFAULT_MAX_HEAD_BYTES.saturating_sub(head(request) + HEAD_MARGIN)
        }
        Slot::Form | Slot::Json => plan::MAX_BATCH_BYTES,
    }
    .min(plan::MAX_BATCH_BYTES);
    let names = if slot == Slot::Header {
        DEFAULT_MAX_HEADER_LINES
            .saturating_sub(request.headers.len() + LINES_MARGIN)
            .min(batch)
    } else {
        batch
    };
    (bytes, names)
}

/// The edit that adds `name` with `marker` in `slot`.
#[must_use]
pub fn edit(slot: Slot, name: &str, marker: &str) -> Edit {
    let name = name.to_owned();
    let value = marker.to_owned();
    match slot {
        Slot::Query => Edit::Query { name, value },
        Slot::Form => Edit::Form { name, value },
        Slot::Json => Edit::JsonAdd {
            path: JsonPath::new(vec![Segment::Key(name)]),
            value: serde_json::Value::String(value),
        },
        Slot::Header => Edit::Header {
            name,
            value: Some(value),
        },
        Slot::Cookie => Edit::Cookie { name, value },
    }
}

/// The edits of one probe: `names`, each with `marker`. `None` past the
/// edit language's bound (never with a batch of at most
/// [`plan::MAX_BATCH`]).
#[must_use]
pub fn edits<'a>(
    slot: Slot,
    names: impl IntoIterator<Item = &'a str>,
    marker: &str,
) -> Option<EditList> {
    let mut list = EditList::new();
    for name in names {
        list.push(edit(slot, name, marker)).ok()?;
    }
    Some(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use teapot_core::edit::ApplyOptions;
    use teapot_core::flow::{HttpVersion, RequestLine, Timing, WireBytes};

    fn request(method: &str, target: &str, headers: &[(&str, &str)]) -> Request {
        let mut h = Headers::new();
        for (n, v) in headers {
            h.push(*n, *v);
        }
        Request {
            line: Some(RequestLine {
                method: method.into(),
                target: target.into(),
                version: HttpVersion::Http11,
            }),
            headers: h,
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing: Timing::starting(time::OffsetDateTime::from_unix_timestamp(0).expect("a time")),
        }
    }

    /// Every framing and hop-by-hop name is screened out, whatever its
    /// source or case; the clearance identity, the session's and the
    /// request's own names too.
    #[test]
    fn screening_never_keeps_a_framing_header_or_an_existing_name() {
        use teapot_core::param_candidates::{Budget, Harvest};
        use teapot_core::shape::Location;
        let mut harvest = Harvest::new(&[PointClass::Header], Budget::default()).expect("harvest");
        let observed = [
            "Connection",
            "host",
            "Transfer-Encoding",
            "CONTENT-LENGTH",
            "te",
            "Upgrade",
            "Proxy-Authorization",
            "X-Tenant",
            "X-Api-Key",
            "X-Zz-Fresh",
            "User-Agent",
            "sec-ch-ua",
            "Sec-CH-UA-Platform",
        ];
        for name in observed {
            harvest.observe(Location::Header, name);
        }
        let set = harvest.scripts().finish();
        let r = request("GET", "/p", &[("Host", "h"), ("X-Tenant", "a")]);
        let fixed: BTreeSet<String> = ["x-api-key".to_owned()].into();
        let have = existing(Slot::Header, &r, None, &["X-Api-Key".to_owned()]);
        let got = screen(
            Slot::Header,
            set.of(PointClass::Header),
            &have,
            &fixed,
            plan::MAX_BATCH_BYTES,
        );
        let kept: Vec<&str> = got.kept.iter().map(|c| c.name.as_str()).collect();
        for name in kept.iter().copied() {
            assert!(!refused_header(name), "{name} kept");
        }
        assert!(
            kept.iter().any(|n| n.eq_ignore_ascii_case("X-Zz-Fresh")),
            "{kept:?}"
        );
        assert!(!kept.iter().any(|n| n.eq_ignore_ascii_case("x-tenant")));
        assert!(!kept.iter().any(|n| n.eq_ignore_ascii_case("x-api-key")));
        let reason_of = |want: &str| {
            got.skipped
                .iter()
                .find(|(_, n)| n.eq_ignore_ascii_case(want))
                .map(|(r, _)| *r)
        };
        for name in &observed[..7] {
            assert_eq!(reason_of(name), Some(skips::FRAMING), "{name}");
        }
        assert_eq!(reason_of("X-Tenant"), Some(skips::EXISTING));
        assert_eq!(reason_of("X-Api-Key"), Some(skips::SESSION));
        for name in &observed[10..] {
            assert_eq!(reason_of(name), Some(skips::CLEARANCE_IDENTITY), "{name}");
        }
        assert_eq!(got.costs.len(), got.kept.len());
        // A name alone over the room is left out.
        let tight = screen(Slot::Header, set.of(PointClass::Header), &have, &fixed, 4);
        assert_eq!(tight.kept, Vec::<&Candidate>::new());
        assert!(tight.skipped.iter().any(|(r, _)| *r == skips::TOO_LARGE));
    }

    #[test]
    fn framing_and_hop_by_hop_headers_are_refused_in_any_case() {
        for name in [
            "Host",
            "content-length",
            "Transfer-Encoding",
            "CONNECTION",
            "Keep-Alive",
            "TE",
            "Trailer",
            "Upgrade",
            "Proxy-Connection",
            "Proxy-Authorization",
            "Expect",
            "Content-Type",
            "Content-Encoding",
            "Cookie",
        ] {
            assert!(refused_header(name), "{name}");
        }
        for name in ["X-Debug", "X-Forwarded-Host", "Accept-Version", "X-Host"] {
            assert!(!refused_header(name), "{name}");
        }
    }

    #[test]
    fn the_body_class_takes_only_a_form_or_a_json_object() {
        let form = request(
            "POST",
            "/s",
            &[("Content-Type", "application/x-www-form-urlencoded")],
        );
        assert_eq!(
            slot(PointClass::Body, &form, Some(b"q=tea")),
            Ok(Slot::Form)
        );
        let json = request(
            "POST",
            "/s",
            &[("Content-Type", "application/json; charset=utf-8")],
        );
        assert_eq!(
            slot(PointClass::Body, &json, Some(br#"{"q":"tea"}"#)),
            Ok(Slot::Json)
        );
        let refused = |r: &Request, body: Option<&[u8]>| {
            slot(PointClass::Body, r, body).err().map(|e| e.reason)
        };
        assert_eq!(
            refused(&json, Some(b"[1,2]")),
            Some(refusals::JSON_NOT_OBJECT)
        );
        assert_eq!(refused(&form, None), Some(refusals::NO_BODY));
        let multipart = request(
            "POST",
            "/s",
            &[("Content-Type", "multipart/form-data; boundary=x")],
        );
        assert_eq!(
            refused(&multipart, Some(b"--x--")),
            Some(refusals::UNSUPPORTED_BODY)
        );
        let xml = request("POST", "/s", &[("Content-Type", "application/xml")]);
        assert_eq!(
            refused(&xml, Some(b"<a/>")),
            Some(refusals::UNSUPPORTED_BODY)
        );
        // Bytes that look like a form under another type are not a form.
        let text = request("POST", "/s", &[("Content-Type", "text/plain")]);
        assert_eq!(
            refused(&text, Some(b"q=tea")),
            Some(refusals::UNSUPPORTED_BODY)
        );
    }

    #[test]
    fn existing_names_are_found_in_every_slot() {
        let r = request(
            "GET",
            "/r?period=daily&de%62ug=1#frag",
            &[("X-Tenant", "a"), ("Cookie", "theme=dark; sid=1")],
        );
        let query = existing(Slot::Query, &r, None, &[]);
        assert!(
            query.contains("period") && query.contains("debug"),
            "{query:?}"
        );
        let header = existing(Slot::Header, &r, None, &["X-Api-Key".to_owned()]);
        assert!(is_existing(Slot::Header, &header, "X-TENANT"));
        assert!(is_existing(Slot::Header, &header, "x-api-key"));
        let cookie = existing(Slot::Cookie, &r, None, &[]);
        assert!(
            cookie.contains("theme") && cookie.contains("sid"),
            "{cookie:?}"
        );
        let form = existing(Slot::Form, &r, Some(b"q=tea&ad+min=1"), &[]);
        assert!(form.contains("q") && form.contains("ad min"), "{form:?}");
        let json = existing(Slot::Json, &r, Some(br#"{"q":"tea","n":{"admin":1}}"#), &[]);
        assert_eq!(json.iter().collect::<Vec<_>>(), ["n", "q"]);
    }

    #[test]
    fn a_probe_adds_beside_existing_values_and_changes_none() {
        let r = request(
            "GET",
            "/r?period=weekly",
            &[("Host", "h"), ("Cookie", "theme=dark")],
        );
        for (slot, name) in [
            (Slot::Query, "debug"),
            (Slot::Header, "X-Debug"),
            (Slot::Cookie, "debug"),
        ] {
            let list = edits(slot, [name], "tpmarker0001").expect("edits");
            let edited = list
                .apply(&r, None, &ApplyOptions::default())
                .expect("apply");
            let target = String::from_utf8_lossy(
                edited
                    .request
                    .line
                    .as_ref()
                    .expect("line")
                    .target
                    .as_bytes(),
            )
            .into_owned();
            assert!(target.starts_with("/r?period=weekly"), "{target}");
            let cookie = edited
                .request
                .headers
                .get(b"cookie")
                .map_or_else(String::new, |v| String::from_utf8_lossy(v).into_owned());
            assert!(cookie.starts_with("theme=dark"), "{cookie}");
            match slot {
                Slot::Query => assert_eq!(target, "/r?period=weekly&debug=tpmarker0001"),
                Slot::Header => {
                    assert_eq!(
                        edited.request.headers.get(b"x-debug"),
                        Some(&b"tpmarker0001"[..])
                    );
                }
                _ => assert_eq!(cookie, "theme=dark; debug=tpmarker0001"),
            }
        }
        let mut json = request("POST", "/s", &[("Content-Type", "application/json")]);
        json.body = Some(teapot_core::flow::Body::complete_bytes(
            br#"{"q":"tea"}"#.to_vec(),
        ));
        let list = edits(Slot::Json, ["admin"], "tpmarker0001").expect("edits");
        let edited = list
            .apply(&json, Some(br#"{"q":"tea"}"#), &ApplyOptions::default())
            .expect("apply");
        let body: serde_json::Value =
            serde_json::from_slice(edited.body().expect("a body")).expect("json");
        assert_eq!(
            body,
            serde_json::json!({"q": "tea", "admin": "tpmarker0001"})
        );
    }

    #[test]
    fn room_keeps_the_codec_limits() {
        let long = format!("/r?{}", "a".repeat(DEFAULT_MAX_START_LINE_BYTES - 300));
        let r = request("GET", &long, &[]);
        let (bytes, _) = room(Slot::Query, &r, 32);
        assert!(bytes < cost(Slot::Query, "debug"), "{bytes}");
        let short = request("GET", "/r", &[]);
        assert_eq!(room(Slot::Query, &short, 32), (plan::MAX_BATCH_BYTES, 32));
        let mut many = Vec::new();
        for i in 0..(DEFAULT_MAX_HEADER_LINES - 20) {
            many.push((format!("X-H{i}"), "1".to_owned()));
        }
        let pairs: Vec<(&str, &str)> = many.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let r = request("GET", "/r", &pairs);
        assert_eq!(room(Slot::Header, &r, 32).1, 4);
    }
}
