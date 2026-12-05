//! Checks on insertion points for arbitrary requests (bn-2iui), shared by the
//! property tests (`tests/points_props.rs`) and the `points` fuzz target
//! (`fuzz/fuzz_targets/points.rs`, which includes this file), so what the
//! fuzzer breaks, `cargo test -p teapot-core --test points_props` breaks the
//! same way.
//!
//! What is checked, on any bytes:
//!
//! * **Extraction** never panics, is deterministic, gives at most
//!   `MAX_POINTS` points with unique ids, each id bounded, printable ASCII,
//!   parsing back to itself, and chosen by exactly the `--at` spec of its own
//!   text (so `points list` output can be pasted into `--at`).
//! * **Writing** a payload at any point never panics; a written outcome has an
//!   edited request, a skipped one a reason, never both; the written request
//!   serialises and the codec reads it back; re-extraction stays within the
//!   cap.
//! * **Round trip**: writing a point's own value back gives a request with
//!   the same points and values. Writing a plain text payload at a point of a
//!   flat location gives a request whose point of the same id holds it.
//! * **Host**: a written request reaches the next hop with the `Host`
//!   headers it had (a write at `Host` excepted); a request whose
//!   absolute-form target names another host than its one `Host` says (or
//!   has none, or two) is written at no point, `Host` included, with
//!   `host-from-target`, and its extraction says so (bn-2j4o).
//! * **Independence**: a write at one point never changes another point's
//!   id (the points that hold or lie inside the written one, and path
//!   segments, which a `/` in the payload can add, excepted).
//! * **Selection** by `--at` text never panics; what it chooses is a subset
//!   of the points, within the limit, each once, in order.
//! * **Templates** parse or give a typed error; the defaults render to the
//!   text without its markers; one position at a time writes exactly.
//!
//! Everything here must stay free of `unwrap`, and bounded: a few writes per
//! request, not one per point.

#![allow(
    dead_code,
    reason = "each includer (the property tests, the fuzz target) uses a part"
)]

use std::collections::BTreeSet;

use teapot_core::codec::head::{Feed, HeadParser, MessageKind};
use teapot_core::codec::limits::Limits;
use teapot_core::codec::serialize::{NextHop, Persistence};
use teapot_core::flow::{Body, Request, Timing};
use teapot_core::points::nested;
use teapot_core::points::spec::{self, Spec, Template};
use teapot_core::points::write::{
    self, Markers, SkipReason, Source, Status, Weave, write, write_selected,
};
use teapot_core::points::{
    Extraction, Location, MAX_ID_LEN, MAX_POINT_VALUE, MAX_POINTS, Note, Options, Parts, Point,
    PointId, extract,
};
use time::OffsetDateTime;

/// Most points written to per request: the writes are the costly part (each
/// re-parses and re-extracts), and the points are chosen across the list.
pub const MAX_WRITES: usize = 10;

/// A captured request and its body (the bytes after the head), as the codec
/// holds them; `None` when the head does not parse.
pub fn captured(raw: &[u8]) -> Option<(Request, Vec<u8>)> {
    let mut parser = HeadParser::new(MessageKind::Request, Limits::default());
    let Feed::Done(done) = parser.feed(raw) else {
        return None;
    };
    let consumed = done.consumed;
    let head = done.event.as_head().cloned()?;
    let mut request = head.into_request(Timing::starting(OffsetDateTime::UNIX_EPOCH));
    let body = raw.get(consumed..).unwrap_or_default().to_vec();
    if !body.is_empty() {
        request.body = Some(Body::complete_bytes(body.clone()));
    }
    Some((request, body))
}

/// What a case does beyond the request bytes.
#[derive(Debug, Clone, Copy, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "one flag per bit of the fuzz control byte"
)]
pub struct Flags {
    /// Write inside JWT payloads.
    pub jwt: bool,
    /// A session cookie `sid` (its point is ambient).
    pub session: bool,
    /// Hostile header names in the configured list.
    pub hostile_headers: bool,
    /// Weave a marker into every write.
    pub marker: Option<Weave>,
    /// Drop the request line (a request that did not parse).
    pub no_line: bool,
}

impl Flags {
    /// From one byte (the fuzz target's control byte).
    pub const fn from_control(control: u8) -> Self {
        Self {
            jwt: control & 1 != 0,
            session: control & 2 != 0,
            hostile_headers: control & 4 != 0,
            marker: match (control >> 3) & 7 {
                1 => Some(Weave::Alone),
                2 => Some(Weave::Prefix),
                3 => Some(Weave::Suffix),
                4 => Some(Weave::Surround),
                5 => Some(Weave::Placeholder),
                _ => None,
            },
            no_line: control & 0x40 != 0,
        }
    }
}

fn options(flags: Flags) -> Options {
    let mut o = Options {
        headers: vec!["User-Agent".into(), "X-Api".into(), "Referer".into()],
        session_cookies: if flags.session {
            vec!["sid".into()]
        } else {
            Vec::new()
        },
    };
    if flags.hostile_headers {
        o.headers.extend([
            String::new(),
            "x y".into(),
            "X-Api".into(),
            "\r\nHost".into(),
            "é".into(),
            "a".repeat(300),
        ]);
    }
    o
}

/// A payload that any location carries as it is: printable ASCII, no space
/// at either end (an HTTP header trims it), none of the bytes that make a
/// JSON number, boolean or null (those are written as that scalar).
fn plain(payload: &[u8]) -> bool {
    !payload.is_empty()
        && payload.len() <= 64
        // `%` and `+` go in as given (never escaped, by design: a payload
        // that is already encoded stays so), so they are read back decoded.
        && payload
            .iter()
            .all(|b| ((0x21..0x7f).contains(b) || *b == b' ') && !matches!(b, b'%' | b'+'))
        && payload.first() != Some(&b' ')
        && payload.last() != Some(&b' ')
}

/// The checks on the points of one extraction. Returns the extraction.
pub fn check_extraction(request: &Request, body: &[u8], options: &Options) -> Extraction {
    let found = extract(&Parts::of(request, body), options);
    assert_eq!(
        extract(&Parts::of(request, body), options),
        found,
        "extraction is not deterministic"
    );
    assert!(
        found.points.len() <= MAX_POINTS,
        "{} points, cap {MAX_POINTS}",
        found.points.len()
    );
    let mut notes = found.notes.clone();
    notes.sort();
    notes.dedup();
    assert_eq!(notes, found.notes, "notes are not sorted and unique");
    if found.points.len() == MAX_POINTS {
        // At the cap nothing says more was left out unless a note does; a
        // request with exactly the cap is allowed, so no assertion here.
        let _ = Note::Cap;
    }
    let mut seen = BTreeSet::new();
    for point in &found.points {
        let id = point.id.as_str();
        assert!(seen.insert(id.to_owned()), "duplicate point id {id}");
        assert!(id.len() <= MAX_ID_LEN, "id of {} bytes", id.len());
        assert!(
            id.bytes().all(|b| (0x21..0x7f).contains(&b)),
            "id is not printable ASCII without space: {id:?}"
        );
        assert_eq!(
            id.parse::<PointId>().as_ref(),
            Ok(&point.id),
            "id does not parse back: {id}"
        );
        assert!(
            point.value.len() <= MAX_POINT_VALUE,
            "value of {} bytes",
            point.value.len()
        );
        assert!(
            nested::depth(&point.address) <= nested::MAX_NESTED_DEPTH,
            "a chain deeper than the limit: {id}"
        );
        assert_eq!(
            point.id,
            PointId::of(point.location, &point.address),
            "the id is not made of the location and address"
        );
        if let Some(span) = &point.span
            && let Some(part) = span_part(request, body, span.part)
        {
            assert!(
                span.start <= span.end && span.end <= part.len(),
                "span {span:?} outside its part of {} bytes ({id})",
                part.len()
            );
        }
    }
    // Every id, pasted into --at, chooses exactly that point.
    let selected_by_own_id = |point: &Point| {
        let spec = Spec::parse(point.id.as_str()).unwrap_or_else(|e| {
            panic!("the id {} is not an --at spec: {e}", point.id);
        });
        let chosen = spec::select(&found.points, &[spec], spec::MAX_SELECTED).unwrap_or_else(|e| {
            panic!("the id {} chooses nothing: {e}", point.id);
        });
        assert_eq!(
            chosen.iter().map(|p| &p.id).collect::<Vec<_>>(),
            vec![&point.id],
            "the id's own spec chooses other points"
        );
    };
    // Bounded: the check is quadratic, so look at a spread of points.
    for point in spread(&found.points, 24) {
        selected_by_own_id(point);
    }
    found
}

/// The bytes of a request part a span refers to, when it is one the request
/// holds (the target or the body; the others are not checked).
fn span_part<'a>(
    request: &'a Request,
    body: &'a [u8],
    part: teapot_core::points::Part,
) -> Option<&'a [u8]> {
    match part {
        teapot_core::points::Part::Body => Some(body),
        teapot_core::points::Part::Query => {
            let target = request.line.as_ref()?.target.0.as_slice();
            let q = target.iter().position(|&b| b == b'?')?;
            Some(&target[q + 1..])
        }
        _ => None,
    }
}

/// At most `n` items spread evenly over `items`, first and last included.
fn spread<T>(items: &[T], n: usize) -> impl Iterator<Item = &T> {
    let len = items.len();
    let take = len.min(n);
    (0..take).filter_map(move |i| {
        let at = if take <= 1 {
            0
        } else {
            i * (len - 1) / (take - 1)
        };
        items.get(at)
    })
}

fn wire_of(edited: &teapot_core::edit::Edited) -> Option<Vec<u8>> {
    wire_result(edited).ok()
}

fn wire_result(edited: &teapot_core::edit::Edited) -> Result<Vec<u8>, String> {
    edited
        .to_wire(NextHop::Origin, Persistence::KeepAlive)
        .map(|w| w.bytes)
        .map_err(|e| e.to_string())
}

/// A request has a framing the body is not simply "the rest" of: chunked,
/// or no `Content-Length` where a body follows. Also false when the request
/// as captured does not serialise (a hostile header name the codec read with
/// an anomaly): then no edit of it can, and that is not the writer's doing.
fn simple_body(request: &Request, body: &[u8]) -> bool {
    if request.headers.contains(b"transfer-encoding") {
        return false;
    }
    // A target that is not origin-form or http(s) absolute-form (a codec
    // anomaly: `GET \x85/x`) is read as a path whose first segment can be
    // written into something that looks like another form (`a:b/x` is
    // absolute-form), and the serialiser then refuses it with a typed error
    // (`TargetNotRewritable`) instead of sending it. Not the writer's to
    // prevent: noted in the bn-2iui report.
    let Some(line) = request.line.as_ref() else {
        return false;
    };
    let target = line.target.as_bytes().to_ascii_lowercase();
    if !(target.starts_with(b"/")
        || target.starts_with(b"http://")
        || target.starts_with(b"https://"))
    {
        return false;
    }
    let supplied =
        (!request.headers.contains(b"content-encoding") && !body.is_empty()).then_some(body);
    // Any edit re-writes the head, so the probe is an edit that changes
    // nothing that matters: a header added.
    let mut probe = teapot_core::edit::EditList::new();
    let Ok(edit) = teapot_core::edit::parse::parse_header("X-Probe: 1") else {
        return false;
    };
    if probe.push(edit).is_err() {
        return false;
    }
    let options = teapot_core::edit::ApplyOptions::default();
    // The request as it is must serialise too (a header line with no colon
    // does not), and so with the probe added.
    teapot_core::edit::EditList::new()
        .apply(request, supplied, &options)
        .is_ok_and(|e| wire_of(&e).is_some())
        && probe
            .apply(request, supplied, &options)
            .is_ok_and(|e| wire_of(&e).is_some())
}

/// Writes `payload` at a spread of points of the request and checks every
/// outcome (module docs).
pub fn check_writes(
    request: &Request,
    body: &[u8],
    found: &Extraction,
    payload: &[u8],
    flags: Flags,
) {
    let opts = options(flags);
    let write_options = write::Options {
        jwt: flags.jwt,
        raw: false,
    };
    let src = Source::new(request, body, &found.points);
    let ids: BTreeSet<&str> = found.points.iter().map(|p| p.id.as_str()).collect();
    let mut markers = flags.marker.map(|weave| Markers::new(7, weave));
    let sendable = simple_body(request, body);
    for point in spread(&found.points, MAX_WRITES) {
        // The payload as asked.
        let outcome = write(&src, point, payload, &write_options, markers.as_mut());
        assert_eq!(outcome.report.point, point.id);
        assert_eq!(outcome.report.payload_len, payload.len());
        assert_eq!(
            outcome.written(),
            outcome.report.status == Status::Written,
            "edited request and status disagree at {}",
            point.id
        );
        assert_eq!(
            outcome.report.skip.is_some(),
            outcome.report.status == Status::Skipped,
            "skip reason and status disagree at {}",
            point.id
        );
        assert_eq!(
            outcome.report.marker.is_some(),
            flags.marker.is_some() && outcome.written(),
            "marker and status disagree at {}",
            point.id
        );
        if request.line.is_none() {
            assert!(
                !outcome.written(),
                "a request with no line was written at {}",
                point.id
            );
        }
        check_host_refusal(request, point, &outcome);
        if let Some(edited) = &outcome.edited
            && sendable
        {
            let wire = wire_result(edited).unwrap_or_else(|e| {
                panic!(
                    "a written request at {} does not serialise: {e} (notes {:?})",
                    point.id, outcome.report.notes
                )
            });
            if let Some((again, again_body)) = captured(&wire) {
                if !is_host_point(point) {
                    assert_eq!(
                        hosts(&again),
                        hosts(request),
                        "writing at {} changed the Host headers sent\nwritten:\n{}",
                        point.id,
                        String::from_utf8_lossy(&wire)
                    );
                }
                let again_found = extract(&Parts::of(&again, &again_body), &opts);
                assert!(again_found.points.len() <= MAX_POINTS);
                if flags.marker.is_none() {
                    // An undeclared body is sniffed: the payload can change
                    // what it is read as, so only a declared type (or no
                    // body) promises the other points stay.
                    let stable = body.is_empty() || declared(request);
                    let shown = format!(
                        "\npayload {:?}\nrequest:\n{}\nwritten:\n{}",
                        String::from_utf8_lossy(payload),
                        String::from_utf8_lossy(&wire_of_request(request, body)),
                        String::from_utf8_lossy(&wire)
                    );
                    if stable {
                        check_independent(point, &ids, &again_found, &shown);
                    }
                    if plain(payload) {
                        check_lands(point, payload, &again_found, &shown);
                    }
                }
            }
        }

        // Its own value, back: the request as captured, point for point.
        if flags.marker.is_none() && sendable && point.value.len() < MAX_POINT_VALUE - 8 {
            check_own_value(&src, point, &opts, found, write_options);
        }
    }

    // One call over a selection: the same outcomes in the same order.
    let chosen: Vec<&Point> = spread(&found.points, 6).collect();
    let all = write_selected(&src, &chosen, payload, &write_options, None);
    assert_eq!(all.len(), chosen.len());
    for (outcome, point) in all.iter().zip(&chosen) {
        assert_eq!(outcome.report.point, point.id);
        let alone = write(&src, point, payload, &write_options, None);
        assert_eq!(
            outcome.report, alone.report,
            "a selected write differs from the write alone at {}",
            point.id
        );
        assert_eq!(
            outcome.edited.as_ref().and_then(wire_of),
            alone.edited.as_ref().and_then(wire_of),
            "a selected write's request differs from the write alone at {}",
            point.id
        );
    }
}

/// A request whose Host disagrees with its absolute-form target is written
/// at no point; `host-from-target` is given for no other (bn-2j4o).
fn check_host_refusal(request: &Request, point: &Point, outcome: &write::Outcome) {
    let disagrees = host_from_target(request).is_some();
    if disagrees {
        assert!(
            !outcome.written(),
            "a request whose Host disagrees with its absolute-form target was written at {}",
            point.id
        );
    }
    if outcome.report.skip == Some(SkipReason::HostFromTarget) {
        assert!(
            disagrees,
            "host-from-target at {} for a request whose Host agrees with its target",
            point.id
        );
    }
}

/// One write changes no other point's id.
fn check_independent(point: &Point, before: &BTreeSet<&str>, after: &Extraction, shown: &str) {
    if point.location == Location::Path {
        return; // a `/` in the payload is written as it is and adds segments
    }
    let now: BTreeSet<&str> = after.points.iter().map(|p| p.id.as_str()).collect();
    let me = point.id.as_str();
    for id in before {
        // A point inside the written one, or one that holds it, depends on
        // its value; so do the XML siblings' positions of an element whose
        // text is not text any more.
        // An id over the length limit is cut to `~` and a hash of the whole
        // text: it no longer shows what it is inside, so a nested point
        // under the written one cannot be told from another.
        let hashed = id.len() >= MAX_ID_LEN - 40 && id.rsplit_once('~').is_some();
        let related = hashed
            || *id == me
            || id.starts_with(&format!("{me}>"))
            || me.starts_with(&format!("{id}>"))
            || id.starts_with("p1:path:")
            || id.contains(">json:") && me.contains(">json:");
        if !related && !now.contains(id) && !after.notes.contains(&Note::Cap) {
            // The cap can push a late point out when the write added points.
            let gained: Vec<&&str> = now.iter().filter(|n| !before.contains(**n)).collect();
            assert!(
                now.len() >= MAX_POINTS,
                "writing at {me} lost the point {id} (gained {gained:?}){shown}"
            );
        }
    }
}

/// A plain payload written at a point is what the point holds afterwards.
fn check_lands(point: &Point, payload: &[u8], after: &Extraction, shown: &str) {
    // A payload at `host` of an absolute-form request (whose Host agrees:
    // the writer refuses the others, bn-2j4o) asks for another Host than
    // the target's. The structured request holds it and the engine's gate
    // refuses to send it (`host-disagrees`); the serialiser would write the
    // target's authority instead (documented in `codec::serialize`).
    if is_host_point(point) && shown.contains("\nrequest:\n") {
        let request = shown.split("\nrequest:\n").nth(1).unwrap_or_default();
        let line = request.lines().next().unwrap_or_default();
        if line.split(' ').nth(1).is_some_and(|t| t.contains("://")) {
            return;
        }
    }
    // Only where the location carries the bytes as they are: the others
    // are checked by the unit tests of the writer (a JSON number is a
    // number, a form value is percent-decoded, a path takes a `/`).
    if !matches!(
        point.location,
        Location::Query | Location::Form | Location::Cookie | Location::Header
    ) {
        return;
    }
    let Ok(text) = std::str::from_utf8(payload) else {
        return;
    };
    // `;` ends a cookie, `&` and `=` and `+` and `%` are query and form
    // syntax (escaped, but then the value read back differs only by the
    // decoding that undoes it: still equal), and `#` ends a query.
    let Some(now) = after.points.iter().find(|p| p.id == point.id) else {
        // The point's occurrence can move when the payload is a pair list.
        return;
    };
    if matches!(point.location, Location::Cookie) && text.contains(';') {
        return;
    }
    if matches!(point.location, Location::Header | Location::Cookie) && text.contains('"') {
        return;
    }
    assert_eq!(
        now.value, text,
        "the payload written at {} is not what the point reads back{shown}",
        point.id
    );
}

/// The request declares a body type extraction believes without sniffing.
fn declared(request: &Request) -> bool {
    request.headers.iter().any(|h| {
        h.is(b"content-type") && {
            let value = String::from_utf8_lossy(h.value()).to_ascii_lowercase();
            let media = value.split(';').next().unwrap_or_default().trim();
            matches!(
                media,
                "application/json"
                    | "application/xml"
                    | "text/xml"
                    | "application/x-www-form-urlencoded"
                    | "multipart/form-data"
            ) || media.ends_with("+json")
                || media.ends_with("+xml")
        }
    })
}

/// The request as the next hop would get it with no edit (for messages).
fn wire_of_request(request: &Request, body: &[u8]) -> Vec<u8> {
    let mut out = request.raw_head.0.clone();
    out.extend_from_slice(body);
    out
}

/// The `Host` header values of a request, in order.
fn hosts(request: &Request) -> Vec<Vec<u8>> {
    request
        .headers
        .iter()
        .filter(|h| h.is(b"host"))
        .map(|h| h.value().to_vec())
        .collect()
}

/// A `Host` header point, or a point inside one: a write there changes
/// `Host` by asking to.
fn is_host_point(point: &Point) -> bool {
    let id = point.id.as_str();
    id.strip_prefix("p1:header:host")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['#', '>']))
}

/// The authority of an absolute-form target (`scheme://authority`, userinfo
/// removed) when the request has not exactly one `Host` holding it: what the
/// next hop would get as `Host` instead (RFC 9112 3.2.2). Written here from
/// the RFC, not with the codec's own helper, so the two are checked against
/// each other (bn-2j4o).
fn host_from_target(request: &Request) -> Option<&[u8]> {
    let line = request.line.as_ref()?;
    if line.method.as_bytes() == b"CONNECT" {
        return None;
    }
    let target = line.target.as_bytes();
    let colon = target.iter().position(|&b| b == b':')?;
    let (scheme, after) = target.split_at(colon);
    let valid_scheme = scheme.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    let after = after.strip_prefix(b"://")?;
    if !valid_scheme {
        return None;
    }
    let end = after
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(after.len());
    let authority = &after[..end];
    let host = authority
        .iter()
        .rposition(|&b| b == b'@')
        .map_or(authority, |at| &authority[at + 1..]);
    if host.is_empty() {
        return None;
    }
    (hosts(request) != [host.to_vec()]).then_some(host)
}

/// The point's own value written back keeps every point and value.
fn check_own_value(
    src: &Source<'_>,
    point: &Point,
    opts: &Options,
    found: &Extraction,
    write_options: write::Options,
) {
    let outcome = write(src, point, point.value.as_bytes(), &write_options, None);
    match outcome.report.skip {
        None => {}
        // Reasons that are about the point, not about the bytes.
        Some(SkipReason::ReadOnly | SkipReason::NoPlace | SkipReason::TooDeep) => return,
        // About the request, and only where it holds (bn-2j4o): the next
        // hop would get another Host, so the write is refused, not made.
        Some(SkipReason::HostFromTarget) if host_from_target(src.request).is_some() => return,
        Some(other) => panic!(
            "writing the original value at {} was skipped: {other} ({:?})",
            point.id, outcome.report.detail
        ),
    }
    let Some(edited) = &outcome.edited else {
        panic!("written with no request at {}", point.id);
    };
    let wire = wire_result(edited).unwrap_or_else(|e| {
        panic!("own value at {} does not serialise: {e}", point.id);
    });
    let Some((again, again_body)) = captured(&wire) else {
        panic!("own value at {}: the codec does not read it back", point.id);
    };
    let again_found = extract(&Parts::of(&again, &again_body), opts);
    let before: Vec<(&str, &str)> = found
        .points
        .iter()
        .map(|p| (p.id.as_str(), p.value.as_str()))
        .collect();
    let after: Vec<(&str, &str)> = again_found
        .points
        .iter()
        .map(|p| (p.id.as_str(), p.value.as_str()))
        .collect();
    assert_eq!(
        before, after,
        "writing the original value at {} changed the points",
        point.id
    );
}

/// The whole case on request bytes: extraction, writes, selection.
pub fn check_request(raw: &[u8], payload: &[u8], at: &str, flags: Flags) {
    let Some((mut request, body)) = captured(raw) else {
        return;
    };
    if flags.no_line {
        request.line = None;
    }
    let opts = options(flags);
    let found = check_extraction(&request, &body, &opts);
    assert_eq!(
        found.notes.contains(&Note::HostFromTarget),
        host_from_target(&request).is_some(),
        "the host-from-target note disagrees with the request ({:?})",
        host_from_target(&request).map(|h| String::from_utf8_lossy(h).into_owned())
    );
    check_writes(&request, &body, &found, payload, flags);
    check_selection(&found, at);
}

/// `--at` text on the points of a request: never panics; a choice is a
/// subset, in order, each once, within the limit.
pub fn check_selection(found: &Extraction, at: &str) {
    let texts: Vec<&str> = at.split('\u{1f}').collect();
    let Ok(specs) = Spec::parse_all(&texts) else {
        return;
    };
    for max in [0, 1, spec::DEFAULT_MAX_SELECTED, usize::MAX] {
        match spec::select(&found.points, &specs, max) {
            Ok(chosen) => {
                assert!(chosen.len() <= max.min(spec::MAX_SELECTED));
                let mut last = None;
                for p in &chosen {
                    let index = found
                        .points
                        .iter()
                        .position(|q| std::ptr::eq(q, *p))
                        .unwrap_or_else(|| panic!("a chosen point is not one of the points"));
                    assert!(last < Some(index), "chosen out of order or twice");
                    last = Some(index);
                }
                for spec in &specs {
                    assert!(
                        chosen.iter().any(|p| spec.matches(p)),
                        "{spec} chose nothing but no error"
                    );
                }
            }
            Err(e) => {
                let _ = e.to_string();
            }
        }
    }
}

/// A raw template: no panic; the defaults render to the text without its
/// markers; one position at a time writes exactly.
pub fn check_template(text: &[u8], payload: &[u8]) {
    let Ok(template) = Template::parse(text) else {
        return;
    };
    assert!(template.len() <= spec::template::MAX_POSITIONS);
    let defaults = template.render_defaults();
    let marker = spec::template::MARKER;
    // The defaults are the text with each pair of markers removed.
    let stripped_len = text.len() - 2 * marker.len() * template.len();
    assert_eq!(
        defaults.len(),
        stripped_len,
        "defaults render to the wrong size"
    );
    let widths: usize = template.positions().iter().map(|p| p.default.len()).sum();
    assert!(widths <= text.len());
    for (at, position) in template.positions().iter().enumerate().take(8) {
        let one = template.render_one(at, payload).unwrap_or_else(|e| {
            panic!("position {at} does not render: {e}");
        });
        assert_eq!(
            one.len(),
            stripped_len - position.default.len() + payload.len(),
            "a payload at position {at} is not written exactly"
        );
        assert!(
            memchr_find(&one, payload).is_some() || payload.is_empty(),
            "the payload is not in the rendered template"
        );
        assert_eq!(
            &one[position.offset - 2 * marker.len() * at..][..payload.len()],
            payload,
            "the payload is not at position {at}"
        );
    }
    assert!(template.render_one(template.len(), payload).is_err());
}

fn memchr_find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The fuzz target's input: control byte, then `request 0xFF at 0xFF
/// payload 0xFF template`.
pub fn check_input(data: &[u8]) {
    let Some((&control, rest)) = data.split_first() else {
        return;
    };
    let flags = Flags::from_control(control);
    let mut pieces = rest.splitn(4, |&b| b == 0xFF);
    let raw = pieces.next().unwrap_or_default();
    let at = String::from_utf8_lossy(pieces.next().unwrap_or_default()).into_owned();
    let payload = pieces.next().unwrap_or_default();
    let template = pieces.next().unwrap_or_default();
    check_request(raw, payload, &at, flags);
    check_template(template, payload);
}
