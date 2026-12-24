//! Query tests at the database boundary: flows go in through the real writer
//! (and, for most of them, the indexer), queries run on a read-only
//! connection, and every answer is held to the in-memory evaluator over the
//! same flows. The 100,000-flow measurement is `#[ignore]`d; run it in release
//! mode:
//! `cargo test -p teapot-store --release --lib -- --ignored query::tests::bench --nocapture`.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};

use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use teapot_core::filter::Filter;
use teapot_core::filter::eval::{DefaultContext, Matcher, ScopedContext};
use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Destination, Flow, FlowHttpVersion, FlowId, FlowState,
    Headers, HttpVersion, Origin, Provenance, Request, RequestLine, Response, Scheme, StatusLine,
    Timing, TlsFacts, WireBytes, WsDirection, WsMessage, WsOpcode, WsProvenance,
};
use time::OffsetDateTime;

use super::*;
use crate::blob::BlobConfig;
use crate::index::{Indexer, IndexerConfig, IndexerState};
use crate::project::{Acquired, ProjectDir};
use crate::queue::Sender;
use crate::record::{
    Annotation, AnnotationChange, BodyEnd, FlowEnd, FlowStart, FlowUpdate, MessageDone,
    MessageHead, MessageKind, Record, WsRecord,
};
use crate::writer::{Writer, WriterConfig};

mod shape;

// ---------------------------------------------------------------------------
// Store helpers.

fn project() -> (tempfile::TempDir, ProjectDir, Acquired) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("test").expect("acquire");
    (tmp, dir, acquired)
}

fn start_writer(dir: &ProjectDir, acquired: &Acquired) -> Writer {
    let config = WriterConfig {
        batch_window: Duration::from_millis(5),
        checkpoint_interval: Duration::from_millis(20),
        ..WriterConfig::default()
    };
    Writer::start(dir, &acquired.lock, config, BlobConfig::default()).expect("writer")
}

fn start_indexer(dir: &ProjectDir, acquired: &Acquired, writer: &Writer) -> Indexer {
    let config = IndexerConfig {
        poll_interval: Duration::from_millis(5),
        ..IndexerConfig::default()
    };
    Indexer::start(dir, &acquired.lock, writer.sender(), config).expect("indexer")
}

/// A hang guard, not a performance bound (30 s or more, WORKER rule 11).
fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn committed(writer: &Writer) {
    wait_until("writer commit", || {
        let s = writer.stats();
        s.queued_records == 0 && s.oldest_uncommitted.is_none()
    });
}

fn indexed(writer: &Writer, indexer: &Indexer) {
    committed(writer);
    let last = writer.stats().last_flow_id;
    wait_until("index drained", || {
        let s = indexer.status();
        s.watermark >= last && s.state == IndexerState::CaughtUp
    });
}

fn send(tx: &Sender, record: Record) {
    tx.send_blocking(record).expect("send");
}

/// Writes `flow` through the writer as the capture path would: start, heads,
/// bodies, WebSocket messages, annotations, and the end unless it is live or
/// intercepted.
fn store(tx: &Sender, flow: &Flow) -> FlowId {
    let id = tx
        .start_flow_blocking(FlowStart::from_flow(flow))
        .expect("start");
    let req = &flow.request;
    send(
        tx,
        Record::Head(Box::new(MessageHead::from_request(
            id,
            MessageKind::Request,
            req,
        ))),
    );
    if let Some(body) = &req.body {
        let end = BodyEnd::from_body(
            id,
            MessageKind::Request,
            body,
            req.timing.body_done,
            req.trailers.clone(),
        )
        .expect("body");
        send(tx, Record::Body(Box::new(end)));
    }
    store_rest(tx, id, flow);
    id
}

/// The rest of [`store`] after the request: response, WebSocket messages,
/// annotations and the end. Sent alone, it finishes a flow stored live.
fn store_rest(tx: &Sender, id: FlowId, flow: &Flow) {
    if let Some(res) = &flow.response {
        send(
            tx,
            Record::Head(Box::new(MessageHead::from_response(
                id,
                MessageKind::Response,
                res,
            ))),
        );
        if let Some(body) = &res.body {
            let end = BodyEnd::from_body(
                id,
                MessageKind::Response,
                body,
                res.timing.body_done,
                res.trailers.clone(),
            )
            .expect("body");
            send(tx, Record::Body(Box::new(end)));
        } else if let Some(done_at) = res.timing.body_done {
            let done = MessageDone {
                flow: id,
                kind: MessageKind::Response,
                done_at,
            };
            send(tx, Record::MessageDone(done));
        }
    }
    if flow.websocket.is_some() {
        // The upgrade itself: a WebSocket flow with no message is still one.
        let mut update = FlowUpdate::new(id);
        update.websocket = true;
        send(tx, Record::FlowUpdate(Box::new(update)));
    }
    for message in flow.websocket.iter().flatten() {
        let ws = WsRecord::from_message(id, message).expect("ws");
        send(tx, Record::WebSocket(Box::new(ws)));
    }
    for tag in &flow.annotations.tags {
        send(
            tx,
            Record::Annotate(Annotation {
                flow: id,
                change: AnnotationChange::AddTag(tag.clone()),
            }),
        );
    }
    if flow.annotations.session.is_some() {
        send(
            tx,
            Record::Annotate(Annotation {
                flow: id,
                change: AnnotationChange::Session(flow.annotations.session.clone()),
            }),
        );
    }
    match flow.state {
        FlowState::Live => {}
        FlowState::Intercepted => {
            let mut update = FlowUpdate::new(id);
            update.state = Some(FlowState::Intercepted);
            send(tx, Record::FlowUpdate(Box::new(update)));
        }
        state => send(
            tx,
            Record::FlowEnd(FlowEnd {
                flow: id,
                state,
                ended_at: flow.request.timing.start + time::Duration::seconds(60),
                error: flow.error.clone(),
                tunnel: None,
            }),
        ),
    }
}

// ---------------------------------------------------------------------------
// Random flows.

const T0: OffsetDateTime = time::macros::datetime!(2026-11-19 10:00:00 UTC);

/// `SplitMix64`: a small seeded generator, so the flow set is the same on every
/// run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).expect("small")
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

const HOSTS: &[&str] = &[
    "example.com",
    "api.example.com",
    "API.Example.com",
    "deep.api.example.com",
    "notexample.com",
    "example.com.",
    "shop.example",
    "10.0.0.1",
    "::1",
    "a.b",
    "caf\u{e9}.example",
];

const PATHS: &[&[u8]] = &[
    b"/",
    b"/admin",
    b"/admin/",
    b"/admin/users",
    b"/administrator",
    b"/Admin",
    b"/api/v1/users/17",
    b"/search?q=login&x=1",
    b"/login#top?not-a-query",
    b"/static/app.js",
    b"/a?b",
    b"/x%20y",
    b"/caf\xc3\xa9",
    b"/caf\xff",
    b"/\xef\xbf\xbdreal",
    b"/a*b",
    b"/[x]",
    // bn-3m0n: the index keeps trigrams without positions, so `abcd` also
    // finds the flow whose URL has `abc` and `bcd` apart.
    b"/abcd",
    b"/abc/x/bcd",
    b"",
];

const BODIES: &[&str] = &[
    "Hello World from the Shop",
    "{\"message\":\"Stack Trace follows\",\"user_id\":42}",
    "user_id=42&pass=Hunter2",
    "caf\u{e9} \u{c9}T\u{c9} na\u{ef}ve",
    "line one\nline two",
    "",
    "login token=abc123",
    "abcd together",
    "abc apart from bcd",
    "zz",
    "\u{FFFD} replacement",
];

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A gzip member holding `data` in stored deflate blocks.
fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    if data.is_empty() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    let mut chunks = data.chunks(65_535).peekable();
    while let Some(chunk) = chunks.next() {
        out.push(u8::from(chunks.peek().is_none()));
        let len = u16::try_from(chunk.len()).expect("chunk");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&u32::try_from(data.len()).expect("len").to_le_bytes());
    out
}

/// A body and the headers it needs: plain text, gzip, an unknown coding,
/// binary (an image, text with a NUL, the same behind gzip), text that is
/// not UTF-8, large (a blob file), truncated.
fn random_body(rng: &mut Rng, headers: &mut Headers) -> Option<Body> {
    let text = rng.pick(BODIES).as_bytes().to_vec();
    let mut body = match rng.below(10) {
        0 => return None,
        1 => {
            headers.push("Content-Encoding", "gzip");
            Body::complete_bytes(gzip(&text))
        }
        2 => {
            headers.push("Content-Encoding", "compress");
            Body::complete_bytes(text)
        }
        3 => match rng.below(3) {
            0 => {
                let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
                png.extend_from_slice(b" binary-only-word Hello World");
                Body::complete_bytes(png)
            }
            1 => Body::complete_bytes(b"Hello World\0binary-only-word login".to_vec()),
            _ => {
                headers.push("Content-Encoding", "gzip");
                Body::complete_bytes(gzip(b"Hello World\0binary-only-word login"))
            }
        },
        7 => Body::complete_bytes(b"caf\xe9 Hello \xff World login".to_vec()),
        4 if rng.chance(15) => {
            let mut big = b"start ".to_vec();
            big.resize(300 * 1024, b'q');
            big.extend_from_slice(b" needle-at-the-end");
            Body::complete_bytes(big)
        }
        5 => {
            let mut b = Body::complete_bytes(text);
            b.completeness = teapot_core::flow::Completeness::Truncated;
            b.observed_len = Some(b.captured_len + 5000);
            b
        }
        6 => {
            headers.push("Content-Encoding", "identity");
            Body::complete_bytes(text)
        }
        _ => Body::complete_bytes(text),
    };
    if rng.chance(20) {
        body.observed_len = None;
    }
    Some(body)
}

fn random_flow(rng: &mut Rng) -> Flow {
    let start = T0 + time::Duration::milliseconds(i64::try_from(rng.below(100_000)).expect("ms"));
    let destination = (!rng.chance(12)).then(|| Destination {
        scheme: if rng.chance(50) {
            Scheme::Https
        } else {
            Scheme::Http
        },
        host: (*rng.pick(HOSTS)).to_owned(),
        port: *rng.pick(&[80, 443, 8080, 8443]),
    });
    let mut req_headers = Headers::default();
    if rng.chance(85) {
        let host = rng.pick(HOSTS);
        if rng.chance(30) {
            req_headers.push("Host", format!("{host}:8443"));
        } else {
            req_headers.push("Host", *host);
        }
    }
    for (name, value) in [
        ("Authorization", &b"Bearer abc123"[..]),
        ("Cookie", b"sid=ZZtop99"),
        ("Content-Type", b"application/json"),
        ("X-Trace", b"Alpha-Beta-Gamma"),
        ("User-Agent", b"Mozilla/5.0 login"),
        ("Accept", b"*/*"),
        ("X-Bin", b"\xff\xfeab"),
        ("authorization", b"Basic eHl6"),
    ] {
        if rng.chance(25) {
            req_headers.push(name, value);
        }
    }
    let target: Vec<u8> = match rng.below(12) {
        0 => {
            // Two hosts of the list have no path after them (bn-sqkk7).
            let rest = match *rng.pick(HOSTS) {
                host @ "example.com." => format!("{host}:8443"),
                host @ "shop.example" => format!("{host}?Query=Value"),
                host => format!("{host}:8443/Path/To?Query=Value"),
            };
            format!("https://{rest}").into_bytes()
        }
        1 => b"*".to_vec(),
        2 => b"example.com:443".to_vec(),
        _ => rng.pick(PATHS).to_vec(),
    };
    let method = *rng.pick(&[
        "GET", "POST", "post", "PUT", "DELETE", "HEAD", "GeT", "OPTIONS",
    ]);
    let line = (!rng.chance(5)).then(|| RequestLine {
        method: WireBytes::from(method),
        target: WireBytes(target),
        version: HttpVersion::Http11,
    });
    let req_body = random_body(rng, &mut req_headers);
    let request = Request {
        line,
        headers: req_headers,
        body: req_body,
        trailers: None,
        raw_head: WireBytes::from("GET / HTTP/1.1\r\n\r\n"),
        anomalies: Vec::new(),
        timing: Timing::starting(start),
    };

    let mut state = *rng.pick(&[
        FlowState::Complete,
        FlowState::Complete,
        FlowState::Complete,
        FlowState::Error,
        FlowState::Interrupted,
        FlowState::Malformed,
        FlowState::Live,
        FlowState::Intercepted,
    ]);
    let response = (!rng.chance(15)).then(|| {
        let mut headers = Headers::default();
        let content_type: Option<&[u8]> = *rng.pick(&[
            Some(&b"application/json"[..]),
            Some(b"Application/JSON; charset=utf-8"),
            Some(b"text/html"),
            Some(b"image/png"),
            Some(b"; charset=x"),
            Some(b"\xffbad/type"),
            None,
        ]);
        if let Some(ct) = content_type {
            headers.push("Content-Type", ct);
        }
        if rng.chance(20) {
            headers.push("Set-Cookie", "session=abc; HttpOnly");
        }
        if rng.chance(15) {
            headers.push("Upgrade", "WebSocket");
        }
        if rng.chance(20) {
            headers.push("Server", "nginx STACK");
        }
        let status = *rng.pick(&[101, 200, 200, 204, 301, 404, 500, 503]);
        let line = (!rng.chance(5)).then(|| StatusLine {
            version: HttpVersion::Http11,
            status,
            reason: WireBytes::from("Reason"),
        });
        let body = random_body(rng, &mut headers);
        // A response with no body section (204, 304, HEAD) ends too: the
        // store takes its end time from a `MessageDone` record (bn-1jv).
        let body_done = {
            let after: &[i64] = &[
                0,
                1,
                999,
                1_000_000,
                1_500_000_000,
                2_000_000_000,
                2_000_001_000,
                30_000_000_000,
            ];
            (!rng.chance(10)).then(|| start + time::Duration::nanoseconds(*rng.pick(after)))
        };
        Response {
            line,
            headers,
            body,
            trailers: None,
            raw_head: WireBytes::from("HTTP/1.1 200 OK\r\n\r\n"),
            anomalies: Vec::new(),
            timing: Timing {
                start,
                headers_done: Some(start),
                body_done,
            },
        }
    });
    if response.is_none() && state == FlowState::Complete {
        state = FlowState::Error;
    }
    let error =
        (state == FlowState::Error && rng.chance(70)).then(|| "upstream refused".to_owned());
    let mut tags = BTreeSet::new();
    for tag in ["todo", "TODO", "Review", "x_y", "50%", "star*"] {
        if rng.chance(12) {
            tags.insert(tag.to_owned());
        }
    }
    let session =
        (*rng.pick(&[None, None, Some("admin"), Some("Admin"), Some("user")])).map(str::to_owned);
    let websocket = rng.chance(8).then(|| {
        if rng.chance(30) {
            return Vec::new();
        }
        vec![WsMessage {
            compression: None,
            wire_len: None,
            provenance: WsProvenance::Relayed,
            received_payload: None,
            seq: 0,
            direction: WsDirection::ClientToServer,
            opcode: WsOpcode::Text,
            payload: Body::complete_bytes(b"ws hello".to_vec()),
            at: start,
        }]
    });
    let mut connection = ConnectionFacts::default();
    if rng.chance(20) {
        connection.client_tls = Some(TlsFacts {
            version: "TLSv1_3".to_owned(),
            cipher: "TLS13_AES_128_GCM_SHA256".to_owned(),
            sni: Some("example.com".to_owned()),
            alpn: None,
        });
    }
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(0),
        state,
        origin: *rng.pick(&[
            Origin::Proxy,
            Origin::Proxy,
            Origin::Replay,
            Origin::Scan,
            Origin::Fuzz,
        ]),
        parent: None,
        provenance: Provenance::Relayed,
        destination,
        connection,
        request,
        request_sent: None,
        response,
        response_sent: None,
        tunnel: None,
        websocket,
        error,
        annotations: Annotations {
            tags,
            note: None,
            session,
            noise: teapot_core::noise::NoiseClass::None,
        },
    }
}

/// A store with random flows in three groups: indexed, written after the
/// indexer stopped (not indexed), and live or intercepted ones in both.
struct World {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    writer: Writer,
    flows: Vec<(FlowId, Flow)>,
}

impl World {
    fn reader(&self) -> FlowReader {
        FlowReader::open(&self.dir).expect("reader")
    }

    /// The evaluator's answer over the in-memory flows, ascending.
    fn want(&self, filter: &Filter) -> Vec<FlowId> {
        let matcher = Matcher::new(filter);
        self.flows
            .iter()
            .filter(|(_, f)| matcher.matches_default(f))
            .map(|(id, _)| *id)
            .collect()
    }
}

fn world(seed: u64, indexed_flows: usize, unindexed_flows: usize) -> World {
    let (tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let mut rng = Rng(seed);
    let mut flows = Vec::new();
    {
        let indexer = start_indexer(&dir, &acquired, &writer);
        for _ in 0..indexed_flows {
            let flow = random_flow(&mut rng);
            flows.push((store(&tx, &flow), flow));
        }
        indexed(&writer, &indexer);
    }
    for _ in 0..unindexed_flows {
        let flow = random_flow(&mut rng);
        flows.push((store(&tx, &flow), flow));
    }
    committed(&writer);
    // The writer classified each flow as it stored it (bn-272e); the model
    // holds that class, so the differential tests check the filter plumbing
    // (column, SQL, evaluator) against one source of truth. What the class
    // should be is tested in `teapot_core::noise` and `writer::tests`.
    {
        let conn = crate::open::open_read(&dir).expect("read connection");
        for (id, flow) in &mut flows {
            let name: Option<String> = conn
                .query_row(
                    "SELECT noise FROM flows WHERE id = ?1",
                    [id.to_rowid().expect("rowid")],
                    |r| r.get(0),
                )
                .expect("noise column");
            flow.annotations.noise = name
                .expect("every stored flow has a class")
                .parse()
                .expect("a class name");
        }
    }
    World {
        _tmp: tmp,
        dir,
        _acquired: acquired,
        writer,
        flows,
    }
}

fn parse(src: &str) -> Filter {
    teapot_core::filter::parse(src).unwrap_or_else(|e| panic!("{src}: {e:?}"))
}

/// The evaluator's body reading before bn-qui: a binary body searched as
/// lossy text like any other.
struct Lossy;

impl FlowContext for Lossy {
    fn body_text<'a>(&'a self, flow: &'a Flow, side: BodySide, max: usize) -> BodyText<'a> {
        match inline_body_text(flow, side, max) {
            BodyText::Binary => {
                let message = match side {
                    BodySide::Request => Some((&flow.request.headers, &flow.request.body)),
                    BodySide::Response => flow.response.as_ref().map(|r| (&r.headers, &r.body)),
                };
                let Some((headers, Some(body))) = message else {
                    return BodyText::Absent;
                };
                let BodyRef::Bytes(bytes) = &body.content else {
                    return BodyText::Unavailable;
                };
                let bytes = if headers.contains(b"content-encoding") {
                    decode::decode_body(headers, bytes.as_bytes(), &Limits::default())
                        .map_or_else(|_| Vec::new(), |d| d.data)
                } else {
                    bytes.as_bytes().to_vec()
                };
                BodyText::Text(Cow::Owned(String::from_utf8_lossy(&bytes).into_owned()))
            }
            other => other,
        }
    }
}

/// True when a body of `flow` is one the binary rule (bn-qui) applies to.
fn has_binary_body(flow: &Flow) -> bool {
    [BodySide::Request, BodySide::Response]
        .into_iter()
        .any(|side| inline_body_text(flow, side, MAX_BODY_TEXT) == BodyText::Binary)
}

/// The binary rule changes no answer for a flow whose bodies are not binary:
/// there the evaluator gives what it gave before bn-qui. Returns how many
/// flows the rule did change.
fn same_answers_without_binary_bodies(world: &World, filter: &Filter, src: &str) -> usize {
    let matcher = Matcher::new(filter);
    let mut changed = 0;
    for (id, flow) in &world.flows {
        let now = matcher.matches_default(flow);
        let before = matcher.matches(flow, &Lossy);
        if has_binary_body(flow) {
            changed += usize::from(now != before);
        } else {
            assert_eq!(
                now, before,
                "{src}: flow {id} changed without a binary body"
            );
        }
    }
    changed
}

fn all_ids(reader: &FlowReader, filter: &Filter, order: Order) -> Vec<FlowId> {
    let page = reader
        .list(
            filter,
            &ListOptions {
                order,
                limit: MAX_LIMIT,
                ..ListOptions::default()
            },
        )
        .expect("list");
    assert!(page.scan.stopped.is_none(), "stopped: {:?}", page.scan);
    assert!(
        reader.connection().is_autocommit(),
        "a read transaction outlived the call"
    );
    page.flows.iter().map(|s| s.id).collect()
}

/// The query's answer for `src` against the evaluator's: a full list both
/// ways, a count, and a paged walk.
fn check(world: &World, reader: &FlowReader, src: &str, paged: bool) {
    let filter = parse(src);
    let want = world.want(&filter);
    let mut got = all_ids(reader, &filter, Order::OldestFirst);
    assert_eq!(got, want, "filter {src:?} (oldest first)");
    got = all_ids(reader, &filter, Order::NewestFirst);
    got.reverse();
    assert_eq!(got, want, "filter {src:?} (newest first)");
    let count = reader.count(&filter, ScanLimits::default()).expect("count");
    assert!(count.complete, "{src}: {count:?}");
    assert_eq!(count.matched, want.len() as u64, "count of {src:?}");
    assert_eq!(count.at_most, count.matched);
    assert!(reader.connection().is_autocommit());
    same_answers_without_binary_bodies(world, &filter, src);
    if paged {
        // Pages of 7 are small against the flows, so a filter SQLite would
        // sort walks a window of ids and then runs the planned statement
        // beyond it (`list_plan`), page after page.
        for order in [Order::OldestFirst, Order::NewestFirst] {
            let mut seen = Vec::new();
            let mut after = None;
            loop {
                let page = reader
                    .list(
                        &filter,
                        &ListOptions {
                            after,
                            limit: 7,
                            order,
                            ..ListOptions::default()
                        },
                    )
                    .expect("page");
                seen.extend(page.flows.iter().map(|s| s.id));
                match page.next {
                    Some(next) => after = Some(next),
                    None => break,
                }
            }
            if order == Order::NewestFirst {
                seen.reverse();
            }
            assert_eq!(seen, want, "paged {src:?} {order:?}");
        }
    }
}

// ---------------------------------------------------------------------------
// Differential tests.

/// The plan 6.4 examples, every operator, and the edge cases earlier bones
/// flagged: subdomain hosts, segment-boundary paths, `?` literal and `*` the
/// only wildcard, content-type case, `time:` units, `is:replay` origin only,
/// short and long needles, needles with a newline or U+FFFD.
const EXAMPLES: &[&str] = &[
    // Plan 6.4, as written.
    "login",
    "host:api.example.com",
    "status:5xx",
    "status:>=400",
    "method:post",
    "path:/admin/*",
    "req.header:authorization",
    "req.header:content-type=json",
    "res.body:\"stack trace\"",
    "body~/user_id=\\d+/",
    "type:json",
    "size:>1mb",
    "time:>2s",
    "is:intercepted",
    "is:replay",
    "has:finding",
    "tag:todo",
    "session:admin",
    "in:scope",
    "login host:api.example.com",
    "login or host:api.example.com",
    "-login",
    "not login",
    "(status:5xx or method:post) not is:replay",
    // Hosts: subdomains, case, trailing dots, globs, no destination.
    "host:example.com",
    "host:EXAMPLE.com.",
    "host:Example.COM",
    "host:.",
    "host:*.example.com",
    "host:*example.com",
    "host:api.*",
    "host:*",
    "host:*.example.com.",
    "host:caf\u{e9}.example",
    "host:\"::1\"",
    "host~/^api\\./",
    "not host:example.com",
    // Paths: segment boundary, case, literal `?`, `*`, lossy bytes.
    "path:/admin",
    "path:/admin/",
    "path:/Admin",
    "path:/",
    "path:/a?b",
    "path:/a*",
    "path:/a?*",
    "path:\"/[x]\"",
    "path:*",
    "path:/caf\u{e9}",
    "path:\"/\u{FFFD}real\"",
    "path:*\u{FFFD}*",
    "path~/admin/i",
    "not path:/admin",
    "url:login",
    "url:Path/To",
    "url:https://*",
    "url:*?Query=Value",
    "url:ab",
    "url~/8443/",
    "scheme:https",
    "scheme:HTTP",
    "scheme:h*",
    "port:443",
    "port:>1024",
    "not port:80",
    // Content types: case, parameters, empty media type, lossy.
    "type:JSON",
    "type:application/json",
    "type:\"\"",
    "type:*",
    "type:*/json",
    "type:image/*",
    "type:bad",
    "type~/JSON/",
    "not type:json",
    // Status, method, sizes, time units.
    "status:200",
    "status:101",
    "status:<300",
    "status:1xx",
    "not status:200",
    "method:get",
    "method:GeT",
    "not method:get",
    "size:0",
    "size:>0",
    "size:<=10",
    "req.size:0",
    "req.size:>20",
    "res.size:>=300kb",
    "not size:0",
    "time:2s",
    "time:>=2s",
    "time:<1us",
    "time:1us",
    "time:<=1ms",
    "time:1500ms",
    "time:>1s time:<5s",
    "not time:>1ms",
    // Headers, bodies, bare words and the index's edge cases.
    "header:authorization",
    "header:authorization=basic",
    "res.header:server=stack",
    "header:set-cookie",
    "header:x-bin=ab",
    "header:te",
    "header:content-type=js",
    "not header:authorization",
    "body:\"stack trace\"",
    "body:hello",
    "req.body:hunter2",
    "res.body:needle-at-the-end",
    "body:binary-only-word",
    "body:\"line one\nline two\"",
    "body:\"\u{FFFD}\"",
    "body:zz",
    "body:\"\"",
    "res.body~/STACK/i",
    "req.body~/^$/",
    "not body:hello",
    "hello",
    "WORLD",
    "\"hello world\"",
    "abc123",
    "zz",
    "\"\"",
    "binary-only-word",
    "needle-at-the-end",
    "caf\u{e9}",
    "\u{c9}t\u{c9}",
    "\"one\nline\"",
    "\u{FFFD}",
    "sid=zztop99",
    "not hello",
    // Flags, tags, sessions.
    "is:websocket",
    "is:error",
    "is:tls",
    "is:noise",
    "not is:tls",
    "is:challenge",
    "not is:challenge",
    "has:response",
    "has:body",
    "has:cookie",
    "not has:cookie",
    "tag:TODO",
    "tag:t*",
    "tag:x_y",
    "tag:x?y",
    "tag:50%",
    "tag:\"star*\"",
    "session:ADMIN",
    "session:a*",
    "not session:admin",
    // Grouping and negation deep in a tree.
    "not (login or not (status:200 and type:json))",
    "(host:example.com -path:/admin) or (is:replay and not body:hello)",
    "not (not (not header:authorization))",
    // bn-3m0n: needles longer than one trigram are an AND of trigrams in the
    // index, so the index finds more than the evaluator confirms.
    "abcd",
    "body:abcd",
    "res.body:abcd",
    "req.body:abcd",
    "url:*abcd*",
    "url:*abc/x/bcd",
    "-abcd",
    "not body:abcd",
    "abc",
    "body:bcd",
    "abcd or login",
    "abcd and status:200",
];

/// The shape of a stored flow's request as the evaluator reads it (an inline,
/// plain body; others read as no body).
fn shape_of_flow(flow: &Flow) -> Option<teapot_core::shape::Shape> {
    let destination = flow.destination.as_ref()?;
    let body: &[u8] = match flow.request.body.as_ref().map(|b| &b.content) {
        Some(teapot_core::flow::BodyRef::Bytes(b))
            if flow
                .request
                .headers
                .get_all(b"content-encoding")
                .next()
                .is_none() =>
        {
            b.as_bytes()
        }
        _ => &[],
    };
    let input = teapot_core::shape::Input::from_request(destination, &flow.request, body)?;
    Some(teapot_core::shape::analyze(&input).shape)
}

/// bn-ybs6: `shape:<key>` is decided by the evaluator, narrowed by the key's
/// node when the site map has it, and gives the evaluator's set both with the
/// node, without it, and for a key that no flow has.
#[test]
#[allow(
    clippy::used_underscore_binding,
    reason = "the world keeps the project lock in a field it otherwise only holds"
)]
fn shape_terms_return_the_evaluators_set() {
    let world = world(0x05ee_d0b6, 100, 30);
    let reader = world.reader();
    let mut shapes: Vec<teapot_core::shape::Shape> = Vec::new();
    for (_, flow) in &world.flows {
        if let Some(shape) = shape_of_flow(flow)
            && !shapes.iter().any(|s| s.key() == shape.key())
        {
            shapes.push(shape);
        }
    }
    assert!(shapes.len() >= 6, "{} shapes", shapes.len());
    // Not vacuous: some key is shared by several flows, and the evaluator
    // finds flows the corpus's own helper does not (bodies it reads as text).
    let widest = shapes
        .iter()
        .map(|s| {
            world
                .want(&parse(&format!("shape:{}", s.key().as_str())))
                .len()
        })
        .max()
        .unwrap_or(0);
    assert!(widest >= 2, "widest key matches {widest} flows");
    // The nodes of the first half are in the site map; the rest are not.
    let half = shapes.len() / 2;
    let conn = crate::open::open_write(&world.dir, &world._acquired.lock).expect("write");
    for shape in &shapes[..half] {
        conn.execute(
            "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                shape.key().as_str(),
                shape.scheme(),
                shape.host(),
                shape.port(),
                shape.method(),
                shape.template()
            ],
        )
        .expect("node");
    }
    drop(conn);
    for shape in &shapes {
        let key = shape.key().as_str();
        for src in [
            format!("shape:{key}"),
            format!("not shape:{key}"),
            format!("shape:{key} status:200"),
            format!("host:example.com or shape:{key}"),
        ] {
            check(&world, &reader, &src, false);
        }
    }
    check(
        &world,
        &reader,
        "shape:s1-00000000000000000000000000000000",
        false,
    );
    // A known key reads fewer flows in memory than an unknown one: the node
    // narrows what the evaluator must read.
    let known = parse(&format!("shape:{}", shapes[0].key().as_str()));
    let unknown = parse("shape:s1-00000000000000000000000000000000");
    let read = |f: &Filter| {
        reader
            .count(f, ScanLimits::default())
            .expect("count")
            .scan
            .checked_in_memory
    };
    assert!(read(&known) < read(&unknown), "the node narrows the scan");
}

#[test]
fn every_example_returns_the_evaluators_set() {
    let world = world(0x5eed_0001, 120, 50);
    let reader = world.reader();
    // The set must hold what bn-1jv found untested, or the comparison is vacuous.
    let has = |f: &dyn Fn(&Flow) -> bool| world.flows.iter().filter(|(_, fl)| f(fl)).count() >= 3;
    assert!(has(&|f| f.state == FlowState::Live));
    assert!(has(&|f| f.state == FlowState::Intercepted));
    assert!(has(&|f| f.websocket.as_ref().is_some_and(Vec::is_empty)));
    assert!(has(&|f| {
        f.response
            .as_ref()
            .is_some_and(|r| r.body.is_none() && r.timing.body_done.is_some())
    }));
    assert!(has(&|f| {
        f.state == FlowState::Live
            && f.response
                .as_ref()
                .is_some_and(|r| r.timing.body_done.is_some())
    }));
    for src in EXAMPLES {
        check(&world, &reader, src, true);
    }
    // bn-3m0n is not vacuous: some flows contain `abcd`, and more have only
    // its trigrams (`abc`, `bcd`), which the index also finds.
    let abcd = world.want(&parse("abcd")).len();
    assert!(abcd >= 2, "{abcd} flows contain abcd");
    assert!(
        world.want(&parse("abc bcd")).len() > abcd,
        "no flow has the trigrams of abcd apart"
    );
    // The binary rule is not vacuous here: it changes some answers.
    let changed: usize = [
        "body:binary-only-word",
        "binary-only-word",
        "login",
        "body:hello",
    ]
    .iter()
    .map(|src| same_answers_without_binary_bodies(&world, &parse(src), src))
    .sum();
    assert!(changed >= 3, "the binary rule changed {changed} answers");
    assert!(
        world
            .flows
            .iter()
            .filter(|(_, f)| has_binary_body(f))
            .count()
            >= 5
    );
}

#[test]
fn protocol_filters_agree_on_recorded_legacy_and_unknown_versions() {
    use FlowHttpVersion::{Http1_1, Http2};
    use FlowProtocol::{Http1, WebSocket};

    let (tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let mut rng = Rng(0x5eed_0002);
    let cases = [
        (None, Some(HttpVersion::Http10), false, Some(Http1)),
        (None, Some(HttpVersion::Http11), true, Some(WebSocket)),
        (
            Some(Http2),
            Some(HttpVersion::Http11),
            false,
            Some(FlowProtocol::Http2),
        ),
        (
            Some(Http1_1),
            Some(HttpVersion::from_bytes(b"HTTP/2")),
            false,
            Some(Http1),
        ),
        (
            None,
            Some(HttpVersion::from_bytes(b"HTTP/2")),
            false,
            Some(FlowProtocol::Http2),
        ),
        (
            None,
            Some(HttpVersion::from_bytes(b"HTTP/2\x1b\xff")),
            false,
            None,
        ),
        (None, None, false, None),
    ];
    let mut flows = Vec::new();
    let mut expected = Vec::new();
    for (http_version, version, websocket, protocol) in cases {
        let mut flow = random_flow(&mut rng);
        flow.http_version = http_version;
        flow.h2_stream = (http_version == Some(Http2)).then_some(3);
        flow.request.line = version.map(|version| RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from("/"),
            version,
        });
        flow.websocket = websocket.then(Vec::new);
        assert_eq!(flow.protocol(), protocol);
        let id = store(&tx, &flow);
        flows.push((id, flow));
        expected.push((id, protocol));
    }
    committed(&writer);
    let world = World {
        _tmp: tmp,
        dir,
        _acquired: acquired,
        writer,
        flows,
    };
    let reader = world.reader();
    let page = reader
        .list(
            &parse(""),
            &ListOptions {
                order: Order::OldestFirst,
                ..ListOptions::default()
            },
        )
        .expect("protocol summary");
    let actual: Vec<_> = page.flows.iter().map(|s| (s.id, s.proto)).collect();
    assert_eq!(actual, expected);
    for src in [
        "proto:h1",
        "proto:h2",
        "proto:ws",
        "not proto:h2",
        "not (proto:h1 or proto:h2 or proto:ws)",
        "(proto:h1 or proto:h2) not proto:ws",
        "proto:h2 method:get",
    ] {
        assert!(crate::filter_sql::compile(&parse(src)).is_exact(), "{src}");
        check(&world, &reader, src, true);
    }
}

/// A random filter from the grammar: terms from a vocabulary that hits what
/// the flows hold and its edges, combined with and, or, not, `-` and
/// parentheses.
fn filter_strategy() -> impl Strategy<Value = String> {
    let value = prop_oneof![
        Just("example.com"),
        Just("api.example.com"),
        Just("*.example.com"),
        Just("API.*"),
        Just("/admin"),
        Just("/admin/*"),
        Just("/a?b"),
        Just("/Admin"),
        Just("login"),
        Just("json"),
        Just("JSON"),
        Just("*"),
        Just("ab"),
        Just("hello"),
        Just("\"stack trace\""),
        Just("todo"),
        Just("t*"),
        Just("admin"),
        Just("x"),
        Just("\"\""),
        Just("caf\u{e9}"),
    ];
    let field = prop_oneof![
        Just("host"),
        Just("path"),
        Just("url"),
        Just("type"),
        Just("scheme"),
        Just("body"),
        Just("req.body"),
        Just("res.body"),
        Just("tag"),
        Just("session"),
    ];
    let leaf = prop_oneof![
        (field, value.clone()).prop_map(|(f, v)| format!("{f}:{v}")),
        value.prop_map(str::to_owned),
        prop_oneof![
            Just("status:200"),
            Just("status:5xx"),
            Just("status:>=400"),
            Just("status:<200"),
            Just("method:get"),
            Just("method:post"),
            Just("port:443"),
            Just("port:<1000"),
            Just("size:0"),
            Just("size:>20"),
            Just("req.size:>0"),
            Just("time:>1s"),
            Just("time:<=1ms"),
            Just("time:2s"),
            Just("header:authorization"),
            Just("header:cookie=sid"),
            Just("res.header:upgrade=websocket"),
            Just("is:replay"),
            Just("is:intercepted"),
            Just("is:error"),
            Just("is:websocket"),
            Just("is:tls"),
            Just("proto:h1"),
            Just("proto:h2"),
            Just("proto:ws"),
            Just("has:response"),
            Just("has:body"),
            Just("has:cookie"),
            Just("in:scope"),
            Just("host~/^api/"),
            Just("body~/user_id=\\d+/"),
            Just("path~/ADMIN/i"),
        ]
        .prop_map(str::to_owned),
    ];
    leaf.prop_recursive(4, 24, 3, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 2..4).prop_map(|v| v.join(" ")),
            prop::collection::vec(inner.clone(), 2..4).prop_map(|v| v.join(" or ")),
            inner.clone().prop_map(|a| format!("not {a}")),
            inner.clone().prop_map(|a| format!("-({a})")),
            inner.prop_map(|a| format!("({a})")),
        ]
    })
}

/// bn-sqkk7: an absolute URL with nothing after the host is stored with the
/// path the origin was sent, and a row of an older version, with an empty
/// path, still gets the evaluator's answer. The raw target stays as it came.
#[test]
fn an_absolute_target_without_a_path_is_found_by_the_path_that_was_sent() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let mut rng = Rng(0x5eed_0002);
    let mut flows = Vec::new();
    for (method, target, path) in [
        ("GET", "http://example.com", "/"),
        ("GET", "https://example.com?x=1", "/"),
        ("OPTIONS", "http://example.com", "*"),
        ("OPTIONS", "http://example.com?x=1", "/"),
        ("GET", "http://example.com/a", "/a"),
    ] {
        let mut flow = random_flow(&mut rng);
        flow.request.line = Some(RequestLine {
            method: method.into(),
            target: target.into(),
            version: HttpVersion::Http11,
        });
        flows.push((store(&tx, &flow), flow, target, path));
    }
    committed(&writer);
    let reader = FlowReader::open(&dir).expect("reader");
    let conn = crate::open::open_write(&dir, &acquired.lock).expect("write");
    for (id, flow, target, path) in &flows {
        let stored: Option<String> = conn
            .query_row(
                "SELECT path FROM flows WHERE id = ?1",
                [id.to_rowid().expect("rowid")],
                |r| r.get(0),
            )
            .expect("path");
        assert_eq!(stored.as_deref(), Some(*path), "{target}");
        let read = reader.get(*id).expect("read").expect("stored");
        let line = read.request.line.as_ref().expect("line");
        assert_eq!(line.target.as_bytes(), target.as_bytes());
        assert_eq!(line, flow.request.line.as_ref().expect("line"));
    }
    let check = |rows: &str| {
        for src in [
            "path:/",
            "not path:/",
            "path:/*",
            "path:*",
            "path:/a",
            "path~/^\\/$/",
            "path~/^$/",
        ] {
            let filter = parse(src);
            let matcher = Matcher::new(&filter);
            let want: Vec<FlowId> = flows
                .iter()
                .filter(|(_, flow, ..)| matcher.matches_default(flow))
                .map(|(id, ..)| *id)
                .collect();
            let got = all_ids(&reader, &filter, Order::OldestFirst);
            assert_eq!(got, want, "{src} over {rows} rows");
        }
    };
    check("new");
    for (id, _, target, _) in &flows[..4] {
        let changed = conn
            .execute(
                "UPDATE flows SET path = '' WHERE id = ?1",
                [id.to_rowid().expect("rowid")],
            )
            .expect("update");
        assert_eq!(changed, 1, "{target}");
    }
    check("old");
}

#[test]
fn random_filters_over_random_flows_equal_the_evaluator() {
    let world = world(0x5eed_0002, 110, 40);
    let reader = world.reader();
    let config = Config {
        cases: 600,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner =
        TestRunner::new_with_rng(config, TestRng::deterministic_rng(RngAlgorithm::ChaCha));
    let parsed = std::cell::Cell::new(0_u32);
    runner
        .run(&filter_strategy(), |src| {
            let Ok(filter) = teapot_core::filter::parse(&src) else {
                return Ok(());
            };
            parsed.set(parsed.get() + 1);
            let want = world.want(&filter);
            let got = all_ids(&reader, &filter, Order::OldestFirst);
            prop_assert_eq!(&got, &want, "filter {:?}", src);
            same_answers_without_binary_bodies(&world, &filter, &src);
            // A small page, which walks a window of ids when SQLite would
            // sort (`list_plan`).
            let page = reader
                .list(
                    &filter,
                    &ListOptions {
                        limit: 5,
                        ..ListOptions::default()
                    },
                )
                .expect("page");
            let newest: Vec<FlowId> = want.iter().rev().take(5).copied().collect();
            prop_assert_eq!(
                page.flows.iter().map(|s| s.id).collect::<Vec<_>>(),
                newest,
                "page {:?}",
                src
            );
            let count = reader.count(&filter, ScanLimits::default()).expect("count");
            prop_assert!(count.complete);
            prop_assert_eq!(count.matched, want.len() as u64, "count {:?}", src);
            Ok(())
        })
        .expect("differential");
    assert!(parsed.get() > 400, "only {} filters parsed", parsed.get());
}

// bn-1dh: `in:scope` with a scope, through SQL and the residual evaluator,
// held to the evaluator with the same scope (`ScopedContext`).

/// Entries that cover some of `HOSTS` and not others: subdomains, an exact
/// origin, an address with a port, a path glob.
fn test_scope() -> teapot_core::scope::Scope {
    use teapot_core::scope::ScopeEntry;
    let mut scope = teapot_core::scope::Scope::default();
    for entry in [
        ScopeEntry::parse("api.example.com").and_then(ScopeEntry::with_subdomains),
        ScopeEntry::parse("https://example.com"),
        ScopeEntry::parse("10.0.0.1:8080"),
        ScopeEntry::parse("a.b").and_then(|e| e.with_path("/admin*")),
        ScopeEntry::parse("café.example"),
    ] {
        assert_eq!(scope.add(entry.expect("entry")), Ok(true));
    }
    scope
}

#[test]
fn individual_filter_lookup_agrees_with_paged_queries() {
    let world = world(0x51a7, 40, 10);
    let mut reader = world.reader();
    reader.set_scope(Arc::new(test_scope()));
    let mut requested: Vec<_> = world.flows.iter().rev().map(|(id, _)| *id).collect();
    requested.extend([requested[0], FlowId(0), FlowId(u64::MAX)]);
    for src in [
        "",
        "tag:todo",
        "state:live",
        "status:200",
        "in:scope",
        "has:finding",
        "body:hello",
        "host:example.com",
    ] {
        let filter = parse(src);
        let listed: HashSet<_> = all_ids(&reader, &filter, Order::OldestFirst)
            .into_iter()
            .collect();
        for (id, _) in &world.flows {
            assert_eq!(
                reader.matches_id(*id, &filter).expect("lookup"),
                listed.contains(id),
                "{src}, {id}"
            );
        }
        let expected: Vec<_> = requested
            .iter()
            .copied()
            .filter(|id| listed.contains(id))
            .map(|id| (id, reader.id_in_scope(id).expect("scope mark")))
            .collect();
        let actual: Vec<_> = reader
            .lookup_summaries(&requested, &filter)
            .expect("batch lookup")
            .into_iter()
            .map(|(summary, mark)| (summary.id, mark))
            .collect();
        assert_eq!(actual, expected, "{src}");
    }
}

impl World {
    /// The evaluator's answer with `scope`, ascending.
    fn want_in(&self, filter: &Filter, scope: &teapot_core::scope::Scope) -> Vec<FlowId> {
        let matcher = Matcher::new(filter);
        let ctx = ScopedContext::new(scope, &DefaultContext);
        self.flows
            .iter()
            .filter(|(_, f)| matcher.matches(f, &ctx))
            .map(|(id, _)| *id)
            .collect()
    }
}

/// `check` for a reader that holds `scope`.
fn check_scoped(world: &World, reader: &FlowReader, scope: &teapot_core::scope::Scope, src: &str) {
    let filter = parse(src);
    let want = world.want_in(&filter, scope);
    assert_eq!(
        all_ids(reader, &filter, Order::OldestFirst),
        want,
        "{src:?}"
    );
    let mut got = all_ids(reader, &filter, Order::NewestFirst);
    got.reverse();
    assert_eq!(got, want, "{src:?} (newest first)");
    let count = reader.count(&filter, ScanLimits::default()).expect("count");
    assert!(count.complete, "{src}: {count:?}");
    assert_eq!(count.matched, want.len() as u64, "count of {src:?}");
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let page = reader
            .list(
                &filter,
                &ListOptions {
                    after,
                    limit: 7,
                    order: Order::OldestFirst,
                    ..ListOptions::default()
                },
            )
            .expect("page");
        seen.extend(page.flows.iter().map(|s| s.id));
        match page.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    assert_eq!(seen, want, "paged {src:?}");
}

#[test]
fn in_scope_returns_the_evaluators_set_with_a_scope() {
    let world = world(0x5eed_0003, 120, 50);
    let scope = Arc::new(test_scope());
    let mut reader = world.reader();
    reader.set_scope(Arc::clone(&scope));
    // Not vacuous: some flows are in scope and many are not, for each reason.
    let inside = world.want_in(&parse("in:scope"), &scope);
    assert!(inside.len() >= 5, "{} in scope", inside.len());
    assert!(
        inside.len() + 20 <= world.flows.len(),
        "{} in scope",
        inside.len()
    );
    assert!(
        world.flows.iter().any(|(_, f)| f.destination.is_none()
            && scope.check(&f.request, &f.connection, None).is_err())
    );
    for src in [
        "in:scope",
        "not in:scope",
        "-in:scope",
        "in:scope method:post",
        "in:scope or status:5xx",
        "not in:scope host:example.com",
        "in:scope path:/admin*",
        "in:scope login",
        "(in:scope or is:replay) not has:response",
        "in:scope in:scope",
    ] {
        check_scoped(&world, &reader, &scope, src);
    }
    // An empty scope: nothing, decided by SQL alone.
    let empty = teapot_core::scope::Scope::default();
    let mut none = world.reader();
    none.set_scope(Arc::new(empty.clone()));
    check_scoped(&world, &none, &empty, "in:scope");
    check_scoped(&world, &none, &empty, "not in:scope");
    let page = none
        .list(&parse("not in:scope"), &ListOptions::default())
        .expect("list");
    assert_eq!(page.scan.checked_in_memory, 0);
    // A reader with no scope at all answers as the default context.
    assert_eq!(
        all_ids(&world.reader(), &parse("in:scope"), Order::OldestFirst),
        Vec::<FlowId>::new()
    );
}

/// bn-2lre: a list row's `in_scope` is `Scope::contains_flow` on the whole
/// flow (Host header, connection and destination), the same answer
/// `in:scope` gives, and is absent without a scope.
#[test]
fn id_in_scope_is_in_scope_of_the_whole_flow() {
    let world = world(0x5eed_0005, 120, 50);
    let scope = Arc::new(test_scope());
    let mut reader = world.reader();
    assert_eq!(
        reader.id_in_scope(world.flows[0].0).expect("read"),
        None,
        "no scope set"
    );
    reader.set_scope(Arc::clone(&scope));
    let inside = all_ids(&reader, &parse("in:scope"), Order::OldestFirst);
    assert!(!inside.is_empty() && inside.len() < world.flows.len());
    for (id, flow) in &world.flows {
        let marked = reader.id_in_scope(*id).expect("read");
        assert_eq!(marked, Some(scope.contains_flow(flow)), "flow {id:?}");
        assert_eq!(marked == Some(true), inside.contains(id), "flow {id:?}");
        assert_eq!(reader.flow_in_scope(flow), marked);
    }
    reader.set_scope(Arc::new(teapot_core::scope::Scope::default()));
    assert_eq!(reader.id_in_scope(world.flows[0].0).expect("read"), None);
}

#[test]
fn random_filters_with_a_scope_equal_the_evaluator() {
    let world = world(0x5eed_0004, 90, 30);
    let scope = Arc::new(test_scope());
    let mut reader = world.reader();
    reader.set_scope(Arc::clone(&scope));
    let config = Config {
        cases: 250,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner =
        TestRunner::new_with_rng(config, TestRng::deterministic_rng(RngAlgorithm::ChaCha));
    // Every filter has `in:scope` in it, combined three ways.
    let strategy = (filter_strategy(), 0..3_u8).prop_map(|(f, how)| match how {
        0 => format!("in:scope {f}"),
        1 => format!("({f}) or not in:scope"),
        _ => format!("not (in:scope or {f})"),
    });
    let parsed = std::cell::Cell::new(0_u32);
    runner
        .run(&strategy, |src| {
            let Ok(filter) = teapot_core::filter::parse(&src) else {
                return Ok(());
            };
            parsed.set(parsed.get() + 1);
            let want = world.want_in(&filter, &scope);
            let got = all_ids(&reader, &filter, Order::OldestFirst);
            prop_assert_eq!(&got, &want, "filter {:?}", src);
            let count = reader.count(&filter, ScanLimits::default()).expect("count");
            prop_assert!(count.complete);
            prop_assert_eq!(count.matched, want.len() as u64, "count {:?}", src);
            Ok(())
        })
        .expect("differential");
    assert!(parsed.get() > 150, "only {} filters parsed", parsed.get());
}

#[test]
fn reading_a_flow_back_gives_what_was_stored() {
    let world = world(0x5eed_0003, 30, 10);
    let reader = world.reader();
    for (id, original) in &world.flows {
        let got = reader.get(*id).expect("get").expect("exists");
        assert_eq!(got.state, original.state);
        assert_eq!(got.origin, original.origin);
        assert_eq!(got.destination, original.destination);
        assert_eq!(got.connection, original.connection);
        assert_eq!(got.annotations, original.annotations);
        assert_eq!(got.error, original.error);
        assert_eq!(got.request.line, original.request.line);
        assert_eq!(got.request.headers, original.request.headers);
        assert_eq!(got.request.raw_head, original.request.raw_head);
        assert_eq!(
            got.response
                .as_ref()
                .map(|r| (&r.line, &r.headers, &r.timing.body_done)),
            original
                .response
                .as_ref()
                .map(|r| (&r.line, &r.headers, &r.timing.body_done))
        );
        assert_eq!(
            got.websocket.as_ref().map(Vec::len),
            original.websocket.as_ref().map(Vec::len)
        );
        // Bodies come back as references with the same lengths, and their
        // bytes through read_body.
        for (kind, stored, orig) in [
            (
                MessageKind::Request,
                got.request.body.as_ref(),
                original.request.body.as_ref(),
            ),
            (
                MessageKind::Response,
                got.response.as_ref().and_then(|r| r.body.as_ref()),
                original.response.as_ref().and_then(|r| r.body.as_ref()),
            ),
        ] {
            assert_eq!(stored.map(|b| b.captured_len), orig.map(|b| b.captured_len));
            let Some(orig) = orig else { continue };
            assert!(matches!(stored.map(|b| &b.content), Some(BodyRef::Hash(_))));
            let BodyRef::Bytes(bytes) = &orig.content else {
                unreachable!("generated bodies are inline");
            };
            let read = reader
                .read_body(
                    *id,
                    kind,
                    BodyRead {
                        decode: false,
                        max_bytes: MAX_BODY_READ,
                    },
                )
                .expect("read")
                .expect("body");
            assert_eq!(read.bytes, bytes.as_bytes());
            assert!(!read.cut);
            assert_eq!(read.completeness, orig.completeness);
            let small = reader
                .read_body(
                    *id,
                    kind,
                    BodyRead {
                        decode: false,
                        max_bytes: 3,
                    },
                )
                .expect("read")
                .expect("body");
            assert_eq!(small.bytes.len(), bytes.as_bytes().len().min(3));
            assert_eq!(small.cut, bytes.as_bytes().len() > 3);
        }
        assert!(reader.connection().is_autocommit());
    }
    assert!(reader.get(FlowId(999_999)).expect("get").is_none());
}

#[test]
fn lineage_reads_one_row_and_never_the_websocket_transcript_or_the_response() {
    // bn-35as review cr-22l1v5: the passive runner walks a scan answer's
    // parent chain once per answer. A base with a big WebSocket transcript
    // must not be read whole for each of its many active children.
    const MESSAGES: u64 = 3_000;
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let mut flow = random_flow(&mut Rng(0x35a5_0001));
    flow.request.line = Some(RequestLine {
        method: WireBytes(b"GET".to_vec()),
        target: WireBytes(b"/socket?room=1".to_vec()),
        version: HttpVersion::Http11,
    });
    flow.websocket = Some(
        (0..MESSAGES)
            .map(|seq| WsMessage {
                compression: None,
                wire_len: None,
                seq,
                direction: WsDirection::ServerToClient,
                opcode: WsOpcode::Text,
                payload: Body::complete_bytes(vec![b'x'; 512]),
                provenance: WsProvenance::Relayed,
                received_payload: None,
                at: T0,
            })
            .collect(),
    );
    let tx = writer.sender();
    let id = store(&tx, &flow);
    committed(&writer);
    let reader = FlowReader::open(&dir).expect("reader");
    let full = reader.get(id).expect("get").expect("flow");
    assert_eq!(
        full.websocket.as_ref().map(Vec::len),
        usize::try_from(MESSAGES).ok()
    );
    let lineage = reader.lineage(id).expect("lineage").expect("flow");
    assert_eq!(
        (
            lineage.origin,
            lineage.parent,
            &lineage.destination,
            &lineage.request.line,
            &lineage.request.headers,
            &lineage.connection.connect_authority,
        ),
        (
            full.origin,
            full.parent,
            &full.destination,
            &full.request.line,
            &full.request.headers,
            &full.connection.connect_authority,
        )
    );
    assert!(lineage.websocket.is_none() && lineage.response.is_none());
    assert!(lineage.request.body.is_none());
    // Make every row lineage must not read unreadable: the WebSocket
    // messages and the response. The full read now fails; lineage does not,
    // so it never touched them.
    {
        let conn = rusqlite::Connection::open(dir.db_path()).expect("writable");
        conn.busy_timeout(Duration::from_secs(10)).expect("busy");
        let rowid = id.to_rowid().expect("rowid");
        let broken = conn
            .execute(
                "UPDATE ws_messages SET opcode = 'not-an-opcode' WHERE flow_id = ?1",
                [rowid],
            )
            .expect("break ws");
        assert_eq!(u64::try_from(broken).ok(), Some(MESSAGES));
        conn.execute(
            "UPDATE messages SET anomalies = 'not json' WHERE flow_id = ?1 AND kind <> 'request'",
            [rowid],
        )
        .expect("break response");
    }
    assert!(
        reader.get(id).is_err(),
        "the full read sees the broken rows"
    );
    let again = reader
        .lineage(id)
        .expect("lineage reads none of them")
        .expect("flow");
    assert_eq!(again.request.line, full.request.line);
    assert!(reader.lineage(FlowId(999_999)).expect("lineage").is_none());
}

#[test]
fn websocket_history_is_paged_and_high_sequences_are_looked_up_directly() {
    const INITIAL: u64 = 2_049;
    const APPENDED: u64 = 17;
    const PAGE: usize = 64;

    fn message(seq: u64) -> WsMessage {
        WsMessage {
            compression: None,
            wire_len: None,
            seq,
            direction: if seq.is_multiple_of(2) {
                WsDirection::ClientToServer
            } else {
                WsDirection::ServerToClient
            },
            opcode: WsOpcode::Text,
            payload: Body::complete_bytes(b"bounded-history".to_vec()),
            provenance: WsProvenance::Relayed,
            received_payload: None,
            at: T0 + time::Duration::nanoseconds(i64::try_from(seq).expect("test seq")),
        }
    }

    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let mut flow = random_flow(&mut Rng(0x05ee_d2e8));
    flow.state = FlowState::Live;
    flow.websocket = Some((0..INITIAL).map(message).collect());
    let tx = writer.sender();
    let id = store(&tx, &flow);
    committed(&writer);

    let reader = FlowReader::open(&dir).expect("reader");
    assert!(matches!(
        reader.websocket_messages(id, None, 0),
        Err(QueryError::BadOption(_))
    ));
    assert!(matches!(
        reader.websocket_messages(id, None, MAX_WEBSOCKET_LIMIT + 1),
        Err(QueryError::BadOption(_))
    ));

    let high = reader
        .websocket_message(id, INITIAL - 1)
        .expect("direct lookup")
        .expect("high sequence exists");
    assert_eq!(high.seq, INITIAL - 1);
    assert_eq!(high.payload.captured_len, b"bounded-history".len() as u64);
    assert!(
        reader
            .websocket_message(id, INITIAL + APPENDED + 100)
            .expect("missing direct lookup")
            .is_none()
    );

    // Start the walk before more messages arrive. Keyset paging by sequence
    // must neither repeat the first page nor lose the concurrent appends.
    let first = reader
        .websocket_messages(id, None, PAGE)
        .expect("first page")
        .expect("flow");
    assert!(first.websocket);
    assert_eq!(first.messages.len(), PAGE);
    assert_eq!(first.next, Some((PAGE - 1) as u64));
    for seq in INITIAL..INITIAL + APPENDED {
        send(
            &tx,
            Record::WebSocket(Box::new(
                WsRecord::from_message(id, &message(seq)).expect("ws append"),
            )),
        );
    }
    committed(&writer);

    let mut seen: Vec<u64> = first.messages.iter().map(|message| message.seq).collect();
    let mut after = first.next;
    loop {
        let page = reader
            .websocket_messages(id, after, PAGE)
            .expect("page")
            .expect("flow");
        assert!(page.websocket);
        assert!(
            page.messages.len() <= PAGE,
            "page allocation escaped its bound"
        );
        seen.extend(page.messages.iter().map(|message| message.seq));
        let Some(next) = page.next else { break };
        assert_eq!(page.messages.last().map(|message| message.seq), Some(next));
        after = Some(next);
    }
    assert_eq!(seen, (0..INITIAL + APPENDED).collect::<Vec<_>>());

    writer.shutdown().expect("writer shutdown");
}

#[test]
fn clearance_provenance_is_monotonic_across_protocol_updates() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let mut rng = Rng(69);
    let mut flow = random_flow(&mut rng);
    flow.state = FlowState::Live;
    flow.provenance = Provenance::Originated;
    let id = store(&tx, &flow);
    let mut mark = FlowUpdate::new(id);
    mark.provenance = Some(Provenance::ClearanceSent);
    send(&tx, Record::FlowUpdate(Box::new(mark)));
    let mut stale = FlowUpdate::new(id);
    stale.provenance = Some(Provenance::Originated);
    send(&tx, Record::FlowUpdate(Box::new(stale)));
    committed(&writer);

    let stored = FlowReader::open(&dir)
        .expect("reader")
        .get(id)
        .expect("read")
        .expect("flow");
    assert_eq!(stored.provenance, Provenance::ClearanceSent);
}

#[test]
fn legacy_clearance_tag_migrates_fail_closed_and_cannot_be_removed_or_spoofed() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let mut rng = Rng(70);
    let mut legacy = random_flow(&mut rng);
    legacy.provenance = Provenance::Originated;
    let legacy_id = store(&tx, &legacy);
    let mut ordinary = random_flow(&mut rng);
    ordinary.provenance = Provenance::Originated;
    let ordinary_id = store(&tx, &ordinary);
    committed(&writer);

    let legacy_tag = "clearance:api.example.test".to_owned();
    let mut conn = crate::open::open_write(&dir, &acquired.lock).expect("write");
    conn.execute(
        "INSERT INTO flow_tags (flow_id, tag) VALUES (?1, ?2)",
        (i64::try_from(legacy_id.0).expect("id"), &legacy_tag),
    )
    .expect("old-version fixture");

    let reader = FlowReader::open(&dir).expect("reader after restart");
    let migrated = reader.get(legacy_id).expect("read").expect("legacy flow");
    assert_eq!(migrated.provenance, Provenance::Clearance);
    assert!(
        migrated
            .annotations
            .tags
            .iter()
            .all(|tag| !tag.starts_with("clearance:")),
        "legacy authority is no longer a mutable annotation"
    );

    let remove = crate::annotate::tag(
        &mut conn,
        &[legacy_id],
        &[],
        std::slice::from_ref(&legacy_tag),
    )
    .expect_err("public tag removal cannot erase provenance");
    assert!(remove.to_string().contains("reserved"), "{remove}");
    let spoof = crate::annotate::tag(&mut conn, &[ordinary_id], &[legacy_tag], &[])
        .expect_err("ordinary flow cannot spoof provenance");
    assert!(spoof.to_string().contains("reserved"), "{spoof}");
    drop(conn);

    let restarted = FlowReader::open(&dir).expect("second restart");
    assert_eq!(
        restarted
            .get(legacy_id)
            .expect("read")
            .expect("legacy")
            .provenance,
        Provenance::Clearance
    );
    assert_eq!(
        restarted
            .get(ordinary_id)
            .expect("read")
            .expect("ordinary")
            .provenance,
        Provenance::Originated
    );
}

#[test]
fn bodies_are_decoded_on_request_and_bounded() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let mut rng = Rng(7);
    let mut flow = random_flow(&mut rng);
    let mut headers = Headers::default();
    headers.push("Content-Encoding", "gzip");
    let text = "Hello gzip world ".repeat(100);
    flow.response = Some(Response {
        line: None,
        headers,
        body: Some(Body::complete_bytes(gzip(text.as_bytes()))),
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: Timing::starting(T0),
    });
    let id = store(&tx, &flow);
    committed(&writer);
    let reader = FlowReader::open(&dir).expect("reader");
    let decoded = reader
        .read_body(
            id,
            MessageKind::Response,
            BodyRead {
                decode: true,
                max_bytes: MAX_BODY_READ,
            },
        )
        .expect("read")
        .expect("body");
    assert_eq!(decoded.bytes, text.as_bytes());
    assert!(!decoded.cut);
    assert!(matches!(decoded.decoding, Decoding::Decoded { .. }));
    let cut = reader
        .read_body(
            id,
            MessageKind::Response,
            BodyRead {
                decode: true,
                max_bytes: 10,
            },
        )
        .expect("read")
        .expect("body");
    assert_eq!(cut.bytes, &text.as_bytes()[..10]);
    assert!(cut.cut, "a decode stopped at the limit is cut");
    let raw = reader
        .read_body(id, MessageKind::Response, BodyRead::default())
        .expect("read")
        .expect("body");
    assert_eq!(raw.bytes, gzip(text.as_bytes()));
    assert_eq!(raw.decoding, Decoding::AsStored);
    assert!(matches!(
        reader.read_body(
            id,
            MessageKind::Response,
            BodyRead {
                decode: false,
                max_bytes: MAX_BODY_READ + 1
            }
        ),
        Err(QueryError::BadOption(_))
    ));
    assert!(
        reader
            .read_body(id, MessageKind::ResponseSent, BodyRead::default())
            .expect("read")
            .is_none()
    );
    drop(writer);
}

// bn-1ti: a long body read a window at a time, plain and coded.
#[test]
fn a_body_is_read_a_window_at_a_time_from_an_offset() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let mut rng = Rng(11);
    let text: Vec<u8> = (0..5000_u32).map(|i| b'a' + (i % 26) as u8).collect();
    let mut plain = random_flow(&mut rng);
    let mut coded = random_flow(&mut rng);
    for (flow, coding) in [(&mut plain, None), (&mut coded, Some("gzip"))] {
        let mut headers = Headers::default();
        if let Some(c) = coding {
            headers.push("Content-Encoding", c);
        }
        let bytes = if coding.is_some() {
            gzip(&text)
        } else {
            text.clone()
        };
        flow.response = Some(Response {
            line: None,
            headers,
            body: Some(Body::complete_bytes(bytes)),
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: Timing::starting(T0),
        });
    }
    let plain_id = store(&tx, &plain);
    let coded_id = store(&tx, &coded);
    committed(&writer);
    let reader = FlowReader::open(&dir).expect("reader");
    for id in [plain_id, coded_id] {
        let read = |offset: u64, max_bytes: usize| {
            reader
                .read_body_at(
                    id,
                    MessageKind::Response,
                    BodyRead {
                        decode: true,
                        max_bytes,
                    },
                    offset,
                )
                .expect("read")
                .expect("body")
        };
        let mut joined = Vec::new();
        let mut offset = 0;
        loop {
            let window = read(offset, 1024);
            assert!(window.bytes.len() <= 1024);
            joined.extend_from_slice(&window.bytes);
            offset += window.bytes.len() as u64;
            if !window.cut {
                break;
            }
        }
        assert_eq!(joined, text, "the windows make up the body");
        let middle = read(4000, 10);
        assert_eq!(middle.bytes, &text[4000..4010]);
        assert!(middle.cut);
        let last = read(4990, 100);
        assert_eq!(last.bytes, &text[4990..]);
        assert!(!last.cut, "nothing follows the last window");
        let past = read(9000, 100);
        assert!(past.bytes.is_empty() && !past.cut);
    }
    drop(writer);
}

// ---------------------------------------------------------------------------
// Bounded work.

thread_local! {
    static DECODED_BYTES: Cell<usize> = const { Cell::new(0) };
}

pub(super) fn record_decoded_bytes(bytes: usize) {
    DECODED_BYTES.with(|count| count.set(count.get() + bytes));
}

#[test]
#[ignore = "release measurement of decoder output on a 20 MB body"]
fn coded_body_window_work() {
    const LEN: usize = 20_000_000;
    const MIB: usize = 1024 * 1024;
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let text: Vec<u8> = (b'a'..=b'z').cycle().take(LEN).collect();
    let coded = gzip(&text);
    let coded_len = coded.len();
    let id = store_coded(&writer.sender(), "gzip", Body::complete_bytes(coded));
    committed(&writer);
    println!("gzip {coded_len} coded bytes, {LEN} decoded bytes");
    for (name, offsets, size) in [
        ("index", (0..LEN).step_by(MIB).collect::<Vec<_>>(), MIB),
        (
            "random",
            vec![0, 10_000_000, LEN - 4096, 4096, 2_000_000, LEN - 4096],
            4096,
        ),
    ] {
        for cached in [false, true] {
            let cache = Arc::new(DecodedBodyCache::default());
            let mut work = Vec::new();
            for &offset in &offsets {
                let reader = FlowReader::open(&dir)
                    .expect("reader")
                    .with_decoded_body_cache(cached.then(|| Arc::clone(&cache)));
                let got = read_coded_window(&reader, id, offset as u64, size);
                assert_eq!(got.bytes, text[offset..LEN.min(offset + size)]);
                work.push(take_decoded_bytes());
            }
            println!(
                "{name}, cache={cached}: {work:?} bytes by window, {} total",
                work.iter().sum::<usize>()
            );
            if cached {
                assert!((size..=size + 16 * 1024).contains(&work[0]));
                assert_eq!(work[1], LEN);
                assert!(work[2..].iter().all(|&bytes| bytes == 0));
            }
        }
    }
}

fn take_decoded_bytes() -> usize {
    DECODED_BYTES.with(|count| count.replace(0))
}

fn store_coded(tx: &Sender, encoding: &str, body: Body) -> FlowId {
    let mut flow = random_flow(&mut Rng(17));
    let mut headers = Headers::default();
    headers.push("Content-Encoding", encoding);
    flow.response = Some(Response {
        line: None,
        headers,
        body: Some(body),
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: Timing::starting(T0),
    });
    store(tx, &flow)
}

fn read_coded_window(reader: &FlowReader, id: FlowId, offset: u64, max_bytes: usize) -> BodyBytes {
    reader
        .read_body_at(
            id,
            MessageKind::Response,
            BodyRead {
                decode: true,
                max_bytes,
            },
            offset,
        )
        .expect("read")
        .expect("body")
}

#[test]
fn decoded_cache_rejects_equal_length_blob_replacement_before_and_after_fill() {
    use crate::blob::Corruption;

    const LEN: usize = 512 * 1024;
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let original = gzip(&vec![b'a'; LEN]);
    let replacement = gzip(&vec![b'b'; LEN]);
    assert_eq!(original.len(), replacement.len());
    let hash = BodyHash(*blake3::hash(&original).as_bytes());
    let found = BodyHash(*blake3::hash(&replacement).as_bytes());
    let id = store_coded(
        &writer.sender(),
        "gzip",
        Body::complete_bytes(original.clone()),
    );
    committed(&writer);
    let reader = FlowReader::open(&dir)
        .expect("reader")
        .with_decoded_body_cache(Some(Arc::default()));
    let path = reader.blobs.path_of(&hash);
    assert!(path.is_file(), "fixture must be a file-backed blob");
    let assert_corrupt = || {
        assert!(matches!(
            reader.read_body_at(id, MessageKind::Response, BodyRead { decode: true, max_bytes: 8 }, 1),
            Err(QueryError::Blob(BlobError::Corrupt { hash: key, corruption: Corruption::Hash { found: actual } }))
                if key == hash && actual == found
        ));
        assert_eq!(take_decoded_bytes(), 0);
    };

    std::fs::write(&path, &replacement).expect("replace bytes before any fill");
    assert_corrupt();
    std::fs::write(&path, &original).expect("restore blob");
    let good = read_coded_window(&reader, id, 1, 8);
    assert_eq!(good.bytes, b"aaaaaaaa");
    assert_eq!(take_decoded_bytes(), LEN);

    let new_path = path.with_extension("replacement");
    std::fs::write(&new_path, &replacement).expect("write replacement file");
    std::fs::rename(&new_path, &path).expect("replace file after fill");
    assert_corrupt();
    std::fs::write(&path, &original).expect("restore blob");
    assert_eq!(read_coded_window(&reader, id, 1, 8), good);
    assert_eq!(take_decoded_bytes(), 0, "restored verified hit");
}

#[test]
fn decoded_cache_windows_keep_nested_and_deflate_fallback_semantics_when_warmed() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let text = b"The same bytes should appear in every preview.";
    let nested = gzip(&gzip(&gzip(text)));
    // A stored raw DEFLATE block can start with a valid zlib header. The
    // following bytes fail zlib validation and decode as raw DEFLATE.
    let rest_len = u8::try_from(text.len() - 1).expect("short fixture");
    let mut raw = vec![
        0x78, 1, 0, 0xfe, 0xff, text[0], 1, rest_len, 0, !rest_len, 0xff,
    ];
    raw.extend_from_slice(&text[1..]);
    assert_eq!(
        decode::decode_content_encoding("deflate", &raw, &Limits::default())
            .expect("decode")
            .data,
        text
    );
    assert!(matches!(
        decode::flate::decode_zlib(
            &raw,
            Limits::default().max_output,
            decode::TruncationReason::OutputLimit
        )
        .1,
        Status::Malformed { .. }
    ));
    let ids = [("gzip, gzip, gzip", nested), ("deflate", raw)]
        .map(|(encoding, bytes)| store_coded(&tx, encoding, Body::complete_bytes(bytes)));
    committed(&writer);
    let fresh = || {
        FlowReader::open(&dir)
            .expect("reader")
            .with_decoded_body_cache(Some(Arc::default()))
    };
    for id in ids {
        let cold = read_coded_window(&fresh(), id, 0, 4);
        assert_eq!(take_decoded_bytes(), text.len());
        let warm = fresh();
        assert_eq!(read_coded_window(&warm, id, 9, 6).bytes, text[9..15]);
        assert_eq!(take_decoded_bytes(), text.len());
        assert_eq!(cold, read_coded_window(&warm, id, 0, 4));
        assert_eq!(take_decoded_bytes(), 0);
        assert_eq!(cold.bytes, text[..4]);
        assert!(cold.cut);
    }
}

#[test]
fn decoded_cache_zstd_preview_matches_warm_read_across_short_frame_and_bad_checksum() {
    // Zstd -1 frames with pledged content size and checksum. The first holds
    // 8 KiB of 'a', so it produces a short read. The second holds 12 KiB of
    // 'b', which fits a full 16 KiB read but not a reduced 8 KiB read.
    const FIRST: &[u8] = b"\x28\xb5\x2f\xfd\x64\x00\x1f\x4d\x00\x00\x10\x61\x61\x01\x00\xfb\xdf\x03\x2c\x03\x94\xa5\x42";
    const SECOND: &[u8] = b"\x28\xb5\x2f\xfd\x64\x00\x2f\x4d\x00\x00\x10\x62\x62\x01\x00\xfb\x8f\x07\x58\x72\x9c\xc7\xf6";
    const PREVIEW: usize = 10 * 1024;
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let valid = [FIRST, SECOND].concat();
    let mut corrupt = valid.clone();
    *corrupt.last_mut().expect("checksum") ^= 1;
    let ids = [valid, corrupt].map(|raw| store_coded(&tx, "zstd", Body::complete_bytes(raw)));
    committed(&writer);

    let fresh = || {
        FlowReader::open(&dir)
            .expect("reader")
            .with_decoded_body_cache(Some(Arc::default()))
    };
    for (id, bad_checksum) in ids.into_iter().zip([false, true]) {
        let cold = read_coded_window(&fresh(), id, 0, PREVIEW);
        let warm = fresh();
        assert_eq!(read_coded_window(&warm, id, 1, 1).bytes, b"a");
        let hot = read_coded_window(&warm, id, 0, PREVIEW);
        assert_eq!(
            cold.bytes.len(),
            hot.bytes.len(),
            "same preview length after warming"
        );
        assert_eq!(cold, hot);
        let mut expected = vec![b'a'; 8 * 1024];
        let status = if bad_checksum {
            Status::Malformed {
                coding: Coding::Zstd,
                fault: decode::Fault::Corrupt,
            }
        } else {
            expected.resize(PREVIEW, b'b');
            Status::Truncated {
                reason: decode::TruncationReason::OutputLimit,
            }
        };
        assert_eq!(cold.bytes, expected);
        assert_eq!(
            cold.decoding,
            Decoding::Decoded {
                status,
                codings: vec![Coding::Zstd]
            }
        );
    }
}

#[test]
fn coded_body_windows_reuse_decoded_bytes_across_readers_and_respect_codings() {
    const TEXT: &[u8] = b"The coded body has lines.\nAnother line here.\n";
    // Encoded with `brotli -q 1 -c` and `zstd -q -1 -c`.
    let br = [b"\x0f\x16\x80".as_slice(), TEXT, b"\x03"].concat();
    let zstd = [
        b"\x28\xb5\x2f\xfd\x04\x48\x69\x01\x00".as_slice(),
        TEXT,
        b"\x80\xfd\xba\x3c",
    ]
    .concat();
    let gz = gzip(TEXT);
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let ids = [("gzip", gz.clone()), ("br", br), ("zstd", zstd)]
        .map(|(encoding, bytes)| store_coded(&tx, encoding, Body::complete_bytes(bytes)));
    let mut truncated = Body::complete_bytes(gz.clone());
    truncated.completeness = Completeness::Truncated;
    let aliased = store_coded(&tx, "identity, X-GZIP", truncated);
    let mismatched = store_coded(&tx, "br", Body::complete_bytes(gz.clone()));
    committed(&writer);

    let cache = Arc::new(DecodedBodyCache::default());
    let reader = || {
        FlowReader::open(&dir)
            .expect("reader")
            .with_decoded_body_cache(Some(Arc::clone(&cache)))
    };
    for id in ids {
        let early = read_coded_window(&reader(), id, 0, 4);
        assert_eq!(early.bytes, TEXT[..4]);
        assert_eq!(
            take_decoded_bytes(),
            TEXT.len(),
            "fixture fits in one decoder chunk"
        );
        let middle = read_coded_window(&reader(), id, 15, 7);
        assert_eq!(take_decoded_bytes(), TEXT.len(), "first seek fills once");
        assert_eq!(middle.bytes, TEXT[15..22]);
        assert!(middle.cut);

        let tail = read_coded_window(&reader(), id, 31, 99);
        assert_eq!(tail.bytes, TEXT[31..]);
        assert!(!tail.cut);
        let earlier = read_coded_window(&reader(), id, 0, 10);
        assert_eq!(earlier.bytes, TEXT[..10]);
        let past = read_coded_window(&reader(), id, u64::MAX, 10);
        assert!(past.bytes.is_empty() && !past.cut);
        assert_eq!(take_decoded_bytes(), 0, "warm seeks decode nothing");
    }

    let alias = read_coded_window(&reader(), aliased, 1, 5);
    assert_eq!(alias.bytes, TEXT[1..6]);
    assert_eq!(alias.completeness, Completeness::Truncated);
    assert_eq!(
        take_decoded_bytes(),
        0,
        "an equivalent chain reuses the blob"
    );
    let other = read_coded_window(&reader(), mismatched, 1, 5);
    assert_ne!(
        other.bytes,
        TEXT[1..6],
        "a different chain uses a different key"
    );
    assert!(matches!(
        other.decoding,
        Decoding::Decoded {
            status: Status::Malformed { .. },
            ..
        }
    ));
    let raw = reader()
        .read_body_at(
            ids[0],
            MessageKind::Response,
            BodyRead {
                decode: false,
                max_bytes: 5,
            },
            1,
        )
        .expect("raw read")
        .expect("body");
    assert_eq!(raw.bytes, gz[1..6]);
    assert_eq!(raw.decoding, Decoding::AsStored);
}

#[test]
fn cached_coded_windows_keep_decode_limits_and_faults() {
    use std::io::Write as _;

    use teapot_core::decode::TruncationReason;

    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let mut bad = gzip(b"The checksum of these bytes is wrong.");
    let checksum = bad.len() - 8;
    bad[checksum] ^= 1;
    let bad_id = store_coded(&tx, "gzip", Body::complete_bytes(bad));
    // Brotli stream for 2 MiB of zeros. The 1 MiB floor wins over 14 × 1000.
    let tiny = b"\x9f\xff\xff\x1f\x00\x24\x00\xe2\xb1\x40\x72\xef\x3f\x00";
    let ratio_id = store_coded(&tx, "br", Body::complete_bytes(tiny.to_vec()));
    let cap = Limits::default().max_output;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let chunk = vec![b'x'; 1024 * 1024];
    for _ in 0..21 {
        encoder.write_all(&chunk).expect("encode");
    }
    let oversized = encoder.finish().expect("gzip");
    assert_eq!(Limits::default().allowance(oversized.len()).0, cap);
    let output_id = store_coded(&tx, "gzip", Body::complete_bytes(oversized));
    let text = b"A text captured behind three encodings.";
    let nested = gzip(&gzip(&gzip(text)));
    let nested_id = store_coded(
        &tx,
        "gzip, gzip, gzip",
        Body::complete_bytes(nested.clone()),
    );
    let deep_id = store_coded(
        &tx,
        "gzip, gzip, gzip, gzip",
        Body::complete_bytes(nested.clone()),
    );
    committed(&writer);
    let reader = FlowReader::open(&dir)
        .expect("reader")
        .with_decoded_body_cache(Some(Arc::default()));

    let malformed_preview = read_coded_window(&reader, bad_id, 0, 4);
    let malformed = read_coded_window(&reader, bad_id, 1, 100);
    assert!(malformed.cut);
    assert!(matches!(
        malformed.decoding,
        Decoding::Decoded {
            status: Status::Malformed { .. },
            ..
        }
    ));
    assert_eq!(malformed, read_coded_window(&reader, bad_id, 1, 100));
    assert_eq!(malformed_preview, read_coded_window(&reader, bad_id, 0, 4));
    let _ = take_decoded_bytes();
    for (id, limit, byte, reason) in [
        (
            ratio_id,
            Limits::default().ratio_floor,
            0,
            TruncationReason::RatioLimit,
        ),
        (output_id, cap, b'x', TruncationReason::OutputLimit),
    ] {
        let tail = read_coded_window(&reader, id, (limit - 8) as u64, 16);
        assert_eq!(tail.bytes, [byte; 8]);
        assert!(tail.cut);
        assert!(
            matches!(tail.decoding, Decoding::Decoded { status: Status::Truncated { reason: got }, .. } if got == reason)
        );
        assert_eq!(take_decoded_bytes(), limit);
        assert_eq!(tail, read_coded_window(&reader, id, (limit - 8) as u64, 16));
        assert_eq!(take_decoded_bytes(), 0);
    }
    assert_eq!(
        read_coded_window(&reader, nested_id, 3, 6).bytes,
        text[3..9]
    );
    let too_deep = read_coded_window(&reader, deep_id, 3, 6);
    assert_eq!(too_deep.bytes, nested[3..9]);
    assert!(matches!(too_deep.decoding, Decoding::Unsupported { .. }));
}

#[test]
fn a_residual_scan_stops_at_its_limit_and_says_so_and_resumes_exactly() {
    let world = world(0x5eed_0004, 0, 60);
    let reader = world.reader();
    // Nothing is indexed, so every row of a bare-word search is decided in
    // memory.
    let filter = parse("hello or status:404");
    let want = world.want(&filter);
    assert!(want.len() > 3, "{want:?}");
    let scan = ScanLimits {
        flows: 5,
        ..ScanLimits::default()
    };
    let mut seen = Vec::new();
    let mut after = None;
    let mut stops = 0;
    loop {
        let page = reader
            .list(
                &filter,
                &ListOptions {
                    after,
                    limit: 1000,
                    order: Order::OldestFirst,
                    scan,
                    ..ListOptions::default()
                },
            )
            .expect("page");
        assert!(page.scan.checked_in_memory <= 5);
        if page.scan.stopped.is_some() {
            stops += 1;
            assert_eq!(page.scan.stopped, Some(Stop::FlowLimit));
            assert!(page.next.is_some(), "a stopped page says where to resume");
        }
        seen.extend(page.flows.iter().map(|s| s.id));
        match page.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    assert!(stops > 3, "{stops}");
    assert_eq!(seen, want);

    let count = reader.count(&filter, scan).expect("count");
    assert!(!count.complete);
    assert_eq!(count.scan.stopped, Some(Stop::FlowLimit));
    assert!(count.matched <= want.len() as u64 && want.len() as u64 <= count.at_most);
    let full = reader.count(&filter, ScanLimits::default()).expect("count");
    assert!(full.complete);
    assert_eq!(full.matched, want.len() as u64);

    assert!(matches!(
        reader.list(
            &filter,
            &ListOptions {
                limit: 0,
                ..ListOptions::default()
            }
        ),
        Err(QueryError::BadOption(_))
    ));
    assert!(matches!(
        reader.count(
            &filter,
            ScanLimits {
                flows: 1,
                body_bytes: 10
            }
        ),
        Err(QueryError::BadOption(_))
    ));
}

#[test]
fn cursors_print_and_parse_back_and_hostile_ones_are_refused() {
    for c in [
        Cursor {
            key: 412,
            id: FlowId(412),
        },
        Cursor {
            key: -1,
            id: FlowId(7),
        },
        Cursor {
            key: 25_000_000,
            id: FlowId(9),
        },
    ] {
        assert_eq!(c.to_string().parse::<Cursor>().expect("parse"), c);
    }
    for bad in [
        "",
        "x",
        "1:",
        ":1",
        "1:-2",
        "0",
        "1:0",
        "--1:2",
        "1:2:3",
        &"9".repeat(60),
    ] {
        assert!(bad.parse::<Cursor>().is_err(), "{bad:?}");
    }
}

// ---------------------------------------------------------------------------
// Paging under concurrent capture.

/// Flows arrive and finish while pages are read. No row comes twice in any
/// sort (flows in flight sort last, so a key that changes moves a row back
/// past the walk, never ahead of it: bn-16cu, forced in the next test), and
/// every flow that was final before the walk is listed.
#[test]
fn pages_return_every_row_once_while_flows_are_being_captured() {
    let world = world(0x5eed_0005, 80, 20);
    let base: Vec<(FlowId, Flow)> = world.flows.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let inserter = {
        let tx = world.writer.sender();
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut rng = Rng(99);
            let mut n = 0_u32;
            while !stop.load(AtomicOrdering::Relaxed) && n < 2000 {
                store(&tx, &random_flow(&mut rng));
                n += 1;
                if n.is_multiple_of(10) {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            n
        })
    };
    let reader = world.reader();
    for (src, sort) in [
        ("", SortKey::Id),
        ("method:get or login", SortKey::Id),
        ("has:response", SortKey::Size),
        ("not status:404", SortKey::Status),
    ] {
        let filter = parse(src);
        let matcher = Matcher::new(&filter);
        let base_matches: HashSet<FlowId> = base
            .iter()
            .filter(|(_, f)| matcher.matches_default(f) && f.state.is_final())
            .map(|(id, _)| *id)
            .collect();
        for order in [Order::NewestFirst, Order::OldestFirst] {
            let mut seen = Vec::new();
            let mut after = None;
            let mut pages = 0;
            loop {
                let page = reader
                    .list(
                        &filter,
                        &ListOptions {
                            after,
                            limit: 9,
                            sort,
                            order,
                            ..ListOptions::default()
                        },
                    )
                    .expect("page");
                pages += 1;
                seen.extend(page.flows.iter().map(|s| s.id));
                match page.next {
                    Some(next) if pages < 2000 => after = Some(next),
                    _ => break,
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            let unique: HashSet<FlowId> = seen.iter().copied().collect();
            assert_eq!(
                unique.len(),
                seen.len(),
                "{src} {sort:?} {order:?}: a row came twice"
            );
            for id in &base_matches {
                assert!(
                    unique.contains(id),
                    "{src} {sort:?} {order:?}: {id} missing"
                );
            }
            if order == Order::NewestFirst && sort == SortKey::Id {
                // New flows have higher ids than the first page: none appear.
                // The newest matching flow that existed before paging began is
                // the least the first row can be (the newest flow overall may
                // not match the filter).
                let first = base_matches.iter().copied().max();
                let newest_seen = seen.first().copied().unwrap_or(FlowId(0));
                assert!(seen.iter().all(|id| *id <= newest_seen));
                assert!(first.is_none_or(|first| newest_seen >= first));
            }
        }
    }
    stop.store(true, AtomicOrdering::Relaxed);
    let written = inserter.join().expect("inserter");
    assert!(written > 0);
}

/// bn-16cu: the race of the test above, forced. Flows stored live (no status,
/// size or time yet) finish one after each page, so their sort key changes
/// between pages. Whatever the key and order, a walk lists every row at most
/// once, and every flow that did not change during the walk (final from the
/// start, or live to the end) exactly once. By id the walk is exact: every
/// flow is listed once, finished or not.
#[test]
fn a_flow_that_finishes_between_pages_is_listed_at_most_once() {
    let mut rng = Rng(0x16c0);
    let mut flows = Vec::new();
    while flows.len() < 12 {
        let flow = random_flow(&mut rng);
        if flow.state == FlowState::Complete
            && flow.websocket.is_none()
            && flow.response.as_ref().is_some_and(|r| {
                r.line.is_some() && r.body.is_some() && r.timing.body_done.is_some()
            })
        {
            flows.push(flow);
        }
    }
    let as_live = |flow: &Flow, state: FlowState| {
        let mut live = flow.clone();
        live.response = None;
        live.annotations = Annotations::default();
        live.state = state;
        live
    };
    let all = parse("");
    for sort in [SortKey::Id, SortKey::Time, SortKey::Size, SortKey::Status] {
        for order in [Order::NewestFirst, Order::OldestFirst] {
            let (_tmp, dir, acquired) = project();
            let writer = start_writer(&dir, &acquired);
            let tx = writer.sender();
            // Final and live flows interleaved by id; the last two stay live
            // (one held by an intercept rule) for the whole walk.
            let mut unchanged = HashSet::new();
            let mut finishing = Vec::new();
            let mut finals = Vec::new();
            for (i, flow) in flows.iter().enumerate() {
                if i >= 10 {
                    let state = if i == 10 {
                        FlowState::Live
                    } else {
                        FlowState::Intercepted
                    };
                    unchanged.insert(store(&tx, &as_live(flow, state)));
                } else if i % 2 == 0 {
                    let id = store(&tx, flow);
                    finals.push((id, flow));
                    unchanged.insert(id);
                } else {
                    finishing.push((store(&tx, &as_live(flow, FlowState::Live)), flow));
                }
            }
            committed(&writer);
            let reader = FlowReader::open(&dir).expect("reader");
            let what = format!("{sort:?} {order:?}");

            let mut seen = Vec::new();
            let mut after = None;
            let mut to_finish = finishing.iter();
            for _ in 0..100 {
                let page = reader
                    .list(
                        &all,
                        &ListOptions {
                            after,
                            limit: 1,
                            sort,
                            order,
                            ..ListOptions::default()
                        },
                    )
                    .expect("page");
                seen.extend(page.flows.iter().map(|s| s.id));
                // A caller that cuts a page itself makes the store's cursor.
                if let Some(last) = page.flows.last() {
                    assert_eq!(page.next, Some(last.cursor(sort, order)), "{what}");
                }
                if let Some((id, flow)) = to_finish.next() {
                    store_rest(&tx, *id, flow);
                    committed(&writer);
                    // bn-1y28: a hostile caller keeps writing to flows that
                    // ended, and the writer refuses it.
                    for (hit, flow) in finals.iter().chain([&(*id, *flow)]) {
                        hostile_late(&tx, *hit, flow);
                    }
                    committed(&writer);
                }
                match page.next {
                    Some(next) => after = Some(next),
                    None => break,
                }
            }
            let unique: HashSet<FlowId> = seen.iter().copied().collect();
            assert_eq!(
                unique.len(),
                seen.len(),
                "{what}: a row came twice: {seen:?}"
            );
            for id in &unchanged {
                assert!(unique.contains(id), "{what}: {id} missing: {seen:?}");
            }
            if sort == SortKey::Id {
                assert_eq!(unique.len(), flows.len(), "{what}: not exact: {seen:?}");
            }

            in_flight_come_last(&reader, &all, sort, order, flows.len());
            assert!(
                writer.stats().refused_late_records >= 3,
                "{what}: the hostile records were not refused"
            );
        }
    }
}

/// bn-1y28: records that would change a flow that has ended: another status,
/// another size and end time for the response, and the state set back to
/// `intercepted`. The writer refuses every one, so the flow's sort key stays
/// what it was.
fn hostile_late(tx: &Sender, id: FlowId, flow: &Flow) {
    let mut response = flow.response.clone().expect("a response");
    if let Some(line) = response.line.as_mut() {
        line.status = 599;
    }
    send(
        tx,
        Record::Head(Box::new(MessageHead::from_response(
            id,
            MessageKind::Response,
            &response,
        ))),
    );
    let late = Body::complete_bytes(vec![b'x'; 70_000]);
    let end = BodyEnd::from_body(
        id,
        MessageKind::Response,
        &late,
        Some(OffsetDateTime::UNIX_EPOCH + time::Duration::days(3650)),
        None,
    )
    .expect("body");
    send(tx, Record::Body(Box::new(end)));
    let mut update = FlowUpdate::new(id);
    update.state = Some(FlowState::Intercepted);
    send(tx, Record::FlowUpdate(Box::new(update)));
}

/// Flows still in flight come last, whatever the order: the walk reaches them
/// last, and a key that changes moves a flow only back past the walk, never
/// ahead of it.
fn in_flight_come_last(reader: &FlowReader, all: &Filter, sort: SortKey, order: Order, n: usize) {
    let whole = reader
        .list(
            all,
            &ListOptions {
                sort,
                order,
                ..ListOptions::default()
            },
        )
        .expect("whole list");
    assert_eq!(whole.flows.len(), n, "{sort:?} {order:?}");
    if sort != SortKey::Id {
        let in_flight = |s: &Summary| s.flow_state().is_some_and(|st| !st.is_final());
        let first = whole
            .flows
            .iter()
            .position(in_flight)
            .expect("flows in flight");
        assert!(
            whole.flows[first..].iter().all(in_flight),
            "{sort:?} {order:?}: a final flow after one in flight"
        );
    }
}

// ---------------------------------------------------------------------------
// Hostile filter text.

#[test]
fn injection_attempts_in_every_field_are_inert() {
    let world = world(0x5eed_0006, 20, 5);
    let reader = world.reader();
    let before: i64 = reader
        .connection()
        .query_row("SELECT count(*) FROM flows", [], |r| r.get(0))
        .expect("count");
    let hostile = [
        "zq9'; DROP TABLE flows; --",
        "zq9\" OR 1=1 --",
        "zq9') OR ('1'='1",
        "zq9%_\\*",
        "zq9\") UNION SELECT sql FROM sqlite_schema --",
        "zq9 NEAR(\"a\" \"b\") OR *",
        "zq9}: {url",
    ];
    let fields = [
        "",
        "host:",
        "path:",
        "url:",
        "type:",
        "scheme:",
        "tag:",
        "session:",
        "body:",
        "req.body:",
        "res.body:",
        "header:x-zq9=",
        "header:",
    ];
    let mut ran = 0;
    for value in hostile {
        let quoted = format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""));
        for field in fields {
            let src = format!("{field}{quoted}");
            let Ok(filter) = teapot_core::filter::parse(&src) else {
                continue;
            };
            let compiled = crate::filter_sql::compile(&filter);
            let opts = ListOptions::default();
            let walk = Access {
                walk: true,
                above: Some(1),
                below: Some(9),
            };
            let (sql, _) = list_sql(&compiled, &opts, walk);
            for text in [compiled.statement_text(), sql] {
                assert!(
                    !text.contains("zq9"),
                    "{src}: value in the statement: {text}"
                );
                assert!(!text.contains("DROP"), "{src}: {text}");
            }
            assert_eq!(
                all_ids(&reader, &filter, Order::OldestFirst),
                world.want(&filter),
                "{src}"
            );
            reader.count(&filter, ScanLimits::default()).expect("count");
            ran += 1;
        }
        // Numbers and methods are typed by the parser; a hostile method is a
        // parse error, never SQL.
        assert!(teapot_core::filter::parse(&format!("method:\"{value}\"")).is_err());
    }
    assert!(ran >= 60, "{ran}");
    let after: i64 = reader
        .connection()
        .query_row("SELECT count(*) FROM flows", [], |r| r.get(0))
        .expect("count");
    assert_eq!(before, after);
}

// ---------------------------------------------------------------------------
// Query plans.

/// The plan of the first statement a default list (a page of 100, newest
/// first) runs for `src`, and whether it walks the primary key.
fn first_plan(reader: &FlowReader, src: &str) -> (Vec<String>, bool) {
    let compiled = crate::filter_sql::compile(&parse(src));
    let opts = ListOptions::default();
    let access = list_plan(reader.connection(), &compiled, &opts).expect("list plan")[0];
    (explain(reader, &compiled, &opts, access), access.walk)
}

fn plan(reader: &FlowReader, src: &str) -> Vec<String> {
    let compiled = crate::filter_sql::compile(&parse(src));
    let opts = ListOptions::default();
    explain(reader, &compiled, &opts, Access::planned(&opts))
}

fn explain(
    reader: &FlowReader,
    compiled: &CompiledFilter,
    opts: &ListOptions,
    access: Access,
) -> Vec<String> {
    let (sql, params) = list_sql(compiled, opts, access);
    let mut stmt = reader
        .connection()
        .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
        .expect("explain");
    let mut rows = bind(&mut stmt, &params).expect("plan");
    let mut out = Vec::new();
    while let Some(r) = rows.next().expect("row") {
        // Lines of the statement itself, not of a set it builds, are marked.
        let top = r.get::<_, i64>(1).expect("parent") == 0;
        let detail = r.get::<_, String>(3).expect("detail");
        out.push(if top { format!("^{detail}") } else { detail });
    }
    out
}

#[test]
fn common_filters_use_an_index_not_a_full_scan() {
    let world = world(0x5eed_0007, 40, 0);
    let reader = world.reader();
    for (src, index) in [
        ("host:api.example.com", "flows_host_rev"),
        ("host:api.*", "flows_host"),
        ("host:*.example.com", "flows_host_rev"),
        ("status:500", "flows_status"),
        ("status:5xx", "flows_status"),
        ("status:>=400", "flows_status"),
        ("method:post", "flows_method"),
        ("time:>1s time:<5s", "flows_duration"),
        ("time:>2s", "flows_duration"),
        ("path:/admin", "flows_path"),
        ("is:intercepted", "flows_state"),
        ("is:replay", "flows_origin"),
        ("host:api.example.com status:5xx", "INDEX"),
    ] {
        let plan = plan(&reader, src);
        let text = plan.join("\n");
        assert!(text.contains(index), "{src}: no {index} in\n{text}");
        assert!(
            !plan.iter().any(|line| line.starts_with("^SCAN flows")),
            "{src}: full scan in\n{text}"
        );
    }
}

/// Plans of the common list queries (bn-qui): the statement a page runs
/// first never sorts every match before the first row (`USE TEMP B-TREE FOR
/// ORDER BY` at the top of the plan). An `OR` of index ranges with many
/// candidates walks the primary key in order; with few it sorts those few;
/// an index-backed text term reads its one set in id order.
#[test]
fn common_list_queries_read_rows_in_order_without_sorting_them() {
    let world = world(0x5eed_0008, 40, 0);
    let reader = world.reader();
    let sorts = |plan: &[String]| {
        plan.iter()
            .any(|l| l.starts_with("^USE TEMP B-TREE FOR ORDER BY"))
    };
    // Shapes SQLite would sort. A page of 2 against 40 flows walks a window
    // of sqrt(2 * 40) = 8 ids when at least 8 flows are candidates.
    for src in [
        "host:api.example.com",
        "host:*.example.com",
        "status:5xx",
        "status:>=400",
        "time:>1s",
        "time:>1s time:<5s",
        "login or status:5xx",
    ] {
        assert!(
            sorts(&plan(&reader, src)),
            "{src}: the planned statement sorts"
        );
        let filter = parse(src);
        let compiled = crate::filter_sql::compile(&filter);
        let newest = i64::try_from(world.flows.len()).expect("n");
        assert!(
            candidates(
                reader.connection(),
                &compiled,
                Access::planned(&ListOptions::default()),
                &[],
                99
            )
            .expect("candidates")
                >= walk_window(2, newest),
            "{src}: too few candidates to test the walk"
        );
        for order in [Order::NewestFirst, Order::OldestFirst] {
            let opts = ListOptions {
                limit: 2,
                order,
                ..ListOptions::default()
            };
            let steps = list_plan(reader.connection(), &compiled, &opts).expect("list plan");
            assert_eq!(steps.len(), 2, "{src}: {steps:?}");
            assert!(steps[0].walk && !steps[1].walk, "{src}: {steps:?}");
            let window = explain(&reader, &compiled, &opts, steps[0]).join("\n");
            assert!(
                window.contains("^SEARCH flows USING INTEGER PRIMARY KEY (rowid>? AND rowid<?)")
                    && !window.contains("^USE TEMP B-TREE"),
                "{src}: {window}"
            );
            // Both steps together give the evaluator's page.
            let page = reader.list(&filter, &opts).expect("list");
            let mut want = world.want(&filter);
            if order == Order::NewestFirst {
                want.reverse();
            }
            want.truncate(2);
            let got: Vec<FlowId> = page.flows.iter().map(|s| s.id).collect();
            assert_eq!(got, want, "{src} {order:?}");
        }
    }
}

/// The other half of the plans (bn-qui): few candidates are sorted, not
/// walked; shapes SQLite reads in order run as planned; a text term is one
/// set read in id order.
#[test]
fn ordered_and_sparse_list_queries_run_as_planned() {
    let world = world(0x5eed_0009, 40, 0);
    let reader = world.reader();
    let sorts = |plan: &[String]| {
        plan.iter()
            .any(|l| l.starts_with("^USE TEMP B-TREE FOR ORDER BY"))
    };
    // Few candidates: the planned statement sorts them, nothing is walked.
    for src in ["host:nowhere.example", "path:/admin", "status:>=600"] {
        let compiled = crate::filter_sql::compile(&parse(src));
        let opts = ListOptions::default();
        let steps = list_plan(reader.connection(), &compiled, &opts).expect("list plan");
        assert_eq!(steps, [Access::planned(&opts)], "{src}");
    }
    // Shapes already in order: run as planned.
    for src in [
        "",
        "login",
        "body:\"stack trace\"",
        "res.body:hello",
        "header:authorization",
        "url:login",
        "has:cookie",
        "status:404",
        "method:post",
        "is:replay",
        "login status:404",
    ] {
        let (first, walk) = first_plan(&reader, src);
        let text = first.join("\n");
        assert!(!walk, "{src}: walked\n{text}");
        assert!(!sorts(&first), "{src}: sorts\n{text}");
        assert!(
            !first.iter().any(|l| l.starts_with("^MULTI-INDEX OR")),
            "{src}\n{text}"
        );
    }
    // A count reads the candidates, not the table.
    for src in ["login", "body:hello", "status:5xx", "host:api.example.com"] {
        let compiled = crate::filter_sql::compile(&parse(src));
        let sql = count_sql(&compiled);
        let mut stmt = reader
            .connection()
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .expect("explain");
        let mut rows = bind(&mut stmt, compiled.params()).expect("plan");
        while let Some(r) = rows.next().expect("row") {
            let top = r.get::<_, i64>(1).expect("parent") == 0;
            let detail = r.get::<_, String>(3).expect("detail");
            assert!(
                !(top && detail.starts_with("SCAN flows")),
                "{src}: {detail}"
            );
        }
    }
    // A text term's set holds its hits and the flows the index does not
    // cover; `header:` and `url:` never wait on a body (bn-qui).
    for (src, uses_nc) in [
        ("login", true),
        ("body:hello", true),
        ("header:authorization", false),
        ("url:login", false),
        ("has:cookie", false),
    ] {
        let compiled = crate::filter_sql::compile(&parse(src));
        let with = compiled.with_clause();
        assert_eq!(with.contains(" nc AS "), uses_nc, "{src}: {with}");
        // The backlog alone, for the URL and header index.
        assert_eq!(
            with.contains(" bl AS "),
            !src.starts_with("body:"),
            "{src}: {with}"
        );
    }
}

// ---------------------------------------------------------------------------
// Measurement.

/// A flow of a realistic mix: browsing across a few hosts, and fuzz output
/// where 80 % of bodies are one of 20 pages.
fn bench_flow(i: u64) -> Flow {
    let mut rng = Rng(i);
    let mut flow = random_flow(&mut rng);
    let fuzz = i.is_multiple_of(2);
    let host = [
        "api.example.com",
        "www.example.com",
        "cdn.example.net",
        "login.example.org",
    ][usize::try_from(i % 4).expect("small")];
    flow.destination = Some(Destination {
        scheme: Scheme::Https,
        host: host.to_owned(),
        port: 443,
    });
    flow.state = FlowState::Complete;
    flow.error = None;
    if let Some(line) = flow.request.line.as_mut() {
        line.target =
            WireBytes::from(format!("/api/v1/items/{}?page={}", i % 5000, i % 7).as_str());
    }
    let mut headers = Headers::default();
    headers.push("Content-Type", "text/html");
    let body = if fuzz && i % 10 < 8 {
        format!("<html>page {} of the shop</html>", i % 20)
    } else {
        format!(
            "<html>unique {i} {}</html>",
            "x".repeat(usize::try_from(i % 2000).expect("small"))
        )
    };
    flow.response = Some(Response {
        line: Some(StatusLine {
            version: HttpVersion::Http11,
            status: [200, 200, 200, 404, 500, 302][usize::try_from(i % 6).expect("small")],
            reason: WireBytes::from("R"),
        }),
        headers,
        body: Some(Body::complete_bytes(body.into_bytes())),
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: Timing {
            start: flow.request.timing.start,
            headers_done: None,
            body_done: Some(
                flow.request.timing.start
                    + time::Duration::milliseconds(i64::try_from(i % 3000).expect("small")),
            ),
        },
    });
    flow
}

#[test]
#[ignore = "measurement: run in release with --ignored --nocapture"]
fn bench_list_and_count_at_100k_flows() {
    const FLOWS: u64 = 100_000;
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/query-bench");
    std::fs::create_dir_all(root).expect("bench dir");
    let tmp = tempfile::tempdir_in(root).expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("bench").expect("acquire");
    let writer = start_writer(&dir, &acquired);
    let indexer = start_indexer(&dir, &acquired, &writer);
    let tx = writer.sender();
    let started = Instant::now();
    for i in 0..FLOWS {
        store(&tx, &bench_flow(i));
    }
    committed(&writer);
    let ingest = started.elapsed();
    indexed(&writer, &indexer);
    println!(
        "ingest {FLOWS} flows: {:.1} s; indexed after {:.1} s",
        ingest.as_secs_f64(),
        started.elapsed().as_secs_f64()
    );
    drop(indexer);
    let reader = FlowReader::open(&dir).expect("reader");
    println!(
        "{:<34} {:>12} {:>12} {:>12} {:>8}",
        "filter", "list 100", "list 100k", "count", "matches"
    );
    for src in [
        "",
        "status:5xx",
        "status:404",
        "host:api.example.com",
        "host:*.example.com",
        "method:post",
        "time:>1s",
        "time:>1s time:<2s",
        "path:/api/v1/items/42",
        "type:html",
        "not status:200",
        "login",
        "body:\"page 6 of\"",
        "header:authorization",
        "url:items/42",
        "is:replay",
    ] {
        let filter = parse(src);
        let time = |f: &mut dyn FnMut()| {
            let mut best = Duration::MAX;
            for _ in 0..3 {
                let t = Instant::now();
                f();
                best = best.min(t.elapsed());
            }
            best
        };
        let small = time(&mut || {
            reader.list(&filter, &ListOptions::default()).expect("list");
        });
        let mut matches = 0;
        let big = time(&mut || {
            matches = reader
                .list(
                    &filter,
                    &ListOptions {
                        limit: MAX_LIMIT,
                        scan: ScanLimits {
                            flows: 200_000,
                            ..ScanLimits::default()
                        },
                        ..ListOptions::default()
                    },
                )
                .expect("list")
                .flows
                .len();
        });
        let count = time(&mut || {
            reader
                .count(
                    &filter,
                    ScanLimits {
                        flows: 200_000,
                        ..ScanLimits::default()
                    },
                )
                .expect("count");
        });
        println!(
            "{:<34} {:>9.2} ms {:>9.2} ms {:>9.2} ms {:>8}",
            format!("{src:?}"),
            small.as_secs_f64() * 1e3,
            big.as_secs_f64() * 1e3,
            count.as_secs_f64() * 1e3,
            matches
        );
    }
    drop(reader);
    drop(writer);
}

/// bn-2nmj: a `flows list` row's `has_lead` is read by one statement per
/// page after the list query (`leads::flows_with_open_lead`), never by the
/// list query itself: its plan names neither `leads` nor `lead_flows`, with
/// leads in the project or not, so a project with no leads runs the plan it
/// always ran.
#[test]
fn the_list_query_plan_does_not_touch_the_lead_tables() {
    let world = world(0x5eed_0009, 40, 0);
    let reader = world.reader();
    for src in ["", "host:api.example.com", "status:5xx", "is:replay"] {
        let text = plan(&reader, src).join("\n");
        assert!(
            !text.contains("lead"),
            "{src:?}: the list plan reads a lead table:\n{text}"
        );
    }
}

/// bn-3a33: `skip_origins` leaves rows out in SQL, before the limit counts
/// them. Every page, both orders, exact and residual filters, the walked
/// window and the planned statement: the pages together are the
/// evaluator's matches without the skipped origins, and the first page is
/// their first `limit`, however many skipped rows come before them.
#[test]
fn skipped_origins_are_left_out_before_the_limit() {
    let world = world(0x5eed_3a33, 60, 20);
    let reader = world.reader();
    let active = world
        .flows
        .iter()
        .filter(|(_, f)| f.origin.is_active())
        .count();
    assert!(active > 0, "the world has active flows to skip");
    for src in [
        "",
        "host:api.example.com",
        "status:>=400",
        "login or status:5xx",
        "login",
    ] {
        let filter = parse(src);
        let matched: HashSet<FlowId> = world.want(&filter).into_iter().collect();
        let mut want: Vec<FlowId> = world
            .flows
            .iter()
            .filter(|(id, f)| !f.origin.is_active() && matched.contains(id))
            .map(|(id, _)| *id)
            .collect();
        for order in [Order::OldestFirst, Order::NewestFirst] {
            if order == Order::NewestFirst {
                want.reverse();
            }
            for limit in [1, 3, MAX_LIMIT] {
                let mut opts = ListOptions {
                    order,
                    limit,
                    skip_origins: Origin::ACTIVE,
                    ..ListOptions::default()
                };
                let mut got = Vec::new();
                let mut first = true;
                loop {
                    let page = reader.list(&filter, &opts).expect("list");
                    assert!(page.scan.stopped.is_none(), "{src}: {:?}", page.scan);
                    if first {
                        let head: Vec<FlowId> = page.flows.iter().map(|s| s.id).collect();
                        assert_eq!(
                            head,
                            want[..want.len().min(limit)],
                            "{src:?} {order:?} limit {limit}: the first page"
                        );
                        first = false;
                    }
                    for s in &page.flows {
                        let origin: Origin = s.origin.parse().expect("an origin");
                        assert!(!origin.is_active(), "{src:?}: {s:?}");
                    }
                    got.extend(page.flows.iter().map(|s| s.id));
                    match page.next {
                        Some(next) => opts.after = Some(next),
                        None => break,
                    }
                }
                assert_eq!(got, want, "{src:?} {order:?} limit {limit}: every page");
            }
            if order == Order::NewestFirst {
                want.reverse();
            }
        }
    }
}
