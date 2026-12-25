//! Indexer tests at the database boundary: flows go in through the real
//! writer, the indexer indexes them, and searches run on a read-only
//! connection. The throughput measurements are `#[ignore]`d; run them in
//! release mode:
//! `cargo test -p teapot-store --release --lib -- --ignored index::tests::throughput --nocapture`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use teapot_core::filter::eval::Matcher;
use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Destination as Dest, Flow, FlowId, FlowState, Headers,
    HttpVersion, Origin, Provenance, Request, RequestLine, Response, Scheme, StatusLine, Timing,
    WireBytes,
};
use time::OffsetDateTime;

use super::*;
use crate::blob::BlobConfig;
use crate::open::open_read;
use crate::project::{Acquired, ProjectDir};
use crate::query::{FlowReader, ScanLimits};
use crate::record::{BodyEnd, FlowEnd, FlowStart, MessageHead, MessageKind, Record};
use crate::writer::{Writer, WriterConfig};

// ---------------------------------------------------------------------------
// Helpers.

fn project() -> (tempfile::TempDir, ProjectDir, Acquired) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("test").expect("acquire");
    (tmp, dir, acquired)
}

/// A project for an ignored measurement: under the workspace `target/`
/// (on disk), not in `/tmp`, which is RAM with a quota. Removed on drop; a
/// killed run leaves it in `target/index-bench/`.
fn bench_project() -> (tempfile::TempDir, ProjectDir, Acquired) {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/index-bench");
    std::fs::create_dir_all(root).expect("bench dir");
    let tmp = tempfile::tempdir_in(root).expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("bench").expect("acquire");
    (tmp, dir, acquired)
}

fn writer_config() -> WriterConfig {
    WriterConfig {
        batch_window: Duration::from_millis(5),
        checkpoint_interval: Duration::from_millis(20),
        ..WriterConfig::default()
    }
}

fn start_writer(dir: &ProjectDir, acquired: &Acquired) -> Writer {
    Writer::start(dir, &acquired.lock, writer_config(), BlobConfig::default()).expect("writer")
}

fn fast() -> IndexerConfig {
    IndexerConfig {
        poll_interval: Duration::from_millis(5),
        ..IndexerConfig::default()
    }
}

fn start_indexer(
    dir: &ProjectDir,
    acquired: &Acquired,
    writer: &Writer,
    cfg: IndexerConfig,
) -> Indexer {
    Indexer::start(dir, &acquired.lock, writer.sender(), cfg).expect("indexer")
}

const T0: OffsetDateTime = time::macros::datetime!(2026-11-19 10:00:00 UTC);

fn headers(list: &[(&str, &[u8])]) -> Headers {
    list.iter().copied().collect()
}

fn request(target: &str, list: &[(&str, &[u8])], body: Option<Vec<u8>>) -> Request {
    Request {
        line: Some(RequestLine {
            method: "GET".into(),
            target: target.into(),
            version: HttpVersion::Http11,
        }),
        headers: headers(list),
        body: body.map(Body::complete_bytes),
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: vec![],
        timing: Timing::starting(T0),
    }
}

fn response(list: &[(&str, &[u8])], body: Option<Vec<u8>>) -> Response {
    Response {
        line: Some(StatusLine {
            version: HttpVersion::Http11,
            status: 200,
            reason: "OK".into(),
        }),
        headers: headers(list),
        body: body.map(Body::complete_bytes),
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: vec![],
        timing: Timing {
            start: T0,
            headers_done: Some(T0),
            body_done: Some(T0),
        },
    }
}

fn flow(request: Request, response: Option<Response>) -> Flow {
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(0),
        state: FlowState::Complete,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Relayed,
        destination: Some(Dest {
            scheme: Scheme::Https,
            host: "shop.example".to_owned(),
            port: 443,
        }),
        connection: ConnectionFacts::default(),
        request,
        request_sent: None,
        response,
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

/// A plain page flow: `GET /page`, a response with `body`.
fn page(body: &[u8]) -> Flow {
    flow(
        request(
            "/page",
            &[("Host", b"shop.example"), ("Accept", b"*/*")],
            None,
        ),
        Some(response(
            &[("Content-Type", b"text/html")],
            Some(body.to_vec()),
        )),
    )
}

fn send(tx: &crate::queue::Sender, record: Record) {
    tx.send_blocking(record).expect("send");
}

/// Starts the flow and sends its heads and bodies; ends it unless `live`.
fn store_open(tx: &crate::queue::Sender, flow: &Flow) -> FlowId {
    let id = tx
        .start_flow_blocking(FlowStart::from_flow(flow))
        .expect("start");
    send(
        tx,
        Record::Head(Box::new(MessageHead::from_request(
            id,
            MessageKind::Request,
            &flow.request,
        ))),
    );
    if let Some(body) = &flow.request.body {
        let end = BodyEnd::from_body(id, MessageKind::Request, body, Some(T0), None).expect("body");
        send(tx, Record::Body(Box::new(end)));
    }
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
            let end =
                BodyEnd::from_body(id, MessageKind::Response, body, Some(T0), None).expect("body");
            send(tx, Record::Body(Box::new(end)));
        }
    }
    id
}

fn finish(tx: &crate::queue::Sender, id: FlowId) {
    send(
        tx,
        Record::FlowEnd(FlowEnd {
            flow: id,
            state: FlowState::Complete,
            ended_at: T0,
            error: None,
            tunnel: None,
        }),
    );
}

fn store(tx: &crate::queue::Sender, flow: &Flow) -> FlowId {
    let id = store_open(tx, flow);
    finish(tx, id);
    id
}

fn wait_until(what: &str, done: impl FnMut() -> bool) {
    wait_for(what, Duration::from_secs(30), done);
}

fn wait_for(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + limit;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Waits until the writer has committed everything and the indexer has
/// passed the newest flow and found nothing more to do.
fn drain(writer: &Writer, indexer: &Indexer) {
    drain_for(writer, indexer, Duration::from_secs(30));
}

fn drain_for(writer: &Writer, indexer: &Indexer, limit: Duration) {
    wait_until("writer commit", || {
        let s = writer.stats();
        s.queued_records == 0 && s.oldest_uncommitted.is_none()
    });
    let last = writer.stats().last_flow_id;
    wait_for("index drained", limit, || {
        let s = indexer.status();
        s.watermark >= last && s.state == IndexerState::CaughtUp
    });
}

const NONE: [FlowId; 0] = [];

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).expect(sql)
}

fn text(conn: &Connection, needle: &str) -> Vec<FlowId> {
    flows_with_text(conn, needle)
        .expect("search")
        .expect("long enough")
}

fn body(conn: &Connection, needle: &str, side: BodySide) -> Vec<FlowId> {
    flows_with_body_text(conn, needle, side)
        .expect("search")
        .expect("long enough")
}

/// CRC-32 (IEEE), for building gzip members by hand.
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

/// A gzip member holding `data` in stored (uncompressed) deflate blocks.
fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    let mut chunks = data.chunks(65_535).peekable();
    if data.is_empty() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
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

// ---------------------------------------------------------------------------
// Unit tests of the pieces.

#[test]
fn matches_are_trigram_ands_and_short_needles_refused() {
    assert_eq!(fts_match("ab"), None);
    assert_eq!(fts_match("é€"), None, "characters, not bytes");
    assert_eq!(fts_match("abc").as_deref(), Some("\"abc\""));
    assert_eq!(fts_match("abcd").as_deref(), Some("\"abc\" AND \"bcd\""));
    // Repeated trigrams are asked for once.
    assert_eq!(fts_match("aaaaa").as_deref(), Some("\"aaa\""));
    assert_eq!(
        fts_match("Say \"Hi\"").as_deref(),
        Some("\"say\" AND \"ay \" AND \"y \"\"\" AND \" \"\"h\" AND \"\"\"hi\" AND \"hi\"\"\"")
    );
    // Only ASCII letters are folded, as in the evaluator.
    assert_eq!(
        fts_match("ÉCOLE").as_deref(),
        Some("\"Éco\" AND \"col\" AND \"ole\"")
    );
    assert_eq!(
        fts_match_in("{url}", "abcd").as_deref(),
        Some("{url} : (\"abc\" AND \"bcd\")")
    );
    assert!(fts_is_exact("abc") && fts_is_exact("é€x") && !fts_is_exact("abcd"));
    // A long needle asks for a bounded sample, ends included.
    let long = "abcdefghijklmnopqrstuvwxyz".repeat(20);
    let m = fts_match(&long).expect("match");
    assert_eq!(m.matches(" AND ").count(), 11);
    assert!(m.starts_with("\"abc\"") && m.ends_with("\"zab\""), "{m}");
}

#[test]
fn body_matches_are_one_phrase() {
    assert_eq!(fts_body_match("ab"), None);
    assert_eq!(fts_body_match("a\0bc"), None);
    assert_eq!(fts_body_match(&"x".repeat(MAX_NEEDLE_BYTES + 1)), None);
    assert_eq!(fts_body_match("abc").as_deref(), Some("\"abc\""));
    assert_eq!(
        fts_body_match("Invalid Credentials").as_deref(),
        Some("\"invalid credentials\"")
    );
    assert_eq!(
        fts_body_match("Say \"Hi\" AND *").as_deref(),
        Some("\"say \"\"hi\"\" and *\"")
    );
    // Only ASCII letters are folded, as in the evaluator.
    assert_eq!(fts_body_match("ÉCOLE").as_deref(), Some("\"École\""));
    let long = "y".repeat(MAX_NEEDLE_BYTES);
    assert_eq!(fts_body_match(&long).map(|m| m.len()), Some(long.len() + 2));
    assert!(fts_body_is_exact("abcd") && fts_body_is_exact(&long) && !fts_body_is_exact("ab"));
}

#[test]
fn coding_keys_follow_the_evaluators_rule() {
    use super::extract::coding_key;
    assert_eq!(coding_key(&headers(&[])), "");
    assert_eq!(
        coding_key(&headers(&[("Content-Encoding", b"identity")])),
        ""
    );
    assert_eq!(coding_key(&headers(&[("Content-Encoding", b" , ")])), "");
    assert_eq!(
        coding_key(&headers(&[("Content-Encoding", b"GZIP")])),
        "gzip"
    );
    assert_eq!(
        coding_key(&headers(&[
            ("Content-Encoding", b"gzip"),
            ("content-encoding", b"br")
        ])),
        "gzip,br"
    );
    assert_eq!(
        coding_key(&headers(&[("Content-Encoding", b"compress")])),
        "?"
    );
}

#[test]
fn body_text_is_cut_at_a_character_boundary_and_binary_is_skipped() {
    use super::extract::body_text;
    let t = body_text("", "Ab€cd".as_bytes(), 4);
    assert_eq!((t.state, t.text.as_str()), (BodyState::Cut, "ab"));
    let t = body_text("", b"Hello", 100);
    assert_eq!((t.state, t.text.as_str()), (BodyState::Text, "hello"));
    let png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR secret";
    assert_eq!(body_text("", png, 100).state, BodyState::Binary);
    assert_eq!(body_text("?", b"x", 100).state, BodyState::Unavailable);
    // A gzip body cut short decodes as far as it goes.
    let mut short = gzip(b"partial body text here");
    short.truncate(short.len() - 12);
    let t = body_text("gzip", &short, 100);
    assert_eq!(t.state, BodyState::Text);
    assert!(t.decode_fault);
    assert!(t.text.starts_with("partial body"), "{:?}", t.text);
}

#[test]
fn config_ranges_are_checked() {
    assert!(IndexerConfig::default().validate().is_ok());
    for bad in [
        IndexerConfig {
            max_body_text: MAX_BODY_TEXT + 1,
            ..IndexerConfig::default()
        },
        IndexerConfig {
            saturated_share_percent: 0,
            ..IndexerConfig::default()
        },
        IndexerConfig {
            batch_flows: 0,
            ..IndexerConfig::default()
        },
    ] {
        assert!(bad.validate().is_err(), "{bad:?}");
    }
}

#[test]
fn every_short_substring_lies_whole_in_one_chunk() {
    use super::extract::{CHUNK_BYTES, MAX_NEEDLE_BYTES, chunks};
    assert_eq!(chunks(""), [] as [&str; 0]);
    assert_eq!(chunks("abc"), ["abc"]);
    // Multi-byte characters near the boundaries.
    let text: String = (0..3 * CHUNK_BYTES)
        .map(|i| if i % 7 == 0 { '€' } else { 'a' })
        .collect();
    let parts = chunks(&text);
    assert!(parts.len() > 3);
    // Where each chunk sits in the text (they are slices of it).
    let base = text.as_ptr() as usize;
    let offsets: Vec<(usize, usize)> = parts
        .iter()
        .map(|p| {
            let start = p.as_ptr() as usize - base;
            (start, start + p.len())
        })
        .collect();
    assert_eq!(offsets.first().map(|o| o.0), Some(0));
    assert_eq!(offsets.last().map(|o| o.1), Some(text.len()));
    for p in (0..text.len())
        .filter(|&p| text.is_char_boundary(p))
        .step_by(97)
    {
        let end = text.floor_char_boundary((p + MAX_NEEDLE_BYTES).min(text.len()));
        assert!(
            offsets.iter().any(|&(s, e)| s <= p && end <= e),
            "substring {p}..{end} is split"
        );
    }
}

// ---------------------------------------------------------------------------
// The acceptance criteria.

#[test]
fn a_token_in_a_header_in_the_url_and_in_a_gzip_body_is_found() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let indexer = start_indexer(&dir, &acquired, &writer, fast());
    let tx = writer.sender();

    let header_flow = store(
        &tx,
        &flow(
            request(
                "/api",
                &[
                    ("Host", b"shop.example"),
                    ("Authorization", b"Bearer TOKEN-ab12cd34"),
                ],
                None,
            ),
            Some(response(&[], Some(b"ok".to_vec()))),
        ),
    );
    let url_flow = store(
        &tx,
        &flow(request("/search?q=Needle-In-Url", &[], None), None),
    );
    let gz_body = gzip(b"<html>the planted phrase: Zebra Crossing 42</html>");
    let gzip_flow = store(
        &tx,
        &flow(
            request("/z", &[], None),
            Some(response(
                &[
                    ("Content-Encoding", b"gzip"),
                    ("Content-Type", b"text/html"),
                ],
                Some(gz_body.clone()),
            )),
        ),
    );
    let _other = store(&tx, &page(b"nothing to see"));
    drain(&writer, &indexer);

    let conn = open_read(&dir).expect("read");
    assert_eq!(
        text(&conn, "token-AB12cd34"),
        [header_flow],
        "header value, any ASCII case"
    );
    assert_eq!(text(&conn, "authorization"), [header_flow], "header name");
    assert_eq!(text(&conn, "needle-in-url"), [url_flow]);
    assert_eq!(text(&conn, "https://shop.example/search"), [url_flow]);
    assert_eq!(
        text(&conn, "zebra crossing 42"),
        [gzip_flow],
        "decoded gzip text"
    );
    assert_eq!(
        body(&conn, "Zebra Crossing", BodySide::Response),
        [gzip_flow]
    );
    assert_eq!(body(&conn, "Zebra Crossing", BodySide::Request), NONE);
    // A name and its value are separate fields, as in the evaluator.
    assert_eq!(text(&conn, "authorization bearer"), NONE);
    assert_eq!(flows_with_text(&conn, "42").expect("search"), None);
    // The compressed bytes are not what is indexed.
    let raw = String::from_utf8_lossy(&gz_body[..12]).into_owned();
    assert_eq!(text(&conn, "the planted"), [gzip_flow]);
    let _ = raw;
    drop(indexer);
    drop(writer);
}

#[test]
fn a_body_shared_by_a_thousand_flows_is_indexed_once() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let indexer = start_indexer(&dir, &acquired, &writer, fast());
    let tx = writer.sender();
    let same = page(b"<html><body>Welcome to the Shared Landing Page</body></html>");
    let mut ids = Vec::new();
    for _ in 0..1000 {
        ids.push(store(&tx, &same));
    }
    drain(&writer, &indexer);

    let conn = open_read(&dir).expect("read");
    assert_eq!(count(&conn, "SELECT count(*) FROM body_index"), 1);
    assert_eq!(
        count(&conn, "SELECT count(*) FROM body_text_docsize"),
        1,
        "one FTS row"
    );
    assert_eq!(count(&conn, "SELECT count(*) FROM body_links"), 1000);
    let found = body(&conn, "shared landing page", BodySide::Either);
    assert_eq!(found, ids, "every flow found through the one body");
    let s = indexer.status();
    assert_eq!(s.indexed_bodies, 1, "{s:?}");
    assert_eq!(s.shared_bodies, 999, "{s:?}");
    assert_eq!(s.indexed_flows, 1000);
    drop(indexer);
    drop(writer);
}

#[test]
fn shared_header_lines_are_byte_exact_by_side_and_collected_with_the_last_flow() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let fixtures = [
        flow(
            request(
                "/one",
                &[
                    ("X-Shared", b"Same Value"),
                    ("x-shared", b"same value"),
                    ("X-Mixed", b"bad\xff\0AfterNul"),
                    ("X-Other", b"some other value"),
                    ("Cookie", b"sid=request"),
                ],
                None,
            ),
            Some(response(&[("x-shared", b"SAME VALUE")], None)),
        ),
        flow(
            request("/two", &[("X-Shared", b"different")], None),
            Some(response(
                &[("X-Shared", b"Same Value"), ("Cookie", b"wrong side")],
                None,
            )),
        ),
        flow(
            request("/three", &[("X-Shared", b"same value")], None),
            Some(response(&[("Set-Cookie", b"response")], None)),
        ),
    ];
    for fixture in &fixtures {
        store(&tx, fixture);
    }
    writer.shutdown().expect("committed fixtures");

    let check = || {
        let reader = FlowReader::open(&dir).expect("reader");
        for source in [
            "header:x-shared",
            "req.header:x-shared=SaMe",
            "res.header:x-shared=SaMe",
            "header:x-shared=some",
            "header:x-share",
            "header:x-mixed=afternul",
            "has:cookie",
            "not has:cookie",
            "afternul",
            "not afternul",
            "\"same value\"",
            "\"bad�\"",
        ] {
            let filter = teapot_core::filter::parse(source).expect("filter");
            let matcher = Matcher::new(&filter);
            let want = fixtures
                .iter()
                .filter(|f| matcher.matches_default(f))
                .count() as u64;
            let count = reader.count(&filter, ScanLimits::default()).expect("count");
            assert_eq!((count.matched, count.complete), (want, true), "{source}");
        }
    };

    // The same query covers the unindexed rows before the engine catches up.
    check();
    let writer = start_writer(&dir, &acquired);
    let indexer = start_indexer(&dir, &acquired, &writer, fast());
    drain(&writer, &indexer);
    check();
    indexer.shutdown();
    writer.shutdown().expect("writer");

    let conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
    let id: i64 = conn
        .query_row(
            "SELECT id FROM header_lines WHERE name = CAST('x-shared' AS BLOB) \
             AND value = CAST('same value' AS BLOB)",
            [],
            |r| r.get(0),
        )
        .expect("one normalized line");
    let sides = |id| {
        let mut stmt = conn
            .prepare("SELECT flow_id, sides FROM header_links WHERE line_id = ? ORDER BY flow_id")
            .expect("links");
        stmt.query_map([id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, u8>(1)?)))
            .expect("rows")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("links")
    };
    assert_eq!(sides(id), [(1, 3), (2, 2), (3, 1)]);
    conn.execute("DELETE FROM flows WHERE id < 3", [])
        .expect("delete first two users");
    assert_eq!(sides(id), [(3, 1)]);
    assert_eq!(text(&conn, "same value"), [FlowId(3)]);
    conn.execute("DELETE FROM flows", [])
        .expect("delete last user");
    for table in ["header_lines", "header_links", "header_text"] {
        assert_eq!(count(&conn, &format!("SELECT count(*) FROM {table}")), 0);
    }
    assert_eq!(text(&conn, "same value"), NONE);
}

#[test]
fn an_oversize_header_batch_still_advances_every_flow() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let sender = writer.sender();
    let header = format!("large-header-canary {}", "x".repeat(4096));
    let fixture = flow(
        request("/large-head", &[("X-Long", header.as_bytes())], None),
        None,
    );
    for _ in 0..8 {
        store(&sender, &fixture);
    }
    writer.shutdown().expect("committed fixtures");
    let writer = start_writer(&dir, &acquired);
    let indexer = start_indexer(
        &dir,
        &acquired,
        &writer,
        IndexerConfig {
            batch_text_bytes: 1024,
            backlog_batch_text_bytes: 1024,
            backlog_batch_flows: 2,
            ..fast()
        },
    );
    drain(&writer, &indexer);
    let status = indexer.status();
    assert_eq!(
        (status.indexed_flows, status.batches, status.watermark),
        (8, 8, 8)
    );
    let conn = open_read(&dir).expect("read");
    assert_eq!(count(&conn, "SELECT count(*) FROM header_lines"), 1);
    assert_eq!(text(&conn, "large-header-canary").len(), 8);
    indexer.shutdown();
    writer.shutdown().expect("writer");
}

#[test]
fn a_restart_resumes_from_the_watermark_without_duplicates_or_gaps() {
    let (_tmp, dir, acquired) = project();
    let small = IndexerConfig {
        batch_flows: 7,
        ..fast()
    };
    let mut ids = Vec::new();
    {
        let writer = start_writer(&dir, &acquired);
        let indexer = start_indexer(&dir, &acquired, &writer, small);
        let tx = writer.sender();
        for i in 0..50 {
            ids.push(store(
                &tx,
                &page(format!("common word, page {i}").as_bytes()),
            ));
        }
        drain(&writer, &indexer);
        // Stop the indexer, then capture more while it is not running.
        indexer.shutdown();
        for i in 50..80 {
            ids.push(store(
                &tx,
                &page(format!("common word, page {i}").as_bytes()),
            ));
        }
        writer.shutdown().expect("writer");
    }
    let conn = open_read(&dir).expect("read");
    assert_eq!(watermark(&conn).expect("watermark"), ids[49].0);
    drop(conn);

    let writer = start_writer(&dir, &acquired);
    let indexer = start_indexer(&dir, &acquired, &writer, small);
    drain(&writer, &indexer);
    let conn = open_read(&dir).expect("read");
    assert_eq!(watermark(&conn).expect("watermark"), ids[79].0);
    assert_eq!(count(&conn, "SELECT count(*) FROM flow_text_docsize"), 80);
    assert_eq!(count(&conn, "SELECT count(*) FROM body_links"), 80);
    assert_eq!(body(&conn, "common word", BodySide::Either), ids, "no gaps");
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM (SELECT flow_id FROM body_links GROUP BY flow_id HAVING count(*) > 1)"
        ),
        0
    );
    assert_eq!(indexer.status().indexed_flows, 30, "only the new flows");
    drop(indexer);
    drop(writer);
}

#[test]
fn a_batch_built_on_an_old_watermark_is_refused() {
    let (_tmp, dir, acquired) = project();
    let mut conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
    let batch = IndexBatch {
        from: 0,
        to: 0,
        ..IndexBatch::default()
    };
    apply_batch(
        &mut conn,
        &IndexBatch {
            to: 5,
            ..batch.clone()
        },
    )
    .expect("first");
    assert!(matches!(
        apply_batch(&mut conn, &IndexBatch { to: 5, ..batch }),
        Err(ApplyError::Stale {
            expected: 0,
            found: 5
        })
    ));
}

struct ControlledSink {
    submitted: std::sync::mpsc::Sender<(IndexBatch, std::sync::mpsc::SyncSender<IndexReply>)>,
    building_ahead: std::sync::mpsc::Sender<()>,
    submitted_once: AtomicBool,
}

impl IndexSink for ControlledSink {
    fn submit(&self, batch: IndexBatch) -> Result<Receiver<IndexReply>, SubmitError> {
        let (send, recv) = std::sync::mpsc::sync_channel(1);
        self.submitted_once.store(true, AtomicOrdering::Release);
        self.submitted
            .send((batch, send))
            .map_err(|_| SubmitError::WriterGone)?;
        Ok(recv)
    }

    fn writer_load(&self) -> WriterLoad {
        if self.submitted_once.load(AtomicOrdering::Acquire) {
            let _ = self.building_ahead.send(());
        }
        WriterLoad::Idle
    }
}

#[test]
fn a_failed_predecessor_discards_the_prepared_successor_and_retries() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    for _ in 0..3 {
        store(&tx, &page(b"shared body"));
    }
    writer.shutdown().expect("committed fixtures");
    let mut conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
    conn.execute_batch(
        "CREATE TEMP TRIGGER refuse_index BEFORE UPDATE ON index_state
         BEGIN SELECT RAISE(ABORT, 'injected apply failure'); END;",
    )
    .expect("inject a failure after writing index rows");

    let (submitted, batches) = std::sync::mpsc::channel();
    let (building_ahead, building) = std::sync::mpsc::channel();
    let indexer = Indexer::start(
        &dir,
        &acquired.lock,
        ControlledSink {
            submitted,
            building_ahead,
            submitted_once: AtomicBool::new(false),
        },
        IndexerConfig {
            batch_flows: 1,
            backlog_batch_flows: 1,
            ..fast()
        },
    )
    .expect("indexer");
    let receive = || {
        batches
            .recv_timeout(teapot_test_support::HANG_GUARD)
            .expect("batch")
    };
    let (first, reply) = receive();
    assert_eq!((first.from, first.to), (0, 1));
    // This event is only possible if the second build got as far as
    // selecting its batch size while the first writer reply was held.
    building
        .recv_timeout(teapot_test_support::HANG_GUARD)
        .expect("lookahead");
    assert!(batches.try_recv().is_err(), "only one submitted batch");
    let result = apply_batch(&mut conn, &first);
    assert!(matches!(result, Err(ApplyError::Sqlite(_))));
    assert_eq!(watermark(&conn).expect("watermark"), 0);
    for table in [
        "flow_text",
        "header_lines",
        "header_links",
        "header_text",
        "body_index",
        "body_links",
    ] {
        assert_eq!(count(&conn, &format!("SELECT count(*) FROM {table}")), 0);
    }
    conn.execute_batch("DROP TRIGGER refuse_index")
        .expect("remove fault");
    reply
        .send(IndexReply {
            result,
            took: Duration::ZERO,
        })
        .expect("ack failure");

    for from in 0..3 {
        let (batch, reply) = receive();
        assert_eq!((batch.from, batch.to), (from, from + 1));
        reply
            .send(IndexReply {
                result: Ok(apply_batch(&mut conn, &batch).expect("apply")),
                took: Duration::ZERO,
            })
            .expect("ack success");
    }
    wait_until("indexer settled", || {
        indexer.status().state == IndexerState::CaughtUp
    });
    indexer.shutdown();
    assert_eq!(watermark(&conn).expect("watermark"), 3);
    assert_eq!(count(&conn, "SELECT count(*) FROM header_lines"), 3);
    assert_eq!(count(&conn, "SELECT count(*) FROM header_links"), 9);
    assert_eq!(count(&conn, "SELECT count(*) FROM body_index"), 1);
    assert_eq!(count(&conn, "SELECT count(*) FROM body_links"), 3);
}

struct ObservedSink {
    writer: Sender,
    submitted: std::sync::mpsc::Sender<(u64, u64, usize)>,
    saturate_after_ready_selection: bool,
    loads_after_first_submit: AtomicU64,
}

impl IndexSink for ObservedSink {
    fn submit(&self, batch: IndexBatch) -> Result<Receiver<IndexReply>, SubmitError> {
        let observed = (batch.from, batch.to, batch.text_bytes);
        let reply = self.writer.submit(batch)?;
        if self.saturate_after_ready_selection && observed.0 == 0 {
            self.loads_after_first_submit
                .store(1, AtomicOrdering::Relaxed);
        }
        self.submitted.send(observed).expect("observe submission");
        Ok(reply)
    }

    fn writer_load(&self) -> WriterLoad {
        if self.loads_after_first_submit.load(AtomicOrdering::Relaxed) == 0 {
            return WriterLoad::Idle;
        }
        // The successor builds under idle limits and is selected while idle.
        // The next observation is made inside pace(), where capture is queued.
        match self
            .loads_after_first_submit
            .fetch_add(1, AtomicOrdering::Relaxed)
        {
            1 | 2 => WriterLoad::Idle,
            _ => WriterLoad::Saturated,
        }
    }
}

#[test]
fn a_prepared_successor_obeys_capture_limits_when_load_changes_while_pacing() {
    for (batch_flows, batch_text_bytes) in [(1, 8192), (5, 1024)] {
        let (_tmp, dir, acquired) = project();
        let writer = start_writer(&dir, &acquired);
        let sender = writer.sender();
        let long_value = vec![b'x'; 1536];
        for i in 0..12 {
            let value = if i == 5 { &long_value[..] } else { b"short" };
            let head = request("/limits-canary", &[("X-Limit", value)], None);
            store(&sender, &flow(head, None));
        }
        writer.shutdown().expect("committed fixtures");

        let writer = start_writer(&dir, &acquired);
        let (submitted, batches) = std::sync::mpsc::channel();
        let indexer = Indexer::start(
            &dir,
            &acquired.lock,
            ObservedSink {
                writer: writer.sender(),
                submitted,
                saturate_after_ready_selection: true,
                loads_after_first_submit: AtomicU64::new(0),
            },
            IndexerConfig {
                batch_flows,
                batch_text_bytes,
                backlog_batch_flows: 5,
                backlog_batch_text_bytes: 8192,
                ..fast()
            },
        )
        .expect("indexer");
        drain(&writer, &indexer);
        let submissions: Vec<_> = batches.try_iter().collect();
        let [
            (first_from, first_to, _),
            (next_from, next_to, next_bytes),
            ..,
        ] = submissions.as_slice()
        else {
            panic!("expected at least two submissions: {submissions:?}");
        };
        assert_eq!((*first_from, *first_to, *next_from, *next_to), (0, 5, 5, 6));
        assert!(*next_bytes > 1024 && *next_bytes < 8192, "{submissions:?}");
        let conn = open_read(&dir).expect("open");
        assert_eq!(watermark(&conn).expect("watermark"), 12);
        assert_eq!(text(&conn, "limits-canary").len(), 12);
        assert_eq!(indexer.status().errors, 0);
        indexer.shutdown();
        writer.shutdown().expect("writer");
    }
}

struct PausedCommit {
    entered: std::sync::mpsc::SyncSender<()>,
    resume: Mutex<Receiver<()>>,
    paused: AtomicBool,
}

impl crate::queue::CommitWatch for PausedCommit {
    fn commits_changed(&self) {
        if !self.paused.swap(true, AtomicOrdering::Relaxed) {
            self.entered.send(()).expect("notify test of commit");
            let _ = self
                .resume
                .lock()
                .expect("resume lock")
                .recv_timeout(Duration::from_secs(30));
        }
    }
}

#[test]
fn capture_queued_before_dispatch_causes_one_durable_constrained_rebuild() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let fixture = flow(request("/dispatch-canary", &[], None), None);
    for _ in 0..12 {
        store(&writer.sender(), &fixture);
    }
    writer.shutdown().expect("committed fixtures");

    let writer = start_writer(&dir, &acquired);
    let sender = writer.sender();
    let (entered, committed) = std::sync::mpsc::sync_channel(1);
    let (resume, resume_rx) = std::sync::mpsc::channel();
    let watch: Arc<dyn crate::queue::CommitWatch> = Arc::new(PausedCommit {
        entered,
        resume: Mutex::new(resume_rx),
        paused: AtomicBool::new(false),
    });
    sender.watch_commits(&watch);
    store(&sender, &fixture);
    committed
        .recv_timeout(teapot_test_support::HANG_GUARD)
        .expect("writer paused");

    let (submitted, batches) = std::sync::mpsc::channel();
    let indexer = Indexer::start(
        &dir,
        &acquired.lock,
        ObservedSink {
            writer: sender.clone(),
            submitted,
            // Keep reporting Idle so only the real dispatch guard can see
            // the capture arriving after this batch entered the queue.
            saturate_after_ready_selection: false,
            loads_after_first_submit: AtomicU64::new(0),
        },
        IndexerConfig {
            batch_flows: 1,
            backlog_batch_flows: 5,
            ..fast()
        },
    )
    .expect("indexer");
    let first = batches.recv_timeout(teapot_test_support::HANG_GUARD);
    store(&sender, &fixture);
    resume.send(()).expect("resume writer");
    let (first_from, first_to, _) = first.expect("queued idle batch");
    assert_eq!((first_from, first_to), (0, 5));
    let (retry_from, retry_to, _) = batches
        .recv_timeout(teapot_test_support::HANG_GUARD)
        .expect("retried");
    assert_eq!((retry_from, retry_to), (0, 1));
    drain(&writer, &indexer);
    let status = indexer.status();
    assert_eq!(
        (status.indexed_flows, status.errors, status.deferred),
        (14, 0, 1)
    );
    let conn = open_read(&dir).expect("open");
    assert_eq!(text(&conn, "dispatch-canary").len(), 14);
    indexer.shutdown();
    writer.shutdown().expect("writer");
}

#[test]
fn a_live_flow_is_indexed_when_it_ends() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let indexer = start_indexer(&dir, &acquired, &writer, fast());
    let tx = writer.sender();
    let live = store_open(&tx, &page(b"long poll answer text"));
    let after = store(&tx, &page(b"a later flow"));
    drain(&writer, &indexer);
    let conn = open_read(&dir).expect("read");
    assert!(
        watermark(&conn).expect("w") >= after.0,
        "the watermark passes a live flow"
    );
    assert_eq!(body(&conn, "long poll", BodySide::Either), NONE);
    assert_eq!(count(&conn, "SELECT count(*) FROM index_waiting"), 1);
    let covered: Vec<i64> = conn
        .prepare(NOT_COVERED_SQL)
        .expect("sql")
        .query_map([], |r| r.get(0))
        .expect("q")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(covered, [i64::try_from(live.0).expect("id")]);

    finish(&tx, live);
    wait_until("live flow indexed", || indexer.status().indexed_flows == 2);
    assert_eq!(body(&conn, "long poll", BodySide::Either), [live]);
    assert_eq!(count(&conn, "SELECT count(*) FROM index_waiting"), 0);
    drop(indexer);
    drop(writer);
}

#[test]
fn binary_bodies_are_not_indexed_as_text() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let indexer = start_indexer(&dir, &acquired, &writer, fast());
    let tx = writer.sender();
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    png.extend_from_slice(b"hidden-marker-in-image");
    let image = store(
        &tx,
        &flow(
            request("/logo.png", &[], None),
            Some(response(&[("Content-Type", b"image/png")], Some(png))),
        ),
    );
    drain(&writer, &indexer);
    let conn = open_read(&dir).expect("read");
    assert_eq!(text(&conn, "hidden-marker"), NONE);
    let state: String = conn
        .query_row("SELECT state FROM body_index", [], |r| r.get(0))
        .expect("state");
    assert_eq!(state, "binary");
    assert_eq!(count(&conn, "SELECT count(*) FROM body_text_docsize"), 0);
    assert_eq!(indexer.status().binary_bodies, 1);
    // The evaluator does not search a binary body either (bn-qui), so the
    // index covers it and no query reads it back.
    let not_covered: i64 = conn
        .query_row(
            &format!("SELECT count(*) FROM ({NOT_COVERED_SQL})"),
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(not_covered, 0);
    let _ = image;
    drop(indexer);
    drop(writer);
}

#[test]
fn the_per_body_cap_holds() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let cap = 100_000;
    let indexer = start_indexer(
        &dir,
        &acquired,
        &writer,
        IndexerConfig {
            max_body_text: cap,
            ..fast()
        },
    );
    let tx = writer.sender();
    let mut big = b"Front-Marker ".to_vec();
    big.resize(300_000, b'x'); // over the inline limit: a blob file
    big.extend_from_slice(b" Tail-Marker");
    let id = store(&tx, &page(&big));
    // And the same through gzip.
    let gz_id = store(
        &tx,
        &flow(
            request("/gz", &[], None),
            Some(response(&[("Content-Encoding", b"gzip")], Some(gzip(&big)))),
        ),
    );
    drain(&writer, &indexer);
    let conn = open_read(&dir).expect("read");
    assert_eq!(body(&conn, "front-marker", BodySide::Either), [id, gz_id]);
    assert_eq!(body(&conn, "tail-marker", BodySide::Either), NONE);
    let rows: Vec<(String, i64)> = conn
        .prepare("SELECT state, text_len FROM body_index ORDER BY id")
        .expect("sql")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("q")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(
        rows,
        [("cut".to_owned(), 100_000), ("cut".to_owned(), 100_000)]
    );
    assert_eq!(indexer.status().cut_bodies, 2);
    drop(indexer);
    drop(writer);
}

#[test]
fn reopening_read_only_passes_the_schema_check_and_verify_is_clean() {
    let (_tmp, dir, acquired) = project();
    {
        let writer = start_writer(&dir, &acquired);
        let indexer = start_indexer(&dir, &acquired, &writer, fast());
        let tx = writer.sender();
        store(&tx, &page(b"some indexed page"));
        store(&tx, &page(&vec![0x5a; 300_000]));
        store(
            &tx,
            &flow(
                request("/g", &[], None),
                Some(response(
                    &[("Content-Encoding", b"gzip")],
                    Some(gzip(b"zipped words")),
                )),
            ),
        );
        drain(&writer, &indexer);
        indexer.shutdown();
        writer.shutdown().expect("writer");
    }
    drop(acquired);
    // Read-only, no engine: the FTS5 shadow tables are the migration's own.
    let conn = open_read(&dir).expect("schema check passes");
    assert_eq!(text(&conn, "zipped words").len(), 1);
    drop(conn);
    let report = crate::verify::verify(&dir, &crate::verify::VerifyOptions::default(), &mut |_| {})
        .expect("verify");
    assert!(report.is_clean(), "{report:?}");
    // And the engine can start on it again.
    let again = dir.acquire("again").expect("reacquire");
    drop(crate::open::open_write(&dir, &again.lock).expect("write open"));
}

#[test]
fn deleted_flows_and_collected_blobs_leave_the_index() {
    let (_tmp, dir, acquired) = project();
    {
        let writer = start_writer(&dir, &acquired);
        let indexer = start_indexer(&dir, &acquired, &writer, fast());
        let tx = writer.sender();
        store(&tx, &page(b"secret-session-value in a page"));
        store(&tx, &page(b"another page"));
        drain(&writer, &indexer);
        indexer.shutdown();
        writer.shutdown().expect("writer");
    }
    let mut conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
    assert_eq!(text(&conn, "secret-session").len(), 1);
    conn.execute("DELETE FROM flows WHERE id = 1", [])
        .expect("delete");
    assert_eq!(text(&conn, "secret-session"), NONE, "flow gone");
    assert!(
        text(&conn, "shop.example/page").len() == 1,
        "URL row of flow 1 gone"
    );
    let mut store = BlobStore::open(&dir, BlobConfig::default()).expect("blobs");
    let report = store.collect_garbage(&mut conn, 100).expect("gc");
    assert_eq!(report.rows_deleted, 1, "the index kept nothing alive");
    assert_eq!(count(&conn, "SELECT count(*) FROM body_index"), 1);
    assert_eq!(count(&conn, "SELECT count(*) FROM body_text_docsize"), 1);
    drop(conn);
    drop(acquired);
    let report = crate::verify::verify(&dir, &crate::verify::VerifyOptions::default(), &mut |_| {})
        .expect("verify");
    assert!(report.is_clean(), "{report:?}");
}

/// bn-3mos: a body needle is one phrase on a `detail = full` table, so the
/// index finds exactly the bodies that contain it: not a body that only has
/// its trigrams apart, never a binary one, in any ASCII case, and it follows
/// a deleted body out and the same body stored again back in. A query over
/// covered flows then checks nothing in memory.
#[test]
fn body_phrases_are_exact_and_follow_deletes_and_reinserts() {
    let (_tmp, dir, acquired) = project();
    let needle = "abcd";
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    png.extend_from_slice(b" abcd ");
    let (decoy, real, upper, image) = {
        let writer = start_writer(&dir, &acquired);
        let indexer = start_indexer(&dir, &acquired, &writer, fast());
        let tx = writer.sender();
        let ids = (
            store(&tx, &page(b"abc xyz bcd dab")),
            store(&tx, &page(b"xx abcd xx")),
            store(&tx, &page(b"<p>ABCD</p>")),
            store(
                &tx,
                &flow(
                    request("/i.png", &[], None),
                    Some(response(&[("Content-Type", b"image/png")], Some(png))),
                ),
            ),
        );
        drain(&writer, &indexer);
        indexer.shutdown();
        writer.shutdown().expect("writer");
        ids
    };
    let mut conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
    assert_eq!(body(&conn, needle, BodySide::Either), [real, upper]);
    assert_eq!(body(&conn, "ABCD", BodySide::Response), [real, upper]);
    assert_eq!(body(&conn, needle, BodySide::Request), NONE);
    assert_eq!(text(&conn, "bc xy"), [decoy]);
    let _ = image;
    // The query decides all of them from the index.
    let reader = FlowReader::open(&dir).expect("reader");
    let filter = teapot_core::filter::parse("body:abcd").expect("parse");
    let n = reader.count(&filter, ScanLimits::default()).expect("count");
    assert_eq!(
        (n.matched, n.complete, n.scan.checked_in_memory),
        (2, true, 0)
    );
    drop(reader);

    // Delete `real`, collect its blob: its body row and chunks go.
    conn.execute(
        "DELETE FROM flows WHERE id = ?1",
        [real.to_rowid().expect("rowid")],
    )
    .expect("delete");
    let mut blobs = BlobStore::open(&dir, BlobConfig::default()).expect("blobs");
    blobs.collect_garbage(&mut conn, 100).expect("gc");
    assert_eq!(body(&conn, needle, BodySide::Either), [upper]);
    drop(conn);

    // The same body again, in a new flow: indexed and found again.
    let again = {
        let writer = start_writer(&dir, &acquired);
        let indexer = start_indexer(&dir, &acquired, &writer, fast());
        let id = store(&writer.sender(), &page(b"xx abcd xx"));
        drain(&writer, &indexer);
        indexer.shutdown();
        writer.shutdown().expect("writer");
        id
    };
    let conn = open_read(&dir).expect("read");
    assert_eq!(body(&conn, needle, BodySide::Either), [upper, again]);
    assert_eq!(
        count(&conn, "SELECT count(*) FROM body_text_docsize"),
        count(&conn, "SELECT coalesce(sum(chunks), 0) FROM body_index"),
        "no chunk of the deleted body is left"
    );
}

#[test]
fn a_backup_carries_the_index() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let indexer = start_indexer(&dir, &acquired, &writer, fast());
    store(&writer.sender(), &page(b"backed up words"));
    drain(&writer, &indexer);
    let elsewhere = tempfile::tempdir().expect("tempdir");
    let dest = elsewhere.path().join("copy");
    crate::backup::backup(&dir, &dest, &crate::backup::GcGate::new(), &mut |_| {}).expect("backup");
    let copy = ProjectDir::new(&dest);
    let conn = open_read(&copy).expect("open copy");
    assert_eq!(text(&conn, "backed up words").len(), 1);
    assert_eq!(watermark(&conn).expect("w"), 1);
    drop(indexer);
    drop(writer);
}

#[test]
fn a_stopped_writer_does_not_stop_the_indexer_or_the_engine() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let indexer = start_indexer(&dir, &acquired, &writer, fast());
    store(&writer.sender(), &page(b"one"));
    drain(&writer, &indexer);
    // Capture more, then stop the writer before the indexer gets to it.
    let tx = writer.sender();
    let id = tx
        .start_flow_blocking(FlowStart::from_flow(&page(b"x")))
        .expect("start");
    finish(&tx, id);
    writer.shutdown().expect("writer");
    wait_until("writer unavailable", || {
        indexer.status().state == IndexerState::WriterUnavailable
    });
    let s = indexer.status();
    assert!(s.last_error.is_some() && s.errors > 0, "{s:?}");
    indexer.shutdown();
}

#[test]
fn a_hostile_header_blob_is_indexed_as_no_headers() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let id = store(&writer.sender(), &page(b"body words"));
    wait_until("commit", || writer.stats().oldest_uncommitted.is_none());
    writer.shutdown().expect("writer");
    {
        let conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
        conn.execute(
            "UPDATE messages SET headers = x'ffffffff' WHERE kind = 'request'",
            [],
        )
        .expect("damage");
    }
    let writer = start_writer(&dir, &acquired);
    let indexer = start_indexer(&dir, &acquired, &writer, fast());
    drain(&writer, &indexer);
    let conn = open_read(&dir).expect("read");
    assert_eq!(text(&conn, "body words"), [id]);
    drop(indexer);
    drop(writer);
}

// ---------------------------------------------------------------------------
// The index answers as the evaluator does.

/// Builds flows with varied URLs, headers and bodies, indexes them, and
/// checks for many needles that the index (plus the flows it says it does
/// not cover, checked in memory) selects exactly the flows the evaluator's
/// bare-word and `body:` terms match.
#[test]
fn index_results_equal_the_evaluator() {
    let flows: Vec<Flow> = vec![
        page(b"Hello World from the Shop"),
        flow(
            request(
                "https://Other.Example:8443/Path/To?Query=Value",
                &[("X-Trace", b"Alpha-Beta-Gamma"), ("Cookie", b"sid=ZZtop99")],
                Some(b"user=admin&pass=Hunter2".to_vec()),
            ),
            Some(response(
                &[
                    ("Content-Encoding", b"gzip"),
                    ("Content-Type", b"application/json"),
                ],
                Some(gzip(br#"{"message":"Stack Trace follows","code":500}"#)),
            )),
        ),
        flow(
            request(
                "/caf\u{e9}?q=%C3%A9t%C3%A9",
                &[("Host", b"shop.example")],
                None,
            ),
            Some(response(
                &[],
                Some("Caf\u{e9} \u{c9}T\u{c9} naïve".as_bytes().to_vec()),
            )),
        ),
        flow(
            request("/bin", &[], None), // skip-guard: test data: a path given to the code under test, never looked up here
            Some(response(
                &[],
                Some(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR binary-only-word".to_vec()),
            )),
        ),
        flow(
            request("/unknown", &[], None),
            Some(response(
                &[("Content-Encoding", b"compress")],
                Some(b"compressed-word".to_vec()),
            )),
        ),
        flow(request("*", &[("Host", b"star.example")], None), None),
        page(&[b'q'; 70_000]),
    ];
    let needles = [
        "hello world",
        "WORLD",
        "shop",
        "https://shop.example/page",
        "other.example:8443/path",
        "query=value",
        "alpha-beta",
        "sid=zztop",
        "hunter2",
        "user=admin",
        "stack trace",
        "\"code\":500",
        "café",
        "CAFÉ",
        "été",
        "ÉT",
        "naïve",
        "binary-only",
        "compressed-word",
        "content-encoding",
        "gzip",
        "application/json",
        "star.example",
        "qqqqqqqqq",
        "accept",
        "*/*",
        "text/html",
        "nothing-matches-this",
        "e w",
        "lo w",
    ];
    // And substrings of what the flows hold, at many offsets and lengths, in
    // a pseudo-random ASCII case.
    let sources = [
        "https://shop.example/page Hello World from the Shop text/html",
        "https://Other.Example:8443/Path/To?Query=Value Alpha-Beta-Gamma sid=ZZtop99",
        "user=admin&pass=Hunter2 {\"message\":\"Stack Trace follows\",\"code\":500}",
        "Caf\u{e9} \u{c9}T\u{c9} naïve /caf\u{e9}?q=%C3%A9t%C3%A9 binary-only-word",
    ];
    let mut seed = 0x2545_f491_u32;
    let mut generated = Vec::new();
    for src in sources {
        let chars: Vec<char> = src.chars().collect();
        for start in (0..chars.len()).step_by(3) {
            for len in [3, 4, 6, 9] {
                let Some(piece) = chars.get(start..start + len) else {
                    continue;
                };
                let needle: String = piece
                    .iter()
                    .map(|c| {
                        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                        if seed & 0x1_0000 == 0 {
                            c.to_ascii_uppercase()
                        } else {
                            *c
                        }
                    })
                    .collect();
                generated.push(needle);
            }
        }
    }
    let needles: Vec<&str> = needles
        .iter()
        .copied()
        .chain(generated.iter().map(String::as_str))
        .collect();
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let indexer = start_indexer(
        &dir,
        &acquired,
        &writer,
        IndexerConfig {
            max_body_text: 65_536,
            ..fast()
        },
    );
    let tx = writer.sender();
    let ids: Vec<FlowId> = flows.iter().map(|f| store(&tx, f)).collect();
    drain(&writer, &indexer);
    let conn = open_read(&dir).expect("read");
    let not_covered: Vec<FlowId> = conn
        .prepare(NOT_COVERED_SQL)
        .expect("sql")
        .query_map([], |r| r.get::<_, i64>(0))
        .expect("q")
        .map(|r| FlowId::from_rowid(r.expect("row")).expect("id"))
        .collect();

    for needle in needles {
        for (term, side) in [("", None), ("body:", Some(BodySide::Either))] {
            let quoted = needle.replace('\\', "\\\\").replace('"', "\\\"");
            let source = format!("{term}\"{quoted}\"");
            let filter = teapot_core::filter::parse(&source).expect("parse");
            let matcher = Matcher::new(&filter);
            let want: Vec<FlowId> = flows
                .iter()
                .zip(&ids)
                .filter(|(f, _)| matcher.matches_default(f))
                .map(|(_, id)| *id)
                .collect();
            let from_index = side
                .map_or_else(
                    || flows_with_text(&conn, needle),
                    |side| flows_with_body_text(&conn, needle, side),
                )
                .expect("search");
            let Some(from_index) = from_index else {
                assert!(needle.chars().count() < MIN_NEEDLE_CHARS, "{needle}");
                continue;
            };
            // The index never misses a flow that contains the needle. For a
            // needle of one trigram it finds exactly those among the covered
            // flows (bn-3m0n: URL and header text keep no positions); for
            // body text it finds exactly those at any length (bn-3mos: one
            // phrase on `detail = full`), unless the needle has a newline or
            // U+FFFD, which the query compiler confirms in memory.
            for id in &want {
                assert!(
                    from_index.contains(id) || not_covered.contains(id),
                    "index missed {id:?} for {source}"
                );
            }
            let body_exact = side.is_some()
                && fts_body_is_exact(needle)
                && !needle.contains('\n')
                && !needle.contains('\u{FFFD}');
            if body_exact {
                for (f, id) in flows.iter().zip(&ids) {
                    if not_covered.contains(id) {
                        continue;
                    }
                    assert_eq!(
                        from_index.contains(id),
                        matcher.matches_default(f),
                        "body index is not exact for {id:?} and {source}"
                    );
                }
            }
            if fts_is_exact(needle) {
                for (f, id) in flows.iter().zip(&ids) {
                    assert!(
                        !from_index.contains(id) || matcher.matches_default(f),
                        "false hit {id:?} for exact needle {source}"
                    );
                }
            }
            // Index hits the evaluator confirms, plus the flows the index
            // does not cover when the evaluator matches them (what bn-55p
            // does).
            let mut got: Vec<FlowId> = Vec::new();
            for (f, id) in flows.iter().zip(&ids) {
                if from_index.contains(id) && matcher.matches_default(f) {
                    got.push(*id);
                }
            }
            for (f, id) in flows.iter().zip(&ids) {
                if not_covered.contains(id) && matcher.matches_default(f) && !got.contains(id) {
                    got.push(*id);
                }
            }
            got.sort_unstable();
            assert_eq!(got, want, "needle {source}");
        }
    }
    drop(indexer);
    drop(writer);
}

// ---------------------------------------------------------------------------
// Measurements.

/// A realistic small request head (about 450 bytes) and a response with a
/// 2 KiB body: unique per flow, or one of 20 pages when `duplicates`.
fn bench_flow(i: u64, duplicates: bool) -> Flow {
    let mut f = flow(
        request(
            &format!("/search?q=teapot&page={i}"),
            &[
                ("Host", b"example.com"),
                (
                    "User-Agent",
                    b"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
                ),
                (
                    "Accept",
                    b"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                ),
                ("Accept-Language", b"en-GB,en;q=0.5"),
                ("Accept-Encoding", b"gzip, deflate, br, zstd"),
                (
                    "Cookie",
                    b"session=4f2a9c0e1b7d43a8b5e6f9a2c3d4e5f6; theme=dark",
                ),
                ("Connection", b"keep-alive"),
            ],
            None,
        ),
        None,
    );
    let n = if duplicates { i % 20 } else { i };
    let mut bytes = format!("<html><body><p>result {n}</p>").into_bytes();
    while bytes.len() < 2048 {
        bytes.extend_from_slice(b" lorem ipsum dolor sit amet, consectetur adipiscing elit");
    }
    bytes.truncate(2048);
    f.response = Some(response(
        &[
            ("Content-Type", b"text/html; charset=utf-8"),
            ("Content-Length", b"2048"),
            ("Cache-Control", b"no-store"),
        ],
        Some(bytes),
    ));
    f
}

struct Run {
    rate: f64,
    /// Flows the index had done when capture finished.
    indexed_during: u64,
    elapsed: Duration,
    drained: Duration,
    status: Option<IndexStatus>,
}

/// 8 sender threads x `per_thread` flows through the writer, with or without
/// the indexer; then the time for the index to catch up.
fn capture(per_thread: u64, with_indexer: bool, duplicates: bool) -> Run {
    let (_tmp, dir, acquired) = bench_project();
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        WriterConfig::default(),
        BlobConfig::default(),
    )
    .expect("start");
    let indexer = with_indexer
        .then(|| {
            Indexer::start(
                &dir,
                &acquired.lock,
                writer.sender(),
                IndexerConfig::default(),
            )
        })
        .transpose()
        .expect("indexer");
    let threads = 8;
    let started = Instant::now();
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let tx = writer.sender();
            std::thread::spawn(move || {
                for i in 0..per_thread {
                    store(&tx, &bench_flow(t * per_thread + i, duplicates));
                }
            })
        })
        .collect();
    for h in handles {
        h.join().expect("join");
    }
    wait_until("commit", || {
        let s = writer.stats();
        s.queued_records == 0 && s.oldest_uncommitted.is_none()
    });
    let elapsed = started.elapsed();
    let indexed_during = indexer.as_ref().map_or(0, |ix| ix.status().indexed_flows);
    let (drained, status) = indexer.as_ref().map_or((Duration::ZERO, None), |ix| {
        let t = Instant::now();
        drain_for(&writer, ix, Duration::from_secs(600));
        (t.elapsed(), Some(ix.status()))
    });
    drop(indexer);
    drop(writer);
    #[allow(clippy::cast_precision_loss)] // reason: a printed rate
    let rate = (threads * per_thread) as f64 / elapsed.as_secs_f64();
    Run {
        rate,
        indexed_during,
        elapsed,
        drained,
        status,
    }
}

/// Capture throughput with and without the indexer (release mode).
#[test]
#[ignore = "measurement; run in release mode"]
fn throughput_with_and_without_the_indexer() {
    // 12,000 flows a run (about 130 MB with the index); each run's project
    // is removed before the next.
    let per_thread = 1_500;
    for duplicates in [false, true] {
        let mut without = Vec::new();
        let mut with = Vec::new();
        for _ in 0..5 {
            without.push(capture(per_thread, false, duplicates));
            with.push(capture(per_thread, true, duplicates));
        }
        let best = |runs: &[Run]| runs.iter().map(|r| r.rate).fold(0.0, f64::max);
        for r in &with {
            let s = r.status.as_ref().expect("status");
            println!(
                "  with indexer: {:.0} flows/s in {:.2}s ({} indexed meanwhile); drained {:.2}s later; \
                 {} batches (last {:?}, max {:?}, writer time {:?}, build time {:?}), {} deferred, {} bodies, {} shared",
                r.rate,
                r.elapsed.as_secs_f64(),
                r.indexed_during,
                r.drained.as_secs_f64(),
                s.batches,
                s.last_batch,
                s.max_batch,
                s.writer_time,
                s.build_time,
                s.deferred,
                s.indexed_bodies,
                s.shared_bodies,
            );
        }
        for r in &without {
            println!(
                "  without:      {:.0} flows/s in {:.2}s",
                r.rate,
                r.elapsed.as_secs_f64()
            );
        }
        println!(
            "{} bodies: best without {:.0} flows/s, best with {:.0} flows/s ({:+.1} %)",
            if duplicates { "20 distinct" } else { "unique" },
            best(&without),
            best(&with),
            (best(&with) / best(&without) - 1.0) * 100.0
        );
    }
}

/// The alternative design measured: a second connection that writes small
/// index transactions itself (64 KiB of FTS text each, `busy_timeout` 0,
/// backing off 1 ms when busy), against the writer at full load. Prints the
/// capture rate and how many index transactions got through.
#[test]
#[ignore = "measurement; run in release mode"]
fn throughput_with_a_second_writing_connection() {
    // 0: no second connection; 1: one that writes as fast as it can get the
    // lock; 2: one that keeps to a 25 % share (sleeps 3x each transaction).
    for mode in [0_u8, 1, 2] {
        let contend = mode > 0;
        let (_tmp, dir, acquired) = bench_project();
        let writer = Writer::start(
            &dir,
            &acquired.lock,
            WriterConfig::default(),
            BlobConfig::default(),
        )
        .expect("start");
        let stop = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicU64::new(0));
        let busy = Arc::new(AtomicU64::new(0));
        let contender = contend.then(|| {
            let conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
            conn.busy_timeout(Duration::ZERO).expect("busy");
            conn.pragma_update(None, "wal_autocheckpoint", 0)
                .expect("pragma");
            let (stop, done, busy) = (Arc::clone(&stop), Arc::clone(&done), Arc::clone(&busy));
            std::thread::spawn(move || {
                // 16 KiB a transaction, at most 2,000 of them (bounded
                // size: about 32 MB of text).
                let text = "lorem ipsum dolor sit amet ".repeat(600);
                let mut rowid = 1_000_000_i64;
                while !stop.load(AtomicOrdering::Relaxed) && rowid < 1_002_000 {
                    let began = Instant::now();
                    let ok = conn.execute_batch("BEGIN IMMEDIATE").is_ok()
                        && conn
                            .execute(
                                "INSERT INTO body_text (rowid, text) VALUES (?1, ?2)",
                                params![rowid, text],
                            )
                            .is_ok()
                        && conn.execute_batch("COMMIT").is_ok();
                    if ok {
                        rowid += 1;
                        done.fetch_add(1, AtomicOrdering::Relaxed);
                        if mode == 2 {
                            std::thread::sleep(began.elapsed() * 3);
                        }
                    } else {
                        let _ = conn.execute_batch("ROLLBACK");
                        busy.fetch_add(1, AtomicOrdering::Relaxed);
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
            })
        });
        let per_thread = 1_500_u64;
        let started = Instant::now();
        let handles: Vec<_> = (0..8)
            .map(|t| {
                let tx = writer.sender();
                std::thread::spawn(move || {
                    for i in 0..per_thread {
                        store(&tx, &bench_flow(t * per_thread + i, false));
                    }
                })
            })
            .collect();
        // A sender panics when the writer fails (its stall limit).
        let mut writer_failed = false;
        for h in handles {
            writer_failed |= h.join().is_err();
        }
        if !writer_failed {
            // Hang guard only.
            wait_for("commit", Duration::from_secs(120), || {
                writer.stats().oldest_uncommitted.is_none()
            });
        }
        let elapsed = started.elapsed();
        stop.store(true, AtomicOrdering::Relaxed);
        if let Some(c) = contender {
            c.join().expect("join");
        }
        let stats = writer.stats();
        drop(writer);
        #[allow(clippy::cast_precision_loss)] // reason: a printed rate
        let rate = (8 * per_thread) as f64 / elapsed.as_secs_f64();
        println!(
            "second writing connection {}: {}{rate:.0} flows/s in {:.2}s; writer busy retries {}, \
             max commit {:?}; index transactions done {} (busy {})",
            ["off", "unpaced", "paced 25 %"][usize::from(mode)],
            if writer_failed {
                "WRITER FAILED (stall limit); "
            } else {
                ""
            },
            elapsed.as_secs_f64(),
            stats.busy_retries,
            stats.max_commit,
            done.load(AtomicOrdering::Relaxed),
            busy.load(AtomicOrdering::Relaxed),
        );
    }
}

/// Index size against text size, for the report (release mode): the
/// database size before and after indexing the same flows.
#[test]
#[ignore = "measurement; run in release mode"]
fn index_size() {
    for duplicates in [false, true] {
        let (_tmp, dir, acquired) = bench_project();
        let writer = start_writer(&dir, &acquired);
        let tx = writer.sender();
        let mut header_text = 0;
        for i in 0..5000 {
            let f = bench_flow(i, duplicates);
            header_text += super::extract::header_text(&f.request.headers).len()
                + f.response
                    .as_ref()
                    .map_or(0, |r| super::extract::header_text(&r.headers).len())
                + 45;
            store(&tx, &f);
        }
        wait_until("commit", || writer.stats().oldest_uncommitted.is_none());
        let pages = |dir: &ProjectDir| -> i64 {
            let c = open_read(dir).expect("read");
            count(
                &c,
                "SELECT page_count * page_size FROM pragma_page_count, pragma_page_size",
            )
        };
        let before = pages(&dir);
        let indexer = start_indexer(&dir, &acquired, &writer, IndexerConfig::default());
        drain(&writer, &indexer);
        let after = pages(&dir);
        let conn = open_read(&dir).expect("read");
        let body_text: i64 = count(&conn, "SELECT coalesce(sum(text_len), 0) FROM body_index");
        println!(
            "5000 flows ({}): text indexed {} B (headers and URLs ~{header_text} B, bodies {body_text} B); \
             database {before} B -> {after} B: index {} B",
            if duplicates {
                "20 distinct bodies"
            } else {
                "unique bodies"
            },
            i64_len(header_text) + body_text,
            after - before,
        );
        drop(indexer);
        drop(writer);
    }
}

#[test]
fn a_long_body_is_written_over_several_small_batches_and_found_whole() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let indexer = start_indexer(&dir, &acquired, &writer, fast());
    let tx = writer.sender();
    let mut big = b"Front-Marker ".to_vec();
    while big.len() < 1_000_000 {
        big.extend_from_slice(b"lorem ipsum dolor sit amet ");
    }
    big.extend_from_slice(b" Tail-Marker");
    let id = store(&tx, &page(&big));
    let after = store(&tx, &page(b"the next flow"));
    drain(&writer, &indexer);
    let conn = open_read(&dir).expect("read");
    assert_eq!(body(&conn, "tail-marker", BodySide::Either), [id]);
    assert_eq!(body(&conn, "front-marker", BodySide::Either), [id]);
    assert_eq!(body(&conn, "the next flow", BodySide::Either), [after]);
    let (state, chunks): (String, i64) = conn
        .query_row(
            "SELECT state, chunks FROM body_index WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("row");
    assert_eq!(state, "text");
    assert_eq!(
        chunks,
        i64::try_from(big.len().div_ceil(32 * 1024)).expect("n")
    );
    assert_eq!(
        count(&conn, "SELECT count(*) FROM body_text_docsize"),
        chunks + 1
    );
    // Deterministic bound on a batch's size: a 32 KiB chunk plus its
    // overlap fills most of the 64 KiB budget, so each batch carried one
    // chunk of this body.
    let s = indexer.status();
    assert!(
        s.batches >= u64::try_from(chunks).expect("n"),
        "one chunk per batch: {s:?}"
    );
    drop(indexer);
    drop(writer);
}

#[test]
fn a_partial_body_left_by_a_restart_is_finished_without_duplicate_chunks() {
    let (_tmp, dir, acquired) = project();
    let mut big = b"Head ".to_vec();
    while big.len() < 300_000 {
        big.extend_from_slice(b"some words in a page ");
    }
    big.extend_from_slice(b"Last-Words");
    let id = {
        let writer = start_writer(&dir, &acquired);
        let id = store(&writer.sender(), &page(&big));
        writer.shutdown().expect("writer");
        id
    };
    // What an indexer that stopped after its first batch leaves: the flow
    // indexed, its body partial with two of its chunks written.
    let text = super::extract::body_text("", &big, MAX_BODY_TEXT);
    let all: Vec<String> = super::extract::chunks(&text.text)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let hash = BodyHash(*blake3::hash(&big).as_bytes());
    let first = IndexBatch {
        from: 0,
        to: id.0,
        flows: vec![FlowRow {
            id: i64::try_from(id.0).expect("id"),
            url: String::new(),
        }],
        bodies: vec![BodyRow {
            hash,
            coding: String::new(),
            state: BodyState::Text,
            text_len: text.text.len(),
            chunks: all[..2].to_vec(),
            total: all.len(),
        }],
        links: vec![Link {
            flow: i64::try_from(id.0).expect("id"),
            kind: "response",
            body: BodyRef::New(0),
        }],
        ..IndexBatch::default()
    };
    {
        let mut conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
        let applied = apply_batch(&mut conn, &first).expect("apply");
        assert_eq!((applied.bodies, applied.chunks, applied.links), (1, 2, 1));
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM body_index WHERE state = 'partial'"
            ),
            1
        );
        assert_eq!(
            count(&conn, &format!("SELECT count(*) FROM ({NOT_COVERED_SQL})")),
            1,
            "a partial body is not covered"
        );
    }
    let writer = start_writer(&dir, &acquired);
    let indexer = start_indexer(&dir, &acquired, &writer, fast());
    wait_until("partial body finished", || {
        open_read(&dir).is_ok_and(|c| {
            count(
                &c,
                "SELECT count(*) FROM body_index WHERE state = 'partial'",
            ) == 0
        })
    });
    let conn = open_read(&dir).expect("read");
    assert_eq!(
        count(&conn, "SELECT count(*) FROM body_text_docsize"),
        i64::try_from(all.len()).expect("n"),
        "every chunk once"
    );
    assert_eq!(body(&conn, "last-words", BodySide::Response), [id]);
    assert_eq!(
        count(&conn, &format!("SELECT count(*) FROM ({NOT_COVERED_SQL})")),
        0
    );
    drop(indexer);
    drop(writer);
}

/// One variant: name, batch flows, batch text bytes, (automerge, crisismerge).
type CostVariant = (&'static str, usize, usize, Option<(u32, u32)>);

/// bn-1rq: what an index batch costs the writer per flow, by batch size and
/// FTS5 merge settings, draining a backlog of 8,000 unique flows with capture
/// idle. Prints writer time and build time per flow (release mode):
/// `cargo test -p teapot-store --release --lib -- --ignored index::tests::index_cost_by_batch_and_merge --nocapture`.
#[test]
#[ignore = "measurement; run in release mode"]
#[allow(clippy::too_many_lines)] // reason: one measurement program with its table
fn index_cost_by_batch_and_merge() {
    // `INDEX_COST_FLOWS` (default 8,000) and `INDEX_COST_LARGE=1` (only the
    // batch-200 variants; for a larger backlog, where FTS5 merges cost more).
    let flows: u64 = std::env::var("INDEX_COST_FLOWS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8_000);
    let large = std::env::var_os("INDEX_COST_LARGE").is_some();
    let variants: &[CostVariant] = &[
        ("50 flows / 64 KiB, default merge", 50, 64 * 1024, None),
        ("200 flows / 256 KiB, default merge", 200, 256 * 1024, None),
        ("500 flows / 1 MiB, default merge", 500, 1024 * 1024, None),
        (
            "50 flows / 64 KiB, automerge 8",
            50,
            64 * 1024,
            Some((8, 16)),
        ),
        (
            "50 flows / 64 KiB, automerge 16 crisis 64",
            50,
            64 * 1024,
            Some((16, 64)),
        ),
        (
            "200 flows / 256 KiB, automerge 8",
            200,
            256 * 1024,
            Some((8, 16)),
        ),
        (
            "200 flows / 256 KiB, automerge 16 crisis 64",
            200,
            256 * 1024,
            Some((16, 64)),
        ),
        (
            "200 flows / 256 KiB, automerge 12 crisis 24",
            200,
            256 * 1024,
            Some((12, 24)),
        ),
        (
            "200 flows / 256 KiB, automerge 0 crisis 16",
            200,
            256 * 1024,
            Some((0, 16)),
        ),
        (
            "500 flows / 1 MiB, automerge 8",
            500,
            1024 * 1024,
            Some((8, 16)),
        ),
        (
            "200 flows / 256 KiB, automerge 2",
            200,
            256 * 1024,
            Some((2, 16)),
        ),
    ];
    for &(name, batch_flows, batch_text_bytes, merge) in variants {
        if large && batch_flows != 200 && batch_flows != 500 {
            continue;
        }
        let (_tmp, dir, acquired) = bench_project();
        let writer = Writer::start(
            &dir,
            &acquired.lock,
            WriterConfig::default(),
            BlobConfig::default(),
        )
        .expect("start");
        let tx = writer.sender();
        for i in 0..flows {
            store(&tx, &bench_flow(i, false));
        }
        wait_until("commit", || {
            let s = writer.stats();
            s.queued_records == 0 && s.oldest_uncommitted.is_none()
        });
        if let Some((automerge, crisis)) = merge {
            let conn = crate::open::open_write(&dir, &acquired.lock).expect("conn");
            for table in ["flow_text", "body_text"] {
                conn.execute_batch(&format!(
                    "INSERT INTO {table} ({table}, rank) VALUES ('automerge', {automerge}); \
                     INSERT INTO {table} ({table}, rank) VALUES ('crisismerge', {crisis});"
                ))
                .expect("merge settings");
            }
        }
        let started = Instant::now();
        let indexer = Indexer::start(
            &dir,
            &acquired.lock,
            writer.sender(),
            IndexerConfig {
                batch_text_bytes,
                batch_flows,
                ..IndexerConfig::default()
            },
        )
        .expect("indexer");
        drain_for(&writer, &indexer, Duration::from_secs(600));
        let took = started.elapsed();
        let s = indexer.status();
        drop(indexer);
        drop(writer);
        #[allow(clippy::cast_precision_loss)] // reason: printed rates
        let per = |d: Duration| d.as_secs_f64() * 1e6 / flows as f64;
        #[allow(clippy::cast_precision_loss)] // reason: printed rates
        let rate = flows as f64 / took.as_secs_f64();
        let db = std::fs::metadata(dir.db_path()).map_or(0, |m| m.len());
        println!(
            "{name}: {rate:.0} flows/s; writer {:.0} us/flow, build {:.0} us/flow; {} batches, max {:?}; db {} MB",
            per(s.writer_time),
            per(s.build_time),
            s.batches,
            s.max_batch,
            db / 1_000_000,
        );
    }
}

/// A sink that writes through the real writer but always reports it
/// saturated by capture, so the share rules apply to every batch.
struct SaturatedSink(crate::queue::Sender);

impl IndexSink for SaturatedSink {
    fn submit(
        &self,
        batch: IndexBatch,
    ) -> Result<std::sync::mpsc::Receiver<IndexReply>, SubmitError> {
        self.0.submit(batch)
    }
    fn writer_load(&self) -> WriterLoad {
        WriterLoad::Saturated
    }
}

/// bn-1rq: capture comes first. Against a writer saturated by capture the
/// indexer keeps to its share: every index batch but the last is followed by
/// at least `100 / share - 1` times its writer time before the next one, so
/// its writer time is at most the share of the span (an inequality the
/// pacing guarantees on any machine, not a speed bound), and it keeps the
/// small batches (300 flows take at least six). Against an idle writer the
/// same backlog drains fully, nothing is deferred, and the large batches are
/// used (at most three).
#[test]
fn the_index_keeps_to_its_share_of_a_saturated_writer_and_drains_when_idle() {
    for saturated in [true, false] {
        let (_tmp, dir, acquired) = project();
        let writer = start_writer(&dir, &acquired);
        let tx = writer.sender();
        for i in 0..300 {
            store(&tx, &bench_flow(i, false));
        }
        wait_until("commit", || {
            let s = writer.stats();
            s.queued_records == 0 && s.oldest_uncommitted.is_none()
        });
        let config = IndexerConfig {
            // Flow counts, not text, close the batches here: 300 flows are
            // a backlog of large batches of 200 (the default is 500, bn-3m0n).
            backlog_batch_flows: 200,
            batch_text_bytes: 4 * 1024 * 1024,
            backlog_batch_text_bytes: 4 * 1024 * 1024,
            ..fast()
        };
        let started = Instant::now();
        let indexer = if saturated {
            Indexer::start(&dir, &acquired.lock, SaturatedSink(writer.sender()), config)
        } else {
            Indexer::start(&dir, &acquired.lock, writer.sender(), config)
        }
        .expect("indexer");
        drain(&writer, &indexer);
        let span = started.elapsed();
        let s = indexer.status();
        assert_eq!(s.indexed_flows, 300, "{s:?}");
        assert_eq!(s.watermark, 300, "{s:?}");
        if saturated {
            assert!(s.batches >= 6, "small batches under saturation: {s:?}");
            let share = config.saturated_share_percent;
            let paced = s.writer_time.saturating_sub(s.last_batch);
            assert!(
                paced * 100 <= span * share,
                "index writer time {paced:?} over {share} % of {span:?}: {s:?}"
            );
        } else {
            assert_eq!(s.deferred, 0, "an idle writer is not paced: {s:?}");
            assert!(s.batches <= 3, "large batches with an idle writer: {s:?}");
        }
        drop(indexer);
        writer.shutdown().expect("shutdown");
    }
}
