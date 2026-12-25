//! Schema v24 (bn-3mos, notes/m6-5-fts-design.md): the body text index at
//! FTS5 `detail = full`, filled again from the blobs in the migration's
//! transaction.
//!
//! The fixture is a real version 23 project: flows captured and indexed by
//! the writer and the indexer (distinct and shared bodies, gzip, binary, an
//! unknown coding, a multi-chunk body, inline and file blobs), whose body
//! text index is then put back to version 23's exact `detail = column`
//! table with the chunks the version 23 indexer wrote. Each test checks that
//! the schema is exactly a fresh version 23 before it starts.
//!
//! - A v23 project migrates once: body rows, links, header and URL text and
//!   the watermark stay; body phrases are exact (no flow checked in memory)
//!   and every answer equals the evaluator's; the schema equals a fresh one;
//!   backup, restore and verify are clean.
//! - A migration that fails in its rebuild, one killed while it writes, and
//!   one the disk budget refuses all leave version 23 whole, its old index
//!   answering; the next start migrates.
//! - A body that no longer reads as indexed is handed back to the indexer,
//!   and queries stay exact meanwhile.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags};
use teapot_core::flow::{
    BodyHash, Completeness, Delivery, Destination, FlowId, FlowState, Headers, HttpVersion, Origin,
    Provenance, RequestLine, Scheme, StatusLine, WireBytes,
};
use teapot_store::blob::{BlobConfig, BlobStore};
use teapot_store::index::{Indexer, IndexerConfig};
use teapot_store::project::{ProjectDir, ProjectError};
use teapot_store::query::{FlowReader, ListOptions, MAX_LIMIT, Order, ScanLimits};
use teapot_store::queue::Sender;
use teapot_store::record::{
    BodyContent, BodyEnd, FlowEnd, FlowStart, MessageHead, MessageKind, Record, StartLine,
};
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated, Progress, SchemaError};
use teapot_store::verify::{VerifyOptions, verify};
use teapot_store::writer::{Writer, WriterConfig};
use teapot_test_support::pipe::{Line, LineReader};
use time::OffsetDateTime;

#[test]
fn version_twenty_four_is_the_full_body_index() {
    const { assert!(LATEST >= 24) };
    assert_eq!(MIGRATIONS[23].version, 24);
    assert_eq!(
        MIGRATIONS[23].sql,
        &[include_str!("../sql/v24_body_text_full.sql")]
    );
    assert!(MIGRATIONS[23].rebuild.is_some());
    assert!(MIGRATIONS[..23].iter().all(|m| m.rebuild.is_none()));
}

// --- The fixture --------------------------------------------------------------

/// Bodies above this are files.
const BLOBS: BlobConfig = BlobConfig {
    inline_max: 4096,
    capture_limit: 1024 * 1024,
};

/// A body chunk and its overlap (src/index/extract.rs, version 1 to 24).
const CHUNK: usize = 32 * 1024;
const OVERLAP: usize = 1023;

fn at(ms: i64) -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::milliseconds(1_763_500_000_000 + ms)
}

/// One planned flow: request and response bodies with their codings, and
/// the text the index holds for each (`None`: no text, binary or unknown
/// coding).
struct Planned {
    request: Option<(Vec<u8>, Option<&'static str>, Option<String>)>,
    response: (Vec<u8>, Option<&'static str>, Option<String>),
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).expect("gzip");
    e.finish().expect("gzip")
}

fn text(bytes: &[u8]) -> Option<String> {
    Some(
        String::from_utf8(bytes.to_vec())
            .expect("utf-8")
            .to_ascii_lowercase(),
    )
}

fn plain(s: &str) -> (Vec<u8>, Option<&'static str>, Option<String>) {
    (s.as_bytes().to_vec(), None, text(s.as_bytes()))
}

/// Filler pages: distinct, page-like, `len` bytes, all files.
fn filler(i: usize, len: usize) -> String {
    let words = [
        "lorem", "ipsum", "dolor", "basket", "checkout", "session", "token", "price",
    ];
    let mut out = format!("<html><p>filler page {i}</p>");
    let mut n = i;
    while out.len() < len {
        n = n.wrapping_mul(2_654_435_761).wrapping_add(97);
        out.push_str(words[n % words.len()]);
        write!(out, " {} ", n % 100_000).expect("write");
    }
    out
}

/// The plan: the cases first, then `fillers` filler pages.
fn plan(fillers: usize) -> Vec<Planned> {
    let creds = r#"{"error":"Invalid Credentials","code":401}"#;
    let mut long = vec![b'x'; 100 * 1024];
    // Straddles the first chunk's end: whole only in the overlap.
    long[CHUNK - 6..CHUNK + 9].copy_from_slice(b"Boundary-Needle");
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    png.extend_from_slice(b" invalid credentials add to basket");
    let mut big = filler(9_999, 12_000);
    big.push_str(" File Backed Needle ");
    let mut out = vec![
        // 0-2: one body shared by three flows (one body row, three links).
        Planned {
            request: None,
            response: plain(creds),
        },
        Planned {
            request: None,
            response: plain(creds),
        },
        Planned {
            request: Some(plain("user=admin&reason=Invalid Credentials in request")),
            response: plain(creds),
        },
        // 3: gzip.
        Planned {
            request: None,
            response: (
                gzip(b"<p>Add To Basket</p> <b>Add</b> to <i>basket</i>"),
                Some("gzip"),
                text(b"<p>Add To Basket</p> <b>Add</b> to <i>basket</i>"),
            ),
        },
        // 4: binary: never searched.
        Planned {
            request: None,
            response: (png, None, None),
        },
        // 5: three chunks, a needle across the first boundary.
        Planned {
            request: None,
            response: (long.clone(), None, text(&long)),
        },
        // 6: the trigrams of "abcd" apart: a candidate before, not a match.
        Planned {
            request: None,
            response: plain("abc xyz bcd"),
        },
        // 7: an unknown coding: no text.
        Planned {
            request: None,
            response: (b"invalid credentials".to_vec(), Some("compress"), None),
        },
        // 8: a file blob.
        Planned {
            request: None,
            response: plain(&big),
        },
    ];
    for i in 0..fillers {
        out.push(Planned {
            request: None,
            response: plain(&filler(i, 16 * 1024)),
        });
    }
    out
}

fn head(flow: FlowId, kind: MessageKind, idx: usize, coding: Option<&str>) -> Record {
    let mut headers = Headers::default();
    let line = if kind == MessageKind::Request {
        headers.push("Host", "shop.example");
        headers.push("X-Trace", "Alpha-Beta-Gamma");
        StartLine::Request(RequestLine {
            method: WireBytes::from("POST"),
            target: WireBytes::from(format!("/Cart/{idx}?Item=Teapot").as_str()),
            version: HttpVersion::Http11,
        })
    } else {
        headers.push("Server", "Nginx STACK");
        StartLine::Status(StatusLine {
            version: HttpVersion::Http11,
            status: 200,
            reason: WireBytes::from("OK"),
        })
    };
    if let Some(coding) = coding {
        headers.push("Content-Encoding", coding);
    }
    Record::Head(Box::new(MessageHead {
        flow,
        kind,
        line,
        headers,
        raw_head: b"x\r\n\r\n".to_vec(),
        anomalies: Vec::new(),
        started_at: at(1),
        headers_done_at: Some(at(2)),
    }))
}

fn body(flow: FlowId, kind: MessageKind, bytes: Vec<u8>) -> Record {
    let len = bytes.len() as u64;
    Record::Body(Box::new(BodyEnd {
        flow,
        kind,
        content: BodyContent::Bytes(bytes),
        observed_len: Some(len),
        completeness: Completeness::Complete,
        delivery: Delivery::Buffered,
        done_at: Some(at(20)),
        trailers: None,
    }))
}

fn send(tx: &Sender, idx: usize, p: &Planned) -> FlowId {
    let id = tx
        .start_flow_blocking(FlowStart {
            http_version: None,
            h2_stream: None,
            origin: Origin::Proxy,
            provenance: Provenance::Relayed,
            parent: None,
            started_at: at(0),
            destination: Some(Destination {
                scheme: Scheme::Https,
                host: "shop.example".to_owned(),
                port: 443,
            }),
            connection: Box::default(),
        })
        .expect("start");
    let put = |r| tx.send_blocking(r).expect("send");
    let (req_coding, req_bytes) = p
        .request
        .as_ref()
        .map_or((None, None), |(b, c, _)| (*c, Some(b.clone())));
    put(head(id, MessageKind::Request, idx, req_coding));
    if let Some(bytes) = req_bytes {
        put(body(id, MessageKind::Request, bytes));
    }
    put(head(id, MessageKind::Response, idx, p.response.1));
    put(body(id, MessageKind::Response, p.response.0.clone()));
    put(Record::FlowEnd(FlowEnd {
        flow: id,
        state: FlowState::Complete,
        ended_at: at(25),
        error: None,
        tunnel: None,
    }));
    id
}

/// Waits until `done`, at most a minute (a hang guard, never a speed test).
fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Captures and indexes the plan at the current version, under the engine
/// lock, then stops. Returns the flow ids in plan order.
fn capture(dir: &ProjectDir, plan: &[Planned]) -> Vec<FlowId> {
    let acquired = dir.acquire("fixture").expect("acquire");
    let writer =
        Writer::start(dir, &acquired.lock, WriterConfig::default(), BLOBS).expect("writer");
    let indexer = Indexer::start(
        dir,
        &acquired.lock,
        writer.sender(),
        IndexerConfig {
            poll_interval: Duration::from_millis(5),
            ..IndexerConfig::default()
        },
    )
    .expect("indexer");
    let tx = writer.sender();
    let ids: Vec<FlowId> = plan
        .iter()
        .enumerate()
        .map(|(i, p)| send(&tx, i, p))
        .collect();
    let mark = tx.mark();
    wait_until("the commit", || mark.settled());
    let last = ids.last().expect("flows").0;
    wait_until("the indexer", || {
        let s = indexer.status();
        s.watermark >= last && s.caught_up()
    });
    indexer.shutdown();
    writer.shutdown().expect("writer shutdown");
    ids
}

/// Version 23's `body_text` and its trigger, as `sql/v2_fts_detail.sql`
/// made them (unchanged up to version 23).
const V23_BODY_TEXT: &str = "
    DROP TRIGGER body_text_forget;
    DROP TABLE body_text;
    CREATE VIRTUAL TABLE body_text USING fts5 (
    text,
    content = '', contentless_delete = 1, detail = column,
    tokenize = 'trigram case_sensitive 1'
);
    INSERT INTO body_text (body_text, rank) VALUES ('automerge', 8);
    CREATE TRIGGER body_text_forget AFTER DELETE ON body_index BEGIN
    DELETE FROM body_text WHERE rowid >= old.id * 1048576 AND rowid < (old.id + 1) * 1048576;
END;
";

/// The chunks version 23 wrote for a text (ASCII here).
fn chunks(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let next = (start + CHUNK).min(text.len());
        out.push(&text[start..(next + OVERLAP).min(text.len())]);
        start = next;
    }
    out
}

/// Schema objects, as `schema::check` compares them.
fn objects(conn: &Connection) -> Vec<(String, String, Option<String>)> {
    conn.prepare(
        "SELECT type, name, sql FROM sqlite_schema \
         WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY type, name",
    )
    .expect("prepare")
    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
    .expect("query")
    .collect::<Result<_, _>>()
    .expect("rows")
}

fn fresh_objects(list: &[schema::Migration]) -> Vec<(String, String, Option<String>)> {
    let mut conn = Connection::open_in_memory().expect("open");
    schema::apply(&mut conn, list).expect("fresh");
    objects(&conn)
}

fn raw(dir: &ProjectDir) -> Connection {
    let conn = Connection::open_with_flags(
        dir.db_path(),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("raw connection");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    conn
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).expect(sql)
}

/// A project captured and indexed by the product, its body index then put
/// back to version 23: the old table, filled with the chunks the version 23
/// indexer wrote for each body row, and the version number.
struct Fixture {
    tmp: tempfile::TempDir,
    dir: ProjectDir,
    plan: Vec<Planned>,
    ids: Vec<FlowId>,
}

fn v23_project(fillers: usize) -> Fixture {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path().join("p"));
    let plan = plan(fillers);
    let ids = capture(&dir, &plan);
    let mut conn = raw(&dir);
    let tx = conn.transaction().expect("tx");
    tx.execute_batch(V23_BODY_TEXT).expect("v23 body_text");
    // Version 25 came after: the fixture is a version 23 database.
    tx.execute_batch("ALTER TABLE sitemap_nodes DROP COLUMN graphql_fields;")
        .expect("v23 sitemap_nodes");
    // And version 26.
    tx.execute_batch(
        "ALTER TABLE ws_messages DROP COLUMN wire_len; \
         ALTER TABLE ws_messages DROP COLUMN compression;",
    )
    .expect("v23 ws_messages");
    // And version 27.
    tx.execute_batch("DROP TABLE passive_waiting;")
        .expect("v23 has no passive_waiting");
    // Each body row's text, by a flow that links to it.
    let rows: Vec<(i64, i64, String, String, i64)> = tx
        .prepare(
            "SELECT b.id, min(l.flow_id), min(l.kind), b.state, b.chunks FROM body_index AS b \
             JOIN body_links AS l ON l.body_id = b.id GROUP BY b.id",
        )
        .expect("prepare")
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    for (body, flow, kind, state, n) in rows {
        let idx = ids
            .iter()
            .position(|id| id.0 == u64::try_from(flow).expect("id"))
            .expect("planned");
        let p = &plan[idx];
        let want = if kind == "request" {
            p.request.as_ref().expect("request body").2.clone()
        } else {
            p.response.2.clone()
        };
        match want {
            Some(text) => {
                assert_eq!(state, "text", "flow {idx} {kind}");
                let parts = chunks(&text);
                assert_eq!(
                    usize::try_from(n).expect("n"),
                    parts.len(),
                    "flow {idx} {kind}"
                );
                for (i, part) in parts.iter().enumerate() {
                    tx.execute(
                        "INSERT INTO body_text (rowid, text) VALUES (?1, ?2)",
                        rusqlite::params![body * 1_048_576 + i64::try_from(i).expect("i"), part],
                    )
                    .expect("old chunk");
                }
            }
            None => assert_eq!(n, 0, "flow {idx} {kind} has no text"),
        }
    }
    tx.pragma_update(None, "user_version", 23).expect("v23");
    tx.commit().expect("commit");
    assert_eq!(
        objects(&conn),
        fresh_objects(&MIGRATIONS[..23]),
        "the fixture is exactly a version 23 schema"
    );
    drop(conn);
    Fixture {
        tmp,
        dir,
        plan,
        ids,
    }
}

/// The index state a migration must keep.
fn kept(conn: &Connection) -> Vec<i64> {
    [
        "SELECT watermark FROM index_state",
        "SELECT count(*) FROM index_waiting",
        "SELECT count(*) FROM body_index",
        "SELECT coalesce(sum(id * 7 + chunks * 3 + text_len), 0) FROM body_index",
        "SELECT count(*) FROM body_links",
        "SELECT coalesce(sum(flow_id * 5 + body_id), 0) FROM body_links",
        "SELECT count(*) FROM flow_text_docsize",
        "SELECT count(*) FROM header_links",
        "SELECT count(*) FROM header_lines",
        "SELECT count(*) FROM flows",
        "SELECT count(*) FROM blobs",
    ]
    .iter()
    .map(|sql| count(conn, sql))
    .collect()
}

/// The old index's answer: body rows whose trigrams all match (version 23).
fn old_body_hits(conn: &Connection, trigrams: &str) -> i64 {
    conn.query_row(
        "SELECT count(DISTINCT rowid >> 20) FROM body_text WHERE body_text MATCH ?1",
        [trigrams],
        |r| r.get(0),
    )
    .expect("old match")
}

fn assert_still_v23(dir: &ProjectDir, before: &[i64]) {
    let conn = raw(dir);
    assert_eq!(schema::version(&conn).expect("version"), 23);
    assert_eq!(objects(&conn), fresh_objects(&MIGRATIONS[..23]));
    assert_eq!(kept(&conn), before);
    // The old index still answers: "invalid credentials" is in two body rows
    // (the shared response and the request), "add to basket" in one.
    assert_eq!(old_body_hits(&conn, "\"inv\" AND \"cre\" AND \"als\""), 2);
    assert_eq!(old_body_hits(&conn, "\"add\" AND \"bas\""), 1);
    assert!(
        conn.query_row(
            "SELECT count(*) FROM body_text WHERE body_text MATCH '\"invalid\"'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .is_err(),
        "version 23 refuses phrases"
    );
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .expect("integrity");
    assert_eq!(integrity, "ok");
}

/// The query's list and count for `src` against the evaluator's answer on
/// each stored flow (`matches_id`, the in-memory definition, reading the
/// blobs): (matches, flows the query checked in memory).
fn answers(f: &Fixture, reader: &FlowReader, src: &str) -> (u64, u64) {
    let filter = teapot_core::filter::parse(src).unwrap_or_else(|e| panic!("{src}: {e:?}"));
    let want: Vec<FlowId> = f
        .ids
        .iter()
        .filter(|id| reader.matches_id(**id, &filter).expect("evaluate"))
        .copied()
        .collect();
    let page = reader
        .list(
            &filter,
            &ListOptions {
                order: Order::OldestFirst,
                limit: MAX_LIMIT,
                ..ListOptions::default()
            },
        )
        .expect("list");
    assert!(page.scan.stopped.is_none(), "{src}: {:?}", page.scan);
    let got: Vec<FlowId> = page.flows.iter().map(|s| s.id).collect();
    assert_eq!(got, want, "{src}");
    let n = reader.count(&filter, ScanLimits::default()).expect("count");
    assert!(n.complete, "{src}: {n:?}");
    assert_eq!(n.matched, want.len() as u64, "{src}");
    (want.len() as u64, page.scan.checked_in_memory)
}

/// Body, bare, header and URL expressions over the fixture: every answer is
/// the evaluator's. Returns the body phrases' in-memory checks. `lost`: flow
/// 8's blob file is gone, so nothing finds its text.
fn check_answers_with(f: &Fixture, lost: bool) -> u64 {
    let reader = FlowReader::open(&f.dir).expect("reader");
    let mut in_memory = 0;
    for (src, n) in [
        ("body:\"invalid credentials\"", 3),
        ("body:\"INVALID credentials\"", 3),
        ("res.body:\"invalid credentials\"", 3),
        ("req.body:\"invalid credentials\"", 1),
        ("body:\"add to basket\"", 1),
        ("body:\"boundary-needle\"", 1),
        ("body:\"file backed needle\"", u64::from(!lost)),
        ("body:abcd", 0),
        ("body:\"bc xy\"", 1),
        ("body:\"Credentials\\\",\\\"code\"", 3),
    ] {
        let (matched, checked) = answers(f, &reader, src);
        assert_eq!(matched, n, "{src}");
        in_memory += checked;
    }
    // Bare words, headers and URLs: the answers stay the evaluator's.
    for src in [
        "\"invalid credentials\"",
        "\"add to basket\"",
        "abcd",
        "teapot",
        "\"nginx stack\"",
        "header:x-trace=alpha-beta",
        "res.header:server",
        "url:\"/cart/3\"",
        "url:\"/Cart/3\"",
        "\"invalid credentials\" and not url:\"/Cart/2\"",
        "body:\"invalid credentials\" or body:\"add to basket\"",
        "not body:\"invalid credentials\"",
        "body:boundary and body:needle",
    ] {
        answers(f, &reader, src);
    }
    in_memory
}

fn check_answers(f: &Fixture) -> u64 {
    check_answers_with(f, false)
}

// --- The tests ------------------------------------------------------------------

#[test]
fn a_v23_project_migrates_once_to_exact_body_phrases() {
    let f = v23_project(4);
    let before = kept(&raw(&f.dir));
    let reported = std::cell::RefCell::new(Vec::new());
    let acquired = f
        .dir
        .acquire_reporting("engine", &|p| reported.borrow_mut().push(p))
        .expect("migrate");
    assert_eq!(
        acquired.migrated,
        Migrated {
            from: 23,
            to: LATEST
        }
    );
    // How far the rebuild got: from none to every body with text.
    let reported = reported.into_inner();
    // Every migration says that it began, and the last word is the WAL's way
    // into the database file.
    let begun: Vec<u32> = (reported.iter())
        .filter_map(|p| match p {
            Progress::Migration { version, last } if *last == LATEST => Some(*version),
            _ => None,
        })
        .collect();
    assert_eq!(begun, (24..=LATEST).collect::<Vec<_>>());
    assert_eq!(reported.last(), Some(&Progress::Checkpoint));
    let reported: Vec<Progress> = (reported.into_iter())
        .filter(|p| matches!(p, Progress::Bodies { .. }))
        .collect();
    let total = u64::try_from(count(
        &raw(&f.dir),
        "SELECT count(*) FROM body_index WHERE chunks > 0",
    ))
    .expect("total");
    assert_eq!(
        (reported.first().copied(), reported.last().copied()),
        (
            Some(Progress::Bodies { done: 0, total }),
            Some(Progress::Bodies { done: total, total })
        )
    );
    {
        let conn = raw(&f.dir);
        assert_eq!(objects(&conn), fresh_objects(MIGRATIONS), "a fresh schema");
        assert_eq!(kept(&conn), before, "rows, links and the watermark stay");
        // The same chunks, now with positions: a phrase works, the needle
        // across a chunk boundary is whole in the first chunk's overlap.
        let phrase = |q: &str| -> Vec<i64> {
            conn.prepare("SELECT rowid FROM body_text WHERE body_text MATCH ?1 ORDER BY 1")
                .expect("prepare")
                .query_map([q], |r| r.get(0))
                .expect("query")
                .collect::<Result<_, _>>()
                .expect("rows")
        };
        assert_eq!(phrase("\"boundary-needle\"").len(), 1);
        assert_eq!(phrase("\"boundary-needle\"")[0] & 0xf_ffff, 0, "chunk 0");
        assert_eq!(phrase("\"abcd\""), Vec::<i64>::new());
        assert_eq!(
            count(&conn, "SELECT count(*) FROM body_text_docsize"),
            count(&conn, "SELECT coalesce(sum(chunks), 0) FROM body_index"),
        );
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM body_index WHERE state = 'partial'"
            ),
            0
        );
        // The WAL that held the new index was checkpointed and truncated.
        let wal = PathBuf::from(format!("{}-wal", f.dir.db_path().display()));
        assert_eq!(std::fs::metadata(&wal).map_or(0, |m| m.len()), 0);
    }
    drop(acquired);
    let again = f.dir.acquire("engine").expect("again");
    assert_eq!(
        again.migrated,
        Migrated {
            from: LATEST,
            to: LATEST
        }
    );
    drop(again);

    let in_memory = check_answers(&f);
    assert_eq!(in_memory, 0, "body phrases are decided by the index alone");
    let report = verify(&f.dir, &VerifyOptions::default(), &mut |_| {}).expect("verify");
    assert!(report.is_clean(), "{report:#?}");

    // A backup of the migrated project is a whole project with the same
    // answers.
    let dest = f.tmp.path().join("backup");
    teapot_store::backup::backup_offline(&f.dir, &dest, &mut |_| {}).expect("backup");
    let copy = ProjectDir::new(&dest);
    let report = verify(&copy, &VerifyOptions::default(), &mut |_| {}).expect("verify copy");
    assert!(report.is_clean(), "{report:#?}");
    let restored = Fixture {
        tmp: tempfile::tempdir().expect("tmp"),
        dir: copy,
        plan: plan(4),
        ids: f.ids.clone(),
    };
    assert_eq!(check_answers(&restored), 0);
    assert_eq!(restored.plan.len(), f.plan.len());
}

#[test]
fn a_rebuild_that_fails_leaves_version_23_whole_and_the_next_start_migrates() {
    let f = v23_project(0);
    // The file blob of flow 8 is lost, so the rebuild hands its body back to
    // the indexer (an update of its row); a planted trigger fails that
    // update, after earlier bodies were written to the new index.
    let file = flow_8_blob(&f);
    let conn = raw(&f.dir);
    std::fs::remove_file(&file).expect("lose the blob");
    conn.execute_batch(
        "CREATE TRIGGER planted BEFORE UPDATE ON body_index BEGIN SELECT RAISE(ABORT, 'planted'); END;",
    )
    .expect("plant");
    let before = kept(&conn);
    drop(conn);

    let err = f.dir.acquire("engine").expect_err("the rebuild fails");
    assert!(err.to_string().contains("planted"), "{err}");
    {
        let conn = raw(&f.dir);
        conn.execute_batch("DROP TRIGGER planted").expect("unplant");
    }
    assert_still_v23(&f.dir, &before);

    // Next start: migrated, the lost body handed back to the indexer, and
    // the answers still the evaluator's (that flow is checked in memory).
    let acquired = f.dir.acquire("engine").expect("migrate");
    assert_eq!(
        acquired.migrated,
        Migrated {
            from: 23,
            to: LATEST
        }
    );
    let conn = raw(&f.dir);
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM body_index WHERE state = 'partial' AND chunks = 0"
        ),
        1
    );
    drop(conn);
    drop(acquired);
    assert!(
        check_answers_with(&f, true) > 0,
        "the lost body's flow is checked in memory"
    );

    // The indexer finishes it from the blob it can (not) read: unreadable,
    // and its flow still checked in memory.
    index_until_settled(&f.dir);
    assert_eq!(
        count(
            &raw(&f.dir),
            "SELECT count(*) FROM body_index WHERE state = 'unreadable'"
        ),
        1
    );
    assert!(check_answers_with(&f, true) > 0);
}

#[test]
fn the_disk_budget_refuses_a_rebuild_it_has_no_room_for() {
    let f = v23_project(0);
    let before = kept(&raw(&f.dir));
    let config = f.dir.config_path();
    let original = std::fs::read(&config).expect("config");
    let mut tight = original.clone();
    tight.extend_from_slice(b"\n[budget]\nmin-free-mib = 1099511627776\n");
    std::fs::write(&config, &tight).expect("write config");
    let err = f.dir.acquire("engine").expect_err("refused");
    assert!(
        matches!(
            &err,
            ProjectError::Schema(SchemaError::NoSpace { version: 24, needed, .. }) if *needed > 0
        ),
        "{err:?}"
    );
    assert!(err.to_string().contains("budget.min-free-mib"), "{err}");
    assert_still_v23(&f.dir, &before);
    std::fs::write(&config, &original).expect("restore config");
    let acquired = f.dir.acquire("engine").expect("migrate");
    assert_eq!(
        acquired.migrated,
        Migrated {
            from: 23,
            to: LATEST
        }
    );
    drop(acquired);
    assert_eq!(check_answers(&f), 0);
}

/// The file holding flow 8's response body.
fn flow_8_blob(f: &Fixture) -> PathBuf {
    let hash: Vec<u8> = raw(&f.dir)
        .query_row(
            "SELECT b.hash FROM body_index AS b JOIN body_links AS l ON l.body_id = b.id \
             WHERE l.flow_id = ?1 AND l.kind = 'response'",
            [i64::try_from(f.ids[8].0).expect("id")],
            |r| r.get(0),
        )
        .expect("flow 8 body");
    let hash = BodyHash(<[u8; 32]>::try_from(hash.as_slice()).expect("hash"));
    let file = BlobStore::open(&f.dir, BLOBS)
        .expect("blobs")
        .path_of(&hash);
    assert!(
        file.is_file(),
        "flow 8's body is a file: {}",
        file.display()
    );
    file
}

/// Runs a writer and an indexer on the project until no body is `partial`.
fn index_until_settled(dir: &ProjectDir) {
    let acquired = dir.acquire("engine").expect("acquire");
    let writer =
        Writer::start(dir, &acquired.lock, WriterConfig::default(), BLOBS).expect("writer");
    let indexer = Indexer::start(
        dir,
        &acquired.lock,
        writer.sender(),
        IndexerConfig {
            poll_interval: Duration::from_millis(5),
            ..IndexerConfig::default()
        },
    )
    .expect("indexer");
    let conn = raw(dir);
    wait_until("the indexer to settle every body", || {
        count(
            &conn,
            "SELECT count(*) FROM body_index WHERE state = 'partial'",
        ) == 0
    });
    indexer.shutdown();
    writer.shutdown().expect("writer");
}

/// Review cr-3jumwt: a blob missing while the project migrates (and while
/// the indexer looks at it again) leaves its body `unreadable`. That is no
/// search hole: the query checks such a body's flows in memory, says the
/// body could not be read while it is missing, and finds it once the file
/// is back.
#[test]
fn a_body_whose_blob_was_missing_is_found_once_the_blob_is_back() {
    let f = v23_project(0);
    let file = flow_8_blob(&f);
    let saved = std::fs::read(&file).expect("save the blob");
    std::fs::remove_file(&file).expect("lose the blob");
    drop(f.dir.acquire("engine").expect("migrate"));
    index_until_settled(&f.dir);
    assert_eq!(
        count(
            &raw(&f.dir),
            "SELECT count(*) FROM body_index WHERE state = 'unreadable'"
        ),
        1
    );
    let needle = teapot_core::filter::parse("body:\"file backed needle\"").expect("parse");
    let reader = FlowReader::open(&f.dir).expect("reader");
    let missing = reader.count(&needle, ScanLimits::default()).expect("count");
    assert_eq!(missing.matched, 0);
    assert!(missing.scan.unreadable >= 1, "reported: {missing:?}");
    drop(reader);

    std::fs::write(&file, &saved).expect("restore the blob");
    let reader = FlowReader::open(&f.dir).expect("reader");
    let back = reader.count(&needle, ScanLimits::default()).expect("count");
    assert_eq!((back.matched, back.scan.unreadable), (1, 0), "{back:?}");
    drop(reader);
    check_answers(&f);
}

/// Review cr-3jumwt: a `config.toml` that does not load (here an unknown
/// section beside a budget the upgrade cannot meet) refuses the upgrade; it
/// never falls back to the default budget.
#[test]
fn a_config_that_does_not_load_refuses_the_upgrade() {
    let f = v23_project(0);
    let before = kept(&raw(&f.dir));
    let config = f.dir.config_path();
    let original = std::fs::read(&config).expect("config");
    let mut broken = original.clone();
    broken.extend_from_slice(b"\n[budget]\nmin-free-mib = 1099511627776\n\n[typo]\nx = 1\n");
    std::fs::write(&config, &broken).expect("write config");
    let err = f.dir.acquire("engine").expect_err("refused");
    assert!(matches!(&err, ProjectError::Config { .. }), "{err:?}");
    assert!(err.to_string().contains("nothing was changed"), "{err}");
    assert_still_v23(&f.dir, &before);
    // Only the bad section fixed: the budget it states holds.
    let mut tight = original.clone();
    tight.extend_from_slice(b"\n[budget]\nmin-free-mib = 1099511627776\n");
    std::fs::write(&config, &tight).expect("write config");
    assert!(matches!(
        f.dir.acquire("engine").expect_err("refused"),
        ProjectError::Schema(SchemaError::NoSpace { .. })
    ));
    assert_still_v23(&f.dir, &before);
    std::fs::write(&config, &original).expect("restore config");
    drop(f.dir.acquire("engine").expect("migrate"));
}

/// Review cr-3jumwt: the database-only `schema::migrate` has no blobs, so it
/// refuses to upgrade a database with indexed body text rather than empty
/// its body index.
#[test]
fn a_database_alone_is_not_upgraded_without_its_blobs() {
    let f = v23_project(0);
    let before = kept(&raw(&f.dir));
    let mut conn = raw(&f.dir);
    let err = schema::migrate(&mut conn).expect_err("refused");
    assert!(
        matches!(err, SchemaError::NeedsBlobs { version: 24 }),
        "{err:?}"
    );
    drop(conn);
    assert_still_v23(&f.dir, &before);
}

// --- Killed while it writes -------------------------------------------------------

/// Names the project directory of the child that migrates.
const CHILD_DIR: &str = "TEAPOT_SCHEMA_V24_DIR";

/// Hang guard for the child: far above what it needs.
const CHILD_GUARD: Duration = Duration::from_secs(120);

#[test]
#[ignore = "child process of a_migration_killed_while_it_writes_leaves_version_23"]
fn child_migrate() {
    let Some(root) = std::env::var_os(CHILD_DIR) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    println!();
    println!("START");
    let dir = ProjectDir::new(PathBuf::from(root));
    drop(dir.acquire("child").expect("migrate"));
    println!("DONE");
    std::thread::sleep(CHILD_GUARD);
}

fn wal_len(dir: &Path) -> u64 {
    std::fs::metadata(dir.join(".teapot/project.db-wal")).map_or(0, |m| m.len())
}

#[test]
fn a_migration_killed_while_it_writes_leaves_version_23() {
    // Enough text that the rebuild spills index pages to the WAL long before
    // it commits.
    let f = v23_project(1500);
    let before = kept(&raw(&f.dir));
    let start_wal = wal_len(f.dir.root());
    let mut child = teapot_test_support::role_command("child_migrate");
    child
        .args(["--ignored", "--nocapture", "--test-threads=1"])
        .env(CHILD_DIR, f.dir.root())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = child.spawn().expect("spawn");
    let lines = LineReader::spawn(child.stdout.take().expect("stdout"));
    let deadline = Instant::now() + CHILD_GUARD;
    loop {
        match lines.recv_until(deadline) {
            Line::Text(line) if line.trim() == "START" => break,
            Line::Text(_) => {}
            other => panic!("the child never started: {other:?}"),
        }
    }
    // Mid-rebuild: the WAL has grown by uncommitted index pages.
    let grown = start_wal + 4 * 1024 * 1024;
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            panic!("the migration ended ({status}) before the WAL grew; make the fixture larger");
        }
        if wal_len(f.dir.root()) > grown {
            break;
        }
        assert!(Instant::now() < deadline, "the WAL never grew");
        std::thread::sleep(Duration::from_millis(1));
    }
    child.kill().expect("kill");
    child.wait().expect("reap");
    let done =
        std::iter::from_fn(
            || match lines.recv_until(Instant::now() + Duration::from_millis(50)) {
                Line::Text(line) => Some(line),
                _ => None,
            },
        )
        .any(|line| line.trim() == "DONE");
    assert!(!done, "the child finished the migration before the kill");

    assert_still_v23(&f.dir, &before);
    let acquired = f.dir.acquire("engine").expect("migrate after the kill");
    assert_eq!(
        acquired.migrated,
        Migrated {
            from: 23,
            to: LATEST
        }
    );
    drop(acquired);
    assert_eq!(check_answers(&f), 0);
    let report = verify(&f.dir, &VerifyOptions::default(), &mut |_| {}).expect("verify");
    assert!(report.is_clean(), "{report:#?}");
}
