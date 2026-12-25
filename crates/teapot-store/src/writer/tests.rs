//! Writer tests at the database boundary: rows read back through
//! `open_read` while the writer runs, a stalled and a failing writer, stop
//! with a full queue, crash mid-batch in a child process, shutdown drain, and
//! a throughput figure (`throughput`, ignored; run it in release mode).

use std::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use teapot_core::flow::{
    Anomaly, AnomalyKind, Completeness, Delivery, Destination, FlowId, FlowState, Headers,
    HttpVersion, Origin, Provenance, RequestLine, Scheme, StatusLine, TunnelSummary, WireBytes,
    WsDirection, WsOpcode, WsProvenance,
};
use time::OffsetDateTime;

use super::*;
use crate::blob::BlobConfig;
use crate::open::open_read;
use crate::project::{Acquired, ProjectDir};
use crate::queue::{SendError, TrySendError};
use crate::record::{
    Annotation, AnnotationChange, AuditEvent, BodyChunk, BodyContent, BodyEnd, FlowEnd, FlowStart,
    FlowUpdate, MessageDone, MessageHead, MessageKind, Record, StartLine, WsRecord,
};

fn project() -> (tempfile::TempDir, ProjectDir, Acquired) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("test").expect("acquire");
    (tmp, dir, acquired)
}

fn store_blobs(dir: &ProjectDir) -> StoreBlobs {
    StoreBlobs::new(crate::blob::BlobStore::open(dir, BlobConfig::default()).expect("blobs"))
}

fn config() -> WriterConfig {
    WriterConfig {
        batch_window: Duration::from_millis(5),
        checkpoint_interval: Duration::from_millis(20),
        stall_limit: Duration::from_secs(10),
        ..WriterConfig::default()
    }
}

#[test]
fn job_rows_precede_fifo_control_jobs() {
    let shared = crate::queue::Shared::new(8, 1024, 0);
    let order = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    for n in 0..20 {
        let order = std::sync::Arc::clone(&order);
        shared
            .request(Control::Job(WriterJob::no_flow_change(move |_, _| {
                order.lock().expect("order").push(n);
            })))
            .expect("queue job");
    }
    let priority_order = std::sync::Arc::clone(&order);
    shared
        .request(Control::PriorityJob(WriterJob::no_flow_change(
            move |_, _| {
                priority_order.lock().expect("order").push(20);
            },
        )))
        .expect("queue row job");
    let mut conn = Connection::open_in_memory().expect("connection");
    for _ in 0..21 {
        let control = shared.take_control().expect("queued control");
        let (Control::Job(job) | Control::PriorityJob(job)) = control else {
            panic!("unexpected control");
        };
        (job.0)(&mut conn, None);
    }
    let mut expected = vec![20];
    expected.extend(0..20);
    assert_eq!(*order.lock().expect("order"), expected);
}

#[test]
fn synchronous_and_async_callers_share_fifo_admission() {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};
    let shared = std::sync::Arc::new(crate::queue::Shared::new(8, 1024, 0));
    let job = || WriterJob::no_flow_change(|_, _| {});
    for _ in 0..crate::queue::MAX_CONTROL_JOBS {
        shared.request(Control::Job(job())).expect("fill queue");
    }
    let make = || JobAdmission {
        shared: std::sync::Arc::clone(&shared),
        ticket: None,
        job: Some(Control::Job(job())),
        priority: false,
    };
    let mut first = make();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(Pin::new(&mut first).poll(&mut cx).is_pending());
    let second = make();
    let (sent, received) = std::sync::mpsc::channel();
    let sync = std::thread::spawn(move || {
        sent.send(second.wait(teapot_test_support::HANG_GUARD))
            .expect("send");
    });
    let deadline = Instant::now() + teapot_test_support::HANG_GUARD;
    while shared.stats().waiting_control_jobs != 2 {
        assert!(
            Instant::now() < deadline,
            "sync caller did not join admission"
        );
        std::thread::yield_now();
    }
    let mut third = make();
    assert!(Pin::new(&mut third).poll(&mut cx).is_pending());
    shared.take_control().expect("first slot");
    assert!(
        Pin::new(&mut third).poll(&mut cx).is_pending(),
        "later caller cannot overtake"
    );
    let Poll::Ready(Ok(first_guard)) = Pin::new(&mut first).poll(&mut cx) else {
        panic!("first caller gets the slot");
    };
    shared.take_control().expect("second slot");
    let second_guard = received
        .recv_timeout(teapot_test_support::HANG_GUARD)
        .expect("sync woke")
        .expect("sync admitted");
    shared.take_control().expect("third slot");
    let Poll::Ready(Ok(third_guard)) = Pin::new(&mut third).poll(&mut cx) else {
        panic!("third caller gets the slot");
    };
    sync.join().expect("sync thread");
    drop((first_guard, second_guard, third_guard));
}

fn at(ms: i64) -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::milliseconds(1_763_500_000_000 + ms)
}

fn start() -> FlowStart {
    FlowStart {
        http_version: None,
        h2_stream: None,
        origin: Origin::Proxy,
        provenance: Provenance::Relayed,
        parent: None,
        started_at: at(0),
        destination: Some(Destination {
            scheme: Scheme::Https,
            host: "example.com".to_owned(),
            port: 443,
        }),
        connection: Box::default(),
    }
}

/// A realistic small request head (about 450 bytes).
pub(super) fn request_head(flow: FlowId) -> Record {
    let mut headers = Headers::default();
    for (name, value) in [
        ("Host", "example.com"),
        (
            "User-Agent",
            "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
        ),
        (
            "Accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        ),
        ("Accept-Language", "en-GB,en;q=0.5"),
        ("Accept-Encoding", "gzip, deflate, br, zstd"),
        (
            "Cookie",
            "session=4f2a9c0e1b7d43a8b5e6f9a2c3d4e5f6; theme=dark",
        ),
        ("Connection", "keep-alive"),
    ] {
        headers.push(name, value);
    }
    let mut raw_head = b"GET /search?q=teapot HTTP/1.1\r\n".to_vec();
    for header in &headers {
        raw_head.extend_from_slice(header.name());
        raw_head.extend_from_slice(b": ");
        raw_head.extend_from_slice(header.value());
        raw_head.extend_from_slice(b"\r\n");
    }
    raw_head.extend_from_slice(b"\r\n");
    Record::Head(Box::new(MessageHead {
        flow,
        kind: MessageKind::Request,
        line: StartLine::Request(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from("/search?q=teapot"),
            version: HttpVersion::Http11,
        }),
        headers,
        raw_head,
        anomalies: Vec::new(),
        started_at: at(0),
        headers_done_at: Some(at(1)),
    }))
}

fn response_head(flow: FlowId, status: u16) -> Record {
    let mut headers = Headers::default();
    headers.push("Content-Type", "Text/HTML; charset=utf-8");
    headers.push("Content-Length", "2048");
    headers.push("Cache-Control", "no-store");
    Record::Head(Box::new(MessageHead {
        flow,
        kind: MessageKind::Response,
        line: StartLine::Status(StatusLine {
            version: HttpVersion::Http11,
            status,
            reason: WireBytes::from("OK"),
        }),
        headers,
        raw_head: b"HTTP/1.1 200 OK\r\nContent-Type: Text/HTML; charset=utf-8\r\nContent-Length: 2048\r\nCache-Control: no-store\r\n\r\n".to_vec(),
        anomalies: vec![Anomaly {
            kind: AnomalyKind::BareLf,
            offset: Some(3),
            header: None,
        }],
        started_at: at(10),
        headers_done_at: Some(at(11)),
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

fn end(flow: FlowId, state: FlowState) -> Record {
    Record::FlowEnd(FlowEnd {
        flow,
        state,
        ended_at: at(25),
        error: None,
        tunnel: None,
    })
}

/// A whole small flow: start, request head, response head, a 2 KiB body
/// unique to the flow, end. Five records.
fn send_flow(tx: &Sender) -> FlowId {
    let id = tx.start_flow_blocking(start()).expect("start");
    tx.send_blocking(request_head(id)).expect("head");
    tx.send_blocking(response_head(id, 200)).expect("head");
    let mut bytes = format!("<html>{id}</html>").into_bytes();
    bytes.resize(2048, b' ');
    tx.send_blocking(body(id, MessageKind::Response, bytes))
        .expect("body");
    tx.send_blocking(end(id, FlowState::Complete)).expect("end");
    id
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).expect(sql)
}

/// Holds the database's write lock from another connection, as a stalled
/// disk or another writer would.
fn hold_write_lock(dir: &ProjectDir) -> Connection {
    let conn = Connection::open(dir.db_path()).expect("raw open");
    conn.execute_batch("BEGIN IMMEDIATE").expect("lock");
    conn
}

#[test]
fn a_live_flow_is_visible_before_its_response_and_fills_the_filter_columns() {
    let (_tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let id = tx.start_flow_blocking(start()).expect("start");
    tx.send_blocking(request_head(id)).expect("head");

    let reader = open_read(&dir).expect("reader");
    wait_until("the live flow", || {
        count(&reader, "SELECT count(*) FROM messages") == 1
    });
    let row: (String, String, String, String, Option<i64>, String) = reader
        .query_row(
            "SELECT state, method, path, query, status, host FROM flows WHERE id = ?1",
            [id.to_rowid().expect("rowid")],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .expect("row");
    assert_eq!(
        row,
        (
            "live".to_owned(),
            "GET".to_owned(),
            "/search".to_owned(),
            "q=teapot".to_owned(),
            None,
            "example.com".to_owned()
        )
    );

    tx.send_blocking(response_head(id, 200)).expect("head");
    tx.send_blocking(body(id, MessageKind::Response, b"<p>hi</p>".to_vec()))
        .expect("body");
    tx.send_blocking(end(id, FlowState::Complete)).expect("end");
    wait_until("the end", || {
        count(
            &reader,
            "SELECT count(*) FROM flows WHERE state = 'complete'",
        ) == 1
    });
    let row: (i64, String, i64, i64, Vec<u8>, String) = reader
        .query_row(
            "SELECT f.status, f.res_content_type, f.res_size, f.duration_ns, b.inline, \
             m.anomalies FROM flows f JOIN messages m ON m.flow_id = f.id \
             AND m.kind = 'response' JOIN blobs b ON b.hash = m.body_hash",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .expect("row");
    assert_eq!(row.0, 200);
    assert_eq!(row.1, "text/html");
    assert_eq!(row.2, 9);
    // time: is response body end (20 ms) minus request start (0), bn-55p.
    assert_eq!(row.3, 20_000_000);
    assert_eq!(row.4, b"<p>hi</p>");
    assert!(row.5.contains("bare_lf"), "{}", row.5);
    // Headers read back exactly through the header blob.
    let headers: crate::header_blob::HeaderBlob = reader
        .query_row(
            "SELECT headers FROM messages WHERE kind = 'request'",
            [],
            |r| r.get(0),
        )
        .expect("headers");
    assert_eq!(headers.0.get(b"cookie").map(<[u8]>::len), Some(52));

    let report = writer.shutdown().expect("shutdown");
    assert_eq!(report.committed_records, 5);
}

#[test]
fn a_stalled_writer_stops_intake_at_the_bound_and_stop_is_acted_on_while_full() {
    let (_tmp, dir, acquired) = project();
    let config = WriterConfig {
        queue_records: 20,
        ..config()
    };
    let writer = Writer::start(&dir, &acquired.lock, config, BlobConfig::default()).expect("start");
    let tx = writer.sender();
    send_flow(&tx);
    wait_until("the first flow", || writer.stats().committed_records == 5);

    let lock = hold_write_lock(&dir);
    for _ in 0..20 {
        tx.try_start_flow(start()).expect("room up to the bound");
    }
    let refused = tx.try_start_flow(start()).expect_err("full");
    assert!(refused.is_full());
    // Still full once the writer has tried again: stalled, it took nothing.
    let tried = writer.stats().busy_retries;
    wait_until("another refused try of the stalled writer", || {
        let stats = writer.stats();
        stats.busy_retries > tried
            && stats
                .oldest_uncommitted
                .is_some_and(|age| age >= Duration::from_millis(100))
    });
    let stats = writer.stats();
    assert_eq!(stats.queued_records, 20);
    assert!(stats.queued_bytes > 0);
    assert!(stats.full_events >= 1);
    assert!(stats.busy_retries >= 1);
    assert!(
        stats
            .oldest_uncommitted
            .is_some_and(|age| age >= Duration::from_millis(100))
    );
    assert!(
        tx.try_send(end(FlowId(1), FlowState::Complete))
            .expect_err("full")
            .is_full()
    );

    // Readers are not blocked by the stalled writer.
    let reader = open_read(&dir).expect("reader");
    assert_eq!(count(&reader, "SELECT count(*) FROM flows"), 1);

    // A sender waiting for room is released by stop at once.
    let waiting = {
        let tx = tx.clone();
        std::thread::spawn(move || tx.start_flow_blocking(start()))
    };
    std::thread::sleep(Duration::from_millis(30));
    let stopped_at = Instant::now();
    writer.stop();
    let result = waiting.join().expect("join");
    assert!(matches!(result, Err(SendError::Stopped(_))), "{result:?}");
    // Hang guard only: stop must release the sender, not leave it blocked.
    assert!(stopped_at.elapsed() < Duration::from_secs(30));
    assert!(matches!(
        tx.try_send(end(FlowId(1), FlowState::Complete)),
        Err(TrySendError::Stopped(_))
    ));
    assert_eq!(writer.stats().state.as_str(), "stopping");

    // What was accepted is still written once the stall ends.
    drop(lock);
    let report = writer.shutdown().expect("drained");
    assert_eq!(report.committed_records, 25);
    assert_eq!(count(&reader, "SELECT count(*) FROM flows"), 21);
    assert_eq!(count(&reader, "SELECT max(id) FROM flows"), 21);
}

#[test]
fn a_writer_locked_out_past_the_stall_limit_fails_and_releases_everyone() {
    let (_tmp, dir, acquired) = project();
    let config = WriterConfig {
        queue_records: 5,
        stall_limit: Duration::from_millis(300),
        ..config()
    };
    let writer = Writer::start(&dir, &acquired.lock, config, BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let lock = hold_write_lock(&dir);
    for _ in 0..5 {
        tx.try_start_flow(start()).expect("room");
    }
    let waiting = {
        let tx = tx.clone();
        std::thread::spawn(move || tx.start_flow_blocking(start()))
    };
    let result = waiting.join().expect("join");
    assert!(matches!(result, Err(SendError::Failed(..))), "{result:?}");
    let stats = writer.stats();
    assert!(
        matches!(&stats.state, WriterState::Failed(err) if matches!(**err, WriteError::Stalled(_))),
        "{:?}",
        stats.state
    );
    assert_eq!(stats.discarded_records, 5);
    assert_eq!(stats.queued_records, 0);
    // Later sends are refused at once, not queued and not blocked.
    let refused = tx.try_start_flow(start()).expect_err("failed");
    assert!(matches!(refused, TrySendError::Failed(..)));
    let err = writer.shutdown().expect_err("failed");
    assert!(matches!(*err, WriteError::Stalled(_)), "{err}");
    drop(lock);
}

#[test]
fn a_full_disk_fails_the_writer_visibly_and_leaves_a_consistent_project() {
    let (_tmp, dir, acquired) = project();
    let conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
    let pages: i64 = count(&conn, "PRAGMA page_count");
    // A real SQLITE_FULL: the database may grow by a few pages only.
    conn.pragma_update(None, "max_page_count", pages + 40)
        .expect("limit");
    let checkpoint = crate::open::open_write(&dir, &acquired.lock).expect("open");
    let writer = Writer::spawn(conn, checkpoint, config(), store_blobs(&dir)).expect("start");
    let tx = writer.sender();
    send_flow(&tx);
    wait_until("the first flow", || writer.stats().committed_records == 5);
    let mut sent = 0_u64;
    loop {
        assert!(sent < 10_000, "the disk never filled");
        let Ok(id) = tx.start_flow_blocking(start()) else {
            break;
        };
        if tx.send_blocking(request_head(id)).is_err() {
            break;
        }
        let mut bytes = vec![0u8; 16 * 1024];
        bytes[..8].copy_from_slice(&sent.to_le_bytes());
        if tx
            .send_blocking(body(id, MessageKind::Request, bytes))
            .is_err()
        {
            break;
        }
        sent += 1;
    }
    let stats = writer.stats();
    assert!(
        matches!(&stats.state, WriterState::Failed(err) if matches!(**err, WriteError::DiskFull(_))),
        "{:?}",
        stats.state
    );
    assert!(matches!(
        tx.try_start_flow(start()),
        Err(TrySendError::Failed(..))
    ));
    let err = writer.shutdown().expect_err("failed");
    assert!(matches!(*err, WriteError::DiskFull(_)), "{err}");

    // Every committed flow is whole; nothing half-written.
    let reader = open_read(&dir).expect("reader");
    let ok: String = reader
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .expect("check");
    assert_eq!(ok, "ok");
    assert!(
        count(
            &reader,
            "SELECT count(*) FROM flows WHERE state = 'complete'"
        ) >= 1
    );
    assert_eq!(
        count(
            &reader,
            "SELECT count(*) FROM messages m LEFT JOIN blobs b ON b.hash = m.body_hash \
             WHERE m.body_hash IS NOT NULL AND b.hash IS NULL"
        ),
        0
    );
}

#[test]
fn a_record_that_does_not_fit_is_rejected_alone() {
    let (_tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let id = tx.start_flow_blocking(start()).expect("start");
    tx.send_blocking(request_head(FlowId(999))).expect("queued");
    tx.send_blocking(end(id, FlowState::Live)).expect("queued");
    tx.send_blocking(body(id, MessageKind::Response, b"no head".to_vec()))
        .expect("queued");
    tx.send_blocking(request_head(id)).expect("queued");
    tx.send_blocking(end(id, FlowState::Complete))
        .expect("queued");
    let report = writer.shutdown().expect("shutdown");
    // Three applied (start, head, end); three rejected.
    assert_eq!(report.committed_records, 3);
    let reader = open_read(&dir).expect("reader");
    assert_eq!(
        count(
            &reader,
            "SELECT count(*) FROM flows WHERE state = 'complete'"
        ),
        1
    );
    assert_eq!(count(&reader, "SELECT count(*) FROM messages"), 1);
    // Count of rejections is on the writer's stats; it is gone with the
    // writer, so check through a second writer run below.
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    tx.send_blocking(response_head(FlowId(12345), 200))
        .expect("queued");
    wait_until("the rejection", || writer.stats().rejected_records == 1);
    let reason = writer.stats().last_rejection.expect("reason");
    assert!(reason.contains("FOREIGN KEY"), "{reason}");
    drop(writer);
}

#[test]
fn annotation_protocol_cannot_spoof_or_remove_clearance_provenance() {
    let (_tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let id = tx.start_flow_blocking(start()).expect("start");
    for change in [
        AnnotationChange::AddTag("clearance:api.example.test".to_owned()),
        AnnotationChange::RemoveTag("clearance:api.example.test".to_owned()),
    ] {
        tx.send_blocking(Record::Annotate(Annotation { flow: id, change }))
            .expect("queued");
    }
    wait_until("reserved tag rejections", || {
        writer.stats().rejected_records == 2
    });
    let stats = writer.stats();
    assert!(
        stats
            .last_rejection
            .as_deref()
            .is_some_and(|reason| reason.contains("immutable")),
        "{stats:?}"
    );
    writer.shutdown().expect("shutdown");
    let conn = open_read(&dir).expect("reader");
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM flow_tags WHERE tag LIKE 'clearance:%'"
        ),
        0
    );
}

#[test]
fn records_of_each_flow_apply_in_order_across_many_senders() {
    let (_tmp, dir, acquired) = project();
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        WriterConfig {
            queue_records: 64,
            ..config()
        },
        BlobConfig::default(),
    )
    .expect("start");
    let threads: Vec<_> = (0..8)
        .map(|t| {
            let tx = writer.sender();
            std::thread::spawn(move || {
                let mut ids = Vec::new();
                for i in 0..100 {
                    let id = tx.start_flow_blocking(start()).expect("start");
                    // The same head twice: the second wins.
                    tx.send_blocking(request_head(id)).expect("head");
                    let Record::Head(mut head) = request_head(id) else {
                        unreachable!()
                    };
                    head.raw_head = format!("second {t} {i}").into_bytes();
                    tx.send_blocking(Record::Head(head)).expect("head");
                    let mut update = FlowUpdate::new(id);
                    update.state = Some(FlowState::Intercepted);
                    tx.send_blocking(Record::FlowUpdate(Box::new(update)))
                        .expect("update");
                    tx.send_blocking(response_head(id, 200)).expect("head");
                    for part in 0..3 {
                        tx.send_blocking(Record::BodyChunk(BodyChunk {
                            flow: id,
                            kind: MessageKind::Response,
                            bytes: format!("[{id}:{part}]").into_bytes(),
                        }))
                        .expect("chunk");
                    }
                    tx.send_blocking(Record::Body(Box::new(BodyEnd {
                        flow: id,
                        kind: MessageKind::Response,
                        content: BodyContent::Chunks,
                        observed_len: None,
                        completeness: Completeness::Complete,
                        delivery: Delivery::Streamed { from: 0 },
                        done_at: Some(at(20)),
                        trailers: None,
                    })))
                    .expect("end");
                    tx.send_blocking(end(id, FlowState::Complete)).expect("end");
                    ids.push(id);
                }
                ids
            })
        })
        .collect();
    let mut all = Vec::new();
    for thread in threads {
        let ids = thread.join().expect("join");
        assert!(ids.windows(2).all(|w| w[0] < w[1]), "IDs in send order");
        all.extend(ids);
    }
    all.sort_unstable();
    assert_eq!(all, (1..=800).map(FlowId).collect::<Vec<_>>());
    writer.shutdown().expect("shutdown");

    let reader = open_read(&dir).expect("reader");
    assert_eq!(
        count(
            &reader,
            "SELECT count(*) FROM flows WHERE state = 'complete'"
        ),
        800
    );
    let mut stmt = reader
        .prepare(
            "SELECT f.id, b.inline, m.body_captured, rq.raw_head FROM flows f \
             JOIN messages m ON m.flow_id = f.id AND m.kind = 'response' \
             JOIN messages rq ON rq.flow_id = f.id AND rq.kind = 'request' \
             JOIN blobs b ON b.hash = m.body_hash",
        )
        .expect("prepare");
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Vec<u8>>(3)?,
            ))
        })
        .expect("query");
    let mut n = 0;
    for row in rows {
        let (id, bytes, captured, raw) = row.expect("row");
        assert_eq!(bytes, format!("[{id}:0][{id}:1][{id}:2]").into_bytes());
        assert_eq!(captured, i64::try_from(bytes.len()).expect("len"));
        assert!(raw.starts_with(b"second "));
        n += 1;
    }
    assert_eq!(n, 800);
}

#[test]
fn an_open_streamed_body_is_kept_as_interrupted() {
    let (_tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let ended = tx.start_flow_blocking(start()).expect("start");
    let open = tx.start_flow_blocking(start()).expect("start");
    for id in [ended, open] {
        tx.send_blocking(request_head(id)).expect("head");
        tx.send_blocking(response_head(id, 200)).expect("head");
        tx.send_blocking(Record::BodyChunk(BodyChunk {
            flow: id,
            kind: MessageKind::Response,
            bytes: b"partial".to_vec(),
        }))
        .expect("chunk");
    }
    // One flow ends without its body end; the other is still open at
    // shutdown.
    tx.send_blocking(end(ended, FlowState::Interrupted))
        .expect("end");
    writer.shutdown().expect("shutdown");
    let reader = open_read(&dir).expect("reader");
    let mut stmt = reader
        .prepare(
            "SELECT m.body_completeness, m.body_captured, m.body_observed, b.inline \
             FROM messages m JOIN blobs b ON b.hash = m.body_hash ORDER BY m.flow_id",
        )
        .expect("prepare");
    let rows: Vec<(String, i64, Option<i64>, Vec<u8>)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(
            row,
            ("interrupted".to_owned(), 7, Some(7), b"partial".to_vec())
        );
    }
}

#[test]
fn a_stored_body_may_refer_to_a_hash_staged_in_the_same_batch() {
    let (_tmp, dir, acquired) = project();
    let config = WriterConfig {
        batch_window: Duration::from_secs(1),
        ..config()
    };
    let writer = Writer::start(&dir, &acquired.lock, config, BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let bytes = b"shared body".to_vec();
    let hash = teapot_core::flow::BodyHash(*blake3::hash(&bytes).as_bytes());
    let first = tx.start_flow_blocking(start()).expect("start");
    let second = tx.start_flow_blocking(start()).expect("start");
    for id in [first, second] {
        tx.send_blocking(response_head(id, 200)).expect("head");
    }
    tx.send_blocking(body(first, MessageKind::Response, bytes.clone()))
        .expect("body");
    let stored = |hash, len| {
        Record::Body(Box::new(BodyEnd {
            flow: second,
            kind: MessageKind::Response,
            content: BodyContent::Stored { hash, len },
            observed_len: Some(len),
            completeness: Completeness::Complete,
            delivery: Delivery::Buffered,
            done_at: Some(at(20)),
            trailers: None,
        }))
    };
    tx.send_blocking(stored(hash, bytes.len() as u64))
        .expect("stored");
    // A hash nobody staged or stored is still refused.
    tx.send_blocking(stored(teapot_core::flow::BodyHash([9; 32]), 3))
        .expect("queued");
    let stats = writer.stats();
    assert_eq!(stats.committed_batches, 0, "all in one batch");
    writer.shutdown().expect("shutdown");
    let reader = open_read(&dir).expect("reader");
    assert_eq!(
        count(
            &reader,
            "SELECT count(DISTINCT flow_id) FROM messages WHERE body_hash IS NOT NULL"
        ),
        2
    );
    assert_eq!(count(&reader, "SELECT count(*) FROM blobs"), 1);
}

#[test]
fn websocket_messages_annotations_tunnels_and_audit_rows() {
    let (_tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let id = tx.start_flow_blocking(start()).expect("start");
    for seq in 0..3 {
        tx.send_blocking(Record::WebSocket(Box::new(WsRecord {
            compression: None,
            wire_len: None,
            provenance: WsProvenance::Relayed,
            received_payload: None,
            flow: id,
            seq,
            direction: WsDirection::ClientToServer,
            opcode: WsOpcode::Text,
            at: at(30),
            payload: BodyContent::Bytes(format!("msg {seq}").into_bytes()),
            observed_len: Some(5),
            completeness: Completeness::Complete,
            delivery: Delivery::Buffered,
        })))
        .expect("ws");
    }
    for change in [
        AnnotationChange::AddTag("todo".to_owned()),
        AnnotationChange::AddTag("idor".to_owned()),
        AnnotationChange::AddTag("todo".to_owned()),
        AnnotationChange::RemoveTag("idor".to_owned()),
        AnnotationChange::Note(Some("look here".to_owned())),
        AnnotationChange::Session(Some("admin".to_owned())),
    ] {
        tx.send_blocking(Record::Annotate(Annotation { flow: id, change }))
            .expect("note");
    }
    tx.send_blocking(Record::FlowEnd(FlowEnd {
        flow: id,
        state: FlowState::Passthrough,
        ended_at: at(40),
        error: None,
        tunnel: Some(TunnelSummary {
            client_to_server: 10,
            server_to_client: 20,
        }),
    }))
    .expect("end");
    tx.send_blocking(Record::Audit(Box::new(AuditEvent {
        at: at(50),
        command: "flows.tag".to_owned(),
        client: "cli".to_owned(),
        client_id: None,
        args: "{}".to_owned(),
        destructive: 1,
        confirmation: "none".to_owned(),
        pass: Some(("p1".to_owned(), "d1".to_owned())),
        exit_code: 0,
        reason: None,
    })))
    .expect("audit");
    writer.shutdown().expect("shutdown");
    let reader = open_read(&dir).expect("reader");
    assert_eq!(count(&reader, "SELECT count(*) FROM ws_messages"), 3);
    assert_eq!(count(&reader, "SELECT websocket FROM flows"), 1);
    assert_eq!(count(&reader, "SELECT tunnel_down FROM flows"), 20);
    let tags: String = reader
        .query_row("SELECT group_concat(tag) FROM flow_tags", [], |r| r.get(0))
        .expect("tags");
    assert_eq!(tags, "todo");
    let (note, session): (String, String) = reader
        .query_row("SELECT note, session FROM flows", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .expect("note");
    assert_eq!((note.as_str(), session.as_str()), ("look here", "admin"));
    assert_eq!(
        count(&reader, "SELECT count(*) FROM events WHERE pass_id = 'p1'"),
        1
    );
}

#[test]
fn shutdown_drains_commits_and_truncates_the_wal() {
    let (_tmp, dir, acquired) = project();
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        WriterConfig {
            batch_window: Duration::from_secs(300),
            batch_records: 50,
            ..config()
        },
        BlobConfig::default(),
    )
    .expect("start");
    let tx = writer.sender();
    for _ in 0..40 {
        send_flow(&tx);
    }
    let started = Instant::now();
    let report = writer.shutdown().expect("shutdown");
    // Stop cuts the 300 s batch window short. The 30 s bound is only a hang guard.
    assert!(started.elapsed() < Duration::from_secs(30));
    assert_eq!(report.committed_records, 200);
    assert!(report.wal_truncated);
    let wal = crate::open::side_files(&dir.db_path())[0].clone();
    assert_eq!(std::fs::metadata(&wal).map_or(0, |m| m.len()), 0);
    let reader = open_read(&dir).expect("reader");
    assert_eq!(
        count(
            &reader,
            "SELECT count(*) FROM flows WHERE state = 'complete'"
        ),
        40
    );
    // Flow IDs continue after a restart.
    drop(reader);
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("restart");
    assert_eq!(
        writer.sender().start_flow_blocking(start()).expect("id"),
        FlowId(41)
    );
}

#[test]
fn dropping_the_writer_releases_blocked_senders_and_does_not_hang() {
    let (_tmp, dir, acquired) = project();
    let config = WriterConfig {
        queue_records: 3,
        stall_limit: Duration::from_millis(400),
        ..config()
    };
    let writer = Writer::start(&dir, &acquired.lock, config, BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let lock = hold_write_lock(&dir);
    for _ in 0..3 {
        tx.try_start_flow(start()).expect("room");
    }
    let waiting = {
        let tx = tx.clone();
        std::thread::spawn(move || tx.start_flow_blocking(start()))
    };
    std::thread::sleep(Duration::from_millis(30));
    let started = Instant::now();
    drop(writer);
    // Bounded by the stall limit, since the writer cannot drain. The 30 s bound
    // is only a hang guard.
    assert!(started.elapsed() < Duration::from_secs(30));
    assert!(waiting.join().expect("join").is_err());
    assert!(tx.try_start_flow(start()).is_err());
    drop(lock);
}

#[test]
fn checkpoints_run_off_the_commit_path() {
    let (_tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    for _ in 0..50 {
        send_flow(&tx);
    }
    wait_until("a checkpoint", || writer.stats().checkpoints >= 1);
    writer.shutdown().expect("shutdown");
}

/// Environment variable naming the project the crash child writes to.
const CRASH_CHILD: &str = "TEAPOT_WRITER_CRASH_CHILD";

/// Aborts the process in `commit_rows` of the third batch: after the batch
/// is applied inside its transaction, before `COMMIT`.
struct AbortOnThirdCommit {
    inner: StoreBlobs,
    commits: AtomicU32,
}

impl BlobSink for AbortOnThirdCommit {
    fn append(&mut self, key: BodyKey, bytes: &[u8]) -> Result<(), SinkError> {
        self.inner.append(key, bytes)
    }
    fn finish(&mut self, key: BodyKey, interrupted: bool) -> Result<StoredBlob, SinkError> {
        self.inner.finish(key, interrupted)
    }
    fn put(&mut self, bytes: &[u8]) -> Result<StoredBlob, SinkError> {
        self.inner.put(bytes)
    }
    fn discard(&mut self, key: BodyKey) {
        self.inner.discard(key);
    }
    fn staged(&self) -> usize {
        self.inner.staged()
    }
    fn unstage(&mut self, keep: usize) {
        self.inner.unstage(keep);
    }
    fn staged_len(&self, hash: &teapot_core::flow::BodyHash) -> Option<u64> {
        self.inner.staged_len(hash)
    }
    fn commit_rows(&mut self, conn: &Connection, created_at: i64) -> Result<(), SinkError> {
        // After the blob rows are inserted: the whole batch is applied in the
        // open transaction, and COMMIT never comes.
        self.inner.commit_rows(conn, created_at)?;
        if self.commits.fetch_add(1, AtomicOrdering::SeqCst) == 2 {
            std::process::abort();
        }
        Ok(())
    }
}

/// Not a test on its own: the child process of
/// `a_crash_mid_batch_loses_that_batch_only`. Does nothing unless
/// [`CRASH_CHILD`] is set.
#[test]
fn crash_child() {
    let Some(path) = std::env::var_os(CRASH_CHILD) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    let dir = ProjectDir::new(path);
    let acquired = dir.acquire("child").expect("acquire");
    let sink = AbortOnThirdCommit {
        inner: store_blobs(&dir),
        commits: AtomicU32::new(0),
    };
    // bn-3qv6: one batch of ten flows (50 records) is exactly one commit.
    // A batch closes at `batch_records` or when its window ends; with the
    // 5 ms window of `config()`, a sender descheduled for 5 ms under load
    // split a batch in two, and the third commit came inside the second
    // batch. The long window is never reached: each batch closes on its
    // count, so the commit boundaries do not depend on timing.
    let config = WriterConfig {
        batch_window: Duration::from_secs(300),
        batch_records: 50,
        ..config()
    };
    let writer = Writer::start_with(&dir, &acquired.lock, config, sink).expect("start");
    let tx = writer.sender();
    for batch in 1..=3_u64 {
        for _ in 0..10 {
            send_flow(&tx);
        }
        wait_until("the batch", || {
            let stats = writer.stats();
            stats.committed_records == batch * 50 && stats.oldest_uncommitted.is_none()
        });
    }
    unreachable!("the third commit aborts the process");
}

#[test]
fn a_crash_mid_batch_loses_that_batch_only() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let status = teapot_test_support::role_command("writer::tests::crash_child")
        .args(["--test-threads=1"])
        .env(CRASH_CHILD, tmp.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("child");
    assert!(!status.success(), "the child should have aborted");

    // The kernel released the child's lock; recovery-free reopen.
    let dir = ProjectDir::new(tmp.path());
    let reader = open_read(&dir).expect("reader");
    let ok: String = reader
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .expect("check");
    assert_eq!(ok, "ok");
    // Two batches of ten whole flows committed; the third is absent, not
    // half there.
    assert_eq!(count(&reader, "SELECT count(*) FROM flows"), 20);
    assert_eq!(
        count(
            &reader,
            "SELECT count(*) FROM flows WHERE state = 'complete'"
        ),
        20
    );
    assert_eq!(count(&reader, "SELECT count(*) FROM messages"), 40);
    drop(reader);
    let acquired = dir.acquire("after").expect("reacquire");
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("restart");
    assert_eq!(
        writer.sender().start_flow_blocking(start()).expect("id"),
        FlowId(21),
        "the lost batch's IDs are given out again (crate::record, Flow IDs)"
    );
}

/// Flows per second through the whole writer, with realistic small messages
/// (five records per flow: start, two heads of about 450 and 130 bytes, a 2 KiB
/// body unique per flow, end), from 8 sender threads. Run in release mode:
/// `cargo test -p teapot-store --release --lib -- --ignored throughput --nocapture`.
#[test]
#[ignore = "measurement; run in release mode"]
fn throughput() {
    // On disk under the workspace `target/`, not the RAM `/tmp`.
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/writer-bench");
    std::fs::create_dir_all(root).expect("bench dir");
    let tmp = tempfile::tempdir_in(root).expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("bench").expect("acquire");
    // `WRITER_BENCH_WAL_KIB` sets the WAL restart threshold (bn-1rq), to
    // tell the cost of restart checkpoints.
    let wal_checkpoint_bytes = std::env::var("WRITER_BENCH_WAL_KIB")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map_or_else(
            || WriterConfig::default().wal_checkpoint_bytes,
            |kib| kib * 1024,
        );
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        WriterConfig {
            wal_checkpoint_bytes,
            ..WriterConfig::default()
        },
        BlobConfig::default(),
    )
    .expect("start");
    let flows_per_thread: u32 = std::env::var("WRITER_BENCH_FLOWS_PER_THREAD")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12_500);
    let threads = 8;
    let started = Instant::now();
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let tx = writer.sender();
            std::thread::spawn(move || {
                for _ in 0..flows_per_thread {
                    send_flow(&tx);
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("join");
    }
    let stats = writer.stats();
    let report = writer.shutdown().expect("shutdown");
    let elapsed = started.elapsed();
    let flows = threads * flows_per_thread;
    #[allow(clippy::cast_precision_loss)] // reason: a printed rate
    let rate = f64::from(flows) / elapsed.as_secs_f64();
    println!(
        "writer throughput: {flows} flows ({} records) in {:.2}s = {rate:.0} flows/s; \
         {} commits, max commit {:?}, {} full events, {} checkpoints, {} WAL restarts ({} busy), WAL now {} bytes",
        report.committed_records,
        elapsed.as_secs_f64(),
        stats.committed_batches,
        stats.max_commit,
        stats.full_events,
        stats.checkpoints,
        stats.wal_restarts,
        stats.wal_restart_busy,
        stats.wal_bytes,
    );
    let reader = open_read(&dir).expect("reader");
    assert_eq!(
        count(&reader, "SELECT count(*) FROM flows"),
        i64::from(flows)
    );
}

/// bn-1jv: a response with no body section (204, 304, HEAD) gets its
/// `duration_ns` from `MessageDone`, the same as one with a body.
#[test]
fn a_response_without_a_body_gets_a_duration_from_message_done() {
    let (_tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let mut ids = Vec::new();
    for status in [204, 304, 200] {
        let id = tx.start_flow_blocking(start()).expect("start");
        tx.send_blocking(request_head(id)).expect("head");
        tx.send_blocking(response_head(id, status)).expect("head");
        ids.push(id);
    }
    // Before the end record there is no duration.
    wait_until("the heads", || {
        count(
            &open_read(&dir).expect("reader"),
            "SELECT count(*) FROM messages",
        ) == 6
    });
    let reader = open_read(&dir).expect("reader");
    assert_eq!(
        count(
            &reader,
            "SELECT count(*) FROM flows WHERE duration_ns IS NOT NULL"
        ),
        0
    );
    for id in &ids[..2] {
        tx.send_blocking(Record::MessageDone(MessageDone {
            flow: *id,
            kind: MessageKind::Response,
            done_at: at(20),
        }))
        .expect("done");
    }
    // A message that has a body cannot be ended this way, and neither can
    // one with no head: both are rejected alone.
    tx.send_blocking(body(ids[2], MessageKind::Response, b"x".to_vec()))
        .expect("body");
    tx.send_blocking(Record::MessageDone(MessageDone {
        flow: ids[2],
        kind: MessageKind::Response,
        done_at: at(99),
    }))
    .expect("done");
    tx.send_blocking(Record::MessageDone(MessageDone {
        flow: ids[0],
        kind: MessageKind::ResponseSent,
        done_at: at(99),
    }))
    .expect("done");
    wait_until("the rejections", || writer.stats().rejected_records == 2);
    writer.shutdown().expect("shutdown");
    let reader = open_read(&dir).expect("reader");
    let durations: Vec<Option<i64>> = {
        let mut stmt = reader
            .prepare("SELECT duration_ns FROM flows ORDER BY id")
            .expect("prepare");
        stmt.query_map([], |r| r.get(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows")
    };
    // Request starts at 0; the response ended at 20 ms.
    assert_eq!(durations, [Some(20_000_000); 3]);
    assert_eq!(
        count(
            &reader,
            "SELECT count(*) FROM messages WHERE kind = 'response' AND body_hash IS NULL"
        ),
        2,
        "no body row is made for a bodyless response"
    );
}

/// bn-1jv: an empty WebSocket message list round-trips. The upgrade is a
/// `FlowUpdate` with `websocket` set; a message is not needed to make it one.
#[test]
fn a_websocket_flow_with_no_message_is_still_a_websocket_flow() {
    let (_tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let id = tx.start_flow_blocking(start()).expect("start");
    let other = tx.start_flow_blocking(start()).expect("start");
    let mut update = FlowUpdate::new(id);
    update.websocket = true;
    tx.send_blocking(Record::FlowUpdate(Box::new(update)))
        .expect("update");
    // Sending it again, or a later update that does not say so, changes nothing.
    let mut again = FlowUpdate::new(id);
    again.websocket = true;
    tx.send_blocking(Record::FlowUpdate(Box::new(again)))
        .expect("update");
    tx.send_blocking(Record::FlowUpdate(Box::new(FlowUpdate::new(id))))
        .expect("update");
    writer.shutdown().expect("shutdown");
    let reader = open_read(&dir).expect("reader");
    let flag = |flow: FlowId| {
        count(
            &reader,
            &format!("SELECT websocket FROM flows WHERE id = {}", flow.0),
        )
    };
    assert_eq!((flag(id), flag(other)), (1, 0));
    assert_eq!(count(&reader, "SELECT count(*) FROM ws_messages"), 0);
}

/// Records the `-wal` file length after every commit (on the writer
/// thread, through the commit watch): the WAL size sampled per batch.
struct WalSampler {
    wal: std::path::PathBuf,
    max: std::sync::atomic::AtomicU64,
    samples: std::sync::atomic::AtomicU64,
    shrinks: std::sync::atomic::AtomicU64,
    last: std::sync::atomic::AtomicU64,
}

impl crate::queue::CommitWatch for WalSampler {
    fn commits_changed(&self) {
        let len = std::fs::metadata(&self.wal).map_or(0, |m| m.len());
        self.max.fetch_max(len, AtomicOrdering::Relaxed);
        self.samples.fetch_add(1, AtomicOrdering::Relaxed);
        if len < self.last.swap(len, AtomicOrdering::Relaxed) {
            self.shrinks.fetch_add(1, AtomicOrdering::Relaxed);
        }
    }
}

struct ChangedFlows {
    dir: ProjectDir,
    seen: std::sync::Mutex<Vec<(FlowId, bool)>>,
}

impl crate::queue::CommitWatch for ChangedFlows {
    fn commits_changed(&self) {}

    fn flows_changed(&self, flows: &[FlowId]) {
        let reader = open_read(&self.dir).expect("reader after commit");
        let mut seen = self.seen.lock().expect("changes");
        for id in flows {
            let exists = reader
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM flows WHERE id = ?1)",
                    [id.to_rowid().expect("rowid")],
                    |r| r.get(0),
                )
                .expect("flow exists");
            seen.push((*id, exists));
        }
    }
}

#[test]
fn committed_flow_notifications_are_readable_and_exclude_rejected_records() {
    let (_tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("start");
    let watch = Arc::new(ChangedFlows {
        dir,
        seen: std::sync::Mutex::new(Vec::new()),
    });
    let dyn_watch: Arc<dyn crate::queue::CommitWatch> = watch.clone();
    let tx = writer.sender();
    tx.watch_commits(&dyn_watch);
    let id = tx.start_flow_blocking(start()).expect("start flow");
    tx.send_blocking(Record::FlowUpdate(Box::new(FlowUpdate::new(FlowId(
        999_999,
    )))))
    .expect("queue rejected record");
    writer.shutdown().expect("shutdown");
    assert_eq!(*watch.seen.lock().expect("changes"), [(id, true)]);
}

#[test]
fn committed_control_job_notifies_and_rolled_back_job_does_not() {
    let (_tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let id = tx.start_flow_blocking(start()).expect("flow");
    committed(&tx);
    // The writer publishes the commit mark, then tells the watchers about
    // the flows of that batch. The mark alone does not say the second step
    // is over: a watch added now could still get the start flow's own
    // notification. A job runs only after the writer finished the batch.
    writer_finished_the_batch(&writer);
    let watch = Arc::new(ChangedFlows {
        dir,
        seen: std::sync::Mutex::new(Vec::new()),
    });
    let dyn_watch: Arc<dyn crate::queue::CommitWatch> = watch.clone();
    tx.watch_commits(&dyn_watch);
    let (done, on_done) = std::sync::mpsc::sync_channel(1);
    writer
        .request_job(WriterJob::new(move |conn, _| {
            let transaction = conn.transaction().expect("transaction");
            transaction
                .execute(
                    "UPDATE flows SET note = 'committed' WHERE id = ?1",
                    [id.to_rowid().expect("id")],
                )
                .expect("update");
            transaction.commit().expect("commit");
            done.send(()).expect("done");
            WriterJobOutcome::changed((), vec![id])
        }))
        .map_err(|(error, _)| error)
        .expect("job");
    on_done
        .recv_timeout(Duration::from_secs(60))
        .expect("job committed");
    let (done, on_done) = std::sync::mpsc::sync_channel(1);
    writer
        .request_job(WriterJob::new(move |conn, _| {
            let transaction = conn.transaction().expect("transaction");
            transaction
                .execute(
                    "UPDATE flows SET note = 'rolled back' WHERE id = ?1",
                    [id.to_rowid().expect("id")],
                )
                .expect("update");
            transaction.rollback().expect("rollback");
            done.send(()).expect("done");
            WriterJobOutcome::no_flow_change(())
        }))
        .map_err(|(error, _)| error)
        .expect("job");
    on_done
        .recv_timeout(Duration::from_secs(60))
        .expect("job rolled back");
    writer.shutdown().expect("shutdown");
    assert_eq!(*watch.seen.lock().expect("changes"), [(id, true)]);
}

/// bn-1rq: under sustained capture from several senders, with a reader
/// running short read transactions all the time, the WAL restarts: its size
/// sampled after every commit never passes the cap of four times the
/// checkpoint threshold (`crate::writer`, "Checkpoints").
/// Before the fix it grew without bound (25 KB a flow).
#[test]
fn the_wal_stays_under_its_cap_under_sustained_capture_with_a_reader() {
    const THRESHOLD: u64 = 1024 * 1024;
    const FLOWS_PER_THREAD: usize = 300;
    let (_tmp, dir, acquired) = project();
    let wal = crate::open::side_files(&dir.db_path())[0].clone();
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        WriterConfig {
            // About 140 KB of WAL a batch: several busy retries fit under
            // the cap.
            batch_records: 25,
            wal_checkpoint_bytes: THRESHOLD,
            ..config()
        },
        BlobConfig::default(),
    )
    .expect("start");
    let sampler = Arc::new(WalSampler {
        wal,
        max: std::sync::atomic::AtomicU64::new(0),
        samples: std::sync::atomic::AtomicU64::new(0),
        shrinks: std::sync::atomic::AtomicU64::new(0),
        last: std::sync::atomic::AtomicU64::new(0),
    });
    let watch: Arc<dyn crate::queue::CommitWatch> = sampler.clone();
    writer.sender().watch_commits(&watch);

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let conn = open_read(&dir).expect("reader");
            let mut reads = 0_u64;
            while !stop.load(AtomicOrdering::Relaxed) {
                let _: i64 = conn
                    .query_row("SELECT count(*) FROM flows WHERE status = 200", [], |r| {
                        r.get(0)
                    })
                    .expect("read");
                reads += 1;
            }
            reads
        })
    };
    let senders: Vec<_> = (0..4)
        .map(|_| {
            let tx = writer.sender();
            std::thread::spawn(move || {
                for _ in 0..FLOWS_PER_THREAD {
                    send_flow(&tx);
                }
            })
        })
        .collect();
    for sender in senders {
        sender.join().expect("sender");
    }
    let flows = 4 * FLOWS_PER_THREAD as u64;
    wait_until("every flow committed", || {
        writer.stats().committed_records == flows * 5
    });
    stop.store(true, AtomicOrdering::Relaxed);
    let reads = reader.join().expect("reader");
    let stats = writer.stats();
    let max = sampler.max.load(AtomicOrdering::Relaxed);
    eprintln!(
        "WAL max {max} bytes over {} commits, {} shrinks, {reads} reads, stats {stats:?}",
        sampler.samples.load(AtomicOrdering::Relaxed),
        sampler.shrinks.load(AtomicOrdering::Relaxed),
    );
    assert!(reads > 0, "the reader ran");
    // How many restarts fit in the run depends on machine load; the cap
    // below is the property.
    // The WAL restarted: its file shrank (only a restarted log is cut back
    // to journal_size_limit). Not `wal_restarts`: a restart checkpoint can
    // copy every frame and still report busy because a reader was on an old
    // mark, and when that reader moves to the new end (mark 0) before the
    // next BEGIN, the log restarts all the same (bn-1ppn: 39 shrinks with
    // `wal_restarts: 0` in one run of 304).
    assert!(
        sampler.shrinks.load(AtomicOrdering::Relaxed) >= 1,
        "the WAL restarted: {stats:?}"
    );
    assert!(
        sampler.samples.load(AtomicOrdering::Relaxed) >= 100,
        "sampled per batch"
    );
    // bn-1ppn: past twice the threshold the WAL grows only when a restart
    // waited the whole CHECKPOINT_WAIT for a reader. This reader's
    // transactions are microseconds long, but a thread descheduled inside one
    // holds its snapshot for as long: that is allowed, and counted.
    assert!(
        max <= 4 * THRESHOLD || stats.wal_restart_expired > 0,
        "WAL reached {max} bytes, over the cap of {}, with no reader in the way",
        4 * THRESHOLD
    );
    assert_eq!(stats.wal_cap, 4 * THRESHOLD);
    writer.shutdown().expect("shutdown");
}

/// bn-1ppn, the cause: SQLite lets one connection checkpoint at a time, and a
/// checkpoint that finds the checkpoint lock taken returns busy at once,
/// without asking its busy handler. So the writer's bounded wait for readers
/// never covered the passive thread's checkpoint: while that one ran (a sync
/// on a slow disk), every restart failed with no reader in the way. Here a
/// checkpoint on another connection holds the lock (waiting for a reader).
#[test]
fn a_restart_checkpoint_does_not_wait_for_another_checkpoint() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("db.sqlite");
    let open = || {
        let conn = Connection::open(&path).expect("open");
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;")
            .expect("wal");
        conn
    };
    let writer = open();
    writer
        .execute_batch("CREATE TABLE t (x); INSERT INTO t VALUES (1);")
        .expect("create");
    // A reader on an old snapshot, then more frames after it.
    let reader = open();
    reader.execute_batch("BEGIN").expect("begin");
    assert_eq!(count(&reader, "SELECT count(*) FROM t"), 1);
    writer
        .execute_batch("INSERT INTO t VALUES (2)")
        .expect("insert");

    let (holding, held) = std::sync::mpsc::channel::<()>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let other = std::thread::spawn({
        let path = path.clone();
        move || {
            let mut conn = Connection::open(&path).expect("open");
            let mut first = true;
            conn.busy_handler(Some(move |_| {
                // Called while waiting for the reader, with the checkpoint
                // lock held: say so once, then wait to be let go.
                if first {
                    first = false;
                    holding.send(()).expect("holding");
                    released.recv().expect("released");
                }
                false
            }))
            .expect("handler");
            conn.query_row("PRAGMA wal_checkpoint(RESTART)", [], |r| r.get::<_, i64>(0))
                .expect("checkpoint")
        }
    });
    held.recv().expect("the other checkpoint holds the lock");

    let calls = Arc::new(AtomicU32::new(0));
    let asked = Arc::clone(&calls);
    let mut mine = open();
    mine.busy_handler(Some(move |_| {
        asked.fetch_add(1, AtomicOrdering::Relaxed);
        std::thread::sleep(Duration::from_millis(1));
        true
    }))
    .expect("handler");
    let busy: i64 = mine
        .query_row("PRAGMA wal_checkpoint(RESTART)", [], |r| r.get(0))
        .expect("checkpoint");
    assert_eq!(busy, 1, "busy");
    assert_eq!(
        calls.load(AtomicOrdering::Relaxed),
        0,
        "the busy handler was never asked"
    );

    release.send(()).expect("release");
    assert_eq!(other.join().expect("other"), 1, "it gave up on the reader");
    reader.execute_batch("COMMIT").expect("commit");
}

fn wal_len(wal: &std::path::Path) -> u64 {
    std::fs::metadata(wal).map_or(0, |m| m.len())
}

/// bn-1ppn, the guarantee, both halves, forced. A reader holds one snapshot
/// across many commits: the WAL cannot restart (SQLite keeps the frames that
/// reader may still need) and grows past the cap, while capture goes on; each
/// restart past twice the threshold waits its bounded time and gives up. The
/// reader ends: the next batch restarts the WAL, and its commit brings the
/// file back under the threshold. The passive thread runs every 20 ms
/// throughout and never gets in the way.
#[test]
fn a_held_reader_grows_the_wal_and_the_next_commit_after_it_ends_shrinks_it() {
    const THRESHOLD: u64 = 128 * 1024;
    let (_tmp, dir, acquired) = project();
    let wal = crate::open::side_files(&dir.db_path())[0].clone();
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        WriterConfig {
            wal_checkpoint_bytes: THRESHOLD,
            ..config()
        },
        BlobConfig::default(),
    )
    .expect("start");
    let tx = writer.sender();
    let mut records = 0;
    let mut commit_flow = || {
        send_flow(&tx);
        records += 5;
        wait_until("the flow committed", || {
            writer.stats().committed_records == records
        });
    };
    commit_flow();

    let reader = open_read(&dir).expect("reader");
    reader.execute_batch("BEGIN").expect("begin");
    let seen = count(&reader, "SELECT count(*) FROM flows");
    let restarts = writer.stats().wal_restarts;
    let mut flows = 0;
    while wal_len(&wal) <= 4 * THRESHOLD {
        commit_flow();
        flows += 1;
        assert!(flows < 1000, "the WAL grows while the reader holds on");
    }
    let held = writer.stats();
    assert_eq!(held.wal_restarts, restarts, "no restart under the reader");
    assert!(
        held.wal_restart_expired >= 1,
        "waited and gave up: {held:?}"
    );
    assert_eq!(
        count(&reader, "SELECT count(*) FROM flows"),
        seen,
        "the reader still reads its snapshot"
    );

    reader.execute_batch("COMMIT").expect("end the read");
    commit_flow();
    let after = writer.stats();
    assert_eq!(after.wal_restarts, restarts + 1, "{after:?}");
    let len = wal_len(&wal);
    assert!(len < THRESHOLD, "WAL {len} bytes after the restart");
    writer.shutdown().expect("shutdown");
}

/// Environment variable naming the project the checkpoint crash child
/// writes to.
const CHECKPOINT_CRASH_CHILD: &str = "TEAPOT_WRITER_CHECKPOINT_CRASH_CHILD";

/// Not a test on its own: the child process of
/// `a_kill_during_the_writer_checkpoint_loses_nothing_committed`. Commits ten
/// flows (WAL past the threshold), opens a reader on the newest snapshot,
/// then sends one more flow: the writer's restart checkpoint copies the WAL
/// into the database, waits for the reader, and the process aborts in that
/// wait ([`ABORT_IN_CHECKPOINT`], set by the parent).
#[test]
fn checkpoint_crash_child() {
    let Some(path) = std::env::var_os(CHECKPOINT_CRASH_CHILD) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    let dir = ProjectDir::new(path);
    let acquired = dir.acquire("child").expect("acquire");
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        WriterConfig {
            wal_checkpoint_bytes: 64 * 1024,
            ..config()
        },
        BlobConfig::default(),
    )
    .expect("start");
    let tx = writer.sender();
    for _ in 0..10 {
        send_flow(&tx);
    }
    wait_until("the first batch", || {
        let stats = writer.stats();
        stats.committed_records == 50 && stats.oldest_uncommitted.is_none()
    });
    let reader = open_read(&dir).expect("reader");
    reader.execute_batch("BEGIN").expect("begin");
    let _: i64 = reader
        .query_row("SELECT count(*) FROM flows", [], |r| r.get(0))
        .expect("snapshot");
    // Keep writing until the restart checkpoint has to wait for the reader
    // and aborts: however the first ten flows were batched, the WAL passes
    // its threshold again.
    wait_until("the abort", || {
        send_flow(&tx);
        false
    });
}

/// bn-1rq: the process killed inside the writer thread's restart
/// checkpoint, after it has copied WAL pages into the database file: the
/// project reopens, recovers and verifies clean with every committed flow.
#[test]
fn a_kill_during_the_writer_checkpoint_loses_nothing_committed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let status = teapot_test_support::role_command("writer::tests::checkpoint_crash_child")
        .args(["--test-threads=1"])
        .env(CHECKPOINT_CRASH_CHILD, tmp.path())
        .env(ABORT_IN_CHECKPOINT, "1")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("child");
    assert!(!status.success(), "the child should have aborted");
    // SIGABRT, not the child's own wait timing out (a panic exits with 101).
    assert_eq!(status.code(), None, "killed by a signal: {status:?}");

    let dir = ProjectDir::new(tmp.path());
    let wal = crate::open::side_files(&dir.db_path())[0].clone();
    assert!(
        std::fs::metadata(&wal).map_or(0, |m| m.len()) > 0,
        "the WAL was not reset before the kill"
    );
    let acquired = dir.acquire("after").expect("reacquire");
    crate::recovery::recover(&dir, &acquired.lock).expect("recover");
    let report = crate::verify::verify(&dir, &crate::verify::VerifyOptions::default(), &mut |_| {})
        .expect("verify");
    assert!(report.is_clean(), "{report:?}");
    let reader = open_read(&dir).expect("reader");
    // The ten flows committed before the reader opened, and whatever the
    // child committed after: whole flows, or interrupted by recovery.
    let complete = count(
        &reader,
        "SELECT count(*) FROM flows WHERE state = 'complete'",
    );
    assert!(complete >= 10, "{complete} complete flows");
    assert_eq!(
        count(&reader, "SELECT count(*) FROM flows WHERE state = 'live'"),
        0
    );
    drop(reader);
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("restart");
    let tx = writer.sender();
    send_flow(&tx);
    wait_until("a flow after the crash", || {
        writer.stats().committed_records == 5
    });
    writer.shutdown().expect("shutdown");
}

/// bn-1rq: the budget guard counts the bytes the WAL file grew by, not only
/// the queue cost of what was committed (a commit writes several times its
/// queue cost into the WAL).
#[test]
fn the_budget_guard_counts_wal_bytes() {
    let (_tmp, dir, acquired) = project();
    let guard = Arc::new(BudgetGuard::new(crate::config::budget::BudgetConfig {
        max_store: 1024 * 1024 * 1024,
        min_free: 0,
        warn_percent: 90,
        check_interval: Duration::from_secs(600),
        gc_rows: 8,
        gc_interval: Duration::from_secs(3600),
    }));
    guard.measured(crate::budget::Usage {
        store_bytes: 0,
        free_bytes: u64::MAX / 2,
    });
    let writer = Writer::spawn_supervised(
        open::open_write(&dir, &acquired.lock).expect("conn"),
        open::open_write(&dir, &acquired.lock).expect("checkpoint conn"),
        config(),
        store_blobs(&dir),
        Supervision {
            flow_floor: 0,
            guard: Some(Arc::clone(&guard)),
            ..Supervision::default()
        },
    )
    .expect("start");
    let tx = writer.sender();
    for _ in 0..10 {
        send_flow(&tx);
    }
    wait_until("the first batch", || writer.stats().committed_records == 50);
    // The next batch makes the writer look at the WAL first.
    send_flow(&tx);
    wait_until("the second batch", || {
        writer.stats().committed_records == 55
    });
    let wal = writer.stats().wal_bytes;
    let estimate = guard.estimate().store_bytes;
    // Eleven flows cost about 30 KB in the queue (60 KB counted twice); the
    // WAL holds several hundred KB.
    assert!(wal > 100 * 1024, "the WAL grew: {wal}");
    assert!(
        estimate >= wal,
        "the guard's estimate {estimate} counts the WAL's {wal} bytes"
    );
    writer.shutdown().expect("shutdown");
}

// --- Live bodies (bn-2xer) ---------------------------------------------------

/// A writer that keeps every streamed body as pieces from its first commit.
fn live_config() -> WriterConfig {
    WriterConfig {
        live_body_after: Duration::ZERO,
        ..config()
    }
}

fn chunk(flow: FlowId, kind: MessageKind, bytes: &[u8]) -> Record {
    Record::BodyChunk(BodyChunk {
        flow,
        kind,
        bytes: bytes.to_vec(),
    })
}

/// Returns when the writer thread has run a control job, so it is past
/// everything it did for the batches before: the commit mark, and the
/// notifications to the watchers after it.
fn writer_finished_the_batch(writer: &Writer) {
    let (done, on_done) = std::sync::mpsc::sync_channel(1);
    writer
        .request_job(WriterJob::new(move |_, _| {
            done.send(()).expect("done");
            WriterJobOutcome::no_flow_change(())
        }))
        .map_err(|(error, _)| error)
        .expect("job");
    on_done
        .recv_timeout(Duration::from_secs(60))
        .expect("the writer ran the job");
}

/// Waits until everything sent on `tx` so far is committed.
fn committed(tx: &Sender) {
    let mark = tx.mark();
    wait_until("a commit", || {
        mark.state() == crate::queue::MarkState::Committed
    });
}

fn live_read(dir: &ProjectDir, id: FlowId) -> Option<crate::query::BodyBytes> {
    crate::query::FlowReader::open(dir)
        .expect("reader")
        .read_body(
            id,
            MessageKind::Response,
            crate::query::BodyRead {
                decode: false,
                max_bytes: 1024 * 1024,
            },
        )
        .expect("read")
}

/// Acceptance (bn-2xer): a streamed body can be read while it arrives, up
/// to the last commit, and is marked partial; `flows show`'s model says the
/// same; when it ends, it is stored whole and its pieces are gone.
#[test]
fn a_live_streamed_body_is_readable_up_to_the_last_commit() {
    let (_tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, live_config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let id = tx.start_flow_blocking(start()).expect("start");
    tx.send_blocking(request_head(id)).expect("head");
    tx.send_blocking(response_head(id, 200)).expect("head");
    tx.send_blocking(chunk(id, MessageKind::Response, b"data: one\n\n"))
        .expect("chunk");
    committed(&tx);
    let got = live_read(&dir, id).expect("a live body");
    assert_eq!(got.bytes, b"data: one\n\n");
    assert_eq!(got.completeness, Completeness::Partial);
    assert_eq!(got.stored_len, 11);

    tx.send_blocking(chunk(id, MessageKind::Response, b"data: two\n\n"))
        .expect("chunk");
    committed(&tx);
    let got = live_read(&dir, id).expect("a live body");
    assert_eq!(got.bytes, b"data: one\n\ndata: two\n\n");
    // A window of a live body (bn-1ti's paging) skips its first bytes and
    // says whether more follow.
    let window = |offset| {
        crate::query::FlowReader::open(&dir)
            .expect("reader")
            .read_body_at(
                id,
                MessageKind::Response,
                crate::query::BodyRead {
                    decode: false,
                    max_bytes: 4,
                },
                offset,
            )
            .expect("read")
            .expect("a live body")
    };
    let got = window(11);
    assert_eq!((got.bytes.as_slice(), got.cut), (&b"data"[..], true));
    assert_eq!(got.completeness, Completeness::Partial);
    let got = window(20);
    assert_eq!((got.bytes.as_slice(), got.cut), (&b"\n\n"[..], false));
    let got = window(40);
    assert_eq!((got.bytes.len(), got.cut), (0, false));
    let flow = crate::query::FlowReader::open(&dir)
        .expect("reader")
        .get(id)
        .expect("get")
        .expect("flow");
    assert_eq!(flow.state, FlowState::Live);
    let body = flow.response.expect("response").body.expect("body");
    assert_eq!(body.completeness, Completeness::Partial);
    assert_eq!((body.captured_len, body.observed_len), (22, Some(22)));
    let reader = open_read(&dir).expect("reader");
    assert_eq!(count(&reader, "SELECT res_size FROM flows"), 22);
    assert!(count(&reader, "SELECT count(*) FROM body_pieces") >= 2);

    tx.send_blocking(Record::Body(Box::new(BodyEnd {
        flow: id,
        kind: MessageKind::Response,
        content: BodyContent::Chunks,
        observed_len: Some(22),
        completeness: Completeness::Complete,
        delivery: Delivery::Streamed { from: 0 },
        done_at: Some(at(30)),
        trailers: None,
    })))
    .expect("end");
    tx.send_blocking(end(id, FlowState::Complete)).expect("end");
    committed(&tx);
    let got = live_read(&dir, id).expect("the stored body");
    assert_eq!(got.bytes, b"data: one\n\ndata: two\n\n");
    assert_eq!(got.completeness, Completeness::Complete);
    assert_eq!(count(&reader, "SELECT count(*) FROM body_pieces"), 0);
    writer.shutdown().expect("shutdown");
}

/// Acceptance (bn-2xer): a streamed body that got no byte before its flow
/// ended is an interrupted empty body, not "no body"; while open, it has an
/// empty first piece, so a crash would keep it too.
#[test]
fn a_zero_byte_interrupted_body_is_a_body() {
    let (_tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, live_config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let id = tx.start_flow_blocking(start()).expect("start");
    tx.send_blocking(request_head(id)).expect("head");
    tx.send_blocking(response_head(id, 200)).expect("head");
    // What the engine sends when a streamed body begins.
    tx.send_blocking(chunk(id, MessageKind::Response, b""))
        .expect("chunk");
    committed(&tx);
    let reader = open_read(&dir).expect("reader");
    assert_eq!(
        count(
            &reader,
            "SELECT count(*) FROM body_pieces WHERE length(bytes) = 0"
        ),
        1
    );
    let got = live_read(&dir, id).expect("a live body, empty");
    assert_eq!(
        (got.bytes.len(), got.completeness),
        (0, Completeness::Partial)
    );

    tx.send_blocking(end(id, FlowState::Interrupted))
        .expect("end");
    writer.shutdown().expect("shutdown");
    let row: (Option<String>, Option<i64>, i64) = reader
        .query_row(
            "SELECT body_completeness, body_captured, \
             (SELECT count(*) FROM body_pieces) FROM messages WHERE kind = 'response'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("row");
    assert_eq!(row, (Some("interrupted".to_owned()), Some(0), 0));
}

/// A body that ends before [`WriterConfig::live_body_after`] is written
/// once, as its blob: no piece is kept for it.
#[test]
fn a_body_shorter_than_the_delay_keeps_no_piece() {
    let (_tmp, dir, acquired) = project();
    let config = WriterConfig {
        live_body_after: Duration::from_secs(3600),
        ..config()
    };
    let writer = Writer::start(&dir, &acquired.lock, config, BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let id = tx.start_flow_blocking(start()).expect("start");
    tx.send_blocking(request_head(id)).expect("head");
    tx.send_blocking(response_head(id, 200)).expect("head");
    tx.send_blocking(chunk(id, MessageKind::Response, b"quick"))
        .expect("chunk");
    committed(&tx);
    let reader = open_read(&dir).expect("reader");
    assert_eq!(count(&reader, "SELECT count(*) FROM body_pieces"), 0);
    assert!(live_read(&dir, id).is_none(), "not readable before its end");
    writer.shutdown().expect("shutdown");
}

/// A body far behind (more than [`LIVE_BYTES_PER_COMMIT`] captured since its
/// last piece) catches up over several commits: no piece is larger than the
/// per-commit bound, and the pieces add up to the body. File-backed, so the
/// bytes are read back from the body's temporary file.
#[test]
fn a_large_live_body_is_kept_in_bounded_pieces() {
    let (_tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, live_config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let id = tx.start_flow_blocking(start()).expect("start");
    tx.send_blocking(request_head(id)).expect("head");
    tx.send_blocking(response_head(id, 200)).expect("head");
    let mut sent = Vec::new();
    for i in 0..96_u8 {
        let piece = vec![i; 64 * 1024];
        sent.extend_from_slice(&piece);
        tx.send_blocking(chunk(id, MessageKind::Response, &piece))
            .expect("chunk");
    }
    let reader = open_read(&dir).expect("reader");
    // Each commit keeps at most the bound; nudge until all is kept.
    let mut nudges = 0;
    loop {
        committed(&tx);
        let kept = count(
            &reader,
            "SELECT coalesce(sum(length(bytes)), 0) FROM body_pieces",
        );
        if kept == i64::try_from(sent.len()).expect("small") {
            break;
        }
        nudges += 1;
        assert!(nudges < 100, "the pieces never caught up: {kept}");
        tx.send_blocking(Record::Annotate(Annotation {
            flow: id,
            change: AnnotationChange::Note(Some(format!("nudge {nudges}"))),
        }))
        .expect("nudge");
    }
    let largest = count(&reader, "SELECT max(length(bytes)) FROM body_pieces");
    assert!(
        largest <= i64::try_from(LIVE_BYTES_PER_COMMIT).expect("small"),
        "{largest}"
    );
    assert!(count(&reader, "SELECT count(*) FROM body_pieces") >= 2);
    let got = live_read(&dir, id).expect("live");
    assert_eq!(got.stored_len, sent.len() as u64);
    assert!(got.bytes == sent[..1024 * 1024], "the first MiB, in order");
    writer.shutdown().expect("shutdown");
}

// ---------------------------------------------------------------------------
// bn-1y28: a final flow's status, sizes, time and state do not change.

/// Builds one hostile record for a flow.
type Make = fn(FlowId) -> Record;

/// The columns paging sorts and filters by, and the state, as one text.
fn final_row(conn: &Connection, id: FlowId) -> String {
    conn.query_row(
        "SELECT state || '|' || coalesce(status, '-') || '|' || coalesce(req_size, '-') \
         || '|' || coalesce(res_size, '-') || '|' || coalesce(duration_ns, '-') \
         || '|' || coalesce(ended_at, '-') || '|' || coalesce(error, '-') FROM flows \
         WHERE id = ?1",
        [i64::try_from(id.0).expect("small")],
        |r| r.get(0),
    )
    .expect("row")
}

fn with_kind(record: Record, kind: MessageKind) -> Record {
    match record {
        Record::Head(mut head) => {
            head.kind = kind;
            Record::Head(head)
        }
        other => other,
    }
}

/// Acceptance: each record that would change a final flow is refused alone,
/// counted, and the rest of its batch is applied.
#[test]
fn a_record_that_would_change_a_final_flow_is_refused_and_counted() {
    let (_tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let reader = open_read(&dir).expect("reader");
    let mut refused = 0;
    let mut tagged = 0;
    let hostile: [(&str, Make); 8] = [
        ("request head", request_head),
        ("response head", |id| response_head(id, 500)),
        ("response body", |id| {
            body(id, MessageKind::Response, vec![b'x'; 9])
        }),
        ("request body", |id| {
            body(id, MessageKind::Request, vec![b'x'; 9])
        }),
        ("response message done", |id| {
            Record::MessageDone(MessageDone {
                flow: id,
                kind: MessageKind::Response,
                done_at: at(900),
            })
        }),
        ("response chunk", |id| {
            chunk(id, MessageKind::Response, b"late bytes")
        }),
        ("state back to intercepted", |id| {
            let mut update = FlowUpdate::new(id);
            update.state = Some(FlowState::Intercepted);
            Record::FlowUpdate(Box::new(update))
        }),
        ("second end", |id| {
            Record::FlowEnd(FlowEnd {
                flow: id,
                state: FlowState::Error,
                ended_at: at(901),
                error: Some("late".to_owned()),
                tunnel: None,
            })
        }),
    ];
    for (what, make) in hostile {
        let id = send_flow(&tx);
        committed(&tx);
        let before = final_row(&reader, id);
        assert!(before.starts_with("complete|"), "{what}: {before}");
        // Twice, with a good record between and after: the batch goes on.
        tx.send_blocking(make(id)).expect("queued");
        tx.send_blocking(Record::Annotate(Annotation {
            flow: id,
            change: AnnotationChange::AddTag("between".to_owned()),
        }))
        .expect("queued");
        tx.send_blocking(make(id)).expect("queued");
        committed(&tx);
        refused += 2;
        tagged += 1;
        assert_eq!(final_row(&reader, id), before, "{what}: the flow changed");
        assert_eq!(
            writer.stats().refused_late_records,
            refused,
            "{what}: not counted"
        );
        assert_eq!(count(&reader, "SELECT count(*) FROM flow_tags"), tagged);
    }
    let stats = writer.stats();
    assert_eq!(stats.rejected_records, 0, "refused is not rejected");
    writer.shutdown().expect("shutdown");
}

/// Acceptance: what still works after the end, because none of it changes the
/// status, sizes, time or state: tags, notes, the session, WebSocket messages
/// and the upgrade mark, the sent messages' heads and bodies, a destination, a
/// replay linked to the ended flow.
#[test]
fn records_that_do_not_change_a_final_flow_still_apply_after_its_end() {
    let (_tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let reader = open_read(&dir).expect("reader");
    let id = send_flow(&tx);
    committed(&tx);
    let before = final_row(&reader, id);
    let sql_id = i64::try_from(id.0).expect("small");
    for (what, records, check) in harmless_after_end(id) {
        let committed_before = writer.stats().committed_records;
        let n = records.len() as u64;
        for record in records {
            tx.send_blocking(record).expect("queued");
        }
        committed(&tx);
        let stats = writer.stats();
        assert_eq!(stats.refused_late_records, 0, "{what}: refused");
        assert_eq!(stats.rejected_records, 0, "{what}: rejected");
        assert_eq!(stats.committed_records, committed_before + n, "{what}");
        assert!(count(&reader, check) >= 1, "{what}: not applied");
        assert_eq!(final_row(&reader, id), before, "{what}: the flow changed");
    }
    // A replay of the ended flow is a new flow that names it as its parent.
    let mut replay = start();
    replay.origin = Origin::Replay;
    replay.parent = Some(id);
    let child = tx.start_flow_blocking(replay).expect("start");
    tx.send_blocking(request_head(child)).expect("head");
    tx.send_blocking(end(child, FlowState::Complete))
        .expect("end");
    committed(&tx);
    assert_eq!(
        count(
            &reader,
            &format!("SELECT count(*) FROM flows WHERE parent = {sql_id}")
        ),
        1
    );
    assert_eq!(writer.stats().refused_late_records, 0);
    writer.shutdown().expect("shutdown");
}

/// Records for an ended flow that the writer keeps applying: a name, the
/// records, and a count query that is at least 1 once they are applied.
fn harmless_after_end(id: FlowId) -> Vec<(&'static str, Vec<Record>, &'static str)> {
    let ws = |seq| {
        Record::WebSocket(Box::new(WsRecord {
            compression: None,
            wire_len: None,
            provenance: WsProvenance::Relayed,
            received_payload: None,
            flow: id,
            seq,
            direction: WsDirection::ServerToClient,
            opcode: WsOpcode::Text,
            at: at(60),
            payload: BodyContent::Bytes(b"hello".to_vec()),
            observed_len: Some(5),
            completeness: Completeness::Complete,
            delivery: Delivery::Buffered,
        }))
    };
    let annotate = |change| Record::Annotate(Annotation { flow: id, change });
    let mut upgraded = FlowUpdate::new(id);
    upgraded.websocket = true;
    let mut moved = FlowUpdate::new(id);
    moved.destination = Some(Destination {
        scheme: Scheme::Https,
        host: "other.example".to_owned(),
        port: 8443,
    });
    vec![
        (
            "a tag",
            vec![annotate(AnnotationChange::AddTag("hook".to_owned()))],
            "SELECT count(*) FROM flow_tags WHERE tag = 'hook'",
        ),
        (
            "a note",
            vec![annotate(AnnotationChange::Note(Some("n".to_owned())))],
            "SELECT count(*) FROM flows WHERE note = 'n'",
        ),
        (
            "a session",
            vec![annotate(AnnotationChange::Session(Some("s".to_owned())))],
            "SELECT count(*) FROM flows WHERE session = 's'",
        ),
        (
            "the WebSocket upgrade mark",
            vec![Record::FlowUpdate(Box::new(upgraded))],
            "SELECT count(*) FROM flows WHERE websocket = 1",
        ),
        (
            "WebSocket messages",
            vec![ws(0), ws(1)],
            "SELECT count(*) FROM ws_messages",
        ),
        (
            "a destination",
            vec![Record::FlowUpdate(Box::new(moved))],
            "SELECT count(*) FROM flows WHERE host = 'other.example'",
        ),
        (
            "a request_sent head and body",
            vec![
                with_kind(request_head(id), MessageKind::RequestSent),
                body(id, MessageKind::RequestSent, b"sent".to_vec()),
            ],
            "SELECT count(*) FROM messages WHERE kind = 'request_sent' AND body_hash IS NOT NULL",
        ),
        (
            "a response_sent head and body",
            vec![
                with_kind(response_head(id, 200), MessageKind::ResponseSent),
                body(id, MessageKind::ResponseSent, b"sent".to_vec()),
            ],
            "SELECT count(*) FROM messages WHERE kind = 'response_sent' AND body_hash IS NOT NULL",
        ),
    ]
}

/// bn-1y28: how many SQL statements the writer runs for each kind of record
/// (not counting the savepoint and transaction control statements, which
/// are per record or per batch whatever the record is). A deterministic
/// count from SQLite's own trace, no clock. A change that adds a read to the
/// capture hot path moves a number here and has to say so.
#[test]
fn the_writer_runs_a_fixed_number_of_statements_per_record_kind() {
    use std::sync::Mutex;

    let (_tmp, dir, acquired) = project();
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let mut conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
    let sink = Arc::clone(&log);
    conn.trace_v2(
        rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
        Some(move |event: rusqlite::trace::TraceEvent<'_>| {
            if let rusqlite::trace::TraceEvent::Stmt(_, sql) = event {
                let control = ["--", "SAVEPOINT", "RELEASE", "ROLLBACK", "BEGIN", "COMMIT"];
                if !control.iter().any(|c| sql.starts_with(c)) {
                    sink.lock().expect("log").push(sql.to_owned());
                }
            }
        }),
    )
    .expect("trace");
    let checkpoint = crate::open::open_write(&dir, &acquired.lock).expect("open");
    let writer = Writer::spawn(conn, checkpoint, config(), store_blobs(&dir)).expect("spawn");
    let tx = writer.sender();
    let measure = |what: &str, send: &dyn Fn()| {
        log.lock().expect("log").clear();
        send();
        committed(&tx);
        let log = log.lock().expect("log");
        eprintln!("{what}: {} {log:#?}", log.len());
        log.len()
    };
    let started = std::cell::Cell::new(FlowId(0));
    let mut counts = vec![measure("start", &|| {
        started.set(tx.start_flow_blocking(start()).expect("start"));
    })];
    let id = started.get();
    let mut one = |what: &str, record: Record| {
        counts.push(measure(what, &|| {
            tx.send_blocking(record.clone()).expect("send");
        }));
    };
    one("request head", request_head(id));
    one("response head", response_head(id, 200));
    one(
        "response body",
        body(id, MessageKind::Response, vec![b'x'; 100]),
    );
    one(
        "request body",
        body(id, MessageKind::Request, vec![b'y'; 10]),
    );
    one(
        "tag",
        Record::Annotate(Annotation {
            flow: id,
            change: AnnotationChange::AddTag("t".to_owned()),
        }),
    );
    one("end", end(id, FlowState::Complete));
    // A flow whose response has no body, and a state change, on a live flow.
    let other = tx.start_flow_blocking(start()).expect("start");
    tx.send_blocking(request_head(other)).expect("head");
    tx.send_blocking(response_head(other, 204)).expect("head");
    committed(&tx);
    one(
        "message done",
        Record::MessageDone(MessageDone {
            flow: other,
            kind: MessageKind::Response,
            done_at: at(30),
        }),
    );
    let mut update = FlowUpdate::new(other);
    update.state = Some(FlowState::Intercepted);
    one("state update", Record::FlowUpdate(Box::new(update)));
    one(
        "first body chunk",
        chunk(other, MessageKind::Request, b"abc"),
    );
    // start; request head; response head; response body; request body; tag;
    // end; message done; state update; first chunk of a streamed body. The
    // same numbers as before bn-1y28 except the last: a new streamed body
    // reads the flow's state once (not per chunk). The ordinary flow (start,
    // two heads, a body, end) is 13 statements, as on main.
    assert_eq!(counts, [1, 4, 3, 4, 3, 1, 1, 2, 1, 1]);
    writer.shutdown().expect("shutdown");
}

/// bn-2ybe: a caller that waits for its own records (a scan's `ctx:send`, a
/// command returning a flow id) hurries its mark, and the writer commits as
/// soon as the mark is applied. With a 300 s window, 20 waited sends finish
/// only because of that: without it, each would wait out the window (the
/// 60 s of `wait_until` is a hang guard, not a performance bound, and one
/// window is five times longer). A record nobody waits for still waits for
/// the window (proxy capture is unchanged), and a clean stop commits it.
#[test]
fn a_hurried_mark_commits_at_once_and_unhurried_capture_keeps_the_window() {
    let (_tmp, dir, acquired) = project();
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        WriterConfig {
            batch_window: Duration::from_secs(300),
            ..config()
        },
        BlobConfig::default(),
    )
    .expect("start");
    let tx = writer.sender();
    let sends = 20;
    for _ in 0..sends {
        send_flow(&tx);
        let mark = tx.mark();
        mark.hurry();
        wait_until("a hurried commit", || {
            mark.state() == crate::queue::MarkState::Committed
        });
    }
    assert!(
        writer.stats().committed_batches >= sends,
        "one commit per waited send at least"
    );
    // Nobody waits: the record stays in the open batch (its window is 300 s).
    let id = send_flow(&tx);
    let unhurried = tx.mark();
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(unhurried.state(), crate::queue::MarkState::Pending);
    // A clean stop loses nothing.
    let report = writer.shutdown().expect("shutdown");
    assert_eq!(report.committed_records, (sends + 1) * 5);
    let reader = open_read(&dir).expect("reader");
    assert_eq!(
        count(
            &reader,
            "SELECT count(*) FROM flows WHERE state = 'complete'"
        ),
        i64::try_from(sends + 1).expect("small")
    );
    assert_eq!(
        count(
            &reader,
            &format!("SELECT count(*) FROM flows WHERE id = {}", id.0)
        ),
        1
    );
}

const HURRY_CRASH_CHILD: &str = "TEAPOT_WRITER_HURRY_CRASH_CHILD";

/// Not a test on its own: the child process of
/// `a_kill_keeps_every_waited_send_and_loses_only_the_open_batch`. Does
/// nothing unless [`HURRY_CRASH_CHILD`] is set.
#[test]
fn hurry_crash_child() {
    let Some(path) = std::env::var_os(HURRY_CRASH_CHILD) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    let dir = ProjectDir::new(path);
    let acquired = dir.acquire("child").expect("acquire");
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        WriterConfig {
            batch_window: Duration::from_secs(300),
            ..config()
        },
        BlobConfig::default(),
    )
    .expect("start");
    let tx = writer.sender();
    for _ in 0..10 {
        send_flow(&tx);
        let mark = tx.mark();
        mark.hurry();
        wait_until("a hurried commit", || {
            mark.state() == crate::queue::MarkState::Committed
        });
    }
    for _ in 0..3 {
        send_flow(&tx);
    }
    wait_until("the open batch to take them", || {
        writer.stats().queued_records == 0
    });
    std::process::abort();
}

/// bn-2ybe: what a kill loses. A send whose wait returned (hurried and
/// committed) is in the store; records nobody waited for are lost with the
/// open batch, as proxy capture loses them (at most `batch-ms` or
/// `batch-records` of records, plus what is still queued).
#[test]
fn a_kill_keeps_every_waited_send_and_loses_only_the_open_batch() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let status = teapot_test_support::role_command("writer::tests::hurry_crash_child")
        .args(["--test-threads=1"])
        .env(HURRY_CRASH_CHILD, tmp.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("child");
    assert!(!status.success(), "the child should have aborted");
    let dir = ProjectDir::new(tmp.path());
    let reader = open_read(&dir).expect("reader");
    let ok: String = reader
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .expect("check");
    assert_eq!(ok, "ok");
    assert_eq!(count(&reader, "SELECT count(*) FROM flows"), 10);
    assert_eq!(
        count(
            &reader,
            "SELECT count(*) FROM flows WHERE state = 'complete'"
        ),
        10
    );
}

/// bn-1wcr: a literal secret the engine registered reaches no stored byte,
/// whatever record carries it, and every mask keeps the length.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one record of each kind, then one scan of every file"
)]
fn a_registered_literal_secret_is_masked_in_every_record() {
    const SECRET: &str = "writer-literal-test-0123456789abcdefABCDEF";
    teapot_core::redact::literal::register(SECRET.as_bytes()).expect("register");
    let (tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let id = tx.start_flow_blocking(start()).expect("start");
    let target = format!("http://10.0.0.2:8090/{SECRET}/ca.pem?x={SECRET}");
    let mut headers = Headers::default();
    headers.push("Host", "10.0.0.2:8090");
    headers.push("Referer", format!("http://10.0.0.2:8090/{SECRET}/"));
    headers.push(format!("X-{SECRET}"), "name");
    let raw_head = format!(
        "GET {target} HTTP/1.1\r\nHost: 10.0.0.2:8090\r\nReferer: http://10.0.0.2:8090/{SECRET}/\r\n\r\n"
    )
    .into_bytes();
    let head_len = raw_head.len();
    tx.send_blocking(Record::Head(Box::new(MessageHead {
        flow: id,
        kind: MessageKind::Request,
        line: StartLine::Request(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from(target.as_str()),
            version: HttpVersion::Http11,
        }),
        headers,
        raw_head,
        anomalies: Vec::new(),
        started_at: at(0),
        headers_done_at: Some(at(1)),
    })))
    .expect("head");
    tx.send_blocking(Record::BodyChunk(BodyChunk {
        flow: id,
        kind: MessageKind::Request,
        bytes: format!("chunk {SECRET} chunk").into_bytes(),
    }))
    .expect("chunk");
    tx.send_blocking(Record::Body(Box::new(BodyEnd {
        flow: id,
        kind: MessageKind::Request,
        content: BodyContent::Chunks,
        observed_len: None,
        completeness: Completeness::Complete,
        delivery: Delivery::Buffered,
        done_at: Some(at(2)),
        trailers: None,
    })))
    .expect("request body");
    tx.send_blocking(response_head(id, 200))
        .expect("response head");
    tx.send_blocking(body(
        id,
        MessageKind::Response,
        format!("<a href=\"/{SECRET}/\">").into_bytes(),
    ))
    .expect("response body");
    tx.send_blocking(Record::Annotate(Annotation {
        flow: id,
        change: AnnotationChange::Note(Some(format!("see {SECRET}"))),
    }))
    .expect("note");
    tx.send_blocking(Record::FlowEnd(FlowEnd {
        flow: id,
        state: FlowState::Error,
        ended_at: at(3),
        error: Some(format!("loop-detected: {SECRET}")),
        tunnel: None,
    }))
    .expect("end");
    tx.send_blocking(Record::Audit(Box::new(AuditEvent {
        at: at(4),
        command: "proxy.setup".to_owned(),
        client: "cli".to_owned(),
        client_id: None,
        args: format!("{{\"url\":\"http://10.0.0.2/{SECRET}/\"}}"),
        destructive: 2,
        confirmation: "yes".to_owned(),
        pass: None,
        exit_code: 0,
        reason: Some(SECRET.to_owned()),
    })))
    .expect("audit");
    writer.shutdown().expect("shutdown");

    let reader = open_read(&dir).expect("reader");
    let (stored_target, stored_head): (Vec<u8>, Vec<u8>) = reader
        .query_row(
            "SELECT target, raw_head FROM messages WHERE kind = 'request'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("request row");
    assert_eq!(stored_target.len(), target.len());
    assert_eq!(stored_head.len(), head_len);
    assert!(String::from_utf8_lossy(&stored_target).contains("/[REDACTED-"));
    drop(reader);

    let mut stack = vec![tmp.path().to_owned()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("dir").flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let bytes = std::fs::read(&path).expect("read");
                assert!(
                    !bytes.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()),
                    "the secret is stored in {}",
                    path.display()
                );
            }
        }
    }
}

// ---- bn-1wcr: literal secrets split across body chunks ------------------------------

/// No file under `root` holds `secret`.
fn assert_no_file_holds(root: &std::path::Path, secret: &[u8]) {
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("dir").flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let bytes = std::fs::read(&path).expect("read");
                assert!(
                    !bytes.windows(secret.len()).any(|w| w == secret),
                    "a secret is stored in {}",
                    path.display()
                );
            }
        }
    }
}

/// One flow per body, each request body sent in its chunks then ended;
/// after shutdown, the stored request body lengths, flow by flow.
fn store_chunked(bodies: &[Vec<Vec<u8>>]) -> (tempfile::TempDir, Vec<i64>) {
    let (tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    for chunks in bodies {
        let id = tx.start_flow_blocking(start()).expect("start");
        tx.send_blocking(request_head(id)).expect("head");
        for bytes in chunks {
            tx.send_blocking(Record::BodyChunk(BodyChunk {
                flow: id,
                kind: MessageKind::Request,
                bytes: bytes.clone(),
            }))
            .expect("chunk");
        }
        let len = chunks.iter().map(Vec::len).sum::<usize>() as u64;
        tx.send_blocking(Record::Body(Box::new(BodyEnd {
            flow: id,
            kind: MessageKind::Request,
            content: BodyContent::Chunks,
            observed_len: Some(len),
            completeness: Completeness::Complete,
            delivery: Delivery::Streamed { from: 0 },
            done_at: Some(at(2)),
            trailers: None,
        })))
        .expect("body");
        tx.send_blocking(end(id, FlowState::Complete)).expect("end");
    }
    writer.shutdown().expect("shutdown");
    let reader = open_read(&dir).expect("reader");
    let lengths = reader
        .prepare("SELECT body_captured FROM messages WHERE kind = 'request' ORDER BY flow_id")
        .expect("prepare")
        .query_map([], |r| r.get(0))
        .expect("query")
        .collect::<Result<Vec<i64>, _>>()
        .expect("lengths");
    (tmp, lengths)
}

fn body_around(secret: &[u8]) -> Vec<u8> {
    let mut body = b"field=before&token=".to_vec();
    body.extend_from_slice(secret);
    body.extend_from_slice(b"&after=1");
    body
}

#[test]
fn a_literal_split_across_two_chunks_at_every_byte_is_masked() {
    const SECRET: &[u8] = b"split-two-0123456789abcdefABCDEFGHIJ_-xyz12";
    teapot_core::redact::literal::register(SECRET).expect("register");
    let body = body_around(SECRET);
    let start = body.len() - SECRET.len() - 8;
    let bodies: Vec<Vec<Vec<u8>>> = (start..=start + SECRET.len())
        .map(|cut| vec![body[..cut].to_vec(), body[cut..].to_vec()])
        .collect();
    let (tmp, lengths) = store_chunked(&bodies);
    assert_eq!(
        lengths,
        vec![i64::try_from(body.len()).expect("len"); bodies.len()]
    );
    assert_no_file_holds(tmp.path(), SECRET);
}

#[test]
fn a_literal_split_across_three_chunks_is_masked() {
    const SECRET: &[u8] = b"split-three-0123456789abcdefABCDEFGHIJ_-xyz";
    teapot_core::redact::literal::register(SECRET).expect("register");
    let body = body_around(SECRET);
    let first = body.len() - SECRET.len() - 8;
    let mut bodies = Vec::new();
    for a in (first + 1..first + SECRET.len()).step_by(7) {
        for b in (a + 1..first + SECRET.len()).step_by(5) {
            bodies.push(vec![
                body[..a].to_vec(),
                body[a..b].to_vec(),
                body[b..].to_vec(),
            ]);
        }
    }
    assert!(bodies.len() > 10);
    let (tmp, lengths) = store_chunked(&bodies);
    assert_eq!(
        lengths,
        vec![i64::try_from(body.len()).expect("len"); bodies.len()]
    );
    assert_no_file_holds(tmp.path(), SECRET);
}

#[test]
fn a_literal_longer_than_one_chunk_is_masked() {
    const SECRET: &[u8] = b"longer-than-a-chunk-0123456789abcdefABCDEF_";
    teapot_core::redact::literal::register(SECRET).expect("register");
    let body = body_around(SECRET);
    let bodies: Vec<Vec<Vec<u8>>> = [1, 3, 8, 16]
        .iter()
        .map(|size| body.chunks(*size).map(<[u8]>::to_vec).collect())
        .collect();
    let (tmp, lengths) = store_chunked(&bodies);
    assert_eq!(
        lengths,
        vec![i64::try_from(body.len()).expect("len"); bodies.len()]
    );
    assert_no_file_holds(tmp.path(), SECRET);
}

#[test]
fn two_literals_of_different_lengths_split_across_chunks_are_masked() {
    const SHORT: &[u8] = b"short-literal-0123";
    const LONG: &[u8] = b"long-literal-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN";
    teapot_core::redact::literal::register(SHORT).expect("register");
    teapot_core::redact::literal::register(LONG).expect("register");
    let mut body = b"a=".to_vec();
    body.extend_from_slice(SHORT);
    body.extend_from_slice(b"&b=");
    body.extend_from_slice(LONG);
    body.extend_from_slice(b"&c=");
    body.extend_from_slice(SHORT);
    // Every cut point in the body, two chunks each: each value is split by
    // some of them, and the short one is whole in a chunk while the long
    // one is split by others.
    let bodies: Vec<Vec<Vec<u8>>> = (1..body.len())
        .map(|cut| vec![body[..cut].to_vec(), body[cut..].to_vec()])
        .collect();
    let (tmp, lengths) = store_chunked(&bodies);
    assert_eq!(
        lengths,
        vec![i64::try_from(body.len()).expect("len"); bodies.len()]
    );
    assert_no_file_holds(tmp.path(), SHORT);
    assert_no_file_holds(tmp.path(), LONG);
}

/// A body still open when its pieces are kept (bn-2xer), then closed as
/// interrupted by its flow's end: neither the pieces nor the stored body
/// hold a split value, and the lengths are the bytes sent.
#[test]
fn a_split_literal_reaches_neither_live_pieces_nor_an_interrupted_body() {
    const SECRET: &[u8] = b"live-pieces-0123456789abcdefABCDEFGHIJ_-xyz";
    teapot_core::redact::literal::register(SECRET).expect("register");
    let (tmp, dir, acquired) = project();
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        WriterConfig {
            live_body_after: Duration::ZERO,
            ..config()
        },
        BlobConfig::default(),
    )
    .expect("start");
    let tx = writer.sender();
    let id = tx.start_flow_blocking(start()).expect("start");
    tx.send_blocking(request_head(id)).expect("head");
    let body = body_around(SECRET);
    let cut = body.len() - 20;
    let reader = open_read(&dir).expect("reader");
    for (n, piece) in [&body[..cut], &body[cut..]].into_iter().enumerate() {
        tx.send_blocking(Record::BodyChunk(BodyChunk {
            flow: id,
            kind: MessageKind::Request,
            bytes: piece.to_vec(),
        }))
        .expect("chunk");
        wait_until("a live piece", || {
            count(&reader, "SELECT count(*) FROM body_pieces") > i64::try_from(n).expect("n")
        });
        assert_no_file_holds(tmp.path(), SECRET);
    }
    tx.send_blocking(end(id, FlowState::Interrupted))
        .expect("end");
    writer.shutdown().expect("shutdown");
    let captured: i64 = reader
        .query_row(
            "SELECT body_captured FROM messages WHERE kind = 'request'",
            [],
            |r| r.get(0),
        )
        .expect("captured");
    assert_eq!(captured, i64::try_from(body.len()).expect("len"));
    drop(reader);
    assert_no_file_holds(tmp.path(), SECRET);
}

/// The live body and observed length of `kind`, as a reader sees them.
fn live_seen(dir: &ProjectDir, id: FlowId, kind: MessageKind) -> (Vec<u8>, Option<u64>) {
    let reader = crate::query::FlowReader::open(dir).expect("reader");
    let bytes = reader
        .read_body(
            id,
            kind,
            crate::query::BodyRead {
                decode: false,
                max_bytes: 1 << 20,
            },
        )
        .expect("read")
        .expect("a live body")
        .bytes;
    let flow = reader.get(id).expect("get").expect("flow");
    let observed = match kind {
        MessageKind::Request => flow.request.body,
        _ => flow.response.expect("response").body,
    }
    .expect("body")
    .observed_len;
    (bytes, observed)
}

/// th-wtop9j: with a literal registered, a small live chunk (a server-sent
/// event) is readable at the next commit, request and response, with its
/// observed length.
#[test]
fn a_live_chunk_stays_readable_while_a_literal_is_registered() {
    const SECRET: &[u8] = b"live-sse-test-0123456789abcdefABCDEFGHIJ_-x";
    teapot_core::redact::literal::register(SECRET).expect("register");
    let (_tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, live_config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let id = tx.start_flow_blocking(start()).expect("start");
    tx.send_blocking(request_head(id)).expect("head");
    tx.send_blocking(response_head(id, 200)).expect("head");
    for kind in [MessageKind::Request, MessageKind::Response] {
        tx.send_blocking(chunk(id, kind, b"data: one\n\n"))
            .expect("chunk");
    }
    committed(&tx);
    for kind in [MessageKind::Request, MessageKind::Response] {
        let (bytes, observed) = live_seen(&dir, id, kind);
        assert_eq!(bytes, b"data: one\n\n", "{kind}");
        assert_eq!(observed, Some(11), "{kind}");
    }
    writer.shutdown().expect("shutdown");
}

/// th-wtop9j: a live chunk that ends in the first k bytes of a literal
/// holds back exactly those k bytes, for every k; the observed length
/// counts them; the rest of the value then completes it, masked.
#[test]
fn a_live_chunk_ending_in_the_start_of_a_literal_holds_back_only_that() {
    const SECRET: &[u8] = b"live-prefix-0123456789abcdefABCDEFGHIJ_-xyz";
    teapot_core::redact::literal::register(SECRET).expect("register");
    let (tmp, dir, acquired) = project();
    let writer =
        Writer::start(&dir, &acquired.lock, live_config(), BlobConfig::default()).expect("start");
    let tx = writer.sender();
    let lead = b"data: x\n\n";
    let mut flows = Vec::new();
    for k in 1..SECRET.len() {
        let id = tx.start_flow_blocking(start()).expect("start");
        tx.send_blocking(request_head(id)).expect("head");
        tx.send_blocking(response_head(id, 200)).expect("head");
        let mut first = lead.to_vec();
        first.extend_from_slice(&SECRET[..k]);
        tx.send_blocking(chunk(id, MessageKind::Response, &first))
            .expect("chunk");
        flows.push((k, id));
    }
    committed(&tx);
    for &(k, id) in &flows {
        let (bytes, observed) = live_seen(&dir, id, MessageKind::Response);
        assert_eq!(bytes, lead, "k {k}: all but the k bytes");
        assert_eq!(observed, Some((lead.len() + k) as u64), "k {k}");
    }
    let total = lead.len() + SECRET.len() + 2;
    for &(k, id) in &flows {
        let mut rest = SECRET[k..].to_vec();
        rest.extend_from_slice(b"\n\n");
        tx.send_blocking(chunk(id, MessageKind::Response, &rest))
            .expect("chunk");
        tx.send_blocking(Record::Body(Box::new(BodyEnd {
            flow: id,
            kind: MessageKind::Response,
            content: BodyContent::Chunks,
            observed_len: Some(total as u64),
            completeness: Completeness::Complete,
            delivery: Delivery::Streamed { from: 0 },
            done_at: Some(at(30)),
            trailers: None,
        })))
        .expect("end");
        tx.send_blocking(end(id, FlowState::Complete)).expect("end");
    }
    writer.shutdown().expect("shutdown");
    let reader = open_read(&dir).expect("reader");
    assert_eq!(
        count(
            &reader,
            &format!(
                "SELECT count(*) FROM messages WHERE kind = 'response' AND body_captured = {total}"
            )
        ),
        i64::try_from(flows.len()).expect("n")
    );
    drop(reader);
    assert_no_file_holds(tmp.path(), SECRET);
}
