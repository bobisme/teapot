//! Site-map tests at the database boundary: flows go in through the real
//! writer, the follower folds them through the writer's job slot, and the
//! rows of `sitemap_nodes` and `params` are read back. The crash tests kill
//! a child process (this test binary run again with `--exact <name>
//! --ignored`) in the middle of a batch.

// Path templates are written `/shop/{id}`; they are not format strings.
#![allow(clippy::literal_string_with_formatting_args)]

use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use rusqlite::types::Value;
use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Destination as Dest, Flow, FlowId, FlowState, HttpVersion,
    Origin, Provenance, Request, RequestLine, Response, Scheme, StatusLine, Timing, WireBytes,
};
use teapot_core::scope::{Scope, ScopeEntry};
use time::OffsetDateTime;

use super::*;
use crate::backup::GcGate;
use crate::blob::BlobConfig;
use crate::open::open_read;
use crate::project::{Acquired, ProjectDir};
use crate::record::{
    Annotation, AnnotationChange, BodyEnd, FlowEnd, FlowStart, MessageDone, MessageHead, Record,
};
use crate::writer::{Writer, WriterConfig};

// ---------------------------------------------------------------------------
// Helpers.

const T0: OffsetDateTime = time::macros::datetime!(2026-11-21 10:00:00 UTC);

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

fn fast() -> FollowerConfig {
    FollowerConfig {
        poll_interval: Duration::from_millis(5),
        ..FollowerConfig::default()
    }
}

fn no_scope() -> Option<Arc<Scope>> {
    None
}

/// Starts the follower once the writer has committed every record sent so
/// far (bn-1nnn). The follower folds a live flow as soon as its response head
/// is in, and an annotation that lands after the fold is not folded again
/// (module docs, "Watermark and crashes"). The tests send a flow's records,
/// then its annotations, through the writer's queue; started on a store the
/// writer was still committing, the follower could fold the flow between two
/// batches, without its session or tag (seen under load: sessions `[]`, not
/// `["alice"]`). Records sent after the start are folded live, as before.
fn start_follower(
    dir: &ProjectDir,
    acquired: &Acquired,
    writer: &Writer,
    config: FollowerConfig,
) -> Follower {
    committed(writer);
    Follower::start(dir, &acquired.lock, writer.sender(), no_scope, config).expect("follower")
}

fn headers(list: &[(&str, &[u8])]) -> teapot_core::flow::Headers {
    list.iter().copied().collect()
}

fn request(method: &str, target: &str, list: &[(&str, &[u8])], body: Option<Vec<u8>>) -> Request {
    Request {
        line: Some(RequestLine {
            method: method.into(),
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

fn response(status: u16, content_type: &str) -> Response {
    Response {
        line: Some(StatusLine {
            version: HttpVersion::Http11,
            status,
            reason: "OK".into(),
        }),
        headers: headers(&[("Content-Type", content_type.as_bytes())]),
        body: Some(Body::complete_bytes(b"{}".to_vec())),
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

fn get(target: &str, status: u16) -> Flow {
    flow(
        request("GET", target, &[("Host", b"shop.example")], None),
        Some(response(status, "application/json")),
    )
}

fn send(tx: &crate::queue::Sender, record: Record) {
    tx.send_blocking(record).expect("send");
}

/// Starts the flow and sends its heads and bodies (not its end).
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

fn finish(tx: &crate::queue::Sender, id: FlowId, state: FlowState, error: Option<&str>) {
    send(
        tx,
        Record::FlowEnd(FlowEnd {
            flow: id,
            state,
            ended_at: T0,
            error: error.map(str::to_owned),
            tunnel: None,
        }),
    );
}

fn tag(tx: &crate::queue::Sender, id: FlowId, tag: &str) {
    send(
        tx,
        Record::Annotate(Annotation {
            flow: id,
            change: AnnotationChange::AddTag(tag.to_owned()),
        }),
    );
}

fn store(tx: &crate::queue::Sender, flow: &Flow) -> FlowId {
    let id = store_open(tx, flow);
    finish(tx, id, FlowState::Complete, None);
    id
}

/// A flow the gate refused: the request, no response, `refused (...)`.
fn store_refused(tx: &crate::queue::Sender, target: &str) -> FlowId {
    let f = flow(
        request("GET", target, &[("Host", b"shop.example")], None),
        None,
    );
    let id = store_open(tx, &f);
    finish(
        tx,
        id,
        FlowState::Error,
        Some("refused (out-of-scope): the scope does not cover shop.example"),
    );
    id
}

fn wait_for(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    // A hang guard (30 s or more), not a performance bound.
    let deadline = Instant::now() + limit;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Waits until the writer has committed every record sent to it.
fn committed(writer: &Writer) {
    wait_for("writer commit", Duration::from_secs(30), || {
        let s = writer.stats();
        s.queued_records == 0 && s.oldest_uncommitted.is_none()
    });
}

/// Waits until the writer has committed everything and the follower has
/// passed the newest flow.
fn drain(writer: &Writer, follower: &Follower) {
    committed(writer);
    let last = writer.stats().last_flow_id;
    wait_for("site map caught up", Duration::from_secs(60), || {
        let s = follower.status();
        s.watermark >= last && s.state == FollowerState::CaughtUp
    });
}

/// Every row of both tables, in a fixed order, as text.
fn dump(conn: &Connection) -> Vec<String> {
    let mut out = Vec::new();
    for sql in [
        "SELECT * FROM sitemap_nodes ORDER BY id",
        "SELECT * FROM params ORDER BY node, location, name",
    ] {
        let mut stmt = conn.prepare(sql).expect(sql);
        let n = stmt.column_count();
        let mut rows = stmt.query([]).expect("rows");
        while let Some(r) = rows.next().expect("row") {
            let vals: Vec<Value> = (0..n).map(|i| r.get(i).expect("value")).collect();
            out.push(format!("{vals:?}"));
        }
    }
    out
}

/// Folds every ready flow on `conn` (engine lock held, no writer running),
/// in batches of `flows`.
fn fold_to_end(dir: &ProjectDir, conn: &mut Connection, flows: usize) {
    let mut builder = Builder::open_read(dir).expect("builder");
    let limits = Limits {
        flows,
        ..FollowerConfig::default().limits()
    };
    loop {
        let (batch, _) = builder
            .build(None, limits, T0, Instant::now())
            .expect("build");
        if batch.is_empty() {
            break;
        }
        apply_batch(conn, &batch).expect("apply");
    }
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).expect(sql)
}

fn verify_clean(dir: &ProjectDir) {
    let report = crate::verify::verify(dir, &crate::verify::VerifyOptions::default(), &mut |_| {})
        .expect("verify");
    assert!(report.is_clean(), "{report:?}");
}

/// The 20 shapes of the main test: `GET /api/r<k>/<id>` with a query
/// parameter, and `POST /api/r<k>/items` with a form body, for k in 0..10.
fn shaped(i: usize) -> Flow {
    let k = i % 10;
    if i % 20 < 10 {
        get(
            &format!("/api/r{k}/{}?page={}", 1000 + i, i % 7),
            [200, 404, 500][i % 3],
        )
    } else {
        flow(
            request(
                "POST",
                &format!("/api/r{k}/items"),
                &[
                    ("Host", b"shop.example"),
                    ("Content-Type", b"application/x-www-form-urlencoded"),
                ],
                Some(format!("qty={}&colour=red", i % 9).into_bytes()),
            ),
            Some(response(201, "application/json")),
        )
    }
}

// ---------------------------------------------------------------------------
// Acceptance: 1,000 flows over 20 shapes; refused and browser-own; rebuild.

#[test]
fn a_thousand_flows_over_twenty_shapes_give_twenty_nodes_and_a_rebuild_gives_the_same_rows() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let follower = start_follower(&dir, &acquired, &writer, fast());
    let tx = writer.sender();
    for i in 0..1000 {
        store(&tx, &shaped(i));
        if i == 10 {
            // Refused, on a shape that has a node by now: counted there.
            store_refused(&tx, "/api/r0/77?page=1");
        }
    }
    // Refused flows of a shape nothing else has: no node.
    for _ in 0..5 {
        store_refused(&tx, "/never/answered");
    }
    // The browser's own calls: no node, whatever they look like.
    for i in 0..5 {
        let id = store_open(&tx, &get(&format!("/time/{i}/current"), 200));
        tag(&tx, id, BROWSER_OWN_TAG);
        finish(&tx, id, FlowState::Complete, None);
    }
    drain(&writer, &follower);
    let status = follower.status();
    follower.shutdown();

    let conn = open_read(&dir).expect("read");
    assert_eq!(count(&conn, "SELECT count(*) FROM sitemap_nodes"), 20);
    let nodes = nodes(&conn, &NodeQuery::default()).expect("nodes");
    assert_eq!(nodes.len(), 20);
    assert!(nodes.iter().all(|n| n.count == 50), "{nodes:#?}");
    assert_eq!(nodes.iter().map(|n| n.count).sum::<u64>(), 1000);
    assert_eq!(nodes.iter().map(|n| n.refused).sum::<u64>(), 1);
    assert!(nodes.iter().all(|n| !n.template.starts_with("/never")));
    assert!(nodes.iter().all(|n| !n.template.starts_with("/time")));
    let r0 = nodes
        .iter()
        .find(|n| n.template == "/api/r0/{id}" && n.method == "GET")
        .expect("r0");
    assert_eq!(r0.refused, 1);
    assert_eq!(r0.statuses.values().sum::<u64>(), 50);
    assert_eq!(r0.origins, ["proxy"]);
    assert_eq!(r0.content_types, ["application/json"]);
    assert_eq!(r0.first_flow, Some(FlowId(1)));
    let post = nodes
        .iter()
        .find(|n| n.template == "/api/r3/items")
        .expect("post");
    assert_eq!(post.method, "POST");
    assert_eq!(post.statuses, BTreeMap::from([(201, 50)]));
    let qty = params(
        &conn,
        &ParamQuery {
            node: Some(post.id),
            name: Some("qty"),
            ..ParamQuery::default()
        },
    )
    .expect("params");
    assert_eq!(qty.len(), 1);
    assert_eq!(qty[0].count, 50);
    assert_eq!(qty[0].samples.len(), MAX_SAMPLES, "{qty:?}");
    assert!(qty[0].samples.iter().all(|s| s.parse::<u8>().is_ok()));
    assert_eq!(
        status.folded_flows, 1006,
        "1,000 counted and 6 refused (one on a node)"
    );
    assert_eq!(status.skipped_flows, 5, "browser-own flows passed over");
    let c = counts(&conn).expect("counts");
    assert_eq!((c.nodes, c.backlog_flows, c.watermark), (20, 0, 1011));
    let before = dump(&conn);
    drop(conn);

    // Rebuild: empty the tables through the writer, fold again.
    let rx = SitemapSink::submit(&writer.sender(), SitemapWork::reset(c.watermark)).expect("reset");
    rx.recv().expect("reply").result.expect("reset applied");
    let follower = start_follower(&dir, &acquired, &writer, fast());
    drain(&writer, &follower);
    follower.shutdown();
    writer.shutdown().expect("writer");
    let conn = open_read(&dir).expect("read");
    assert_eq!(dump(&conn), before, "a rebuild gives identical rows");
}

#[test]
fn rows_do_not_depend_on_where_batches_end() {
    let (_tmp, dir, acquired) = project();
    {
        let writer = start_writer(&dir, &acquired);
        let tx = writer.sender();
        for i in 0..300 {
            store(&tx, &shaped(i * 7 % 300));
            if i % 37 == 0 {
                store_refused(&tx, &format!("/api/r{}/5?page=2", i % 10));
            }
        }
        writer.shutdown().expect("writer");
    }
    let mut conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
    fold_to_end(&dir, &mut conn, 1);
    let one = dump(&conn);
    for size in [3, 29, 500] {
        reset(&mut conn, None).expect("reset");
        fold_to_end(&dir, &mut conn, size);
        assert_eq!(dump(&conn), one, "batches of {size}");
    }
    assert!(count(&conn, "SELECT sum(refused) FROM sitemap_nodes") > 0);
}

// ---------------------------------------------------------------------------
// Acceptance: kill the follower mid-batch; restart resumes; verify passes.

const CHILD_DIR: &str = "TEAPOT_SITEMAP_CHILD_DIR";
const CHILD_HOLD_AT: &str = "TEAPOT_SITEMAP_CHILD_HOLD_AT";

/// The child: folds the project in batches of 5 on its own connection. With
/// [`CHILD_HOLD_AT`] = n it stops inside the n-th batch's transaction, after
/// every row and before `COMMIT`, writes `held` and waits to be killed;
/// without it it folds with a short pause between batches until killed.
#[test]
#[ignore = "run by the crash tests as a child process"]
fn child_fold() {
    let Ok(root) = std::env::var(CHILD_DIR) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    let root = Path::new(&root);
    let dir = ProjectDir::new(root);
    let acquired = dir.acquire("child").expect("acquire");
    let mut conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
    let mut builder = Builder::open_read(&dir).expect("builder");
    let hold_at: Option<u32> = std::env::var(CHILD_HOLD_AT)
        .ok()
        .and_then(|v| v.parse().ok());
    let limits = Limits {
        flows: 5,
        ..FollowerConfig::default().limits()
    };
    let mut n = 0u32;
    loop {
        let (batch, _) = builder
            .build(None, limits, T0, Instant::now())
            .expect("build");
        if batch.is_empty() {
            break; // skip-guard: the fold ends when no batch is left
        }
        n += 1;
        let held = root.join("held");
        apply_batch_with(&mut conn, &batch, || {
            if hold_at == Some(n) {
                std::fs::write(&held, b"held").expect("marker");
                std::thread::sleep(Duration::from_secs(120));
            }
        })
        .expect("apply");
        if hold_at.is_none() {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    std::fs::write(root.join("done"), b"done").expect("done");
}

fn spawn_child(root: &Path, hold_at: Option<u32>) -> std::process::Child {
    let mut cmd = teapot_test_support::role_command("sitemap::tests::child_fold");
    cmd.args(["--ignored", "--nocapture", "--test-threads=1"])
        .env(CHILD_DIR, root)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if let Some(n) = hold_at {
        cmd.env(CHILD_HOLD_AT, n.to_string());
    }
    cmd.spawn().expect("spawn child")
}

/// 100 flows over 20 shapes in a project with no engine running; returns
/// the root.
fn crash_project() -> tempfile::TempDir {
    let (tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    for i in 0..100 {
        store(&tx, &shaped(i));
    }
    store_refused(&tx, "/api/r1/9?page=3");
    writer.shutdown().expect("writer");
    drop(acquired);
    tmp
}

/// After a kill: the rows are those of the flows at or below the watermark
/// (none twice), folding on gives the rows of one clean pass, and the
/// project verifies.
fn check_after_kill(root: &Path) -> u64 {
    let dir = ProjectDir::new(root);
    let acquired = dir.acquire("check").expect("acquire after the kill");
    let mut conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
    let w = watermark(&conn).expect("watermark");
    let folded = count(&conn, "SELECT coalesce(sum(count), 0) FROM sitemap_nodes");
    let below = count(
        &conn,
        &format!("SELECT count(*) FROM flows WHERE id <= {w} AND (error IS NULL)"),
    );
    assert_eq!(
        folded, below,
        "every counted flow at or below the watermark, once"
    );
    fold_to_end(&dir, &mut conn, 5);
    let resumed = dump(&conn);
    reset(&mut conn, None).expect("reset");
    fold_to_end(&dir, &mut conn, 200);
    assert_eq!(
        dump(&conn),
        resumed,
        "resuming gives the rows of one clean pass"
    );
    assert_eq!(count(&conn, "SELECT sum(count) FROM sitemap_nodes"), 100);
    drop(conn);
    drop(acquired);
    verify_clean(&dir);
    w
}

#[test]
fn a_kill_inside_a_batch_transaction_loses_that_batch_only() {
    let tmp = crash_project();
    let mut child = spawn_child(tmp.path(), Some(4));
    wait_for(
        "the child to hold its 4th batch",
        Duration::from_secs(60),
        || tmp.path().join("held").exists(),
    );
    child.kill().expect("SIGKILL");
    child.wait().expect("reap");
    assert!(!tmp.path().join("done").exists());
    let w = check_after_kill(tmp.path());
    assert_eq!(w, 15, "three batches of 5 committed, the fourth lost whole");
}

#[test]
fn a_kill_at_any_moment_of_folding_resumes_from_the_watermark() {
    let mut landed = 0;
    for seed in 0u64..6 {
        let tmp = crash_project();
        let mut child = spawn_child(tmp.path(), None);
        // Kill once the child has committed a batch, after a varying delay,
        // so the kill falls between and inside its transactions.
        let dir = ProjectDir::new(tmp.path());
        wait_for("the child's first batch", Duration::from_secs(60), || {
            open_read(&dir)
                .ok()
                .and_then(|c| watermark(&c).ok())
                .is_some_and(|w| w > 0)
                || tmp.path().join("done").exists()
        });
        std::thread::sleep(Duration::from_micros(seed * 700));
        child.kill().expect("SIGKILL");
        child.wait().expect("reap");
        let done = tmp.path().join("done").exists();
        let w = check_after_kill(tmp.path());
        if w > 0 && !done {
            landed += 1;
        }
    }
    // Each seed is checked whatever its timing; at least one kill must have
    // landed while folding was under way, or the test proved nothing.
    assert!(landed > 0, "no kill landed while folding");
}

// ---------------------------------------------------------------------------
// Key versions.

#[test]
fn keys_of_another_version_rebuild_the_site_map_from_the_first_flow() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    for i in 0..40 {
        store(&tx, &shaped(i));
    }
    let follower = start_follower(&dir, &acquired, &writer, fast());
    drain(&writer, &follower);
    follower.shutdown();
    let clean = dump(&open_read(&dir).expect("read"));

    // Fake tables built by another key version: a node under `s0-`, the
    // watermark at the end, so nothing would be folded again without the
    // version check.
    let job = WriterJob::no_flow_change(|conn: &mut Connection, _| {
        conn.execute(
            "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template, count) \
             VALUES ('s0-00000000000000000000000000000000', 'https', 'old.example', 443, 'GET', \
             '/old', 9)",
            [],
        )
        .expect("old row");
    });
    writer.request_job(job).map_err(|(e, _)| e).expect("job");
    wait_for("old row", Duration::from_secs(30), || {
        count(
            &open_read(&dir).expect("read"),
            "SELECT count(*) FROM sitemap_nodes",
        ) == 21
    });
    assert!(stale_keys(&open_read(&dir).expect("read"), &key_prefix()).expect("stale"));
    // A prefix this build does not have would also call every row stale.
    assert!(stale_keys(&open_read(&dir).expect("read"), "s2-").expect("stale"));

    let follower = start_follower(&dir, &acquired, &writer, fast());
    drain(&writer, &follower);
    assert_eq!(follower.status().rebuilds, 1);
    follower.shutdown();
    let conn = open_read(&dir).expect("read");
    assert!(!stale_keys(&conn, &key_prefix()).expect("stale"));
    assert_eq!(dump(&conn), clean, "rebuilt from watermark 0");
    drop(conn);
    // Once rebuilt, a start does not rebuild again.
    let follower = start_follower(&dir, &acquired, &writer, fast());
    drain(&writer, &follower);
    assert_eq!(follower.status().rebuilds, 0);
    follower.shutdown();
    writer.shutdown().expect("writer");
}

// ---------------------------------------------------------------------------
// Sample values.

const MARKER: &str = "zq7MARKERzq7";

#[test]
fn credentials_never_reach_a_byte_of_either_table() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let cookie = format!("sid={MARKER}a; theme=dark");
    let auth = format!("Bearer {MARKER}b");
    // A cookie and an Authorization header.
    store(
        &tx,
        &flow(
            request(
                "GET",
                "/account?view=full",
                &[
                    ("Host", b"shop.example"),
                    ("Cookie", cookie.as_bytes()),
                    ("Authorization", auth.as_bytes()),
                ],
                None,
            ),
            Some(response(200, "text/html")),
        ),
    );
    // A password form field.
    store(
        &tx,
        &flow(
            request(
                "POST",
                "/login",
                &[
                    ("Host", b"shop.example"),
                    ("Content-Type", b"application/x-www-form-urlencoded"),
                ],
                Some(format!("user=alice&password={MARKER}c").into_bytes()),
            ),
            Some(response(302, "text/html")),
        ),
    );
    // A JSON token, nested.
    store(
        &tx,
        &flow(
            request(
                "POST",
                "/api/session",
                &[
                    ("Host", b"shop.example"),
                    ("Content-Type", b"application/json"),
                ],
                Some(format!(r#"{{"auth":{{"token":"{MARKER}d"}},"remember":true}}"#).into_bytes()),
            ),
            Some(response(200, "application/json")),
        ),
    );
    let follower = start_follower(&dir, &acquired, &writer, fast());
    drain(&writer, &follower);
    follower.shutdown();
    writer.shutdown().expect("writer");

    let conn = open_read(&dir).expect("read");
    for table in ["sitemap_nodes", "params"] {
        let sql = format!("SELECT * FROM {table}");
        let mut stmt = conn.prepare(&sql).expect("select");
        let n = stmt.column_count();
        let mut rows = stmt.query([]).expect("rows");
        while let Some(r) = rows.next().expect("row") {
            for i in 0..n {
                let bytes = match r.get::<_, Value>(i).expect("value") {
                    Value::Text(t) => t.into_bytes(),
                    Value::Blob(b) => b,
                    other => format!("{other:?}").into_bytes(),
                };
                assert!(
                    !bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()),
                    "the marker is in {table}: {}",
                    String::from_utf8_lossy(&bytes)
                );
            }
        }
    }
    // The parameters are still listed, with the mask as their sample, and
    // a harmless one keeps its value (the check is not vacuous).
    let all = params(&conn, &ParamQuery::default()).expect("params");
    let sample = |location: &str, name: &str| {
        all.iter()
            .find(|p| p.location == location && p.name == name)
            .unwrap_or_else(|| panic!("{location} {name} missing: {all:#?}"))
            .samples
            .clone()
    };
    assert_eq!(sample("cookie", "sid"), [SAMPLE_MASK]);
    assert_eq!(
        sample("cookie", "theme"),
        [SAMPLE_MASK],
        "every cookie value"
    );
    assert_eq!(sample("header", "authorization"), [SAMPLE_MASK]);
    assert_eq!(sample("form", "password"), [SAMPLE_MASK]);
    assert_eq!(sample("json", "$.auth.token"), [SAMPLE_MASK]);
    assert_eq!(sample("form", "user"), ["alice"]);
    assert_eq!(sample("query", "view"), ["full"]);
    assert_eq!(sample("json", "$.remember"), ["true"]);
}

#[test]
fn the_sample_rules_are_the_export_redactor_s() {
    assert_eq!(SAMPLE_MASK.as_bytes(), crate::export::redact::MASK);
    assert!(sample_is_sensitive(Location::Cookie, "theme", "dark"));
    assert!(sample_is_sensitive(Location::Header, "x-api-key", "k"));
    assert!(sample_is_sensitive(
        Location::Header,
        "authorization",
        "Basic x"
    ));
    assert!(!sample_is_sensitive(
        Location::Header,
        "x-forwarded-for",
        "10.0.0.1"
    ));
    assert!(sample_is_sensitive(Location::Form, "new_password", "x"));
    assert!(sample_is_sensitive(Location::Query, "api_key", "x"));
    assert!(sample_is_sensitive(Location::Json, "$.user.pin", "1234"));
    assert!(sample_is_sensitive(Location::Json, "$.password.value", "x"));
    assert!(!sample_is_sensitive(Location::Json, "$.items[].qty", "2"));
    // A secret format, whatever the name.
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJl";
    assert!(sample_is_sensitive(Location::Query, "q", jwt));
    assert!(sample_is_sensitive(
        Location::Query,
        "q",
        "AKIAABCDEFGHIJKLMNOP"
    ));
    assert!(!sample_is_sensitive(Location::Query, "q", "shoes"));
}

// ---------------------------------------------------------------------------
// Deleting flows.

#[test]
fn deleting_flows_leaves_the_tables_consistent_and_counts_as_they_were() {
    let (_tmp, dir, acquired) = project();
    {
        let writer = start_writer(&dir, &acquired);
        let tx = writer.sender();
        for i in 0..40 {
            store(&tx, &shaped(i));
        }
        let follower = start_follower(&dir, &acquired, &writer, fast());
        drain(&writer, &follower);
        follower.shutdown();
        writer.shutdown().expect("writer");
    }
    let mut conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
    let before: Vec<(i64, i64)> = conn
        .prepare("SELECT id, count FROM sitemap_nodes ORDER BY id")
        .expect("prepare")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    // Flows 1 and 12 are the first flows of two nodes; 40 a last one.
    let ids = [FlowId(1), FlowId(12), FlowId(40)];
    crate::delete::delete_flows(&mut conn, None, &GcGate::new(), &ids, 100).expect("delete");
    let after: Vec<(i64, i64)> = conn
        .prepare("SELECT id, count FROM sitemap_nodes ORDER BY id")
        .expect("prepare")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(after, before, "counts are not decremented");
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM sitemap_nodes WHERE first_flow IS NULL"
        ),
        2
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM sitemap_nodes WHERE last_flow IS NULL"
        ),
        1
    );
    assert!(
        count(
            &conn,
            "SELECT count(*) FROM params WHERE first_flow IS NULL"
        ) > 0
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM sitemap_nodes WHERE first_flow NOT IN (SELECT id FROM flows)"
        ),
        0
    );
    let node = node(&conn, 1).expect("node").expect("node 1");
    assert_eq!(node.first_flow, None);
    drop(conn);
    drop(acquired);
    verify_clean(&dir);

    // Folding goes on after the delete, and a rebuild counts what is left.
    let acquired = dir.acquire("again").expect("acquire");
    let writer = start_writer(&dir, &acquired);
    store(&writer.sender(), &shaped(0));
    let follower = start_follower(&dir, &acquired, &writer, fast());
    drain(&writer, &follower);
    follower.shutdown();
    writer.shutdown().expect("writer");
    let mut conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
    assert_eq!(count(&conn, "SELECT sum(count) FROM sitemap_nodes"), 41);
    reset(&mut conn, None).expect("reset");
    fold_to_end(&dir, &mut conn, 200);
    assert_eq!(count(&conn, "SELECT sum(count) FROM sitemap_nodes"), 38);
}

// ---------------------------------------------------------------------------
// What is folded.

#[test]
fn a_comparison_s_own_sends_are_not_their_session_s_traffic() {
    // bn-10kq: alice browsed /shop/7; `authz compare` then sent it as bob
    // (tagged). bob is not in sessions seen, the flow still counts.
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let session = |id: FlowId, name: &str| {
        send(
            &tx,
            Record::Annotate(Annotation {
                flow: id,
                change: AnnotationChange::Session(Some(name.to_owned())),
            }),
        );
    };
    let own = store_open(&tx, &get("/shop/7", 200));
    session(own, "alice");
    finish(&tx, own, FlowState::Complete, None);
    let sent = store_open(&tx, &get("/shop/7", 200));
    session(sent, "bob");
    tag(&tx, sent, AUTHZ_COMPARE_TAG);
    finish(&tx, sent, FlowState::Complete, None);
    let follower = start_follower(&dir, &acquired, &writer, fast());
    drain(&writer, &follower);
    follower.shutdown();
    writer.shutdown().expect("writer");
    let conn = open_read(&dir).expect("read");
    let all = nodes(&conn, &NodeQuery::default()).expect("nodes");
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].sessions, vec!["alice".to_owned()]);
    assert_eq!(all[0].count, 2);
}

/// bn-1hvi: a `token attack` control or case is not folded: its forged
/// token's query parameter never reaches `params`, and it counts on no
/// node.
#[test]
fn a_token_attack_send_adds_no_parameter() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    store(&tx, &get("/me?period=daily", 200));
    let mut case = get("/me?period=daily&access_token=e30.e30.", 401);
    case.origin = Origin::TokenAttack;
    store(&tx, &case);
    let follower = start_follower(&dir, &acquired, &writer, fast());
    drain(&writer, &follower);
    follower.shutdown();
    writer.shutdown().expect("writer");
    let conn = open_read(&dir).expect("read");
    let all = nodes(&conn, &NodeQuery::default()).expect("nodes");
    assert_eq!(all.len(), 1, "no node of the case's shape: {all:?}");
    assert_eq!(all[0].count, 1, "the case counts on no node");
    assert_eq!(all[0].statuses.len(), 1, "{:?}", all[0].statuses);
    let names: Vec<String> = conn
        .prepare("SELECT name FROM params ORDER BY name")
        .expect("prepare")
        .query_map([], |r| r.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(names, ["period"]);
}

/// bn-2bvs: a `params discover` probe is not folded: none of its
/// parameters (the candidate names it guessed, beside the reference's own)
/// reaches `params`, and it makes no node of its own shape (the guessed
/// names are in the shape key) and counts on none.
#[test]
fn a_params_discover_probe_adds_no_parameter() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    store(&tx, &get("/report?period=daily", 200));
    let mut probe = get("/report?period=daily&debug=tpmarker1&admin=tpmarker1", 200);
    probe.origin = Origin::ParamsDiscover;
    store(&tx, &probe);
    let follower = start_follower(&dir, &acquired, &writer, fast());
    drain(&writer, &follower);
    follower.shutdown();
    writer.shutdown().expect("writer");
    let conn = open_read(&dir).expect("read");
    let all = nodes(&conn, &NodeQuery::default()).expect("nodes");
    assert_eq!(all.len(), 1, "no node of the probe's shape: {all:?}");
    assert_eq!(all[0].count, 1, "the probe counts on no node");
    assert_eq!(all[0].origins, ["proxy"]);
    let names: Vec<(String, String, i64)> = conn
        .prepare("SELECT location, name, count FROM params ORDER BY location, name")
        .expect("prepare")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(
        names,
        [("query".to_owned(), "period".to_owned(), 1)],
        "only the observed parameter, counted once"
    );
}

#[test]
fn challenged_flows_are_blocked_never_a_status() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    store(&tx, &get("/shop/7", 200));
    for _ in 0..3 {
        let id = store_open(&tx, &get("/shop/8", 403));
        tag(&tx, id, CHALLENGE_TAG);
        finish(&tx, id, FlowState::Complete, None);
    }
    let follower = start_follower(&dir, &acquired, &writer, fast());
    drain(&writer, &follower);
    follower.shutdown();
    writer.shutdown().expect("writer");
    let conn = open_read(&dir).expect("read");
    let all = nodes(&conn, &NodeQuery::default()).expect("nodes");
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].template, "/shop/{id}");
    assert_eq!((all[0].count, all[0].blocked), (1, 3));
    assert_eq!(all[0].statuses, BTreeMap::from([(200, 1)]), "no 403");
    assert_eq!(all[0].last_flow, Some(FlowId(4)));
}

#[test]
fn a_flow_without_its_response_holds_the_follower_and_one_with_it_is_folded_live() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    store(&tx, &get("/a/1", 200));
    // Live, response head in (a WebSocket, a stream): folded while it runs.
    let mut ws = get("/socket", 101);
    ws.response.as_mut().expect("response").body = None;
    let streaming = store_open(&tx, &ws);
    // Live, no response yet: the follower waits for it.
    let waiting = store_open(
        &tx,
        &flow(
            request("GET", "/slow", &[("Host", b"shop.example")], None),
            None,
        ),
    );
    store(&tx, &get("/b/1", 200));
    let follower = start_follower(&dir, &acquired, &writer, fast());
    wait_for("held at the waiting flow", Duration::from_secs(30), || {
        follower.status().state == FollowerState::Waiting
    });
    let status = follower.status();
    assert_eq!(status.waiting_on, Some(waiting.0));
    assert_eq!(
        status.watermark, streaming.0,
        "the live flow with a response was folded"
    );
    {
        let conn = open_read(&dir).expect("read");
        let templates: Vec<String> = nodes(&conn, &NodeQuery::default())
            .expect("nodes")
            .into_iter()
            .map(|n| n.template)
            .collect();
        assert_eq!(templates, ["/a/{id}", "/socket"]);
    }
    let mut slow = flow(
        request("GET", "/slow", &[("Host", b"shop.example")], None),
        None,
    );
    slow.response = Some(response(504, "text/plain"));
    send(
        &tx,
        Record::Head(Box::new(MessageHead::from_response(
            waiting,
            MessageKind::Response,
            slow.response.as_ref().expect("response"),
        ))),
    );
    finish(&tx, waiting, FlowState::Complete, None);
    finish(&tx, streaming, FlowState::Complete, None);
    drain(&writer, &follower);
    follower.shutdown();
    writer.shutdown().expect("writer");
    let conn = open_read(&dir).expect("read");
    assert_eq!(count(&conn, "SELECT count(*) FROM sitemap_nodes"), 4);
    let socket = nodes(&conn, &NodeQuery::default())
        .expect("nodes")
        .into_iter()
        .find(|n| n.template == "/socket")
        .expect("socket");
    assert_eq!(socket.count, 1, "folded once");
}

#[test]
fn a_body_over_the_shape_caps_is_folded_from_what_the_caps_allow() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let big_json = format!(r#"{{"a":"{}"}}"#, "x".repeat(shape::MAX_BODY + 10));
    store(
        &tx,
        &flow(
            request(
                "POST",
                "/upload",
                &[
                    ("Host", b"shop.example"),
                    ("Content-Type", b"application/json"),
                ],
                Some(big_json.into_bytes()),
            ),
            Some(response(200, "application/json")),
        ),
    );
    let big_form = format!("first=1&pad={}&last=2", "y".repeat(shape::MAX_BODY + 10));
    store(
        &tx,
        &flow(
            request(
                "POST",
                "/form",
                &[
                    ("Host", b"shop.example"),
                    ("Content-Type", b"application/x-www-form-urlencoded"),
                ],
                Some(big_form.into_bytes()),
            ),
            Some(response(200, "text/html")),
        ),
    );
    let follower = start_follower(&dir, &acquired, &writer, fast());
    drain(&writer, &follower);
    follower.shutdown();
    writer.shutdown().expect("writer");
    let conn = open_read(&dir).expect("read");
    assert_eq!(count(&conn, "SELECT count(*) FROM sitemap_nodes"), 2);
    let names: Vec<String> = params(&conn, &ParamQuery::default())
        .expect("params")
        .into_iter()
        .map(|p| format!("{} {}", p.location, p.name))
        .collect();
    assert!(names.contains(&"form first".to_owned()), "{names:?}");
    assert!(
        !names.contains(&"form last".to_owned()),
        "past the cap: {names:?}"
    );
    assert!(!names.iter().any(|n| n.starts_with("json")), "{names:?}");
}

#[test]
fn in_scope_is_the_last_fold_s_answer() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    store(&tx, &get("/in/1", 200));
    let scope = Arc::new(
        Scope::from_entries(vec![ScopeEntry::parse("shop.example").expect("entry")])
            .expect("scope"),
    );
    let with = Arc::clone(&scope);
    let follower = Follower::start(
        &dir,
        &acquired.lock,
        writer.sender(),
        move || Some(Arc::clone(&with)),
        fast(),
    )
    .expect("follower");
    drain(&writer, &follower);
    follower.shutdown();
    let conn = open_read(&dir).expect("read");
    let all = nodes(&conn, &NodeQuery::default()).expect("nodes");
    assert_eq!(all[0].in_scope, Some(true));
    drop(conn);
    store(&tx, &get("/in/2", 200));
    let follower = Follower::start(
        &dir,
        &acquired.lock,
        writer.sender(),
        || {
            Some(Arc::new(
                Scope::from_entries(vec![ScopeEntry::parse("other.example").expect("e")])
                    .expect("s"),
            ))
        },
        fast(),
    )
    .expect("follower");
    drain(&writer, &follower);
    follower.shutdown();
    writer.shutdown().expect("writer");
    let conn = open_read(&dir).expect("read");
    let all = nodes(&conn, &NodeQuery::default()).expect("nodes");
    assert_eq!(all[0].in_scope, Some(false));
    assert_eq!(all[0].count, 2);
}

#[test]
fn an_old_project_is_folded_from_watermark_zero_on_first_start() {
    // Flows captured with no follower (a project from before version 6
    // starts the same way: watermark 0).
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    for i in 0..60 {
        store(&writer.sender(), &shaped(i));
    }
    assert_eq!(watermark(&open_read(&dir).expect("read")).expect("w"), 0);
    let follower = start_follower(
        &dir,
        &acquired,
        &writer,
        FollowerConfig {
            batch_flows: 7,
            ..fast()
        },
    );
    drain(&writer, &follower);
    let s = follower.status();
    assert!(s.batches >= 9, "{s:?}");
    assert_eq!(s.backlog_flows, 0);
    follower.shutdown();
    writer.shutdown().expect("writer");
    assert_eq!(
        count(
            &open_read(&dir).expect("read"),
            "SELECT sum(count) FROM sitemap_nodes"
        ),
        60
    );
}

#[test]
fn a_batch_costs_the_writer_4_plus_r_plus_2k_plus_2p_statements() {
    // Module docs, "Cost": SQLite's statement trace (bn-1y28's method)
    // counts every statement the writer's connection runs for a batch,
    // `BEGIN` and `COMMIT` included. The count depends on the batch's nodes,
    // parameters and refused-only shapes, never on its flows.
    use std::sync::Mutex;

    let (_tmp, dir, acquired) = project();
    let phase = |n: usize, refused_first: usize| {
        let writer = start_writer(&dir, &acquired);
        let tx = writer.sender();
        for _ in 0..refused_first {
            store_refused(&tx, "/p/1?a=1&b=0");
        }
        for i in 0..n {
            store(&tx, &get(&format!("/p/{}?a=1&b={}", 1000 + i, i % 3), 200));
        }
        writer.shutdown().expect("writer");
    };
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&log);
    let mut conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
    conn.trace_v2(
        rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
        Some(move |event: rusqlite::trace::TraceEvent<'_>| {
            if let rusqlite::trace::TraceEvent::Stmt(_, sql) = event
                && !sql.starts_with("--")
            {
                sink.lock().expect("log").push(sql.to_owned());
            }
        }),
    )
    .expect("trace");
    let mut builder = Builder::open_read(&dir).expect("builder");
    let limits = Limits {
        flows: 5000,
        ..FollowerConfig::default().limits()
    };
    let mut measure = |conn: &mut Connection| {
        let (batch, _) = builder
            .build(None, limits, T0, Instant::now())
            .expect("build");
        let r = batch.refused_prior.len();
        let (k, p) = (batch.nodes(), batch.params());
        log.lock().expect("log").clear();
        apply_batch(conn, &batch).expect("apply");
        let ran = log.lock().expect("log").len();
        assert!(ran <= 4 + r + 2 * k + 2 * p, "{ran} statements: {log:#?}");
        (batch.folded, r, k, p, ran)
    };

    // A new node: BEGIN, the watermark read, the node select and insert,
    // three parameter inserts, the watermark write, COMMIT.
    phase(200, 0);
    assert_eq!(measure(&mut conn), (200, 0, 1, 3, 9));
    // The same node again, 10 times as many flows, behind refused flows of
    // its shape: one refused update, then a select and an update for the
    // node and for each parameter: exactly the bound, 4 + 1 + 2 + 6.
    phase(2000, 10);
    assert_eq!(measure(&mut conn), (2010, 1, 1, 3, 13));
    let node = node(&conn, 1).expect("node").expect("node 1");
    assert_eq!((node.count, node.refused), (2200, 10));
}

/// bn-1z2hk: a request whose end is not recorded may still bring a body, and
/// the names in it are part of its shape. It is waited for, not for ever.
#[test]
fn an_open_request_is_folded_with_its_body_and_holds_the_map_up_for_a_moment_only() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let form = [
        ("Host", &b"shop.example"[..]),
        ("Content-Type", b"application/x-www-form-urlencoded"),
    ];
    let post = |target| {
        flow(
            request("POST", target, &form, None),
            Some(response(200, "text/plain")),
        )
    };
    let done = |id, kind| {
        send(
            &tx,
            Record::MessageDone(MessageDone {
                flow: id,
                kind,
                done_at: T0,
            }),
        );
    };
    // Ended without a body: ready with its response head.
    let ended = store_open(&tx, &post("/ended"));
    done(ended, MessageKind::Request);
    // Two that are open, and one behind them, stored as an older teapot did,
    // with no end of its request.
    let open = store_open(&tx, &post("/orders"));
    let stream = store_open(&tx, &post("/stream"));
    store(&tx, &get("/after/1", 200));
    committed(&writer);

    let mut builder = Builder::open_read(&dir).expect("builder");
    let limits = FollowerConfig::default().limits();
    // What a look at `at` after the response heads folds: each template with
    // the names of its parameters, and the flow it waits for.
    let mut look = |at: Duration, back: bool| {
        let now = if back { T0 - at } else { T0 + at };
        let (batch, _) = builder
            .build(None, limits, now, Instant::now())
            .expect("build");
        let folded: Vec<(String, Vec<String>)> = batch
            .nodes
            .iter()
            .map(|n| {
                let names = n.params.iter().map(|p| p.name.clone());
                (n.template.clone(), names.collect())
            })
            .collect();
        (folded, batch.waiting_on)
    };
    let row = |template: &str, names: &[&str]| {
        let names = names.iter().map(|n| (*n).to_owned()).collect();
        (template.to_owned(), names)
    };
    let short = Duration::from_millis(1);
    let nearly = PATIENCE.saturating_sub(short);
    let first = vec![row("/ended", &[])];
    for at in [Duration::ZERO, nearly] {
        assert_eq!(look(at, false), (first.clone(), Some(open.0)), "{at:?}");
    }
    // Both waited since their own heads: past that, neither holds up the rest.
    // Nor does either with the clock set back.
    let after = row("/after/{id}", &["{id}@2"]);
    let mut heads = ["/ended", "/orders", "/stream"]
        .map(|t| row(t, &[]))
        .to_vec();
    heads.push(after.clone());
    assert_eq!(look(PATIENCE, false), (heads.clone(), None));
    assert_eq!(look(Duration::from_secs(3600), true), (heads, None));

    // The body of the first comes in time, and its name is in the shape. The
    // second is a body that has begun.
    let body = Body::complete_bytes(b"qty=2".to_vec());
    let end = BodyEnd::from_body(open, MessageKind::Request, &body, Some(T0), None).expect("body");
    send(&tx, Record::Body(Box::new(end)));
    committed(&writer);
    let mut folded = vec![row("/ended", &[]), row("/orders", &["qty"])];
    assert_eq!(look(short, false), (folded.clone(), Some(stream.0)));
    let conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
    let begun = "UPDATE messages SET body_observed = 0 WHERE kind = 'request' AND flow_id = ?1";
    conn.execute(begun, [i64_of(stream.0)]).expect("begun");
    assert_eq!(look(short, false), (folded.clone(), Some(stream.0)));
    folded.extend([row("/stream", &[]), after]);
    assert_eq!(look(PATIENCE, false), (folded, None));
    writer.shutdown().expect("writer");
}

/// th-2o4ci2: a wall clock that stands still does not hold the map either. The
/// wait for the response head is another one, and as long as it takes.
#[test]
fn an_open_request_holds_the_map_up_for_a_moment_only_when_the_wall_clock_stands_still() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let host = [("Host", &b"shop.example"[..])];
    let post = |target, head| flow(request("POST", target, &host, None), head);
    let answer = || Some(response(200, "text/plain"));
    let slow = store_open(&tx, &post("/slow", None));
    let open = store_open(&tx, &post("/open", answer()));
    store(&tx, &get("/after/1", 200));
    committed(&writer);

    let mut builder = Builder::open_read(&dir).expect("builder");
    let limits = FollowerConfig::default().limits();
    let start = Instant::now();
    // The wall clock reads the same at every look.
    let now = T0 + Duration::from_secs(1);
    let mut look = |after: Duration| {
        let tick = start + after;
        let (batch, _) = builder.build(None, limits, now, tick).expect("build");
        ((batch.folded, batch.waiting_on), batch)
    };
    let short = Duration::from_millis(1);
    let nearly = PATIENCE.saturating_sub(short);
    // No response head yet: no patience ends that wait.
    for after in [Duration::ZERO, PATIENCE * 3] {
        assert_eq!(look(after).0, (0, Some(slow.0)), "{after:?}");
    }
    let head = MessageHead::from_response(slow, MessageKind::Response, &response(200, "a/b"));
    send(&tx, Record::Head(Box::new(head)));
    committed(&writer);
    // Nor was any of it used up by then: its request has its time from here.
    let head_in = PATIENCE * 4;
    assert_eq!(look(head_in).0, (0, Some(slow.0)));
    assert_eq!(look(head_in + nearly).0, (0, Some(slow.0)));
    // Then the next one has its own, and what stands behind it is folded.
    let next = head_in + PATIENCE;
    let (told, batch) = look(next);
    assert_eq!(told, (1, Some(open.0)));
    writer.shutdown().expect("writer");
    let mut conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
    apply_batch(&mut conn, &batch).expect("apply");
    assert_eq!(look(next + nearly).0, (0, Some(open.0)));
    assert_eq!(look(next + PATIENCE).0, (2, None));
}

#[test]
fn a_flow_held_at_intercept_never_stalls_the_site_map_and_is_counted_once() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    store(&tx, &get("/before/1", 200));
    // Flow N: its request is held at intercept (no response).
    let held = store_open(
        &tx,
        &flow(
            request("GET", "/held/7?x=1", &[("Host", b"shop.example")], None),
            None,
        ),
    );
    let mut update = crate::record::FlowUpdate::new(held);
    update.state = Some(FlowState::Intercepted);
    send(&tx, Record::FlowUpdate(Box::new(update)));
    for i in 0..5 {
        store(&tx, &get(&format!("/after/{i}"), 200));
    }
    let follower = start_follower(&dir, &acquired, &writer, fast());
    let mut named_held = false;
    wait_for("folded past the held flow", Duration::from_secs(30), || {
        let s = follower.status();
        named_held |= s.waiting_on == Some(held.0);
        s.watermark >= held.0 + 5 && s.state == FollowerState::CaughtUp
    });
    assert!(!named_held, "waiting_on named a held flow");
    {
        let conn = open_read(&dir).expect("read");
        let state: String = conn
            .query_row(
                "SELECT state FROM flows WHERE id = ?1",
                [i64_of(held.0)],
                |r| r.get(0),
            )
            .expect("state");
        assert_eq!(state, "intercepted", "still held while folded");
        let node = nodes(&conn, &NodeQuery::default())
            .expect("nodes")
            .into_iter()
            .find(|n| n.template == "/held/{id}")
            .expect("held node");
        assert_eq!(node.count, 1);
        assert!(node.statuses.is_empty(), "no status for a held flow");
        let x = params(
            &conn,
            &ParamQuery {
                node: Some(node.id),
                name: Some("x"),
                ..ParamQuery::default()
            },
        )
        .expect("params");
        assert_eq!(x.len(), 1, "its parameters are folded");
    }
    // Released: the response arrives and the flow completes.
    send(
        &tx,
        Record::Head(Box::new(MessageHead::from_response(
            held,
            MessageKind::Response,
            &response(200, "application/json"),
        ))),
    );
    finish(&tx, held, FlowState::Complete, None);
    store(&tx, &get("/held/8?x=2", 200));
    drain(&writer, &follower);
    assert_ne!(follower.status().waiting_on, Some(held.0));
    follower.shutdown();
    writer.shutdown().expect("writer");
    let conn = open_read(&dir).expect("read");
    let node = nodes(&conn, &NodeQuery::default())
        .expect("nodes")
        .into_iter()
        .find(|n| n.template == "/held/{id}")
        .expect("held node");
    assert_eq!(node.count, 2, "the released flow is not counted again");
    assert_eq!(
        node.statuses,
        BTreeMap::from([(200, 1)]),
        "only the later flow's status: the held one was folded without it"
    );
    assert_eq!(count(&conn, "SELECT sum(count) FROM sitemap_nodes"), 8);
}

#[test]
fn two_graphql_operations_at_one_path_are_two_nodes_each_with_its_operation() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let gql = |body: &[u8]| {
        flow(
            request(
                "POST",
                "/graphql",
                &[
                    ("Host", b"shop.example"),
                    ("Content-Type", b"application/json"),
                ],
                Some(body.to_vec()),
            ),
            Some(response(200, "application/json")),
        )
    };
    store(
        &tx,
        &gql(br#"{"operationName":"Feed","query":"query Feed { feed { id } }","variables":{"first":10}}"#),
    );
    store(
        &tx,
        &gql(br#"{"operationName":"Profile","query":"query Profile { me { id } }","variables":{"first":10}}"#),
    );
    store(
        &tx,
        &gql(br#"{"variables":{"first":99},"query":"query Feed { feed { id name } }","operationName":"Feed"}"#),
    );
    store(&tx, &get("/plain", 200));
    let follower = start_follower(&dir, &acquired, &writer, fast());
    drain(&writer, &follower);
    follower.shutdown();
    writer.shutdown().expect("writer");
    let conn = open_read(&dir).expect("read");
    let mut seen: Vec<(String, Option<String>, u64)> = nodes(&conn, &NodeQuery::default())
        .expect("nodes")
        .into_iter()
        .map(|n| (n.template, n.operation, n.count))
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        [
            ("/graphql".to_owned(), Some("Feed".to_owned()), 2),
            ("/graphql".to_owned(), Some("Profile".to_owned()), 1),
            ("/plain".to_owned(), None, 1),
        ]
    );
    let stored: Vec<Option<String>> = conn
        .prepare("SELECT operation FROM sitemap_nodes ORDER BY id")
        .expect("prepare")
        .query_map([], |r| r.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(
        stored,
        [Some("Feed".to_owned()), Some("Profile".to_owned()), None]
    );
}

/// bn-2nui7: a node keeps the root fields its requests selected, the union
/// over its flows, whatever the operation is called.
#[test]
fn a_graphql_node_keeps_the_root_fields_its_requests_selected() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    let gql = |body: &[u8]| {
        flow(
            request(
                "POST",
                "/graphql",
                &[
                    ("Host", b"shop.example"),
                    ("Content-Type", b"application/json"),
                ],
                Some(body.to_vec()),
            ),
            Some(response(200, "application/json")),
        )
    };
    // The operation is named `user`; it selects `health`.
    store(
        &tx,
        &gql(br#"{"operationName":"user","query":"query user { health }"}"#),
    );
    // The same operation name, another selection: the node's list grows.
    store(
        &tx,
        &gql(br#"{"operationName":"user","query":"query user { status }"}"#),
    );
    // Anonymous requests: one node with no operation name.
    store(&tx, &gql(br#"{"query":"{ user }"}"#));
    store(&tx, &gql(br#"{"query":"mutation { user }"}"#));
    store(&tx, &get("/plain", 200));
    let follower = start_follower(&dir, &acquired, &writer, fast());
    drain(&writer, &follower);
    follower.shutdown();
    writer.shutdown().expect("writer");
    let conn = open_read(&dir).expect("read");
    let stored: Vec<(Option<String>, Option<String>)> = conn
        .prepare("SELECT operation, graphql_fields FROM sitemap_nodes ORDER BY id")
        .expect("prepare")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(
        stored,
        [
            (
                Some("user".to_owned()),
                Some(r#"["query health","query status"]"#.to_owned())
            ),
            (None, Some(r#"["mutation user","query user"]"#.to_owned())),
            (None, None),
        ]
    );
}

#[test]
fn a_busy_job_slot_is_waited_for() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    store(&writer.sender(), &get("/x/1", 200));
    // Hold the writer in a job while the follower starts: its work waits.
    let (release, wait_release) = std::sync::mpsc::channel::<()>();
    let job = WriterJob::no_flow_change(move |_: &mut Connection, _| {
        let _ = wait_release.recv_timeout(Duration::from_secs(30));
    });
    writer.request_job(job).map_err(|(e, _)| e).expect("job");
    // Not `start_follower`: it would wait for the writer this test holds.
    let follower =
        Follower::start(&dir, &acquired.lock, writer.sender(), no_scope, fast()).expect("follower");
    std::thread::sleep(Duration::from_millis(50));
    drop(release);
    drain(&writer, &follower);
    follower.shutdown();
    writer.shutdown().expect("writer");
    assert_eq!(
        count(
            &open_read(&dir).expect("read"),
            "SELECT count(*) FROM sitemap_nodes"
        ),
        1
    );
}

/// Polls `future` until it is ready, parked between wake-ups (never a
/// sleep); a hang guard of 30 s.
fn block_on<F: Future>(future: F) -> F::Output {
    struct Unpark(std::thread::Thread);
    impl std::task::Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let mut future = std::pin::pin!(future);
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
        assert!(Instant::now() < deadline, "the wait never ended");
        std::thread::park_timeout(Duration::from_secs(1));
    }
}

/// bn-1ohf: with the writer held in a job, the follower cannot apply its
/// batch, so the watermark stays behind the newest flow and
/// [`Progress::reached`] is pending (no timing: the writer is held until the
/// test lets go). Once the writer goes on, the same future resolves true, and
/// a follower that ends first resolves it false.
#[test]
fn progress_waits_for_the_watermark_and_ends_false_when_the_follower_ends() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    store(&writer.sender(), &get("/x/1", 200));
    wait_for("writer commit", Duration::from_secs(30), || {
        let s = writer.stats();
        s.queued_records == 0 && s.oldest_uncommitted.is_none()
    });
    let (release, wait_release) = std::sync::mpsc::channel::<()>();
    let job = WriterJob::no_flow_change(move |_: &mut Connection, _| {
        let _ = wait_release.recv_timeout(Duration::from_secs(30));
    });
    writer.request_job(job).map_err(|(e, _)| e).expect("job");
    let follower = start_follower(&dir, &acquired, &writer, fast());
    let progress = follower.progress();
    let newest = newest_flow(&open_read(&dir).expect("read")).expect("newest");
    assert!(newest > 0);

    let mut held = std::pin::pin!(progress.reached(newest));
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(held.as_mut().poll(&mut cx), Poll::Pending);
    assert!(progress.watermark() < newest, "the batch cannot be applied");
    assert_eq!(
        count(
            &open_read(&dir).expect("read"),
            "SELECT count(*) FROM sitemap_nodes"
        ),
        0,
        "the site map is behind the writer"
    );

    release.send(()).expect("release the writer");
    assert!(block_on(held), "the watermark reached the newest flow");
    assert!(progress.watermark() >= newest);

    // A flow that will never be folded: the follower ends first.
    follower.shutdown();
    assert!(!block_on(progress.reached(newest + 1_000)));
    writer.shutdown().expect("writer");
}

// ---------------------------------------------------------------------------
// Measurement (acceptance: capture throughput with the follower on, recorded
// and not asserted on wall time).

/// A project for an ignored measurement: under the workspace `target/` (on
/// disk), not in `/tmp`, which is RAM with a quota. Removed on drop.
fn bench_project() -> (tempfile::TempDir, ProjectDir, Acquired) {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/sitemap-bench");
    std::fs::create_dir_all(root).expect("bench dir");
    let tmp = tempfile::tempdir_in(root).expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("bench").expect("acquire");
    (tmp, dir, acquired)
}

/// 8 sender threads x `per_thread` flows (over 200 shapes, a query and a
/// form body each) through the writer, with or without the follower.
/// Returns flows/s of capture and, with the follower, the time it took to
/// catch up after capture stopped.
fn capture_rate(per_thread: usize, with_follower: bool) -> (f64, Duration, Option<FollowerStatus>) {
    let (_tmp, dir, acquired) = bench_project();
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        WriterConfig::default(),
        BlobConfig::default(),
    )
    .expect("start");
    let follower = with_follower.then(|| {
        Follower::start(
            &dir,
            &acquired.lock,
            writer.sender(),
            no_scope,
            FollowerConfig::default(),
        )
        .expect("follower")
    });
    let threads = 8;
    let started = Instant::now();
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let tx = writer.sender();
            std::thread::spawn(move || {
                for i in 0..per_thread {
                    store(&tx, &shaped((t * per_thread + i) % 200 * 7 + i % 7));
                }
            })
        })
        .collect();
    for h in handles {
        h.join().expect("join");
    }
    wait_for("commit", Duration::from_secs(600), || {
        let s = writer.stats();
        s.queued_records == 0 && s.oldest_uncommitted.is_none()
    });
    let elapsed = started.elapsed();
    let (drained, status) = follower.as_ref().map_or((Duration::ZERO, None), |f| {
        let t = Instant::now();
        drain(&writer, f);
        (t.elapsed(), Some(f.status()))
    });
    drop(follower);
    drop(writer);
    #[allow(clippy::cast_precision_loss)] // reason: a printed rate
    let rate = (threads * per_thread) as f64 / elapsed.as_secs_f64();
    (rate, drained, status)
}

/// Capture throughput with and without the follower (release mode):
/// `cargo test -p teapot-store --release --lib -- --ignored
/// sitemap::tests::throughput --nocapture`.
#[test]
#[ignore = "measurement; run in release mode"]
fn throughput_with_and_without_the_follower() {
    let per_thread = 1_500;
    let mut without = Vec::new();
    let mut with = Vec::new();
    for _ in 0..5 {
        without.push(capture_rate(per_thread, false).0);
        let (rate, drained, status) = capture_rate(per_thread, true);
        let s = status.expect("status");
        println!(
            "  with follower: {rate:.0} flows/s; caught up {:.2}s later; {} batches \
             (last {:?}, max {:?}, writer time {:?}), {} deferred",
            drained.as_secs_f64(),
            s.batches,
            s.last_batch,
            s.max_batch,
            s.writer_time,
            s.deferred,
        );
        with.push(rate);
    }
    let best = |runs: &[f64]| runs.iter().copied().fold(0.0, f64::max);
    println!("  without: {without:.0?}");
    println!(
        "best without {:.0} flows/s, best with {:.0} flows/s ({:+.1} %)",
        best(&without),
        best(&with),
        (best(&with) / best(&without) - 1.0) * 100.0
    );
}

// ---------------------------------------------------------------------------
// The inventory by name (bn-9y70).

#[test]
fn parameter_groups_add_up_over_nodes_in_a_fixed_order_and_page() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let tx = writer.sender();
    for target in ["/a?id=1", "/a?id=2", "/b?id=3", "/b?other=x"] {
        store(&tx, &get(target, 200));
    }
    let follower = start_follower(&dir, &acquired, &writer, fast());
    drain(&writer, &follower);
    follower.shutdown();
    writer.shutdown().expect("writer");

    let conn = open_read(&dir).expect("read");
    let all = param_groups(&conn, &GroupQuery::default()).expect("groups");
    let names: Vec<(&str, &str, u64, u64)> = all
        .iter()
        .map(|g| (g.location.as_str(), g.name.as_str(), g.count, g.nodes))
        .collect();
    assert_eq!(names, [("query", "id", 3, 2), ("query", "other", 1, 1)]);
    // The busiest node is the example, and its samples come first.
    assert_eq!(all[0].example.template, "/a");
    assert_eq!(all[0].samples, ["1", "2", "3"]);
    assert!(all[0].first_flow.is_some());

    let one = |query: GroupQuery<'_>| param_groups(&conn, &query).expect("groups");
    let page = |limit, offset| {
        one(GroupQuery {
            limit,
            offset,
            ..GroupQuery::default()
        })
    };
    assert_eq!(page(1, 0).len(), 1);
    assert_eq!(page(1, 1)[0].name, "other");
    assert_eq!(page(1, 2).len(), 0);
    let matching = one(GroupQuery {
        name_contains: Some("OTH"),
        ..GroupQuery::default()
    });
    assert_eq!(matching.len(), 1, "a part of the name, no case");
    let host = |host| {
        one(GroupQuery {
            host: Some(host),
            ..GroupQuery::default()
        })
    };
    assert_eq!(host("SHOP.example").len(), 2, "no case");
    assert_eq!(host("elsewhere.test").len(), 0);
    let cookies = one(GroupQuery {
        location: Some(Location::Cookie),
        ..GroupQuery::default()
    });
    assert_eq!(cookies.len(), 0);
    // Wildcard characters are text.
    let percent = one(GroupQuery {
        name_contains: Some("%"),
        ..GroupQuery::default()
    });
    assert_eq!(percent.len(), 0);
}

/// The page's groups before bn-22fg: always joined to the nodes, whatever
/// the query asks.
const HEADS_BEFORE: &str = "SELECT p.location, p.name, sum(p.count), count(*) \
     FROM params AS p JOIN sitemap_nodes AS n ON n.id = p.node \
     WHERE (?1 IS NULL OR n.host = ?1) AND (?2 IS NULL OR p.location = ?2) \
     AND (?3 IS NULL OR instr(lower(p.name), ?3) > 0) \
     GROUP BY p.location, p.name \
     ORDER BY sum(p.count) DESC, p.location, p.name LIMIT ?4 OFFSET ?5";

/// A project of parameters written straight into the tables: nodes on three
/// hosts, parameters of every location over them, equal counts to exercise
/// the tie order.
fn params_project() -> (tempfile::TempDir, Connection) {
    let (tmp, dir, acquired) = project();
    let conn = crate::open::open_write(&dir, &acquired.lock).expect("write");
    let hosts = ["a.test", "B.test", "c.test"];
    for n in 0..9_i64 {
        conn.execute(
            "INSERT INTO sitemap_nodes (id, shape_key, scheme, host, port, method, template) \
             VALUES (?1, ?2, 'https', ?3, 443, 'GET', ?4)",
            rusqlite::params![
                n + 1,
                format!("s1-{n:032x}"),
                hosts[usize::try_from(n).expect("small") % 3],
                format!("/p{n}")
            ],
        )
        .expect("node");
        for location in ["query", "form", "json", "cookie"] {
            for name in ["id", "Token", "page", "q"] {
                let count = 1 + (n + i64::try_from(name.len()).expect("small")) % 4;
                conn.execute(
                    "INSERT OR IGNORE INTO params (node, location, name, count, samples) \
                     VALUES (?1, ?2, ?3, ?4, '[]')",
                    rusqlite::params![n + 1, location, name, count],
                )
                .expect("param");
            }
        }
    }
    (tmp, conn)
}

/// bn-22fg: with no `--host` the groups are read from the covering index
/// `params_group` alone (no join, no scan of `params_name`), and the groups
/// are what the always-joined query gave, for every filter and page.
#[test]
fn parameter_groups_without_a_host_read_the_covering_index_and_equal_the_joined_query() {
    let (_tmp, conn) = params_project();
    let explain = |sql: &str| {
        let mut stmt = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .expect("explain");
        stmt.query_map(
            rusqlite::params![
                None::<String>,
                None::<String>,
                None::<String>,
                50_i64,
                0_i64
            ],
            |r| r.get::<_, String>(3),
        )
        .expect("plan")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("rows")
        .join("\n")
    };
    let plain = explain(HEADS_PLAIN);
    assert!(
        plain.contains("USING COVERING INDEX params_group"),
        "{plain}"
    );
    assert!(!plain.contains("sitemap_nodes"), "{plain}");
    assert!(!plain.contains("params_name"), "{plain}");
    assert!(!plain.contains("TEMP B-TREE FOR GROUP BY"), "{plain}");
    // The shipped query joins and does not read the covering index.
    let joined = explain(HEADS_BEFORE);
    assert!(joined.contains("SEARCH n "), "{joined}");

    let heads = |query: &GroupQuery<'_>| -> Vec<(String, String, u64, u64)> {
        param_groups(&conn, query)
            .expect("groups")
            .into_iter()
            .map(|g| (g.location, g.name, g.count, g.nodes))
            .collect()
    };
    let before = |query: &GroupQuery<'_>| -> Vec<(String, String, u64, u64)> {
        let mut stmt = conn.prepare(HEADS_BEFORE).expect("prepare");
        stmt.query_map(
            rusqlite::params![
                query.host.map(str::to_ascii_lowercase),
                query.location.map(Location::as_str),
                query.name_contains.map(str::to_ascii_lowercase),
                limit_of(query.limit),
                limit_of(query.offset)
            ],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    u64_of(r.get(2)?),
                    u64_of(r.get(3)?),
                ))
            },
        )
        .expect("rows")
        .collect::<rusqlite::Result<_>>()
        .expect("rows")
    };
    let mut compared = 0;
    for host in [None, Some("a.test"), Some("B.TEST"), Some("none.test")] {
        for location in [None, Some(Location::Query), Some(Location::Cookie)] {
            for name_contains in [None, Some("TOK"), Some("zz")] {
                for (limit, offset) in [(50, 0), (3, 0), (3, 5), (1, 15), (50, 100)] {
                    let query = GroupQuery {
                        host,
                        location,
                        name_contains,
                        limit,
                        offset,
                    };
                    let want = before(&query);
                    assert_eq!(heads(&query), want, "{query:?}");
                    compared += usize::from(!want.is_empty());
                }
            }
        }
    }
    assert!(compared > 30, "{compared}");
}

/// bn-ybs6: the read side of `sitemap show`: hosts with their scope tallies,
/// nodes in tree order (a path before the paths below it, whole segments
/// compared), a subtree by path, and nodes by id.
#[test]
#[allow(clippy::too_many_lines, reason = "one fixture read three ways")]
fn the_tree_walk_reads_hosts_and_nodes_in_tree_order() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let conn = crate::open::open_write(&dir, &acquired.lock).expect("write");
    let add = |host: &str, template: &str, method: &str, scope: Option<i64>| {
        let key = format!("s1-{host}-{template}-{method}");
        conn.execute(
            "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template, in_scope) \
             VALUES (?1, 'https', ?2, 443, ?3, ?4, ?5)",
            rusqlite::params![key, host, method, template, scope],
        )
        .expect("node");
    };
    for t in [
        "/a-b",
        "/a/{id}.json",
        "/a/b",
        "/a",
        "/ax",
        "/",
        "/a/{id}/x",
        "/a/{id}",
    ] {
        add("one.test", t, "GET", Some(1));
    }
    add("one.test", "/a", "POST", Some(0));
    add("two.test", "/z", "GET", None);
    add("two.test", "/y", "GET", Some(0));
    drop(conn);
    drop(writer);
    let read = open_read(&dir).expect("read");

    let mut hosts = Vec::new();
    visit_hosts(&read, None, &mut |h| {
        hosts.push(h);
        true
    })
    .expect("hosts");
    let tallies: Vec<_> = hosts
        .iter()
        .map(|h| (h.host.as_str(), h.nodes, h.in_scope, h.out_of_scope))
        .collect();
    assert_eq!(tallies, [("one.test", 9, 8, 1), ("two.test", 2, 0, 1)]);
    let mut only = Vec::new();
    visit_hosts(&read, Some("TWO.test"), &mut |h| {
        only.push(h.host);
        true
    })
    .expect("one host");
    assert_eq!(only, ["two.test"]);

    let walk = |path: Option<&str>| {
        let mut seen = Vec::new();
        let under = Under {
            scheme: "https",
            host: "one.test",
            port: 443,
            path,
        };
        visit_tree_order(&read, &under, &mut |s| {
            seen.push(format!("{} {}", s.method, s.template));
            true
        })
        .expect("walk");
        seen
    };
    assert_eq!(
        walk(None),
        [
            "GET /",
            "GET /a",
            "POST /a",
            "GET /a/b",
            "GET /a/{id}",
            "GET /a/{id}/x",
            "GET /a/{id}.json",
            "GET /a-b",
            "GET /ax"
        ]
    );
    // A subtree is the path and what is below it, never a longer name.
    assert_eq!(
        walk(Some("/a")),
        [
            "GET /a",
            "POST /a",
            "GET /a/b",
            "GET /a/{id}",
            "GET /a/{id}/x",
            "GET /a/{id}.json"
        ]
    );
    assert_eq!(walk(Some("/a/")).len(), 6);
    assert_eq!(walk(Some("/")).len(), 9);
    assert_eq!(walk(Some("/nothing")).len(), 0);
    // A visitor that says stop ends the walk.
    let under = Under {
        scheme: "https",
        host: "one.test",
        port: 443,
        path: None,
    };
    let mut n = 0;
    visit_tree_order(&read, &under, &mut |_| {
        n += 1;
        false
    })
    .expect("stopped walk");
    assert_eq!(n, 1);

    let ids = [1, 3, 99_999];
    let mut got: Vec<i64> = nodes_by_ids(&read, &ids)
        .expect("by ids")
        .iter()
        .map(|n| n.id)
        .collect();
    got.sort_unstable();
    assert_eq!(got, [1, 3]);
    assert_eq!(nodes_by_ids(&read, &[]).expect("none").len(), 0);
}

/// bn-2ema: a probe node is one only scan and fuzz requests reached, with no
/// answer below 400; the walk's SQL and [`Node::is_probe`] say the same.
#[test]
fn a_probe_node_is_scan_or_fuzz_only_with_no_answer_below_400() {
    let (_tmp, dir, acquired) = project();
    let writer = start_writer(&dir, &acquired);
    let conn = crate::open::open_write(&dir, &acquired.lock).expect("write");
    let cases: [(&str, &str, &str, bool); 9] = [
        ("/a", r#"["scan"]"#, r#"{"404":2}"#, true),
        ("/b", r#"["fuzz","scan"]"#, r#"{"400":1,"500":1}"#, true),
        // Refused or blocked only: no answer at all.
        ("/c", r#"["scan"]"#, "{}", true),
        // Another origin reached it.
        ("/d", r#"["proxy","scan"]"#, r#"{"404":1}"#, false),
        ("/e", r#"["crawl"]"#, r#"{"404":1}"#, false),
        // A probe got an answer below 400: it found something.
        ("/f", r#"["scan"]"#, r#"{"200":1,"404":3}"#, false),
        ("/g", r#"["fuzz"]"#, r#"{"302":1}"#, false),
        // No origin recorded: never hidden.
        ("/h", "[]", "{}", false),
        ("/i", r#"["minimise"]"#, r#"{"404":1}"#, false),
    ];
    for (template, origins, statuses, _) in cases {
        conn.execute(
            "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template, \
             origins, statuses) VALUES (?1, 'https', 'one.test', 443, 'GET', ?2, ?3, ?4)",
            rusqlite::params![format!("s1-{template}"), template, origins, statuses],
        )
        .expect("node");
    }
    drop(conn);
    drop(writer);
    let read = open_read(&dir).expect("read");
    let mut slots = Vec::new();
    let under = Under {
        scheme: "https",
        host: "one.test",
        port: 443,
        path: None,
    };
    visit_tree_order(&read, &under, &mut |s| {
        slots.push(s);
        true
    })
    .expect("walk");
    let ids: Vec<i64> = slots.iter().map(|s| s.id).collect();
    let nodes = nodes_by_ids(&read, &ids).expect("nodes");
    for (template, _, _, probe) in cases {
        let slot = slots.iter().find(|s| s.template == template).expect("slot");
        assert_eq!(slot.probe, probe, "the walk, {template}");
        let node = nodes.iter().find(|n| n.id == slot.id).expect("node");
        assert_eq!(node.is_probe(), probe, "the node, {template}");
    }
}
