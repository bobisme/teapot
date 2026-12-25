//! Unit tests of the flows handlers that need no engine: flows go in through
//! the real store writer, the handlers read them back through the offline
//! registry (as the CLI runs them with no engine), and `flows tail` runs over
//! a bus built here so its gaps are deterministic.

use std::collections::BTreeMap;
use std::future::Future;
use std::os::unix::fs::PermissionsExt as _;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::registry::{
    Client, ClientKind, CollectItems, CommandError, Envelope, ErrorClass, Request as CommandRequest,
};
use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Response, ResponseRepresentation, Scheme, StatusLine,
    Timing, UpstreamBackend, WireBytes,
};
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::queue::Sender;
use teapot_store::record::{
    Annotation, AnnotationChange, BodyEnd, FlowEnd, FlowStart, MessageDone, MessageHead,
    MessageKind, Record,
};
use teapot_store::writer::{Writer, WriterConfig};
use time::OffsetDateTime;

use super::*;
use crate::capture::bus::{BusConfig, EventBus, FlowRef, FlowTransition};
use crate::commands::offline_registry;
use crate::obs::counters::Counters;

// ---- Executor -------------------------------------------------------------------

struct ThreadWaker(Thread);

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
        thread::park_timeout(Duration::from_millis(50));
    }
}

// ---- Store ----------------------------------------------------------------------

const T0: OffsetDateTime = time::macros::datetime!(2026-11-19 10:00:00 UTC);

pub struct Project {
    tmp: tempfile::TempDir,
    dir: ProjectDir,
    acquired: Acquired,
    writer: Writer,
}

impl Project {
    pub fn new() -> Self {
        Self::with_batch_window(Duration::from_millis(5))
    }

    /// bn-1yqm: the project with its writer stopped and its lock let go,
    /// so an offline command may write it.
    pub fn release(self) -> tempfile::TempDir {
        self.committed();
        self.writer.shutdown().expect("shutdown");
        drop(self.acquired);
        self.tmp
    }

    /// A writer that commits a lone record `window` after it was queued.
    fn with_batch_window(window: Duration) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("test").expect("acquire");
        let config = WriterConfig {
            batch_window: window,
            checkpoint_interval: Duration::from_millis(20),
            ..WriterConfig::default()
        };
        let writer = Writer::start(
            &dir,
            &acquired.lock,
            config,
            teapot_store::blob::BlobConfig::default(),
        )
        .expect("writer");
        Self {
            tmp,
            dir,
            acquired,
            writer,
        }
    }

    pub fn store(&self, flow: &Flow) -> FlowId {
        let id = store(&self.writer.sender(), flow);
        self.committed();
        id
    }

    pub fn committed(&self) {
        // A hang guard of about 60 s (30,000 sleeps of 2 ms), not a
        // performance bound; counted, since engine sources read no clock.
        for _ in 0..30_000 {
            let s = self.writer.stats();
            if s.queued_records == 0 && s.oldest_uncommitted.is_none() {
                return;
            }
            thread::sleep(Duration::from_millis(2));
        }
        panic!("the writer did not commit");
    }

    /// bn-31z5n: the answer of flow `id` ends in `state`, with `body` when it
    /// came.
    pub fn end_answer(&self, id: FlowId, body: Option<&[u8]>, state: FlowState) {
        let tx = self.sender();
        if let Some(body) = body {
            let body = Body::complete_bytes(body.to_vec());
            let end =
                BodyEnd::from_body(id, MessageKind::Response, &body, None, None).expect("body");
            tx.send_blocking(Record::Body(Box::new(end))).expect("send");
        }
        tx.send_blocking(Record::FlowEnd(FlowEnd {
            flow: id,
            state,
            ended_at: T0 + time::Duration::seconds(1),
            error: None,
            tunnel: None,
        }))
        .expect("send");
        self.committed();
    }

    pub fn offline(&self) -> Offline {
        Offline::new(Some(self.tmp.path().to_owned()))
    }

    /// The writer's queue, to send a flow's later records (bn-1645: a body
    /// that arrives after a search).
    pub fn sender(&self) -> Sender {
        self.writer.sender()
    }

    fn reader(&self) -> FlowReader {
        FlowReader::open(&self.dir).expect("reader")
    }

    /// Runs a command through the offline registry, as the CLI does.
    fn invoke(&self, command: &str, args: Value) -> Result<Envelope, CommandError> {
        let registry = offline_registry(Some(self.tmp.path().to_owned())).expect("registry");
        let request = CommandRequest::new(command, args, Client::new(ClientKind::Cli), T0);
        block_on(registry.invoke(&self.offline(), &request, &mut CollectItems::default()))
    }
}

fn send(tx: &Sender, record: Record) {
    tx.send_blocking(record).expect("send");
}

/// Writes `flow` as the capture path would.
fn store(tx: &Sender, flow: &Flow) -> FlowId {
    let id = tx
        .start_flow_blocking(FlowStart::from_flow(flow))
        .expect("start");
    for tag in &flow.annotations.tags {
        send(
            tx,
            Record::Annotate(Annotation {
                flow: id,
                change: AnnotationChange::AddTag(tag.clone()),
            }),
        );
    }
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
        let end = BodyEnd::from_body(id, MessageKind::Request, body, req.timing.body_done, None)
            .expect("body");
        send(tx, Record::Body(Box::new(end)));
    }
    if let Some(sent) = &flow.request_sent {
        send(
            tx,
            Record::Head(Box::new(MessageHead::from_request(
                id,
                MessageKind::RequestSent,
                sent,
            ))),
        );
        if let Some(body) = &sent.body {
            let end = BodyEnd::from_body(
                id,
                MessageKind::RequestSent,
                body,
                sent.timing.body_done,
                None,
            )
            .expect("sent body");
            send(tx, Record::Body(Box::new(end)));
        }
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
                BodyEnd::from_body(id, MessageKind::Response, body, res.timing.body_done, None)
                    .expect("body");
            send(tx, Record::Body(Box::new(end)));
        } else if let Some(done_at) = res.timing.body_done {
            send(
                tx,
                Record::MessageDone(MessageDone {
                    flow: id,
                    kind: MessageKind::Response,
                    done_at,
                }),
            );
        }
    }
    if flow.state.is_final() {
        send(
            tx,
            Record::FlowEnd(FlowEnd {
                flow: id,
                state: flow.state,
                ended_at: flow.request.timing.start + time::Duration::seconds(1),
                error: flow.error.clone(),
                tunnel: None,
            }),
        );
    }
    id
}

struct Spec<'a> {
    host: &'a str,
    path: &'a [u8],
    method: &'a [u8],
    status: u16,
    request_headers: Vec<(Vec<u8>, Vec<u8>)>,
    response_headers: Vec<(Vec<u8>, Vec<u8>)>,
    body: Option<Body>,
    state: FlowState,
}

impl Default for Spec<'_> {
    fn default() -> Self {
        Self {
            host: "app.example.test",
            path: b"/",
            method: b"GET",
            status: 200,
            request_headers: vec![(b"host".to_vec(), b"app.example.test".to_vec())],
            response_headers: vec![(b"content-type".to_vec(), b"text/plain".to_vec())],
            body: Some(Body::complete_bytes(b"hello\n".to_vec())),
            state: FlowState::Complete,
        }
    }
}

fn headers(pairs: &[(Vec<u8>, Vec<u8>)]) -> Headers {
    let mut h = Headers::default();
    for (n, v) in pairs {
        h.push(n.clone(), v.clone());
    }
    h
}

fn flow(spec: Spec<'_>) -> Flow {
    let start = Timing::starting(T0);
    let mut res_timing = Timing::starting(T0);
    res_timing.body_done = Some(T0 + time::Duration::milliseconds(83));
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(0),
        state: spec.state,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Originated,
        destination: Some(Destination {
            scheme: Scheme::Http,
            host: spec.host.to_owned(),
            port: 80,
        }),
        connection: ConnectionFacts::default(),
        request: Request {
            line: Some(RequestLine {
                method: WireBytes(spec.method.to_vec()),
                target: WireBytes(spec.path.to_vec()),
                version: HttpVersion::Http11,
            }),
            headers: headers(&spec.request_headers),
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: start,
        },
        request_sent: None,
        response: Some(Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status: spec.status,
                reason: WireBytes(b"OK".to_vec()),
            }),
            headers: headers(&spec.response_headers),
            body: spec.body,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: res_timing,
        }),
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

pub fn plain(path: &str, status: u16) -> Flow {
    flow(Spec {
        path: path.as_bytes(),
        status,
        ..Spec::default()
    })
}

/// bn-31z5n: a flow whose response head is there and whose body is not yet.
pub fn open_answer(path: &str, content_type: &str) -> Flow {
    let mut flow = plain(path, 200);
    flow.state = FlowState::Live;
    let response = flow.response.as_mut().expect("a response");
    response.headers = Headers::default();
    response
        .headers
        .push(b"content-type".to_vec(), content_type.as_bytes().to_vec());
    response.body = None;
    response.timing.body_done = None;
    flow
}

fn ids(env: &Envelope) -> Vec<u64> {
    env.value
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| r["id"].as_u64().expect("id"))
        .collect()
}

fn advice<'a>(env: &'a Envelope, kind: &str) -> Option<&'a Advice> {
    env.advice.iter().find(|a| a.kind == kind)
}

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

/// A gzip member holding `data` in one stored deflate block.
fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff, 1];
    let len = u16::try_from(data.len()).expect("small");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&u32::try_from(data.len()).expect("len").to_le_bytes());
    out
}

// ---- list -----------------------------------------------------------------------

#[test]
fn list_rows_have_the_plan_columns_and_human_units() {
    let p = Project::new();
    let id = p.store(&flow(Spec {
        path: b"/v1/orders?x=1",
        method: b"POST",
        status: 500,
        response_headers: vec![(b"content-type".to_vec(), b"application/json".to_vec())],
        body: Some(Body::complete_bytes(vec![b'x'; 1229])),
        ..Spec::default()
    }));
    let env = p.invoke("flows.list", json!({})).expect("lists");
    let row = &env.value[0];
    assert_eq!(row["id"], id.0);
    assert_eq!(row["method"], "POST");
    assert_eq!(row["path"], "/v1/orders");
    assert_eq!(row["query"], "x=1");
    assert_eq!(row["status"], 500);
    assert_eq!(row["size"], "1.2kb");
    assert_eq!(row["length"], 1229);
    assert_eq!(row["type"], "json");
    assert_eq!(row["time"], "83ms");
    assert_eq!(row["time_ms"], 83);
    assert_eq!(
        env.advice.last().map(|a| a.message.as_str()),
        Some(format!("teapot flows show {id}").as_str())
    );
    assert!(advice(&env, "next-page").is_none(), "{:?}", env.advice);
}

/// bn-2nmj: three flows, each with one lead on it: open, dismissed, promoted
/// (rows written as the store keeps them; the lead model is the store's).
fn three_flows_with_leads(p: &Project) -> Vec<FlowId> {
    let ids: Vec<FlowId> = (0..3)
        .map(|i| p.store(&plain(&format!("/{i}"), 200)))
        .collect();
    let conn = teapot_store::open::open_write(&p.dir, &p.acquired.lock).expect("open");
    for (n, (state, flow)) in [
        ("open", ids[0]),
        ("dismissed", ids[1]),
        ("promoted", ids[2]),
    ]
    .into_iter()
    .enumerate()
    {
        conn.execute(
            "INSERT INTO leads (id, rule, merge_key, shape_key, host, port, method, template, \
             title, weight, source, state, first_at, last_at) \
             VALUES (?1, 'lead.x', ?2, 's1-a', 'app.example.test', 80, 'GET', '/', 't', 5, 'lua', \
             ?3, 1, 1)",
            rusqlite_params(n, state),
        )
        .expect("lead");
        conn.execute(
            "INSERT INTO lead_flows (lead, flow) VALUES (?1, ?2)",
            [
                i64::try_from(n).expect("n") + 1,
                i64::try_from(flow.0).expect("id"),
            ],
        )
        .expect("lead flow");
    }
    ids
}

/// The parameters of one lead row: its id, a merge key of its own, its state.
fn rusqlite_params(n: usize, state: &str) -> [String; 3] {
    [(n + 1).to_string(), format!("k{n}"), state.to_owned()]
}

/// bn-2nmj: a `flows list` row says whether an open lead is on its flow; a
/// dismissed or promoted lead does not count; `--fields` can name it.
#[test]
fn list_rows_say_whether_an_open_lead_is_on_the_flow() {
    let p = Project::new();
    let none = p.store(&plain("/none", 200));
    let env = p.invoke("flows.list", json!({})).expect("lists");
    assert_eq!(env.value[0]["has_lead"], false, "a project with no leads");
    let ids = three_flows_with_leads(&p);
    let env = p
        .invoke("flows.list", json!({"order": "oldest"}))
        .expect("lists");
    let marks: Vec<(u64, bool)> = env
        .value
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| (r["id"].as_u64().expect("id"), r["has_lead"] == true))
        .collect();
    assert_eq!(
        marks,
        vec![
            (none.0, false),
            (ids[0].0, true),
            (ids[1].0, false),
            (ids[2].0, false)
        ]
    );
    p.invoke("flows.list", json!({"fields": ["id", "has_lead"]}))
        .expect("`has_lead` is a field --fields may name");
}

/// bn-2nmj: a row of `flows tail` carries the same mark.
#[test]
fn tail_rows_say_whether_an_open_lead_is_on_the_flow() {
    let p = Project::new();
    let ids = three_flows_with_leads(&p);
    let bus = EventBus::new(BusConfig::default(), Arc::new(Counters::default()));
    let mut sub = bus.subscribe();
    for id in &ids {
        bus.publish_flow(FlowRef::Stored(*id), finished(*id), None);
    }
    let args = FlowsTailArgs {
        max: Some(3),
        recover: true,
        ..FlowsTailArgs::default()
    };
    let (_reply, items) = tail_over(&bus, &mut sub, &p, &args);
    let mut marks: Vec<(u64, bool)> = items
        .iter()
        .filter(|i| i["item"] == "flow")
        .map(|i| (i["id"].as_u64().expect("id"), i["has_lead"] == true))
        .collect();
    marks.sort_unstable();
    assert_eq!(
        marks,
        vec![(ids[0].0, true), (ids[1].0, false), (ids[2].0, false)]
    );
}

#[test]
fn human_units_read_like_the_plan() {
    assert_eq!(human_size(0), "0");
    assert_eq!(human_size(1023), "1023");
    assert_eq!(human_size(1229), "1.2kb");
    assert_eq!(human_size(5 << 20), "5.0mb");
    assert_eq!(human_time(83), "83ms");
    assert_eq!(human_time(30_000), "30s");
    assert_eq!(human_time(1_500), "1.5s");
    assert_eq!(human_time(125_000), "2m5s");
    assert_eq!(
        short_type("application/vnd.api+json; charset=utf-8"),
        "json"
    );
    assert_eq!(short_type("text/html"), "html");
    assert_eq!(short_type("image/png"), "png");
    assert_eq!(short_type("application/x-www-form-urlencoded"), "form");
}

#[test]
fn cursors_page_every_row_once_in_every_order() {
    let p = Project::new();
    let mut live = Vec::new();
    for i in 0..25_u16 {
        if i % 4 == 1 || i > 20 {
            // In flight (bn-16cu): sorted by status or time it comes after
            // every final flow, and a page that ends on it continues from the
            // store's key for it, not from its status.
            live.push(p.store(&flow(Spec {
                path: format!("/live{i}").as_bytes(),
                state: FlowState::Live,
                ..Spec::default()
            })));
        } else {
            p.store(&plain(&format!("/p{i}"), 200 + (i % 4) * 100));
        }
    }
    for (sort, order) in [
        ("id", "newest"),
        ("id", "oldest"),
        ("status", "newest"),
        ("status", "oldest"),
        ("time", "newest"),
    ] {
        let mut seen = Vec::new();
        let mut after: Option<String> = None;
        let mut pages = 0;
        loop {
            let mut args = json!({"sort": sort, "order": order, "limit": 5});
            if let Some(a) = &after {
                args["after"] = json!(a);
            }
            let env = p.invoke("flows.list", args).expect("page");
            seen.extend(ids(&env));
            pages += 1;
            assert!(pages < 20, "paging does not end");
            match advice(&env, "next-page") {
                Some(a) => {
                    after = Some(a.message.trim_start_matches("after ").to_owned());
                    let command = a.command.as_deref().expect("command");
                    assert!(command.contains("--after"), "{command}");
                    assert!(command.contains("--limit 5"), "{command}");
                }
                None => break,
            }
        }
        let mut sorted = seen.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 25, "{sort} {order}: {seen:?}");
        assert_eq!(seen.len(), 25, "{sort} {order}: a row came twice: {seen:?}");
        // 25 rows in pages of 5: the fifth page is the last, and says so.
        assert_eq!(pages, 5, "{sort} {order}");
        if sort != "id" {
            let tail: Vec<u64> = seen[seen.len() - live.len()..].to_vec();
            let mut want: Vec<u64> = live.iter().map(|id| id.0).collect();
            if order == "newest" {
                want.reverse();
            }
            assert_eq!(tail, want, "{sort} {order}: in flight last, by id");
        }
    }
}

/// bn-1y28: the TUI sorts its rows with `compare_rows`; `flows list` sorts in
/// SQL (`SortKey::sql`). The two orders are the same for flows in flight, for
/// missing values and for ties, whatever the sort and the order.
#[test]
fn the_tuis_row_order_is_the_order_of_flows_list() {
    let p = Project::new();
    for i in 0..24_u16 {
        let mut f = plain(&format!("/f{i}"), [200, 404, 500][usize::from(i % 3)]);
        // Sizes and times with ties and gaps.
        let body = vec![b'x'; usize::from(i % 4) * 10];
        if let Some(res) = f.response.as_mut() {
            res.body = (i % 5 != 0).then(|| Body::complete_bytes(body));
            res.timing.body_done = Some(T0 + time::Duration::milliseconds(i64::from(i % 6) * 20));
        }
        match i % 8 {
            // No response at all: a final flow without status, size or time.
            0 => {
                f.response = None;
                f.state = FlowState::Error;
            }
            // In flight with a response that already has every value.
            1 => f.state = FlowState::Live,
            _ => {}
        }
        p.store(&f);
    }
    store_paused(&p, "/paused");
    let env = p
        .invoke("flows.list", json!({"limit": 100}))
        .expect("every row");
    let rows: Vec<FlowRow> = env
        .value
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| serde_json::from_value(r.clone()).expect("a row"))
        .collect();
    assert_eq!(rows.len(), 25);
    assert!(rows.iter().any(|r| r.state == "intercepted"));
    for (sort, by) in [
        ("id", SortBy::Id),
        ("status", SortBy::Status),
        ("size", SortBy::Size),
        ("time", SortBy::Time),
    ] {
        for (order, how) in [("newest", Order::Newest), ("oldest", Order::Oldest)] {
            let env = p
                .invoke(
                    "flows.list",
                    json!({"sort": sort, "order": order, "limit": 100}),
                )
                .expect("sorted");
            let mut sorted = rows.clone();
            sorted.sort_by(|a, b| teapot_api::commands::flows::compare_rows(by, how, a, b));
            let want: Vec<u64> = sorted.iter().map(|r| r.id).collect();
            assert_eq!(ids(&env), want, "{sort} {order}");
        }
    }
}

#[test]
fn count_and_filters() {
    let p = Project::new();
    p.store(&plain("/a", 200));
    p.store(&plain("/b", 500));
    p.store(&plain("/c", 503));
    let env = p
        .invoke(
            "flows.list",
            json!({"filter": ["status:5xx"], "count": true}),
        )
        .expect("count");
    assert_eq!(
        env.value,
        json!({"matched": 2, "at_most": 2, "complete": true})
    );
    let env = p
        .invoke("flows.list", json!({"filter": ["status:5xx", "path:/c"]}))
        .expect("list");
    assert_eq!(ids(&env), [3]);
}

#[test]
fn a_filter_syntax_error_is_a_usage_error_with_the_column_and_the_fix() {
    let p = Project::new();
    let err = p
        .invoke("flows.list", json!({"filter": ["host:x", "stauts:500"]}))
        .expect_err("bad filter");
    assert_eq!(err.class(), ErrorClass::Usage);
    assert_eq!(err.reason(), "invalid-filter");
    let message = err.message();
    assert!(message.contains("column 8"), "{message}");
    assert!(message.contains("status"), "{message}");
    assert!(message.contains("»stauts«"), "{message}");
    assert!(!message.contains('\n'), "one line: {message}");
    assert_eq!(err.fix(), Some("teapot flows list 'host:x status:500'"));
    // Unknown --fields and bad cursors are usage errors too.
    let err = p
        .invoke("flows.list", json!({"fields": ["nope"]}))
        .expect_err("bad field");
    assert_eq!(err.reason(), "unknown-field");
    let err = p
        .invoke("flows.list", json!({"after": "x'; drop"}))
        .expect_err("bad cursor");
    assert_eq!(err.reason(), "invalid-cursor");
}

// ---- show -----------------------------------------------------------------------

#[test]
fn show_resolves_selectors_and_says_what_they_named() {
    let p = Project::new();
    p.store(&plain("/one", 200));
    let two = p.store(&plain("/two", 200));
    let env = p
        .invoke("flows.show", json!({"flow": "@last"}))
        .expect("show");
    assert_eq!(env.value["id"], two.0);
    assert_eq!(env.value["selector"], "@last");
    assert_eq!(env.value["url"], "http://app.example.test/two");
    assert_eq!(
        advice(&env, "resolved").map(|a| a.message.as_str()),
        Some(format!("@last is flow {two}").as_str())
    );
    let env = p
        .invoke("flows.show", json!({"flow": "@-2"}))
        .expect("show");
    assert_eq!(env.value["url"], "http://app.example.test/one");
    for (bad, why) in [
        ("@-9", "no-such-flow"),
        ("@sel", "needs-tui"),
        ("x", "invalid-selector"),
    ] {
        let err = p
            .invoke("flows.show", json!({"flow": bad}))
            .expect_err("refused");
        assert_eq!(err.reason(), why, "{bad}");
        assert_eq!(err.class(), ErrorClass::Usage);
    }
}

#[test]
fn show_never_presents_a_cut_or_capped_body_as_whole() {
    let p = Project::new();
    let long = p.store(&flow(Spec {
        body: Some(Body::complete_bytes(vec![b'a'; 5000])),
        ..Spec::default()
    }));
    let env = p
        .invoke(
            "flows.show",
            json!({"flow": long.0.to_string(), "max_body": 100}),
        )
        .expect("show");
    let info = &env.value["response_body_info"];
    assert_eq!(info["whole"], false);
    assert_eq!(info["shown"], 100);
    assert_eq!(info["captured"], 5000);
    assert_eq!(env.value["response_body"].as_str().map(str::len), Some(100));
    let cut = advice(&env, "body-cut").expect("a warning");
    assert!(
        cut.command
            .as_deref()
            .is_some_and(|c| c.contains("--max-body")),
        "{cut:?}"
    );
    assert_eq!(info["rest"].as_str(), cut.command.as_deref());

    // Capped at capture: whole is false even though every stored byte shows.
    let mut capped = Body::complete_bytes(vec![b'b'; 64]);
    capped.completeness = teapot_core::flow::Completeness::Truncated;
    capped.observed_len = Some(1 << 30);
    let capped = p.store(&flow(Spec {
        body: Some(capped),
        ..Spec::default()
    }));
    let env = p
        .invoke("flows.show", json!({"flow": capped.0.to_string()}))
        .expect("show");
    let info = &env.value["response_body_info"];
    assert_eq!(info["whole"], false);
    assert_eq!(info["capture"], "truncated");
    assert!(advice(&env, "body-truncated").is_some(), "{:?}", env.advice);

    // A whole body is whole.
    let whole = p.store(&plain("/whole", 200));
    let env = p
        .invoke("flows.show", json!({"flow": whole.0.to_string()}))
        .expect("show");
    assert_eq!(env.value["response_body_info"]["whole"], true);
    assert_eq!(env.value["response_body"], "hello\n");
}

#[test]
fn show_leaves_binary_bodies_out_unless_asked_and_then_gives_base64() {
    let p = Project::new();
    let png = [&b"\x89PNG\r\n\x1a\n"[..], &[0_u8; 32]].concat();
    let id = p.store(&flow(Spec {
        response_headers: vec![(b"content-type".to_vec(), b"image/png".to_vec())],
        body: Some(Body::complete_bytes(png.clone())),
        ..Spec::default()
    }));
    let env = p
        .invoke("flows.show", json!({"flow": id.0.to_string()}))
        .expect("show");
    assert!(env.value.get("response_body").is_none());
    assert!(env.value.get("response_body_base64").is_none());
    let info = &env.value["response_body_info"];
    assert_eq!(info["binary"], true);
    assert_eq!(info["whole"], false);
    assert!(info["omitted"].is_string());
    let env = p
        .invoke(
            "flows.show",
            json!({"flow": id.0.to_string(), "binary": true}),
        )
        .expect("show");
    assert_eq!(env.value["response_body_base64"], STANDARD.encode(&png));
    assert_eq!(env.value["response_body_info"]["whole"], true);
}

#[test]
fn show_parts_and_decoding() {
    let p = Project::new();
    let gz = gzip(b"{\"ok\":true}");
    let id = p.store(&flow(Spec {
        response_headers: vec![
            (b"content-type".to_vec(), b"application/json".to_vec()),
            (b"content-encoding".to_vec(), b"gzip".to_vec()),
        ],
        body: Some(Body::complete_bytes(gz)),
        ..Spec::default()
    }));
    let id = id.0.to_string();
    let env = p.invoke("flows.show", json!({"flow": id})).expect("show");
    assert_eq!(env.value["response_body"], "{\"ok\":true}");
    assert_eq!(env.value["response_body_info"]["decoding"], "decoded:gzip");
    let env = p
        .invoke("flows.show", json!({"flow": id, "stored": true}))
        .expect("show");
    assert_eq!(env.value["response_body_info"]["decoding"], "as-stored");
    assert_eq!(env.value["response_body_info"]["binary"], true);
    let env = p
        .invoke("flows.show", json!({"flow": id, "part": "headers"}))
        .expect("show");
    assert!(env.value.get("response_body").is_none());
    assert!(
        env.value["response_head"]
            .as_str()
            .is_some_and(|h| h.starts_with("HTTP/1.1 200 OK\ncontent-type: application/json"))
    );
    let env = p
        .invoke("flows.show", json!({"flow": id, "part": "request"}))
        .expect("show");
    assert!(env.value.get("response_head").is_none());
    assert_eq!(
        env.value["request_head"],
        "GET / HTTP/1.1\nhost: app.example.test"
    );
}

#[test]
fn show_masks_both_clearance_originated_request_forms_only() {
    const ORDINARY_AGENT: &[u8] = b"Ordinary-Agent/1";
    const ORDINARY_HINT: &[u8] = b"\"Ordinary\";v=\"1\"";
    const CLEARANCE_AGENT: &[u8] = b"Clearance-Agent/1";
    const CLEARANCE_HINT: &[u8] = b"\"Clearance\";v=\"1\"";

    let mut tagged = flow(Spec {
        request_headers: vec![
            (b"host".to_vec(), b"app.example.test".to_vec()),
            (b"cookie".to_vec(), b"ordinary=value".to_vec()),
            (b"user-agent".to_vec(), ORDINARY_AGENT.to_vec()),
            (b"sec-ch-ua".to_vec(), ORDINARY_HINT.to_vec()),
        ],
        ..Spec::default()
    });
    tagged.provenance = Provenance::Clearance;
    let mut sent = tagged.request.clone();
    sent.headers.set(b"cookie", b"cf_clearance=secret");
    sent.headers.set(b"user-agent", CLEARANCE_AGENT);
    sent.headers.set(b"sec-ch-ua", CLEARANCE_HINT);
    tagged.request_sent = Some(sent.clone());

    let mut cut = false;
    let client = request_head_text(
        &tagged,
        request_first_line(&tagged.request),
        &tagged.request.headers,
        false,
        &mut cut,
    );
    for marker in ["ordinary=value", "Ordinary-Agent/1", "Ordinary\";v"] {
        assert!(!client.contains(marker), "{client}");
    }

    let upstream = request_head_text(
        &tagged,
        request_first_line(&sent),
        &sent.headers,
        true,
        &mut cut,
    );
    for marker in ["secret", "Clearance-Agent/1", "Clearance\";v"] {
        assert!(!upstream.contains(marker), "{upstream}");
    }

    let mut pipeline = tagged.clone();
    pipeline.provenance = Provenance::ClearanceSent;
    let received = request_head_text(
        &pipeline,
        request_first_line(&pipeline.request),
        &pipeline.request.headers,
        false,
        &mut cut,
    );
    assert!(
        received.contains("user-agent: Ordinary-Agent/1"),
        "{received}"
    );
    assert!(
        received.contains("sec-ch-ua: \"Ordinary\";v=\"1\""),
        "{received}"
    );
    assert!(!received.contains("ordinary=value"), "{received}");

    let mut ordinary = tagged.clone();
    ordinary.provenance = Provenance::Originated;
    ordinary
        .annotations
        .tags
        .insert("clearance:app.example.test".to_owned());
    let untagged = request_head_text(
        &ordinary,
        request_first_line(&sent),
        &sent.headers,
        true,
        &mut cut,
    );
    assert!(
        untagged.contains("user-agent: Clearance-Agent/1"),
        "{untagged}"
    );
    assert!(
        untagged.contains("sec-ch-ua: \"Clearance\";v=\"1\""),
        "{untagged}"
    );
}

#[test]
fn clearance_provenance_replay_source_discards_stored_identity_only() {
    let mut tagged = flow(Spec {
        request_headers: vec![
            (b"host".to_vec(), b"app.example.test".to_vec()),
            (b"cookie".to_vec(), b"cf_clearance=stale-cookie".to_vec()),
            (b"user-agent".to_vec(), b"stale-agent".to_vec()),
            (b"sec-ch-ua-platform".to_vec(), b"stale-hint".to_vec()),
            (b"accept".to_vec(), b"text/plain".to_vec()),
        ],
        ..Spec::default()
    });
    tagged.provenance = Provenance::Clearance;
    let stripped = super::super::flows_replay::replay_source(&tagged).expect("whole");
    for name in [b"cookie".as_slice(), b"user-agent", b"sec-ch-ua-platform"] {
        assert!(!stripped.headers.contains(name), "{name:?}");
    }
    assert_eq!(
        stripped.headers.get(b"host"),
        Some(&b"app.example.test"[..])
    );
    assert_eq!(stripped.headers.get(b"accept"), Some(&b"text/plain"[..]));
    let error = super::super::flows_replay::check_as_sent_clearance(FlowId(71), &tagged)
        .expect_err("stored clearance bytes are never replayed raw");
    assert_eq!(error.reason(), "clearance-as-sent");
    assert!(!error.to_string().contains("stale-"), "{error}");

    let mut ordinary = flow(Spec {
        request_headers: vec![
            (b"host".to_vec(), b"app.example.test".to_vec()),
            (b"user-agent".to_vec(), b"ordinary-agent".to_vec()),
        ],
        ..Spec::default()
    });
    ordinary
        .annotations
        .tags
        .insert("clearance:app.example.test".to_owned());
    assert_eq!(
        super::super::flows_replay::replay_source(&ordinary)
            .expect("whole")
            .headers
            .get(b"user-agent"),
        Some(&b"ordinary-agent"[..])
    );
    assert!(super::super::flows_replay::check_as_sent_clearance(FlowId(72), &ordinary).is_ok());
}

/// bn-gg6g: a script sees a stored flow's request as `replay_source` gives
/// it, and nothing else of it is changed; an ordinary flow's request is
/// shown as stored.
#[test]
fn a_script_sees_a_stored_flows_request_as_its_replay_source() {
    use teapot_lua::handoff::BodyState;
    let headers = vec![
        (b"host".to_vec(), b"app.example.test".to_vec()),
        (b"cookie".to_vec(), b"cf_clearance=stale-cookie".to_vec()),
        (b"user-agent".to_vec(), b"stale-agent".to_vec()),
        (b"sec-ch-ua".to_vec(), b"stale-hint".to_vec()),
        (b"accept".to_vec(), b"text/plain".to_vec()),
    ];
    let mut captured = flow(Spec {
        request_headers: headers.clone(),
        ..Spec::default()
    });
    captured.provenance = Provenance::Clearance;
    captured.request_sent = Some(captured.request.clone());
    let snap =
        crate::replay::script_snapshot(captured.clone(), BodyState::None, BodyState::NotRead, true);
    assert_eq!(
        snap.flow.request,
        super::super::flows_replay::replay_source(&captured).expect("whole")
    );
    for name in [b"cookie".as_slice(), b"user-agent", b"sec-ch-ua"] {
        assert!(!snap.flow.request.headers.contains(name), "{name:?}");
    }
    assert_eq!(snap.flow.request_sent, None);
    assert_eq!(snap.flow.response, captured.response);
    assert_eq!(snap.flow.provenance, Provenance::Clearance);
    assert_eq!(snap.response_body, BodyState::NotRead);
    assert!(snap.in_scope);

    let ordinary = flow(Spec {
        request_headers: headers,
        ..Spec::default()
    });
    let snap =
        crate::replay::script_snapshot(ordinary.clone(), BodyState::None, BodyState::None, false);
    assert_eq!(snap.flow.request, ordinary.request);
    assert_eq!(
        snap.flow.request.headers.get(b"cookie"),
        Some(&b"cf_clearance=stale-cookie"[..])
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one replay source is checked through the complete clearance lifecycle"
)]
fn clearance_replay_uses_only_the_current_manager_after_lifecycle_changes() {
    const OLD_COOKIE: &str = "stale-clearance-cookie";
    const OLD_AGENT: &str = "Stale-Clearance-Agent/1";
    const OLD_HINT: &str = "stale-clearance-hint";
    const CURRENT_COOKIE: &str = "current-clearance-cookie";
    const CURRENT_AGENT: &str = "Current-Clearance-Agent/2";
    const REPLACEMENT_COOKIE: &str = "replacement-clearance-cookie";
    const REPLACEMENT_AGENT: &str = "Replacement-Clearance-Agent/3";

    let mut captured = flow(Spec {
        request_headers: vec![
            (b"host".to_vec(), b"app.example.test".to_vec()),
            (
                b"cookie".to_vec(),
                format!("ordinary=kept; cf_clearance={OLD_COOKIE}").into_bytes(),
            ),
            (b"user-agent".to_vec(), OLD_AGENT.as_bytes().to_vec()),
            (b"sec-ch-ua".to_vec(), OLD_HINT.as_bytes().to_vec()),
            (b"accept".to_vec(), b"text/plain".to_vec()),
        ],
        ..Spec::default()
    });
    captured.provenance = Provenance::Clearance;
    let source = super::super::flows_replay::replay_source(&captured).expect("whole");
    for name in [b"cookie".as_slice(), b"user-agent", b"sec-ch-ua"] {
        assert!(!source.headers.contains(name), "stale {name:?} survived");
    }
    assert_eq!(source.headers.get(b"accept"), Some(&b"text/plain"[..]));

    let destination = Destination {
        scheme: Scheme::Https,
        host: "app.example.test".to_owned(),
        port: 443,
    };
    let egress = teapot_core::session::EgressIdentity::direct(
        teapot_core::session::TransportGeneration::parse("00000000000000000000000000000001")
            .expect("generation"),
        teapot_core::flow::connection::UpstreamBackend::Native,
    );
    let clearance =
        |cookie: &str,
         agent: &str,
         earned_at: OffsetDateTime,
         expires_at: Option<OffsetDateTime>| crate::clearance::CapturedClearance {
            cookies: BTreeMap::from([(
                "cf_clearance".to_owned(),
                teapot_core::session::Secret::new(cookie),
            )]),
            user_agent: teapot_core::session::Secret::new(agent),
            client_hints: BTreeMap::new(),
            earned_at,
            expires_at,
            alpn: crate::clearance::AlpnOffer::Http1,
        };
    let manager = || {
        let manager = crate::clearance::Clearances::memory(crate::clock::SystemClock::shared());
        manager.bind_egress_provider(Arc::new(crate::clearance::FixedEgress::new(egress.clone())));
        manager
    };
    let apply = |manager: &crate::clearance::Clearances| {
        let mut request = source.clone();
        let applied = manager
            .apply(&destination, &mut request.headers)
            .expect("current manager decision");
        (applied, request)
    };

    // A restarted manager with no durable row leaves the replay stripped.
    let current = manager();
    let (applied, restarted) = apply(&current);
    assert!(applied.is_none());
    assert!(restarted.headers.get(b"cookie").is_none());
    assert!(restarted.headers.get(b"user-agent").is_none());

    // An expired current row cannot restore the identity captured earlier.
    current
        .record(
            &destination,
            clearance(
                CURRENT_COOKIE,
                CURRENT_AGENT,
                T0 - time::Duration::seconds(2),
                Some(T0 - time::Duration::seconds(1)),
            ),
        )
        .expect("expired record");
    let (applied, expired) = apply(&current);
    assert!(applied.is_none());
    assert!(expired.headers.get(b"cookie").is_none());
    assert!(expired.headers.get(b"user-agent").is_none());

    current
        .record(
            &destination,
            clearance(CURRENT_COOKIE, CURRENT_AGENT, T0, None),
        )
        .expect("current record");
    let (applied, first) = apply(&current);
    assert!(applied.is_some());
    assert_eq!(
        first.headers.get(b"cookie"),
        Some(format!("cf_clearance={CURRENT_COOKIE}").as_bytes())
    );
    assert_eq!(
        first.headers.get(b"user-agent"),
        Some(CURRENT_AGENT.as_bytes())
    );

    // Replacement is whole-record and replay consults it afresh.
    current
        .record(
            &destination,
            clearance(
                REPLACEMENT_COOKIE,
                REPLACEMENT_AGENT,
                T0 + time::Duration::seconds(1),
                None,
            ),
        )
        .expect("replacement record");
    let (applied, replaced) = apply(&current);
    assert!(applied.is_some());
    assert_eq!(
        replaced.headers.get(b"cookie"),
        Some(format!("cf_clearance={REPLACEMENT_COOKIE}").as_bytes())
    );
    assert_eq!(
        replaced.headers.get(b"user-agent"),
        Some(REPLACEMENT_AGENT.as_bytes())
    );
    for stale in [
        OLD_COOKIE,
        OLD_AGENT,
        OLD_HINT,
        CURRENT_COOKIE,
        CURRENT_AGENT,
    ] {
        assert!(
            replaced
                .headers
                .iter()
                .all(|header| !String::from_utf8_lossy(header.value()).contains(stale)),
            "stale replay identity survived: {stale}"
        );
    }

    assert!(current.revoke("app.example.test").expect("revoke"));
    let (applied, revoked) = apply(&current);
    assert!(applied.is_none());
    assert!(revoked.headers.get(b"cookie").is_none());
    assert!(revoked.headers.get(b"user-agent").is_none());
}

#[test]
fn hostile_bytes_reach_the_result_exactly_and_huge_headers_are_bounded() {
    let p = Project::new();
    let evil = b"\x1b]0;pwned\x07\x1b[2J\x00\xff\xfe".to_vec();
    let huge = vec![b'h'; MAX_HEADER_VALUE * 3];
    let id = p.store(&flow(Spec {
        path: b"/\x1b[31mred",
        request_headers: vec![(b"x-evil".to_vec(), evil), (b"x-huge".to_vec(), huge)],
        body: Some(Body::complete_bytes(
            b"line\x1b[2Jone\r\n\x1b]52;c;aGk=\x07tail".to_vec(),
        )),
        ..Spec::default()
    }));
    let env = p
        .invoke("flows.show", json!({"flow": id.0.to_string()}))
        .expect("show");
    let head = env.value["request_head"].as_str().expect("head");
    // The control bytes are kept for the CLI to escape; invalid UTF-8 is a
    // replacement character (JSON cannot carry it).
    assert!(
        head.contains("x-evil: \u{1b}]0;pwned\u{7}\u{1b}[2J\u{0}\u{fffd}\u{fffd}"),
        "{head:?}"
    );
    assert!(
        head.len() < MAX_HEADER_VALUE * 2,
        "huge header cut: {}",
        head.len()
    );
    assert!(head.contains("[cut: 8192 of 24576 bytes shown]"));
    assert!(advice(&env, "head-cut").is_some());
    assert_eq!(
        env.value["response_body"],
        "line\u{1b}[2Jone\r\n\u{1b}]52;c;aGk=\u{7}tail"
    );
    assert_eq!(env.value["url"], "http://app.example.test/\u{1b}[31mred");
}

// ---- export ---------------------------------------------------------------------

#[test]
fn export_writes_mode_0600_and_redacts_a_har_by_default() {
    let p = Project::new();
    let id = p.store(&flow(Spec {
        request_headers: vec![
            (b"host".to_vec(), b"app.example.test".to_vec()),
            (b"authorization".to_vec(), b"Bearer sekrit-token".to_vec()),
        ],
        ..Spec::default()
    }));
    let out = p.tmp.path().join("out.har");
    let env = p
        .invoke(
            "flows.export",
            json!({"flows": [id.0.to_string()], "output": out.display().to_string()}),
        )
        .expect("export");
    assert_eq!(env.value["redacted"], true);
    assert_eq!(env.value["mode"], "0600");
    assert!(env.value.get("content").is_none());
    let mode = std::fs::metadata(&out).expect("file").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let har = std::fs::read_to_string(&out).expect("har");
    assert!(!har.contains("sekrit-token"), "{har}");
    assert!(advice(&env, "not-redacted").is_none());

    // --no-redact keeps it, and says so.
    let env = p
        .invoke(
            "flows.export",
            json!({"flows": ["@last"], "no_redact": true}),
        )
        .expect("export");
    assert_eq!(env.value["redacted"], false);
    assert!(
        env.value["content"]
            .as_str()
            .is_some_and(|c| c.contains("sekrit-token"))
    );
    assert!(advice(&env, "not-redacted").is_some());

    // curl is complete by default, on stdout as `content`.
    let env = p
        .invoke("flows.export", json!({"flows": ["@last"], "as": "curl"}))
        .expect("export");
    let content = env.value["content"].as_str().expect("content");
    assert!(
        content.starts_with("# teapot flow ") && content.contains("\ncurl "),
        "{content}"
    );
    assert!(advice(&env, "not-redacted").is_some());

    // A filter names flows too; raw takes one flow.
    let env = p
        .invoke("flows.export", json!({"flows": ["path:/"], "as": "httpie"}))
        .expect("export");
    assert_eq!(env.value["flows"], json!([id.0]));
    p.store(&plain("/again", 200));
    let err = p
        .invoke("flows.export", json!({"flows": ["1", "2"], "as": "raw"}))
        .expect_err("one only");
    assert_eq!(err.reason(), "one-flow-only");
}

#[test]
fn show_and_exports_never_reveal_clearance_bound_identity() {
    const COOKIE: &str = "clearance-cookie-unique-77";
    const AGENT: &str = "Clearance-Agent-Unique/77";
    const HINT: &str = "\"ClearanceBrand\";v=\"77\"";

    let p = Project::new();
    let ordinary = p.store(&flow(Spec {
        request_headers: vec![
            (b"host".to_vec(), b"app.example.test".to_vec()),
            (b"user-agent".to_vec(), AGENT.as_bytes().to_vec()),
        ],
        ..Spec::default()
    }));
    let ordinary_show = p
        .invoke("flows.show", json!({"flow": ordinary.to_string()}))
        .expect("ordinary show");
    assert!(
        ordinary_show.value["request_head"]
            .as_str()
            .is_some_and(|head| head.contains(AGENT)),
        "{ordinary_show:?}"
    );

    let mut clearance = flow(Spec {
        request_headers: vec![
            (b"host".to_vec(), b"app.example.test".to_vec()),
            (
                b"cookie".to_vec(),
                format!("cf_clearance={COOKIE}").into_bytes(),
            ),
            (b"user-agent".to_vec(), AGENT.as_bytes().to_vec()),
            (b"sec-ch-ua".to_vec(), HINT.as_bytes().to_vec()),
        ],
        ..Spec::default()
    });
    clearance.provenance = Provenance::Clearance;
    let clearance = p.store(&clearance);
    let shown = p
        .invoke("flows.show", json!({"flow": clearance.to_string()}))
        .expect("clearance show");
    let shown = serde_json::to_string(&shown).expect("show JSON");
    for marker in [COOKIE, AGENT, HINT] {
        assert!(!shown.contains(marker), "show leaked {marker}: {shown}");
    }
    assert!(shown.contains("[REDACTED]"), "{shown}");

    for format in ["har", "curl", "httpie"] {
        let exported = p
            .invoke(
                "flows.export",
                json!({
                    "flows": [clearance.to_string()],
                    "as": format,
                    "no_redact": true,
                }),
            )
            .expect("clearance export");
        assert_eq!(exported.value["redacted"], true, "{format}: {exported:?}");
        let exported = serde_json::to_string(&exported).expect("export JSON");
        for marker in [COOKIE, AGENT, HINT] {
            assert!(
                !exported.contains(marker),
                "{format} leaked {marker}: {exported}"
            );
        }
        assert!(exported.contains("[REDACTED]"), "{format}: {exported}");
    }
}

// ---- tail -----------------------------------------------------------------------

fn finished(id: FlowId) -> FlowTransition {
    let _ = id;
    FlowTransition::Finished {
        state: FlowState::Complete,
        error: false,
    }
}

fn tail_over(
    bus: &EventBus,
    sub: &mut crate::capture::notify::Subscription,
    p: &Project,
    args: &FlowsTailArgs,
) -> (Reply<TailEnd>, Vec<Value>) {
    let (filter, since) = tail_args(args).expect("args");
    let _ = bus;
    let mut sink = Collect(Vec::new());
    let reply = block_on(run_tail(
        sub,
        p.reader(),
        args,
        &filter,
        since,
        &[],
        &mut sink,
    ))
    .expect("tail");
    (reply, sink.0)
}

struct Collect(Vec<Value>);

impl TailOut for &mut Collect {
    fn put(&mut self, item: &TailItem) -> bool {
        self.0.push(
            teapot_api::registry::envelope::for_person(|| serde_json::to_value(item))
                .expect("item"),
        );
        true
    }
}

fn sent_ids(items: &[Value]) -> Vec<u64> {
    items
        .iter()
        .filter(|i| i["item"] == "flow")
        .map(|i| i["id"].as_u64().expect("id"))
        .collect()
}

fn small_bus() -> EventBus {
    EventBus::new(
        BusConfig {
            subscriber_capacity: 2,
            ..BusConfig::default()
        },
        Arc::new(Counters::default()),
    )
}

#[test]
fn attach_change_batches_preserve_fence_order_and_legacy_items() {
    let project = Project::new();
    let ids: Vec<_> = (1..=MAX_CHANGE_BATCH as u64 + 1).collect();
    for batch_changes in [false, true] {
        let bus = small_bus();
        let (mut sub, _) = bus.subscribe_with_watermark(true);
        bus.publish_engine(EngineEvent::FlowChanged {
            flows: ids.iter().copied().map(FlowId).collect(),
        });
        bus.publish_engine(EngineEvent::SnapshotFence {
            token: "fence".to_owned(),
        });
        bus.close();
        let args = FlowsTailArgs {
            watch_changes: true,
            batch_changes,
            ..FlowsTailArgs::default()
        };
        let (_, mut items) = tail_over(&bus, &mut sub, &project, &args);
        let fence = items.pop().expect("fence follows changes");
        assert_eq!(fence["item"], "fence");
        assert_eq!(fence["token"], "fence");
        assert!(
            items
                .iter()
                .all(|item| item["seq"].as_u64() < fence["seq"].as_u64())
        );
        if batch_changes {
            assert_eq!(items.len(), 2);
            assert_eq!(items[0]["flows"], json!(&ids[..MAX_CHANGE_BATCH]));
            assert_eq!(items[1]["flows"], json!(&ids[MAX_CHANGE_BATCH..]));
        } else {
            let sent: Vec<_> = items
                .iter()
                .map(|item| item["flow"].as_u64().expect("legacy item"))
                .collect();
            assert_eq!(sent, ids);
        }
    }
}

fn lead_items(items: &[Value]) -> Vec<(u64, bool)> {
    items
        .iter()
        .filter(|i| i["item"] == "lead")
        .map(|i| (i["flow"].as_u64().expect("flow"), i["has_lead"] == true))
        .collect()
}

/// bn-2nmj: a lead mark that changes after a flow's row was sent comes as a
/// `lead` item for that flow, with `has_lead` as the store says at that
/// moment; it is not a row (`--max` does not count it) and a flow that is
/// not in the store, or that the filter leaves out, gets none.
#[test]
fn tail_sends_a_lead_item_for_a_flow_whose_mark_changed_after_its_row() {
    let p = Project::new();
    let ids = three_flows_with_leads(&p);
    let bus = EventBus::new(BusConfig::default(), Arc::new(Counters::default()));
    let mut sub = bus.subscribe();
    bus.publish_flow(FlowRef::Stored(ids[0]), finished(ids[0]), None);
    bus.publish_engine(EngineEvent::LeadFlows {
        flows: vec![ids[0], ids[1], FlowId(9_999)],
    });
    bus.publish_flow(FlowRef::Stored(ids[2]), finished(ids[2]), None);
    let args = FlowsTailArgs {
        max: Some(2),
        recover: true,
        ..FlowsTailArgs::default()
    };
    let (reply, items) = tail_over(&bus, &mut sub, &p, &args);
    assert_eq!(reply.value.ended, "max-reached", "items are not counted");
    assert_eq!(sent_ids(&items), vec![ids[0].0, ids[2].0]);
    assert_eq!(
        lead_items(&items),
        vec![(ids[0].0, true), (ids[1].0, false)],
        "the open lead marks, the dismissed one does not; an unknown flow is skipped"
    );
    // The item comes after the row it changes.
    let kinds: Vec<&str> = items.iter().filter_map(|i| i["item"].as_str()).collect();
    assert_eq!(kinds, ["flow", "lead", "lead", "flow"]);

    // With a filter, only flows it keeps.
    let bus = EventBus::new(BusConfig::default(), Arc::new(Counters::default()));
    let mut sub = bus.subscribe();
    bus.publish_engine(EngineEvent::LeadFlows {
        flows: vec![ids[0], ids[1]],
    });
    bus.publish_flow(FlowRef::Stored(ids[0]), finished(ids[0]), None);
    let args = FlowsTailArgs {
        max: Some(1),
        filter: vec!["path:/0".to_owned()],
        recover: true,
        ..FlowsTailArgs::default()
    };
    let (_, items) = tail_over(&bus, &mut sub, &p, &args);
    assert_eq!(lead_items(&items), vec![(ids[0].0, true)]);
}

/// bn-2nmj: a `lead` event is one more bus event: a reader that falls
/// behind gets a gap, never an unbounded queue of them.
#[test]
fn tail_lead_events_to_a_slow_reader_become_a_gap() {
    let p = Project::new();
    let ids = three_flows_with_leads(&p);
    let bus = small_bus();
    let mut sub = bus.subscribe();
    for _ in 0..10 {
        bus.publish_engine(EngineEvent::LeadFlows {
            flows: vec![ids[0]],
        });
    }
    bus.close();
    let args = FlowsTailArgs {
        recover: false,
        ..FlowsTailArgs::default()
    };
    let (reply, items) = tail_over(&bus, &mut sub, &p, &args);
    assert!(lead_items(&items).len() <= 2, "{items:?}");
    assert!(items.iter().any(|i| i["item"] == "gap"), "{items:?}");
    assert_eq!(reply.value.gaps, 1);
}

#[test]
fn tail_recovers_what_a_gap_dropped_from_the_store_and_ends_with_the_bus() {
    let p = Project::new();
    let stored: Vec<FlowId> = (0..10)
        .map(|i| p.store(&plain(&format!("/{i}"), 200)))
        .collect();
    let bus = small_bus();
    let mut sub = bus.subscribe();
    // The tail is not reading: two events fit, the rest become a gap.
    for id in &stored {
        bus.publish_flow(FlowRef::Stored(*id), finished(*id), None);
    }
    bus.close();
    let args = FlowsTailArgs {
        recover: true,
        ..FlowsTailArgs::default()
    };
    let (reply, items) = tail_over(&bus, &mut sub, &p, &args);
    let want: Vec<u64> = stored.iter().map(|id| id.0).collect();
    assert_eq!(sent_ids(&items), want, "every flow once, in order");
    assert_eq!(reply.value.ended, "engine-stopped");
    assert!(reply.value.recovered >= 7, "{:?}", reply.value);
    assert_eq!(reply.value.gaps, 0);
}

#[test]
fn tail_without_recovery_reports_the_gap_with_the_command_that_lists_it() {
    let p = Project::new();
    let stored: Vec<FlowId> = (0..6)
        .map(|i| p.store(&plain(&format!("/{i}"), 200)))
        .collect();
    let bus = small_bus();
    let mut sub = bus.subscribe();
    for id in &stored {
        bus.publish_flow(FlowRef::Stored(*id), finished(*id), None);
    }
    bus.close();
    let args = FlowsTailArgs {
        recover: false,
        filter: vec!["status:200".to_owned()],
        ..FlowsTailArgs::default()
    };
    let (reply, items) = tail_over(&bus, &mut sub, &p, &args);
    let gap = items
        .iter()
        .find(|i| i["item"] == "gap")
        .expect("a gap item");
    assert!(gap["missed"].as_u64().is_some_and(|m| m >= 4), "{gap}");
    assert_eq!(gap["last"], stored[5].0);
    let command = gap["command"].as_str().expect("command");
    assert!(
        command.starts_with("teapot flows list status:200 --after "),
        "{command}"
    );
    assert_eq!(reply.value.gaps, 1);
    assert!(reply.advice.iter().any(|a| a.kind == "tail-gap"));
}

#[test]
fn tail_filters_on_the_stored_flow_replays_since_and_sends_each_flow_once() {
    let p = Project::new();
    let first = p.store(&plain("/a", 200));
    let second = p.store(&flow(Spec {
        path: b"/b",
        body: Some(Body::complete_bytes(b"a needle here".to_vec())),
        ..Spec::default()
    }));
    let third = p.store(&flow(Spec {
        path: b"/c",
        body: Some(Body::complete_bytes(b"another needle".to_vec())),
        ..Spec::default()
    }));
    let bus = EventBus::new(BusConfig::default(), Arc::new(Counters::default()));
    let mut sub = bus.subscribe();
    let fourth = p.store(&flow(Spec {
        path: b"/d",
        body: Some(Body::complete_bytes(b"needle".to_vec())),
        ..Spec::default()
    }));
    // Live events for flows the replay also sends, and a new one.
    for id in [second, third, fourth] {
        bus.publish_flow(FlowRef::Stored(id), finished(id), None);
    }
    // Events that are not a finish, and an uncaptured flow, are ignored.
    bus.publish_flow(FlowRef::Stored(first), FlowTransition::Started, None);
    bus.publish_flow(FlowRef::Uncaptured(1), finished(first), None);
    bus.close();
    let args = FlowsTailArgs {
        filter: vec!["res.body:needle".to_owned()],
        since: Some(first.0.to_string()),
        recover: true,
        ..FlowsTailArgs::default()
    };
    let (reply, items) = tail_over(&bus, &mut sub, &p, &args);
    assert_eq!(sent_ids(&items), [second.0, third.0, fourth.0]);
    assert_eq!(reply.value.last, Some(fourth.0));
    assert_eq!(
        reply.advice.last().map(|a| a.message.clone()),
        Some(format!("teapot flows tail --since {}", fourth.0))
    );
}

/// bn-3g23: a flow that finished before the tail subscribed (its events went
/// to nobody) and is committed only after the tail's replay would have read
/// the store. The writer's 2 s batch window holds the commit back, which
/// forces the order of the CI hang: the replay must wait for that commit.
#[test]
fn tail_since_sends_a_flow_queued_before_it_subscribed_and_committed_after() {
    let p = Project::with_batch_window(Duration::from_secs(2));
    let id = store(&p.writer.sender(), &plain("/early", 200));
    assert!(
        p.writer.stats().oldest_uncommitted.is_some(),
        "the flow is queued, not committed yet"
    );
    let bus = EventBus::new(BusConfig::default(), Arc::new(Counters::default()));
    // A hang guard of 30 s, not a performance bound: without the fix the
    // tail waits on the bus for an event that was never published; closing
    // the bus ends it, and the assertion below fails instead of hanging.
    let (done, finished_tail) = std::sync::mpsc::channel::<()>();
    let guard = {
        let bus = bus.clone();
        thread::spawn(move || {
            let _ = finished_tail.recv_timeout(Duration::from_secs(30));
            bus.close();
        })
    };
    let args = FlowsTailArgs {
        since: Some("0".to_owned()),
        max: Some(1),
        ..FlowsTailArgs::default()
    };
    let mut sink = Collect(Vec::new());
    let reply = block_on(tail_live(
        &bus,
        vec![p.writer.sender()],
        &p.dir,
        None,
        None,
        args,
        &mut sink,
    ))
    .expect("tail");
    let _ = done.send(());
    guard.join().expect("guard");
    assert_eq!(sent_ids(&sink.0), [id.0]);
    assert_eq!(reply.value.ended, "max-reached");
}

/// bn-hg6e: 500 flows finish while a `flows tail --since 0` starts; the
/// producer publishes as the engine does (the bus holds a flow event until
/// the commit mark of its records, and drops it when nobody subscribes). Each
/// round starts the tail at another point of the run. Every flow is sent,
/// once.
#[test]
fn tail_since_racing_500_flows_loses_none_and_repeats_none() {
    const FLOWS: u64 = 500;
    for start_after in [0, 40, 250, 480] {
        let p = Project::new();
        let bus = EventBus::new(BusConfig::default(), Arc::new(Counters::default()));
        let made = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let producer = {
            let (bus, tx, made) = (bus.clone(), p.writer.sender(), Arc::clone(&made));
            thread::spawn(move || {
                bus.watch(&tx);
                let mut ids = Vec::new();
                for i in 0..FLOWS {
                    let id = store(&tx, &plain(&format!("/race/{i}"), 200));
                    bus.publish_flow(FlowRef::Stored(id), finished(id), Some(tx.mark()));
                    ids.push(id.0);
                    made.store(i + 1, std::sync::atomic::Ordering::Release);
                    // Spread the run over many batch windows.
                    thread::sleep(Duration::from_micros(300));
                }
                ids
            })
        };
        // Hang guard (30 s, not a performance bound): a lost flow would leave
        // the tail waiting on the bus; closing it ends the tail and the
        // assertions below fail instead of hanging.
        let (done, finished_tail) = std::sync::mpsc::channel::<()>();
        let guard = {
            let bus = bus.clone();
            thread::spawn(move || {
                let _ = finished_tail.recv_timeout(Duration::from_secs(30));
                bus.close();
            })
        };
        // Counted, since engine sources read no clock: a hang guard of about
        // 30 s (30,000 sleeps of 1 ms).
        for _ in 0..30_000 {
            if made.load(std::sync::atomic::Ordering::Acquire) >= start_after {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
        let args = FlowsTailArgs {
            since: Some("0".to_owned()),
            max: Some(FLOWS),
            ..FlowsTailArgs::default()
        };
        let mut sink = Collect(Vec::new());
        let reply = block_on(tail_live(
            &bus,
            vec![p.writer.sender()],
            &p.dir,
            None,
            None,
            args,
            &mut sink,
        ))
        .expect("tail");
        let _ = done.send(());
        guard.join().expect("guard");
        let expected = producer.join().expect("producer");
        let mut got = sent_ids(&sink.0);
        let sent = got.len();
        got.sort_unstable();
        assert_eq!(sent, expected.len(), "start after {start_after}: count");
        assert_eq!(got, expected, "start after {start_after}");
        assert_eq!(reply.value.ended, "max-reached");
    }
}

#[test]
fn tail_stops_at_max() {
    let p = Project::new();
    let stored: Vec<FlowId> = (0..4)
        .map(|i| p.store(&plain(&format!("/{i}"), 200)))
        .collect();
    let bus = EventBus::new(BusConfig::default(), Arc::new(Counters::default()));
    let mut sub = bus.subscribe();
    for id in &stored {
        bus.publish_flow(FlowRef::Stored(*id), finished(*id), None);
    }
    let args = FlowsTailArgs {
        max: Some(2),
        recover: true,
        ..FlowsTailArgs::default()
    };
    let (reply, items) = tail_over(&bus, &mut sub, &p, &args);
    assert_eq!(sent_ids(&items).len(), 2);
    assert_eq!(reply.value.ended, "max-reached");
}

#[test]
fn tail_offline_is_a_typed_error_with_the_fix() {
    let p = Project::new();
    let err = p
        .invoke("flows.tail", json!({}))
        .expect_err("needs an engine");
    assert_eq!(err.reason(), "engine-not-running");
    assert_eq!(err.class(), ErrorClass::System);
    assert_eq!(err.fix(), Some("teapot proxy start"));
    // bn-gg3q: flows tail is engine-only in the command table, so the
    // refusal comes before the filter is read.
    let err = p
        .invoke("flows.tail", json!({"filter": ["stauts:1"]}))
        .expect_err("needs an engine");
    assert_eq!(err.reason(), "engine-not-running");
}

// ---- tail --intercept (bn-s1oc) -------------------------------------------------

/// A flow stored as paused: live, then the driver's update to `intercepted`.
fn store_paused(p: &Project, path: &str) -> FlowId {
    let tx = p.writer.sender();
    let id = store(
        &tx,
        &flow(Spec {
            path: path.as_bytes(),
            state: FlowState::Live,
            ..Spec::default()
        }),
    );
    let mut update = teapot_store::record::FlowUpdate::new(id);
    update.state = Some(FlowState::Intercepted);
    send(&tx, Record::FlowUpdate(Box::new(update)));
    p.committed();
    id
}

fn queue_event(hold: u64, flow: FlowId, change: InterceptChange) -> InterceptEvent {
    InterceptEvent {
        hold: crate::intercept::queue::HoldId(hold),
        flow: Some(flow),
        change,
    }
}

#[test]
fn tail_intercept_sends_a_notice_per_change_with_the_paused_row_and_no_body() {
    use crate::intercept::queue::{Direction, Release};
    let p = Project::new();
    let done = p.store(&plain("/done", 200));
    let paused = store_paused(&p, "/paused");
    let publish = |bus: &EventBus| {
        bus.publish_intercept(queue_event(
            7,
            paused,
            InterceptChange::Held(Direction::Request),
        ));
        bus.publish_intercept(queue_event(
            7,
            paused,
            InterceptChange::Released(Release::Dropped),
        ));
        bus.publish_flow(FlowRef::Stored(done), finished(done), None);
        bus.close();
    };

    // With --intercept: held (with the row), released, then the flow.
    let bus = EventBus::new(BusConfig::default(), Arc::new(Counters::default()));
    let mut sub = bus.subscribe();
    publish(&bus);
    let args = FlowsTailArgs {
        intercept: true,
        max: Some(1),
        ..FlowsTailArgs::default()
    };
    let (reply, items) = tail_over(&bus, &mut sub, &p, &args);
    assert_eq!(items.len(), 3, "{items:#?}");
    let held = &items[0];
    assert_eq!(held["item"], "intercept");
    assert_eq!(held["change"], "held");
    assert_eq!(held["hold"], 7);
    assert_eq!(held["flow"], paused.0);
    assert_eq!(held["direction"], "request");
    assert_eq!(held["row"]["id"], paused.0);
    assert_eq!(held["row"]["state"], "intercepted");
    assert_eq!(held["row"]["path"], "/paused");
    let text = held.to_string();
    assert!(
        !text.contains("body") && !text.contains("head"),
        "no message content on the stream: {text}"
    );
    assert_eq!(items[1]["change"], "released");
    assert_eq!(items[1]["release"], "dropped");
    assert!(items[1]["row"].is_null());
    // Notices are not flows: --max 1 counted only the finished one.
    assert_eq!(sent_ids(&items), [done.0]);
    assert_eq!(reply.value.ended, "max-reached");
    for item in &items {
        serde_json::from_value::<TailItem>(item.clone()).expect("a tail item");
    }

    // A filter the paused flow does not match: the notice, without its row.
    let bus = EventBus::new(BusConfig::default(), Arc::new(Counters::default()));
    let mut sub = bus.subscribe();
    publish(&bus);
    let args = FlowsTailArgs {
        intercept: true,
        filter: vec!["path:/done".to_owned()],
        ..FlowsTailArgs::default()
    };
    let (_, items) = tail_over(&bus, &mut sub, &p, &args);
    assert_eq!(items[0]["change"], "held");
    assert!(items[0]["row"].is_null(), "{items:#?}");

    // Without --intercept (every existing reader): flows only.
    let bus = EventBus::new(BusConfig::default(), Arc::new(Counters::default()));
    let mut sub = bus.subscribe();
    publish(&bus);
    let (_, items) = tail_over(&bus, &mut sub, &p, &FlowsTailArgs::default());
    assert!(items.iter().all(|i| i["item"] == "flow"), "{items:#?}");
    assert_eq!(sent_ids(&items), [done.0]);
}

/// A paused request, as the driver hands it to the queue.
fn paused_request() -> crate::intercept::queue::Snapshot {
    let request = teapot_core::flow::Request {
        line: None,
        headers: teapot_core::flow::Headers::default(),
        body: None,
        trailers: None,
        raw_head: teapot_core::flow::WireBytes::default(),
        anomalies: Vec::new(),
        timing: teapot_core::flow::Timing::starting(T0),
    };
    crate::intercept::queue::Snapshot {
        direction: crate::intercept::queue::Direction::Request,
        request,
        request_body: None,
        destination: teapot_core::flow::Destination {
            scheme: teapot_core::flow::Scheme::Http,
            host: "app.example.test".to_owned(),
            port: 80,
        },
        facts: teapot_core::flow::ConnectionFacts::default(),
        response: None,
        response_body: None,
    }
}

/// Collects items and closes the bus at the first intercept notice, so the
/// tail ends there.
struct CloseAtNotice {
    items: Vec<Value>,
    bus: EventBus,
}

impl TailOut for &mut CloseAtNotice {
    fn put(&mut self, item: &TailItem) -> bool {
        self.items.push(
            teapot_api::registry::envelope::for_person(|| serde_json::to_value(item))
                .expect("item"),
        );
        if matches!(item, TailItem::Intercept(_)) {
            self.bus.close();
        }
        true
    }
}

/// bn-1mdh: a flow paused before the tail subscribed published its `held`
/// event to nobody, and a reader that listed the store just before (the TUI
/// reloads, then tails) did not see it either. The tail starts with a
/// notice for it, with its row, after the `--since` replay.
#[test]
fn tail_intercept_starts_with_the_flows_paused_before_it_subscribed() {
    let p = Project::new();
    let done = p.store(&plain("/done", 200));
    let paused = store_paused(&p, "/paused");
    let bus = EventBus::new(BusConfig::default(), Arc::new(Counters::default()));
    let queue = crate::intercept::queue::InterceptQueue::new(
        crate::clock::SystemClock::shared(),
        Some(bus.clone()),
    );
    // Held while nobody subscribes: the event reaches no one.
    let waiter = queue.hold(Some(paused), "posts", paused_request());
    // Hang guard (30 s, not a bound): without the notice the tail would wait
    // on the bus; closing it ends the tail and the assertions below fail.
    let (finished, on_finished) = std::sync::mpsc::channel::<()>();
    let guard = {
        let bus = bus.clone();
        thread::spawn(move || {
            let _ = on_finished.recv_timeout(Duration::from_secs(30));
            bus.close();
        })
    };
    let args = FlowsTailArgs {
        since: Some("0".to_owned()),
        intercept: true,
        ..FlowsTailArgs::default()
    };
    let mut sink = CloseAtNotice {
        items: Vec::new(),
        bus: bus.clone(),
    };
    let reply = block_on(tail_live(
        &bus,
        vec![p.writer.sender()],
        &p.dir,
        None,
        Some(&queue),
        args,
        &mut sink,
    ))
    .expect("tail");
    let _ = finished.send(());
    guard.join().expect("guard");
    let items = sink.items;
    assert_eq!(sent_ids(&items), [done.0], "the replay first: {items:#?}");
    let held = items.last().expect("a notice");
    assert_eq!(held["item"], "intercept", "{items:#?}");
    assert_eq!(held["change"], "held");
    assert_eq!(held["hold"], waiter.id().0);
    assert_eq!(held["flow"], paused.0);
    assert_eq!(held["direction"], "request");
    assert_eq!(held["row"]["id"], paused.0);
    assert_eq!(held["row"]["state"], "intercepted");
    assert_eq!(reply.value.ended, "engine-stopped");

    // Without --intercept, no notice: the existing readers see flows only.
    let bus = EventBus::new(BusConfig::default(), Arc::new(Counters::default()));
    let (finished, on_finished) = std::sync::mpsc::channel::<()>();
    let guard = {
        let bus = bus.clone();
        thread::spawn(move || {
            let _ = on_finished.recv_timeout(Duration::from_secs(30));
            bus.close();
        })
    };
    let mut sink = Collect(Vec::new());
    let args = FlowsTailArgs {
        since: Some("0".to_owned()),
        max: Some(1),
        ..FlowsTailArgs::default()
    };
    block_on(tail_live(
        &bus,
        vec![p.writer.sender()],
        &p.dir,
        None,
        Some(&queue),
        args,
        &mut sink,
    ))
    .expect("tail");
    let _ = finished.send(());
    guard.join().expect("guard");
    assert!(sink.0.iter().all(|i| i["item"] == "flow"), "{:#?}", sink.0);
    drop(waiter);
}

#[test]
fn tail_intercept_says_missed_after_a_bus_gap() {
    let p = Project::new();
    let paused = store_paused(&p, "/paused");
    let bus = small_bus();
    let mut sub = bus.subscribe();
    for hold in 0..6 {
        bus.publish_intercept(queue_event(
            hold,
            paused,
            InterceptChange::Released(crate::intercept::queue::Release::Forwarded),
        ));
    }
    bus.close();
    let args = FlowsTailArgs {
        intercept: true,
        ..FlowsTailArgs::default()
    };
    let (_, items) = tail_over(&bus, &mut sub, &p, &args);
    assert!(
        items
            .iter()
            .any(|i| i["item"] == "intercept" && i["change"] == "missed" && i["hold"].is_null()),
        "{items:#?}"
    );
}

/// bn-2xer: a body still arriving is kept in pieces per form (as received,
/// as sent), committed on their own, so `flows show` can read one a piece
/// ahead of the other. That is the same stream, not a change by teapot; a
/// whole body that differs still is one.
#[test]
fn a_live_body_a_piece_ahead_of_its_sent_form_is_not_a_change() {
    let live = |bytes: &[u8]| Body {
        completeness: Completeness::Partial,
        delivery: teapot_core::flow::Delivery::Streamed { from: 0 },
        ..Body::complete_bytes(bytes.to_vec())
    };
    let received = live(b"data: one\n\ndata: two\n\n");
    assert!(same_body(Some(&received), &live(b"data: one\n\n")));
    assert!(same_body(Some(&live(b"data: one\n\n")), &received));
    assert!(same_body(Some(&received), &received.clone()));
    assert!(!same_body(Some(&received), &live(b"data: six\n\n")));
    let mut stored = received.clone();
    stored.content = BodyRef::Hash(teapot_core::flow::BodyHash([7; 32]));
    stored.completeness = Completeness::Complete;
    assert!(same_body(Some(&stored), &live(b"data: one\n\n")));
    assert!(!same_body(
        Some(&Body::complete_bytes(b"a".to_vec())),
        &Body::complete_bytes(b"b".to_vec())
    ));
    assert!(!same_body(None, &received));
}

/// bn-35lx (the `kill` watch item): `flows show` reads the flow and then its
/// bytes, each in its own read transaction, so a live body can grow between
/// the two. The body shown is cut to what the flow's read saw, so `captured`
/// and the bytes come from one commit. Here the flow's read saw 3 bytes of a
/// live body and the bytes' read found 6 (`hello\n`, stored by then).
#[test]
fn a_live_body_that_grew_between_the_two_reads_is_shown_as_the_flow_saw_it() {
    let p = Project::new();
    let id = p.store(&plain("/drip", 200));
    let reader = p.reader();
    let flow = reader.get(id).expect("read").expect("the flow");
    let response = flow.response.as_ref().expect("response");
    let mut seen = response.body.clone().expect("a body");
    seen.completeness = Completeness::Partial;
    seen.captured_len = 3;
    let args: FlowsShowArgs =
        serde_json::from_value(json!({"flow": id.to_string()})).expect("args");
    let v = body_view(
        &reader,
        id,
        MessageKind::Response,
        &response.headers,
        &seen,
        &args,
    )
    .expect("view");
    assert_eq!(v.text.as_deref(), Some("hel"));
    assert_eq!((v.info.captured, v.info.shown), (3, 3));
    assert!(!v.info.whole);
    assert_eq!(v.info.rest, None, "all of what the flow saw is shown");
    // A window past what the flow saw is empty, not the newer bytes.
    let args: FlowsShowArgs =
        serde_json::from_value(json!({"flow": id.to_string(), "offset": 4})).expect("args");
    let v = body_view(
        &reader,
        id,
        MessageKind::Response,
        &response.headers,
        &seen,
        &args,
    )
    .expect("view");
    assert_eq!(v.info.shown, 0, "{:?}", v.text);
    // A body the flow saw whole is shown whole, as before.
    let whole = response.body.clone().expect("a body");
    let args: FlowsShowArgs =
        serde_json::from_value(json!({"flow": id.to_string()})).expect("args");
    let v = body_view(
        &reader,
        id,
        MessageKind::Response,
        &response.headers,
        &whole,
        &args,
    )
    .expect("view");
    assert_eq!(v.text.as_deref(), Some("hello\n"));
    assert!(v.info.whole);
}

/// bn-y9m6: with the writer held, a flow is captured (its records are
/// queued) but not committed: `@last` read straight from the store is the
/// flow before it. The reference barrier waits, errors with
/// `flows-not-written` once [`REFERENCE_WAIT`] has passed (virtual time),
/// and never answers that stale flow; once the writer goes on, the same
/// barrier passes and `@last` is the new flow.
#[test]
fn a_reference_waits_for_the_writer_and_errors_past_the_bound_instead_of_answering_stale() {
    use std::sync::mpsc;

    use teapot_lab::driver::Lab;
    use teapot_store::writer::WriterJob;

    let project = Project::new();
    let older = project.store(&plain("/older", 200));
    let (started_tx, started) = mpsc::channel::<()>();
    let (release, held) = mpsc::channel::<()>();
    project
        .writer
        .request_job(WriterJob::no_flow_change(move |_, _| {
            let _ = started_tx.send(());
            let _ = held.recv();
        }))
        .map_err(|(e, _)| e)
        .expect("hold the writer");
    started.recv().expect("the writer is held");
    let tx = project.writer.sender();
    let newer = store(&tx, &plain("/newer", 200));
    assert!(newer > older);

    let reader = project.reader();
    let stale = selector::resolve(reader.connection(), Selector::Back(1)).expect("stale");
    assert_eq!(stale, older, "the store is behind while the writer is held");

    let writers = vec![tx.clone()];
    let run = Lab::new("reference barrier, writer held").run(7, move |_cx| async move {
        written_within(&writers, REFERENCE_WAIT)
            .await
            .map(|_| ())
            .map_err(|e| (e.reason().to_owned(), e.to_string()))
    });
    let (reason, message) = run.output.expect_err("past the bound");
    assert_eq!(reason, FLOWS_NOT_WRITTEN, "{message}");
    assert!(message.contains("within 5 s"), "{message}");
    assert!(
        run.report.now_nanos >= u64::try_from(REFERENCE_WAIT.as_nanos()).unwrap_or(u64::MAX),
        "it waited the whole bound: {:?}",
        run.report.now_nanos
    );

    release.send(()).expect("release the writer");
    project.committed();
    let writers = vec![tx];
    let run = Lab::new("reference barrier, writer free").run(8, move |_cx| async move {
        written_within(&writers, REFERENCE_WAIT).await.is_ok()
    });
    assert!(run.output, "the barrier passes once the writer committed");
    let written = Written(());
    assert_eq!(written.resolve(&reader, Selector::Back(1)), Ok(newer));
}

#[test]
fn show_distinguishes_removed_and_unchanged_sent_bodies() {
    let p = Project::new();
    let mut f = flow(Spec::default());
    f.request.body = Some(Body::complete_bytes(b"client body".to_vec()));
    let mut sent = f.request.clone();
    sent.body = Some(Body::complete_bytes(Vec::new()));
    f.request_sent = Some(sent.clone());
    let removed = p.store(&f);
    let result = p
        .invoke("flows.show", json!({"flow": removed.0.to_string()}))
        .expect("show removed");
    assert_eq!(result.value["request_body"], "client body");
    assert_eq!(result.value["request_sent_body_info"]["captured"], 0);
    assert_eq!(result.value["request_sent_body_info"]["whole"], true);
    sent.body = None;
    f.state = FlowState::Interrupted;
    f.request_sent = Some(sent.clone());
    let missing = p.store(&f);
    let result = p
        .invoke("flows.show", json!({"flow": missing.0.to_string()}))
        .expect("show interrupted");
    assert_eq!(result.value["request_sent_body_info"]["kind"], "unknown");
    assert_eq!(result.value["request_sent_body_info"]["whole"], false);
    f.state = FlowState::Complete;
    let missing_final = p.store(&f);
    let result = p
        .invoke("flows.show", json!({"flow": missing_final.0.to_string()}))
        .expect("show final without sent capture");
    assert_eq!(result.value["request_sent_body_info"]["kind"], "unknown");
    assert_eq!(result.value["request_sent_body_info"]["whole"], false);
    sent.body = f.request.body.clone();
    f.request_sent = Some(sent);
    let unchanged = p.store(&f);
    let result = p
        .invoke("flows.show", json!({"flow": unchanged.0.to_string()}))
        .expect("show unchanged");
    assert!(result.value.get("request_sent_body_info").is_none());
}

#[test]
fn rebuilt_show_labels_a_connection_filtered_request_as_logical_not_physical() {
    let p = Project::new();
    let mut f = flow(Spec {
        request_headers: vec![
            (b"host".to_vec(), b"app.example.test".to_vec()),
            (b"connection".to_vec(), b"x-private".to_vec()),
            (b"x-private".to_vec(), b"client-only".to_vec()),
        ],
        ..Spec::default()
    });
    f.annotations.tags.insert("edited-content".to_owned());
    f.connection.upstream_request_rebuilt = true;
    // Deliberately omit the newer explicit response-representation field:
    // old stored impersonate facts must still degrade to parsed/rebuilt.
    f.connection.upstream_backend = Some(UpstreamBackend::Impersonate);
    let mut checked = f.request.clone();
    checked.headers.remove_all(b"connection");
    checked.headers.remove_all(b"x-private");
    checked.headers.push(b"x-kept", b"logical");
    checked.timing.headers_done = Some(T0);
    f.request_sent = Some(checked);

    let id = p.store(&f);
    let result = p
        .invoke("flows.show", json!({"flow": id.0.to_string()}))
        .expect("show rebuilt request");
    assert_eq!(
        result.value["request_sent_representation"],
        "logical_checked"
    );
    assert_eq!(result.value["response_representation"], "parsed_rebuilt");
    let original = result.value["request_head"]
        .as_str()
        .expect("original head");
    assert!(original.contains("x-private: client-only"), "{original}");
    let checked = result.value["request_sent_head"]
        .as_str()
        .expect("logical checked head");
    assert!(!checked.contains("connection:"), "{checked}");
    assert!(!checked.contains("x-private:"), "{checked}");
    assert!(checked.contains("x-kept: logical"), "{checked}");
    let note = advice(&result, "request-changed").expect("representation advice");
    assert!(note.message.contains("logical checked request"), "{note:?}");
    assert!(
        note.message
            .contains("physical upstream representation is unavailable"),
        "{note:?}"
    );
    assert!(!note.message.contains("server received"), "{note:?}");
    let response_note = advice(&result, "response-parsed-rebuilt").expect("response advice");
    assert!(
        response_note.message.contains("physical origin response"),
        "{response_note:?}"
    );

    let mut native = plain("/other", 200);
    native.connection.upstream_backend = Some(UpstreamBackend::Native);
    native.connection.upstream_response_representation = ResponseRepresentation::PhysicalUpstream;
    let other = p.store(&native);
    let diff = p
        .invoke(
            "flows.diff",
            json!({"a": id.0.to_string(), "b": other.0.to_string()}),
        )
        .expect("diff rebuilt request");
    assert_eq!(diff.value["a_request_representation"], "logical_checked");
    assert_eq!(diff.value["b_request_representation"], "client_received");
    assert_eq!(diff.value["a_response_representation"], "parsed_rebuilt");
    assert_eq!(diff.value["b_response_representation"], "physical_upstream");
    assert!(
        diff.value["request_note"]
            .as_str()
            .is_some_and(|note| note.contains("physical form unavailable")),
        "{}",
        diff.value
    );
    assert!(
        diff.value["response_note"]
            .as_str()
            .is_some_and(|note| note.contains("physical origin response unavailable")),
        "{}",
        diff.value
    );
}

#[test]
fn diff_uses_client_form_when_the_sent_request_is_missing_or_incomplete() {
    let mut f = flow(Spec::default());
    f.annotations.tags.insert("edited-content".to_owned());
    f.request.body = Some(Body::complete_bytes(b"original".to_vec()));
    assert!(!super::super::flows_diff::is_edited(&f));
    let mut sent = f.request.clone();
    sent.timing.headers_done = None;
    sent.body = None;
    f.request_sent = Some(sent.clone());
    f.state = FlowState::Interrupted;
    assert!(!super::super::flows_diff::is_edited(&f));
    sent.timing.headers_done = Some(T0);
    f.request_sent = Some(sent.clone());
    assert!(!super::super::flows_diff::is_edited(&f));
    let mut partial = Body::complete_bytes(Vec::new());
    partial.completeness = Completeness::Interrupted;
    sent.body = Some(partial);
    f.request_sent = Some(sent.clone());
    assert!(!super::super::flows_diff::is_edited(&f));
    sent.body = Some(Body::complete_bytes(Vec::new()));
    f.request_sent = Some(sent);
    assert!(super::super::flows_diff::is_edited(&f));
}

/// Every command line `flows list` and `flows tail` print repeats
/// the filter as the audit log records it, also when a credential spans two
/// words (`bearer TOKEN`).
#[test]
fn the_flows_list_lines_never_carry_a_filters_credentials() {
    let words: Vec<String> = [
        "host:h.test",
        "or",
        "authorization:bearer",
        "L1token-4d8b2f6a9c",
        "url:http://bob:L2user-9b4e2c7a1d@h.test/?token=L3tok-7e3a9c1d5b",
    ]
    .map(str::to_owned)
    .to_vec();
    let marks = [
        "L1token-4d8b2f6a9c",
        "L2user-9b4e2c7a1d",
        "L3tok-7e3a9c1d5b",
    ];
    let args = FlowsListArgs {
        filter: words.clone(),
        limit: 1,
        ..FlowsListArgs::default()
    };
    let line = list_command(&args, None);
    assert!(line.is_redacted());
    for m in marks {
        assert!(!line.as_str().contains(m), "{m} in {}", line.as_str());
    }
    let gap = continue_line(&words, 7);
    assert!(gap.is_redacted());
    for m in marks {
        assert!(!gap.as_str().contains(m), "{m} in {}", gap.as_str());
    }
    // A gap's command is absent when recording changed it.
    assert_eq!(gap.runnable().0, None);
    // A filter with nothing to hide stays a runnable line.
    let plain = continue_line(&["host:h.test".to_owned()], 7);
    assert_eq!(
        plain.as_str(),
        "teapot flows list host:h.test --after 7 --order oldest"
    );
    assert!(!plain.is_redacted());
}
