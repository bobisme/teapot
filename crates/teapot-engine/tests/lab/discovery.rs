//! Lab tests of bn-2de1 (M4, notes/m4-layout.md): the follower folds flows
//! captured through the engine's capture supervisor, behind its writer;
//! stopping it at any moment (mid-batch included) and starting it again
//! resumes from the watermark with no duplicate counts, and the project
//! verifies. A `kill -9` inside a batch's transaction is in
//! `teapot_store::sitemap::tests` (a child process).

// Path templates are written `/orders/{id}`; they are not format strings.
#![allow(clippy::literal_string_with_formatting_args)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use teapot_core::flow::{
    Destination, FlowId, FlowState, Headers, HttpVersion, Origin, Provenance, RequestLine, Scheme,
    StatusLine, WireBytes,
};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::discovery::Discovery;
use teapot_engine::gate::scope::ScopeSnapshot;
use teapot_engine::pipeline::capture::CaptureSource as _;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::queue::{MarkState, Sender};
use teapot_store::record::{FlowEnd, FlowStart, MessageHead, MessageKind, Record, StartLine};
use teapot_store::sitemap::{self, NodeQuery};
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

fn at() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000)
}

fn supervisor(dir: &ProjectDir, acquired: &Acquired) -> CaptureSupervisor {
    CaptureSupervisor::start(
        SupervisorParts {
            dir: dir.clone(),
            writer: WriterConfig {
                batch_window: Duration::from_millis(5),
                ..WriterConfig::default()
            },
            blobs: BlobConfig::default(),
            budget: BudgetConfig {
                max_store: 64 * 1024 * 1024,
                min_free: 16 * 1024 * 1024,
                check_interval: Duration::from_secs(600),
                ..BudgetConfig::default()
            },
            probes: Arc::new(SystemProbes),
            clock: Arc::new(at),
            gate: GcGate::new(),
        },
        &acquired.lock,
    )
    .expect("supervisor")
}

/// One flow through the capture sender, as the proxy loop records it.
fn capture(tx: &Sender, host: &str, target: &str, status: u16) -> FlowId {
    let id = tx
        .start_flow_blocking(FlowStart {
            http_version: None,
            h2_stream: None,
            origin: Origin::Proxy,
            provenance: Provenance::Relayed,
            parent: None,
            started_at: at(),
            destination: Some(Destination {
                scheme: Scheme::Https,
                host: host.to_owned(),
                port: 443,
            }),
            connection: Box::default(),
        })
        .expect("start");
    let head = |kind, line, headers| {
        Record::Head(Box::new(MessageHead {
            flow: id,
            kind,
            line,
            headers,
            raw_head: Vec::new(),
            anomalies: Vec::new(),
            started_at: at(),
            headers_done_at: None,
        }))
    };
    let mut request_headers = Headers::default();
    request_headers.push("Host", host);
    tx.send_blocking(head(
        MessageKind::Request,
        StartLine::Request(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from(target),
            version: HttpVersion::Http11,
        }),
        request_headers,
    ))
    .expect("request");
    let mut headers = Headers::default();
    headers.push("Content-Type", "application/json");
    tx.send_blocking(head(
        MessageKind::Response,
        StartLine::Status(StatusLine {
            version: HttpVersion::Http11,
            status,
            reason: WireBytes::from("OK"),
        }),
        headers,
    ))
    .expect("response");
    tx.send_blocking(Record::FlowEnd(FlowEnd {
        flow: id,
        state: FlowState::Complete,
        ended_at: at(),
        error: None,
        tunnel: None,
    }))
    .expect("end");
    id
}

fn committed(tx: &Sender) {
    let mark = tx.mark();
    let began = Instant::now();
    // A hang guard, not a performance bound.
    while mark.state() != MarkState::Committed {
        assert!(began.elapsed() < Duration::from_secs(60), "no commit");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn caught_up(discovery: &Discovery, newest: u64) {
    let began = Instant::now();
    // A hang guard, not a performance bound.
    while !discovery
        .status()
        .is_some_and(|s| s.watermark >= newest && s.backlog_flows == 0)
    {
        assert!(
            began.elapsed() < Duration::from_secs(60),
            "the site map did not catch up: {:?}",
            discovery.status()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_follower_folds_captured_flows_behind_the_writer_with_the_scope_in_force() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("discovery-test").expect("acquire");
    let supervisor = supervisor(&dir, &acquired);
    let mut in_scope = Scope::default();
    in_scope
        .add(ScopeEntry::parse("app.test").expect("entry"))
        .expect("add");
    let scope = ScopeSnapshot::new(in_scope);
    let discovery = Discovery::start(&dir, &acquired.lock, supervisor.handle(), scope);
    assert_eq!(discovery.backlog().map(|_| ()), Some(()), "running");
    let tx = supervisor.handle().flow_sink().expect("capturing");
    let mut last = FlowId(0);
    for i in 0..60 {
        last = capture(&tx, "app.test", &format!("/orders/{}", 100 + i), 200);
        capture(&tx, "cdn.other.test", "/lib.js", 304);
    }
    committed(&tx);
    caught_up(&discovery, last.0 + 1);
    discovery.shutdown();
    assert_eq!(discovery.backlog(), None, "stopped");
    drop(tx);
    supervisor.shutdown().expect("writer");

    let conn = open_read(&dir).expect("read");
    let nodes = sitemap::nodes(&conn, &NodeQuery::default()).expect("nodes");
    let summary: Vec<(String, String, u64, Option<bool>)> = nodes
        .iter()
        .map(|n| (n.host.clone(), n.template.clone(), n.count, n.in_scope))
        .collect();
    assert_eq!(
        summary,
        [
            (
                "app.test".to_owned(),
                "/orders/{id}".to_owned(),
                60,
                Some(true)
            ),
            (
                "cdn.other.test".to_owned(),
                "/lib.js".to_owned(),
                60,
                Some(false)
            ),
        ]
    );
}

#[test]
fn stopping_the_follower_at_any_moment_resumes_with_no_duplicate_counts() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("discovery-test").expect("acquire");
    let supervisor = supervisor(&dir, &acquired);
    let tx = supervisor.handle().flow_sink().expect("capturing");
    let mut last = FlowId(0);
    for i in 0..600 {
        last = capture(&tx, "app.test", &format!("/r{}/{}", i % 12, i), 200);
    }
    committed(&tx);
    // Start and stop the follower over and over while it works through the
    // backlog: each stop lands before, between or during its batches.
    for round in 0..8u64 {
        let discovery = Discovery::start(
            &dir,
            &acquired.lock,
            supervisor.handle(),
            ScopeSnapshot::default(),
        );
        std::thread::sleep(Duration::from_millis(round * 3));
        discovery.shutdown();
    }
    let discovery = Discovery::start(
        &dir,
        &acquired.lock,
        supervisor.handle(),
        ScopeSnapshot::default(),
    );
    caught_up(&discovery, last.0);
    discovery.shutdown();
    drop(tx);
    supervisor.shutdown().expect("writer");
    drop(acquired);

    let conn = open_read(&dir).expect("read");
    let nodes = sitemap::nodes(&conn, &NodeQuery::default()).expect("nodes");
    assert_eq!(nodes.len(), 12);
    assert!(nodes.iter().all(|n| n.count == 50), "{nodes:#?}");
    assert_eq!(sitemap::watermark(&conn).expect("watermark"), last.0);
    drop(conn);
    let report = teapot_store::verify::verify(
        &dir,
        &teapot_store::verify::VerifyOptions::default(),
        &mut |_| {},
    )
    .expect("verify");
    assert!(report.is_clean(), "{report:?}");
}
