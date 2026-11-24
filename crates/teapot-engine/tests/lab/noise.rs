//! Lab tests of bn-272e (M3, notes/m3-layout.md).
//!
//! Noise classes filled at capture; filter terms in flows list, tail, rules
//! and intercept.

use std::sync::Arc;
use std::time::Duration;

use teapot_core::flow::{
    Destination, FlowId, FlowState, Headers, HttpVersion, Origin, Provenance, RequestLine, Scheme,
    StatusLine, WireBytes,
};
use teapot_core::noise::{NoiseClass, NoiseRules};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::gate::scope::ScopeSnapshot;
use teapot_engine::noise::EngineNoise;
use teapot_engine::pipeline::capture::CaptureSource;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_store::queue::{MarkState, Sender};
use teapot_store::record::{FlowEnd, FlowStart, MessageHead, MessageKind, Record, StartLine};
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

fn at() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000)
}

/// One flow through the capture sender, as the proxy loop records it.
fn capture(tx: &Sender, host: &str, method: &str, target: &str, content_type: &str) -> FlowId {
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
    tx.send_blocking(head(
        MessageKind::Request,
        StartLine::Request(RequestLine {
            method: WireBytes::from(method),
            target: WireBytes::from(target),
            version: HttpVersion::Http11,
        }),
        Headers::default(),
    ))
    .expect("request");
    let mut headers = Headers::default();
    headers.push("Content-Type", content_type);
    tx.send_blocking(head(
        MessageKind::Response,
        StartLine::Status(StatusLine {
            version: HttpVersion::Http11,
            status: 200,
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

#[test]
fn capture_classifies_with_the_engines_rules_and_the_scope_in_force() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("noise-test").expect("acquire");
    let supervisor = CaptureSupervisor::start(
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
    .expect("supervisor");
    let scope = ScopeSnapshot::default();
    supervisor.noise_slot().set(Arc::new(EngineNoise::new(
        NoiseRules::default(),
        scope.clone(),
    )));
    let tx = supervisor.handle().flow_sink().expect("capturing");

    let beacon = capture(&tx, "api.segment.io", "POST", "/v1/t", "application/json");
    let asset = capture(&tx, "api.segment.io", "GET", "/x.css", "text/css");
    let page = capture(&tx, "app.test", "GET", "/", "text/html");
    // The scope changes between two flows: the next flow sees it. The writer
    // classifies when it applies a record, so wait for the first three.
    let mark = tx.mark();
    let began = std::time::Instant::now();
    // A hang guard, not a performance bound.
    while mark.state() != MarkState::Committed {
        assert!(began.elapsed() < Duration::from_secs(60), "no commit");
        std::thread::sleep(Duration::from_millis(2));
    }
    let mut target = Scope::default();
    target
        .add(ScopeEntry::parse("api.segment.io").expect("entry"))
        .expect("add");
    scope.replace(target);
    let beacon_in_scope = capture(&tx, "api.segment.io", "POST", "/v1/t", "application/json");
    let asset_in_scope = capture(&tx, "api.segment.io", "GET", "/x.css", "text/css");
    drop(tx);
    supervisor.shutdown().expect("writer");

    let conn = open_read(&dir).expect("reader");
    let class = |id: FlowId| -> NoiseClass {
        let name: String = conn
            .query_row(
                "SELECT noise FROM flows WHERE id = ?1",
                [id.to_rowid().expect("rowid")],
                |r| r.get(0),
            )
            .expect("class");
        name.parse().expect("name")
    };
    assert_eq!(class(beacon), NoiseClass::Telemetry);
    assert_eq!(class(asset), NoiseClass::Static);
    assert_eq!(class(page), NoiseClass::None);
    assert_eq!(class(beacon_in_scope), NoiseClass::None);
    assert_eq!(class(asset_in_scope), NoiseClass::Static);
}
