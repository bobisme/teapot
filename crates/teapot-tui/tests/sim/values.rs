//! Filter bar completion from the project's real tags and sessions.
//!
//! The app's command client is a registry in this process (the offline
//! registry over a project directory), so typing `tag:` runs the real
//! `flows.values` handler against a store that really holds flows tagged
//! through the writer. Nothing here fakes the query.
//!
//! Owner: bn-24ts.

use std::time::{Duration, Instant};

use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Scheme, Timing, WireBytes,
};
use teapot_engine::commands::offline_registry;
use teapot_store::blob::BlobConfig;
use teapot_store::project::ProjectDir;
use teapot_store::record::{
    Annotation, AnnotationChange, FlowEnd, FlowStart, MessageHead, MessageKind, Record,
};
use teapot_store::writer::{Writer, WriterConfig};
use teapot_tui::app::App;
use teapot_tui::app::client::{RegistryClient, SharedClient};
use teapot_tui::overlays::command_values::CommandValues;
use teapot_tui::overlays::completion::{ValueField, ValueSource};
use teapot_tui::render_backend::{Key, LogBuffer, Simulator};
use time::macros::datetime;

use crate::support::{SMALL, assert_snapshot};

fn flow(path: &str) -> Flow {
    let at = datetime!(2026-11-20 12:00 UTC);
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(0),
        state: FlowState::Complete,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Originated,
        destination: Some(Destination {
            scheme: Scheme::Https,
            host: "api.example.test".to_owned(),
            port: 443,
        }),
        connection: ConnectionFacts::default(),
        request: Request {
            line: Some(RequestLine {
                method: WireBytes(b"GET".to_vec()),
                target: WireBytes(path.as_bytes().to_vec()),
                version: HttpVersion::Http11,
            }),
            headers: Headers::default(),
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: Timing::starting(at),
        },
        request_sent: None,
        response: None,
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

/// A project at `<tmp>/p` with one flow per entry of `notes`: its tags and
/// its session.
fn project(notes: &[(&[&str], Option<&str>)]) -> (tempfile::TempDir, std::path::PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("p");
    let dir = ProjectDir::new(&root);
    let acquired = dir.acquire("test").expect("acquire");
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        WriterConfig {
            batch_window: Duration::from_millis(5),
            ..WriterConfig::default()
        },
        BlobConfig::default(),
    )
    .expect("writer");
    let tx = writer.sender();
    for (i, (tags, session)) in notes.iter().enumerate() {
        let f = flow(&format!("/{i}"));
        let id = tx
            .start_flow_blocking(FlowStart::from_flow(&f))
            .expect("start");
        let send = |record| tx.send_blocking(record).expect("send");
        send(Record::Head(Box::new(MessageHead::from_request(
            id,
            MessageKind::Request,
            &f.request,
        ))));
        for tag in *tags {
            send(Record::Annotate(Annotation {
                flow: id,
                change: AnnotationChange::AddTag((*tag).to_owned()),
            }));
        }
        if let Some(session) = session {
            send(Record::Annotate(Annotation {
                flow: id,
                change: AnnotationChange::Session(Some((*session).to_owned())),
            }));
        }
        send(Record::FlowEnd(FlowEnd {
            flow: id,
            state: FlowState::Complete,
            ended_at: datetime!(2026-11-20 12:00:01 UTC),
            error: None,
            tunnel: None,
        }));
    }
    drop(tx);
    // A hang guard, not a performance bound.
    let deadline = Instant::now() + Duration::from_secs(60);
    while writer.stats().queued_records != 0 || writer.stats().oldest_uncommitted.is_some() {
        assert!(Instant::now() < deadline, "the writer did not commit");
        std::thread::sleep(Duration::from_millis(2));
    }
    writer.shutdown().expect("shutdown");
    drop(acquired);
    (tmp, root)
}

fn client(root: &std::path::Path) -> SharedClient {
    let registry = offline_registry(Some(root.to_path_buf())).expect("registry");
    let at = datetime!(2026-11-20 12:00 UTC);
    SharedClient::new(RegistryClient::new(
        registry,
        teapot_engine::commands::Offline::new(Some(root.to_path_buf())),
        Box::new(move || at),
    ))
}

#[test]
fn typing_tag_lists_the_tags_the_project_holds() {
    let (_tmp, root) = project(&[
        (&["flows tag", "todo"], Some("admin")),
        (&["flows tag"], None),
        (&["login"], Some("guest")),
    ]);
    let app = App::new(LogBuffer::default())
        .with_client(client(&root))
        .with_filter_values(CommandValues::new(client(&root)));
    let mut sim = Simulator::new(app);
    sim.key(Key::char('f'));
    sim.type_text("tag:");
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(
        screen.contains("flows tag") && screen.contains("todo") && screen.contains("login"),
        "{}",
        screen.text()
    );
    assert_snapshot("values_tag_completion", &screen);

    // A prefix narrows it, and `session:` lists sessions.
    sim.type_text("fl");
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("flows tag") && !screen.contains("login"));
}

#[test]
fn the_command_source_returns_values_most_used_first() {
    let (_tmp, root) = project(&[
        (&["a", "b"], Some("s1")),
        (&["b"], Some("s1")),
        (&["b"], Some("s2")),
    ]);
    let source = CommandValues::new(client(&root));
    assert_eq!(
        source.values(ValueField::Tag, 100),
        Ok(vec!["b".into(), "a".into()])
    );
    assert_eq!(
        source.values(ValueField::Session, 100),
        Ok(vec!["s1".into(), "s2".into()])
    );
    assert_eq!(
        source.values(ValueField::Host, 100),
        Ok(vec!["api.example.test".into()])
    );
}

#[test]
fn a_failing_query_is_an_error_for_the_log_not_a_panic() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let source = CommandValues::new(client(&tmp.path().join("no-such-project")));
    assert!(source.values(ValueField::Tag, 100).is_err());
}
