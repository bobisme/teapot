//! `macros stop` fills its session through the sessions commands' host path
//! (`SessionHost::fill`: one write, then `changed`), so a running engine
//! learns of the change. The flow goes in through the real store writer; the
//! host here writes as the offline context does and records each `changed`.

use std::path::Path;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Response, Scheme, StatusLine, Timing, WireBytes,
};
use teapot_core::session::{Session, SessionName};
use teapot_store::project::ProjectDir;
use teapot_store::record::{BodyEnd, FlowEnd, FlowStart, MessageHead, MessageKind, Record};
use teapot_store::sessions as store;
use teapot_store::writer::{Writer, WriterConfig};
use time::OffsetDateTime;

use super::*;
use crate::commands::projects::ProjectCtx;

const T0: OffsetDateTime = time::macros::datetime!(2026-11-21 10:00:00 UTC);

/// Writes as [`Offline`] does; records every `changed`.
struct Host {
    offline: Offline,
    root: std::path::PathBuf,
    changed: Mutex<Vec<Option<String>>>,
}

impl ProjectCtx for Host {
    fn explicit(&self) -> Option<&Path> {
        Some(&self.root)
    }
}

impl SessionHost for Host {
    fn write<R: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Connection) -> R + Send + 'static,
    ) -> Result<R, CommandError> {
        SessionHost::write(&self.offline, job)
    }

    fn changed(&self, session: Option<&SessionName>) {
        self.changed
            .lock()
            .expect("changed")
            .push(session.map(|s| s.as_str().to_owned()));
    }
}

fn headers(pairs: &[(&str, &str)]) -> Headers {
    let mut h = Headers::default();
    for (n, v) in pairs {
        h.push(n.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    h
}

/// A `POST /api/save` of the browser with a cookie the session lacks and a
/// password in its form.
fn save_flow() -> Flow {
    let mut res_timing = Timing::starting(T0);
    res_timing.body_done = Some(T0 + time::Duration::milliseconds(20));
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(0),
        state: FlowState::Complete,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Originated,
        destination: Some(Destination {
            scheme: Scheme::Http,
            host: "shop.example.test".to_owned(),
            port: 80,
        }),
        connection: ConnectionFacts::default(),
        request: Request {
            line: Some(RequestLine {
                method: WireBytes(b"POST".to_vec()),
                target: WireBytes(b"/api/save".to_vec()),
                version: HttpVersion::Http11,
            }),
            headers: headers(&[
                ("host", "shop.example.test"),
                ("cookie", "sid=Zq8Lx2Vw9Rt4Ny6Pb3Kd7Hs1"),
                ("content-type", "application/x-www-form-urlencoded"),
            ]),
            body: Some(Body::complete_bytes(
                b"user=alice&password=correct-horse-battery".to_vec(),
            )),
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: Timing::starting(T0),
        },
        request_sent: None,
        response: Some(Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status: 200,
                reason: WireBytes(b"OK".to_vec()),
            }),
            headers: headers(&[("content-type", "text/plain")]),
            body: Some(Body::complete_bytes(b"saved\n".to_vec())),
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

/// Stores `flow` through the real writer, then lets the engine lock go.
fn store_flow(dir: &ProjectDir, flow: &Flow) {
    let acquired = dir.acquire("test").expect("acquire");
    let writer = Writer::start(
        dir,
        &acquired.lock,
        WriterConfig {
            batch_window: Duration::from_millis(5),
            ..WriterConfig::default()
        },
        teapot_store::blob::BlobConfig::default(),
    )
    .expect("writer");
    let tx = writer.sender();
    let id = tx
        .start_flow_blocking(FlowStart::from_flow(flow))
        .expect("start");
    let send = |record| tx.send_blocking(record).expect("send");
    let req = &flow.request;
    send(Record::Head(Box::new(MessageHead::from_request(
        id,
        MessageKind::Request,
        req,
    ))));
    if let Some(body) = &req.body {
        let end = BodyEnd::from_body(id, MessageKind::Request, body, req.timing.body_done, None)
            .expect("body");
        send(Record::Body(Box::new(end)));
    }
    if let Some(res) = &flow.response {
        send(Record::Head(Box::new(MessageHead::from_response(
            id,
            MessageKind::Response,
            res,
        ))));
        if let Some(body) = &res.body {
            let end =
                BodyEnd::from_body(id, MessageKind::Response, body, res.timing.body_done, None)
                    .expect("body");
            send(Record::Body(Box::new(end)));
        }
    }
    send(Record::FlowEnd(FlowEnd {
        flow: id,
        state: flow.state,
        ended_at: T0 + time::Duration::seconds(1),
        error: None,
        tunnel: None,
    }));
    // A hang guard of about 60 s (30,000 sleeps of 2 ms), not a performance
    // bound; counted, since engine sources read no clock.
    for _ in 0..30_000 {
        let s = writer.stats();
        if s.queued_records == 0 && s.oldest_uncommitted.is_none() {
            return;
        }
        thread::sleep(Duration::from_millis(2));
    }
    panic!("the writer did not commit");
}

#[test]
fn stop_fills_the_session_through_the_host_and_says_it_changed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    store_flow(&dir, &save_flow());
    let host = Host {
        offline: Offline::new(Some(tmp.path().to_owned())),
        root: tmp.path().to_owned(),
        changed: Mutex::new(Vec::new()),
    };
    let name = SessionName::new("shop").expect("name");
    let session = Session::new(name.clone(), T0);
    host.write(move |conn| store::create(conn, &session))
        .expect("write")
        .expect("create");

    let recorder = Arc::new(Recorder::default());
    recorder
        .start(Recording {
            name: "save".to_owned(),
            session: Some("shop".to_owned()),
            keep_literals: false,
            after_flow: 0,
            started_at: T0,
        })
        .expect("start");
    let args = MacrosStopArgs {
        session: None,
        keep_literals: false,
        replace: false,
        dry_run: false,
        discard: false,
    };
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("runtime");
    let reply = runtime
        .block_on(stop(&host, &recorder, &args))
        .expect("stop");
    let next: Vec<&str> = reply
        .advice
        .iter()
        .filter(|a| a.kind == "next")
        .map(|a| a.message.as_str())
        .collect();
    assert_eq!(next, ["teapot macros check save --flows 1"]);
    let view = &reply.value;
    assert!(view.written, "{view:?}");
    assert_eq!(view.cookies, ["sid for http://shop.example.test"]);
    assert!(
        view.secrets.iter().any(|s| s.starts_with("shop.password")),
        "{:?}",
        view.secrets
    );

    // The session was written once, through the host, and `changed` was
    // called for it after (on main its engine body is still the bn-wef0
    // seam; this asserts the call).
    assert_eq!(
        *host.changed.lock().expect("changed"),
        [Some("shop".to_owned())]
    );
    let check = name;
    let (jar, secrets) = host
        .write(move |conn| {
            let session = store::load(conn, &check).expect("load").expect("there");
            let names = store::secret_names(conn, &check).expect("names");
            (session.jar.iter().count(), names.len())
        })
        .expect("read");
    assert_eq!(jar, 1);
    assert!(secrets >= 1);
    assert!(recorder.current().is_none());
}
