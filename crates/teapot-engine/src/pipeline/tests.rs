//! Pipeline tests: phase order, every early exit, captured records,
//! provenance, and property tests of the driver. Sans-I/O: a tiny loop stands
//! in for the proxy loop, feeding `MessageReader` events to the driver.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use proptest::prelude::*;
use teapot_core::codec::event::Event;
use teapot_core::codec::limits::Limits;
use teapot_core::codec::reader::{MessageReader, Step};
use teapot_core::codec::serialize::NextHop;
use teapot_core::flow::{
    Completeness, ConnectionFacts, Delivery, Destination, FlowId, FlowState, Origin, Provenance,
    Scheme,
};
use teapot_store::record::{BodyContent, FlowStart, MessageKind, Record};
use time::OffsetDateTime;
use time::macros::datetime;

use super::capture::{
    CaptureCounters, CaptureEvent, FlowRecorder, RecordSink, Recorded, SinkClosed,
};
use super::driver::{
    Action, After, ConnectFailure, Exchange, ExchangeParts, Finish, Input, Upstream, Want,
};
use super::gate::{AllowAll, GateQuery, GateVerdict, Refusal, RequestGate, UnboundGate};
use super::headers_phase::BodyLimits;
use super::provenance::{
    EDITED_CONTENT_TAG, EDITED_DESTINATION_TAG, EditScope, FlowProvenance, ListenerRole,
};
use super::stage::{LocalReply, RequestEdit, ResponseEdit, Stage, StageOutcome, StageSlot, Stages};
use crate::clock::{Clock, SharedClock};

// ----- harness -----------------------------------------------------------------

#[derive(Debug)]
struct FixedClock;

impl Clock for FixedClock {
    fn now_utc(&self) -> OffsetDateTime {
        datetime!(2026-11-19 12:00 UTC)
    }

    fn monotonic(&self) -> Duration {
        Duration::ZERO
    }
}

fn clock() -> SharedClock {
    Arc::new(FixedClock)
}

fn server() -> SocketAddr {
    "192.0.2.10:80".parse().unwrap_or_else(|_| unreachable!())
}

fn parts(stages: Stages, gate: Arc<dyn RequestGate>, provenance: FlowProvenance) -> ExchangeParts {
    ExchangeParts {
        clock: clock(),
        facts: ConnectionFacts::default(),
        provenance,
        stages,
        gate,
        limits: BodyLimits::default(),
        next_hop: NextHop::Origin,
        started_at: datetime!(2026-11-19 12:00 UTC),
        client_cookies: None,
    }
}

fn relayed() -> FlowProvenance {
    FlowProvenance::from_listener(ListenerRole::Main)
}

/// One side's bytes and its reader.
struct Side {
    reader: MessageReader,
    bytes: Vec<u8>,
    pos: usize,
    /// Bytes per read, as a socket would cut them.
    step: usize,
}

impl Side {
    fn new(reader: MessageReader, bytes: &[u8]) -> Self {
        Self::cut(reader, bytes, usize::MAX)
    }

    fn cut(reader: MessageReader, bytes: &[u8], step: usize) -> Self {
        Self {
            reader,
            bytes: bytes.to_vec(),
            pos: 0,
            step: step.max(1),
        }
    }

    /// The next event; the peer closes once its bytes run out.
    fn next(&mut self) -> Option<Event> {
        loop {
            let end = self.pos.saturating_add(self.step).min(self.bytes.len());
            let input = &self.bytes[self.pos..end];
            match self.reader.feed(input) {
                Step::Event {
                    event, consumed, ..
                } => {
                    self.pos += consumed;
                    return Some(event);
                }
                Step::NeedMore => {
                    self.pos = end;
                    if self.pos == self.bytes.len() {
                        return self.reader.close();
                    }
                }
                Step::Paused { .. } | Step::Stopped { .. } => return None,
            }
        }
    }
}

/// What a run did.
#[derive(Debug, Default)]
struct Run {
    actions: Vec<Action>,
}

impl Run {
    fn upstream(&self) -> Vec<u8> {
        self.actions
            .iter()
            .filter_map(|a| match a {
                Action::WriteUpstream { bytes, .. } => Some(bytes.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect()
    }

    fn client(&self) -> String {
        let bytes: Vec<u8> = self
            .actions
            .iter()
            .filter_map(|a| match a {
                Action::WriteClient(b) => Some(b.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn dials(&self) -> Vec<Destination> {
        self.actions
            .iter()
            .filter_map(|a| match a {
                Action::Dial(d) => Some(d.destination.clone()),
                _ => None,
            })
            .collect()
    }

    fn captures(&self) -> Vec<&CaptureEvent> {
        self.actions
            .iter()
            .filter_map(|a| match a {
                Action::Capture(c) => Some(c),
                _ => None,
            })
            .collect()
    }

    fn finish(&self) -> Option<Finish> {
        self.actions.iter().rev().find_map(|a| match a {
            Action::Finish(f) => Some(*f),
            _ => None,
        })
    }

    fn end_state(&self) -> Option<FlowState> {
        self.captures().iter().find_map(|c| match c {
            CaptureEvent::End(end) => Some(end.state),
            _ => None,
        })
    }

    fn tags(&self) -> Vec<String> {
        self.captures()
            .iter()
            .filter_map(|c| match c {
                CaptureEvent::Tag(t) => Some(t.clone()),
                _ => None,
            })
            .collect()
    }

    fn head(&self, kind: MessageKind) -> Option<String> {
        self.captures().iter().find_map(|c| match c {
            CaptureEvent::RequestHead(k, r) if *k == kind => {
                Some(String::from_utf8_lossy(r.raw_head.as_bytes()).into_owned())
            }
            CaptureEvent::ResponseHead(k, r) if *k == kind => {
                Some(String::from_utf8_lossy(r.raw_head.as_bytes()).into_owned())
            }
            _ => None,
        })
    }

    fn body(&self, kind: MessageKind) -> Option<&super::capture::BodyRecord> {
        self.captures().into_iter().find_map(|c| match c {
            CaptureEvent::Body(b) if b.kind == kind => Some(&**b),
            _ => None,
        })
    }

    fn chunks(&self, kind: MessageKind) -> Vec<u8> {
        self.captures()
            .iter()
            .filter_map(|c| match c {
                CaptureEvent::Chunk(k, bytes) if *k == kind => Some(bytes.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect()
    }
}

/// Runs one exchange: the client sends `request`, the server answers
/// `response`, both then close.
fn drive(exchange: &mut Exchange, request: &[u8], response: &[u8]) -> Run {
    drive_cut(exchange, request, response, usize::MAX)
}

/// As [`drive`], with each side read `step` bytes at a time.
fn drive_cut(exchange: &mut Exchange, request: &[u8], response: &[u8], step: usize) -> Run {
    let mut client = Side::cut(MessageReader::requests(Limits::default()), request, step);
    let mut upstream: Option<Side> = None;
    let mut run = Run::default();
    for _ in 0..10_000 {
        let input = match exchange.wants() {
            Want::Nothing => break,
            Want::Request => client.next().map_or(Input::ClientGone, Input::Request),
            // bn-1he: no stage here holds.
            Want::Decision => Input::Decision(Box::new(crate::intercept::queue::Decided {
                decision: crate::intercept::queue::Decision::Forward,
                timed_out: false,
            })),
            // bn-39op: no stage here calls a hook.
            Want::HookReply => Input::Abort {
                reason: "no hook call was made here".to_owned(),
                reply: None,
            },
            Want::Connection => Input::Connected(Upstream {
                server_addr: server(),
                server_tls: None,
                off_pass: false,
            }),
            Want::Response | Want::RequestOrResponse => {
                let from_client = if exchange.wants() == Want::RequestOrResponse {
                    client.next()
                } else {
                    None
                };
                from_client.map_or_else(
                    || {
                        upstream
                            .as_mut()
                            .and_then(Side::next)
                            .map_or(Input::UpstreamClosed, Input::Response)
                    },
                    Input::Request,
                )
            }
        };
        let actions = exchange.handle(input);
        for action in &actions {
            if let Action::Dial(dial) = action {
                upstream = Some(Side::cut(
                    MessageReader::responses(&dial.method, Limits::default()),
                    response,
                    step,
                ));
            }
        }
        run.actions.extend(actions);
    }
    run
}

fn exchange_with(
    stages: Stages,
    gate: Arc<dyn RequestGate>,
    provenance: FlowProvenance,
) -> Exchange {
    Exchange::new(parts(stages, gate, provenance))
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Up: 1\r\n\r\nhello";

// ----- stages used by the tests ----------------------------------------------

/// Logs each phase it sees, and the gate, into one list.
#[derive(Default)]
struct Log(Mutex<Vec<&'static str>>);

impl Log {
    fn push(&self, what: &'static str) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(what);
    }

    fn take(&self) -> Vec<&'static str> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

struct Recording(Arc<Log>);

impl Stage for Recording {
    fn name(&self) -> &'static str {
        "recording"
    }
    fn wants_request_body(&self) -> bool {
        true
    }
    fn wants_response_body(&self) -> bool {
        true
    }
    fn request_headers(&self, _: &mut RequestEdit<'_>) -> StageOutcome {
        self.0.push("request_headers");
        StageOutcome::Continue
    }
    fn request_body(&self, _: &mut RequestEdit<'_>) -> StageOutcome {
        self.0.push("request_body");
        StageOutcome::Continue
    }
    fn response_headers(&self, _: &mut ResponseEdit<'_>) -> StageOutcome {
        self.0.push("response_headers");
        StageOutcome::Continue
    }
    fn response_body(&self, _: &mut ResponseEdit<'_>) -> StageOutcome {
        self.0.push("response_body");
        StageOutcome::Continue
    }
}

struct LoggingGate(Arc<Log>, GateVerdict);

impl RequestGate for LoggingGate {
    fn check(&self, _: &GateQuery<'_>) -> GateVerdict {
        self.0.push("gate");
        self.1.clone()
    }
}

/// Does one thing in one phase.
struct Act {
    body: bool,
    act: fn(&mut RequestEdit<'_>) -> StageOutcome,
}

impl Stage for Act {
    fn name(&self) -> &'static str {
        "act"
    }
    fn credential_fields(&self, _: &ConnectionFacts) -> Vec<String> {
        vec!["x-tenant".to_owned()]
    }
    fn wants_request_body(&self) -> bool {
        self.body
    }
    fn request_headers(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        if self.body {
            StageOutcome::Continue
        } else {
            (self.act)(edit)
        }
    }
    fn request_body(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        if self.body {
            (self.act)(edit)
        } else {
            StageOutcome::Continue
        }
    }
}

fn one(stage: impl Stage + 'static) -> Stages {
    Stages::new(vec![(StageSlot::Rules, Arc::new(stage) as Arc<dyn Stage>)])
}

// ----- the empty stage list and phase order ---------------------------------

#[test]
fn an_empty_stage_list_forwards_correctly() {
    let mut ex = exchange_with(Stages::default(), Arc::new(UnboundGate), relayed());
    let run = drive(
        &mut ex,
        b"GET http://example.test/a?b HTTP/1.1\r\nHost: example.test\r\nProxy-Connection: keep-alive\r\nAccept: */*\r\n\r\n",
        OK,
    );
    assert_eq!(
        run.dials(),
        vec![Destination {
            scheme: Scheme::Http,
            host: "example.test".to_owned(),
            port: 80
        }]
    );
    assert_eq!(
        String::from_utf8_lossy(&run.upstream()),
        "GET /a?b HTTP/1.1\r\nHost: example.test\r\nAccept: */*\r\n\r\n"
    );
    assert_eq!(
        run.client(),
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Up: 1\r\n\r\nhello"
    );
    assert_eq!(
        run.finish(),
        Some(Finish {
            state: FlowState::Complete,
            client: After::Reuse,
            upstream: After::Reuse
        })
    );
    assert_eq!(run.tags(), vec!["unbound".to_owned()]);
    assert_eq!(ex.provenance().policy(), Provenance::Relayed);
}

#[test]
fn an_empty_stage_list_streams_bodies_both_ways() {
    let mut ex = exchange_with(Stages::default(), Arc::new(AllowAll), relayed());
    let run = drive(
        &mut ex,
        b"POST /up HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwxyz\r\n0\r\n\r\n",
    );
    assert_eq!(
        String::from_utf8_lossy(&run.upstream()),
        "POST /up HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\n\r\n"
    );
    assert_eq!(
        run.client(),
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwxyz\r\n0\r\n\r\n"
    );
    assert_eq!(run.chunks(MessageKind::Request), b"abcde");
    assert_eq!(run.chunks(MessageKind::RequestSent), b"abcde");
    assert_eq!(run.chunks(MessageKind::ResponseSent), b"wxyz");
    let body = run.body(MessageKind::Request).expect("request body");
    assert_eq!(body.content, BodyContent::Chunks);
    assert_eq!(body.observed_len, Some(5));
    assert_eq!(body.delivery, Delivery::Streamed { from: 0 });
    assert_eq!(run.end_state(), Some(FlowState::Complete));
}

#[test]
fn phases_run_in_order_and_the_gate_comes_last_before_the_dial() {
    let log = Arc::new(Log::default());
    let stages = one(Recording(Arc::clone(&log)));
    let gate = Arc::new(LoggingGate(Arc::clone(&log), GateVerdict::allow()));
    let mut ex = exchange_with(stages, gate, relayed());
    let run = drive(
        &mut ex,
        b"POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 2\r\n\r\nhi",
        OK,
    );
    assert_eq!(
        log.take(),
        vec![
            "request_headers",
            "request_body",
            "gate",
            "response_headers",
            "response_body"
        ]
    );
    // The dial is the first network action, and it follows the gate.
    let first_io = run
        .actions
        .iter()
        .find(|a| !matches!(a, Action::Capture(_)));
    assert!(matches!(first_io, Some(Action::Dial(_))));
    assert_eq!(run.end_state(), Some(FlowState::Complete));
    let body = run.body(MessageKind::Request).expect("buffered body");
    assert_eq!(body.content, BodyContent::Bytes(b"hi".to_vec()));
    assert_eq!(body.delivery, Delivery::Buffered);
    assert_eq!(run.client(), String::from_utf8_lossy(OK));
}

#[test]
fn the_first_capture_is_the_start_and_the_last_is_the_end() {
    let mut ex = exchange_with(Stages::default(), Arc::new(AllowAll), relayed());
    let run = drive(&mut ex, b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n", OK);
    let captures = run.captures();
    assert!(matches!(captures.first(), Some(CaptureEvent::Start(_))));
    assert!(matches!(captures.last(), Some(CaptureEvent::End(_))));
    assert!(matches!(run.actions.last(), Some(Action::Finish(_))));
    assert_eq!(ex.wants(), Want::Nothing);
    assert!(
        ex.handle(Input::ClientGone).is_empty(),
        "a finished exchange ignores input"
    );
}

// ----- early exits ---------------------------------------------------------------

#[test]
fn a_local_reply_from_a_stage_is_never_sent_upstream() {
    let stages = one(Act {
        body: false,
        act: |_| StageOutcome::Reply(LocalReply::text(418, "I'm a teapot", "short and stout")),
    });
    let mut ex = exchange_with(stages, Arc::new(AllowAll), relayed());
    let run = drive(&mut ex, b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n", OK);
    assert_eq!(run.dials(), Vec::<Destination>::new());
    assert_eq!(run.upstream(), b"");
    assert!(
        run.client().starts_with("HTTP/1.1 418 I'm a teapot\r\n"),
        "{}",
        run.client()
    );
    assert!(run.client().ends_with("short and stout\n"));
    assert_eq!(run.end_state(), Some(FlowState::Complete));
    assert!(run.head(MessageKind::ResponseSent).is_some());
    assert!(
        run.head(MessageKind::Response).is_none(),
        "no server response"
    );
}

#[test]
fn a_refusal_answers_locally_and_never_dials() {
    let refusal = Refusal::new("not-listed", "192.0.2.10:80 is not on the pass");
    let log = Arc::new(Log::default());
    let gate = Arc::new(LoggingGate(Arc::clone(&log), GateVerdict::Refuse(refusal)));
    let mut ex = exchange_with(Stages::default(), gate, relayed());
    let run = drive(&mut ex, b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n", OK);
    assert_eq!(log.take(), vec!["gate"]);
    assert_eq!(run.dials(), Vec::<Destination>::new());
    assert_eq!(run.upstream(), b"");
    let client = run.client();
    assert!(client.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{client}");
    assert!(client.contains("not-listed"));
    assert!(client.contains("192.0.2.10:80 is not on the pass"));
    assert_eq!(run.end_state(), Some(FlowState::Error));
    let error = run.captures().iter().find_map(|c| match c {
        CaptureEvent::End(end) => end.error.clone(),
        _ => None,
    });
    assert!(error.is_some_and(|e| e.contains("not-listed")));
}

#[test]
fn a_connector_refusal_is_a_403_and_a_failed_dial_a_502() {
    for (failure, status, state) in [
        (
            ConnectFailure::Refused(Refusal::new("name-not-listed", "x")),
            "403",
            FlowState::Error,
        ),
        (
            ConnectFailure::Failed("connection refused".to_owned()),
            "502",
            FlowState::Error,
        ),
    ] {
        let mut ex = exchange_with(Stages::default(), Arc::new(AllowAll), relayed());
        let mut client = Side::new(
            MessageReader::requests(Limits::default()),
            b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n",
        );
        let mut run = Run::default();
        while ex.wants() == Want::Request {
            let event = client.next().expect("event");
            run.actions.extend(ex.handle(Input::Request(event)));
        }
        assert_eq!(ex.wants(), Want::Connection);
        run.actions.extend(ex.handle(Input::ConnectFailed(failure)));
        assert_eq!(run.upstream(), b"");
        assert!(
            run.client().starts_with(&format!("HTTP/1.1 {status}")),
            "{}",
            run.client()
        );
        assert_eq!(run.end_state(), Some(state));
    }
}

#[test]
fn a_stage_abort_writes_nothing_and_closes_both() {
    let stages = one(Act {
        body: true,
        act: |_| StageOutcome::Abort("dropped by rule 3".to_owned()),
    });
    let mut ex = exchange_with(stages, Arc::new(AllowAll), relayed());
    let run = drive(
        &mut ex,
        b"POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 1\r\n\r\nx",
        OK,
    );
    assert_eq!(run.dials(), Vec::<Destination>::new());
    assert_eq!(run.upstream(), b"");
    assert_eq!(run.client(), "");
    assert_eq!(
        run.finish(),
        Some(Finish {
            state: FlowState::Error,
            client: After::Close,
            upstream: After::Close
        })
    );
}

#[test]
fn ambiguous_framing_is_a_400_captured_as_malformed_and_not_forwarded() {
    let mut ex = exchange_with(Stages::default(), Arc::new(AllowAll), relayed());
    let request = b"POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    let run = drive(&mut ex, request, OK);
    assert_eq!(run.dials(), Vec::<Destination>::new());
    assert_eq!(run.upstream(), b"");
    assert!(
        run.client().starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "{}",
        run.client()
    );
    assert!(
        run.client().contains("Connection: close"),
        "{}",
        run.client()
    );
    assert_eq!(run.end_state(), Some(FlowState::Malformed));
    let head = run.head(MessageKind::Request).expect("request captured");
    assert!(head.contains("Transfer-Encoding: chunked"));
    assert_eq!(run.finish().map(|f| f.client), Some(After::Close));
}

#[test]
fn a_malformed_request_is_captured_and_not_forwarded() {
    let mut ex = exchange_with(Stages::default(), Arc::new(AllowAll), relayed());
    let run = drive(&mut ex, b"GET / HTTP/1.1\r\nHost : h.test\r\n\r\n", OK);
    assert_eq!(run.upstream(), b"");
    assert_eq!(run.end_state(), Some(FlowState::Malformed));
    assert!(
        run.head(MessageKind::Request)
            .is_some_and(|h| h.contains("Host : h.test"))
    );

    let mut ex = exchange_with(Stages::default(), Arc::new(AllowAll), relayed());
    let huge = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(70_000));
    let run = drive(&mut ex, huge.as_bytes(), OK);
    assert_eq!(run.upstream(), b"");
    assert!(
        run.client().starts_with("HTTP/1.1 431 "),
        "{}",
        run.client()
    );
    assert_eq!(run.end_state(), Some(FlowState::Malformed));
}

#[test]
fn a_broken_chunk_while_buffering_is_a_400_and_nothing_is_sent() {
    let stages = one(Recording(Arc::new(Log::default())));
    let mut ex = exchange_with(stages, Arc::new(AllowAll), relayed());
    let run = drive(
        &mut ex,
        b"POST / HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        OK,
    );
    assert_eq!(run.dials(), Vec::<Destination>::new());
    assert!(run.client().starts_with("HTTP/1.1 400"), "{}", run.client());
    assert_eq!(run.end_state(), Some(FlowState::Malformed));
}

#[test]
fn a_malformed_response_is_a_502() {
    let mut ex = exchange_with(Stages::default(), Arc::new(AllowAll), relayed());
    let run = drive(
        &mut ex,
        b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
    );
    assert!(
        run.client().starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
        "{}",
        run.client()
    );
    assert_eq!(run.end_state(), Some(FlowState::Malformed));
}

#[test]
fn no_response_at_all_is_a_502() {
    let mut ex = exchange_with(Stages::default(), Arc::new(AllowAll), relayed());
    let run = drive(&mut ex, b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n", b"");
    assert!(run.client().starts_with("HTTP/1.1 502"), "{}", run.client());
    assert_eq!(run.end_state(), Some(FlowState::Error));
}

// ----- interruptions -------------------------------------------------------------

#[test]
fn an_interrupted_streamed_request_body_is_recorded_as_interrupted() {
    let mut ex = exchange_with(Stages::default(), Arc::new(AllowAll), relayed());
    let run = drive(
        &mut ex,
        b"POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 10\r\n\r\nabc",
        OK,
    );
    assert_eq!(
        String::from_utf8_lossy(&run.upstream())
            .rsplit("\r\n")
            .next(),
        Some("abc")
    );
    assert_eq!(run.end_state(), Some(FlowState::Interrupted));
    for kind in [MessageKind::Request, MessageKind::RequestSent] {
        let body = run.body(kind).expect("body");
        assert_eq!(body.completeness, Completeness::Interrupted);
        assert_eq!(body.observed_len, Some(3));
    }
    assert_eq!(
        run.finish().map(|f| (f.client, f.upstream)),
        Some((After::Close, After::Close))
    );
}

#[test]
fn an_interrupted_streamed_response_closes_the_client() {
    let mut ex = exchange_with(Stages::default(), Arc::new(AllowAll), relayed());
    let run = drive(
        &mut ex,
        b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc",
    );
    assert!(run.client().ends_with("abc"));
    assert_eq!(run.end_state(), Some(FlowState::Interrupted));
    assert_eq!(
        run.body(MessageKind::Response).map(|b| b.completeness),
        Some(Completeness::Interrupted)
    );
}

#[test]
fn a_client_leaving_mid_exchange_ends_it_interrupted() {
    let mut ex = exchange_with(Stages::default(), Arc::new(AllowAll), relayed());
    let mut client = Side::new(
        MessageReader::requests(Limits::default()),
        b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n",
    );
    while ex.wants() == Want::Request {
        let event = client.next().expect("event");
        let _ = ex.handle(Input::Request(event));
    }
    let actions = ex.handle(Input::ClientGone);
    let run = Run { actions };
    assert_eq!(run.end_state(), Some(FlowState::Interrupted));
    assert_eq!(ex.wants(), Want::Nothing);
}

#[test]
fn a_body_past_the_buffer_limit_cuts_over_to_streaming() {
    let mut p = parts(
        one(Recording(Arc::new(Log::default()))),
        Arc::new(AllowAll),
        relayed(),
    );
    p.limits = BodyLimits {
        buffer_limit: 4,
        capture_cap: 1024,
    };
    let mut ex = Exchange::new(p);
    let run = drive_cut(
        &mut ex,
        b"POST / HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n",
        OK,
        1,
    );
    assert!(
        String::from_utf8_lossy(&run.upstream())
            .ends_with("\r\n\r\n5\r\nabcde\r\n1\r\nf\r\n0\r\n\r\n")
    );
    assert_eq!(
        run.body(MessageKind::Request).map(|b| b.delivery),
        Some(Delivery::Streamed { from: 4 })
    );
    assert!(
        run.tags()
            .contains(&super::driver::BODY_STAGES_SKIPPED_TAG.to_owned())
    );
    assert_eq!(run.end_state(), Some(FlowState::Complete));
}

/// bn-1mko: every upstream write says where its body data sits, and the
/// data so marked, write after write, is the body as sent (framing, the
/// head and the last chunk excluded), buffered, streamed by length,
/// streamed chunked, and cut over from the buffer to streaming.
#[test]
fn every_upstream_write_marks_exactly_its_body_data() {
    let chunked = b"POST / HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n";
    let length = b"POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 6\r\n\r\nabcdef";
    let cases: [(&[u8], u64, bool); 4] = [
        (length, 1024, true),
        (length, 4, false),
        (chunked, 4, false),
        (chunked, 1024, true),
    ];
    for (request, buffer_limit, wants) in cases {
        let stages = if wants {
            one(Recording(Arc::new(Log::default())))
        } else {
            Stages::default()
        };
        let mut p = parts(stages, Arc::new(AllowAll), relayed());
        p.limits = BodyLimits {
            buffer_limit,
            capture_cap: 1024,
        };
        let mut ex = Exchange::new(p);
        let run = drive_cut(&mut ex, request, OK, 1);
        let marked: Vec<u8> = run
            .actions
            .iter()
            .filter_map(|a| match a {
                Action::WriteUpstream { bytes, body } => bytes.get(body.clone()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect();
        let case = String::from_utf8_lossy(request);
        assert_eq!(marked, b"abcdef", "{case} (buffer {buffer_limit})");
        let sent = run
            .body(MessageKind::RequestSent)
            .and_then(|b| b.observed_len);
        assert_eq!(sent, Some(6), "{case}");
        assert_eq!(run.end_state(), Some(FlowState::Complete), "{case}");
    }
}

#[test]
fn a_streamed_body_past_the_capture_cap_is_truncated_but_relayed_whole() {
    let mut p = parts(Stages::default(), Arc::new(AllowAll), relayed());
    p.limits = BodyLimits {
        buffer_limit: 1024,
        capture_cap: 2,
    };
    let mut ex = Exchange::new(p);
    let run = drive(&mut ex, b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n", OK);
    assert!(run.client().ends_with("hello"));
    assert_eq!(run.chunks(MessageKind::Response), b"he");
    let body = run.body(MessageKind::Response).expect("body");
    assert_eq!(body.completeness, Completeness::Truncated);
    assert_eq!(body.observed_len, Some(5));
}

#[test]
fn an_interim_100_is_forwarded_during_a_streamed_upload() {
    let mut ex = exchange_with(Stages::default(), Arc::new(AllowAll), relayed());
    let run = drive(
        &mut ex,
        b"POST / HTTP/1.1\r\nHost: h.test\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nhi",
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    );
    let client = run.client();
    assert!(
        client.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"),
        "{client}"
    );
    assert!(String::from_utf8_lossy(&run.upstream()).ends_with("\r\n\r\nhi"));
    assert_eq!(run.end_state(), Some(FlowState::Complete));
}

// ----- provenance and edits --------------------------------------------------------

fn set_header(edit: &mut RequestEdit<'_>) -> StageOutcome {
    edit.headers_mut().push("X-Added", "1");
    StageOutcome::Continue
}

#[test]
fn a_stage_that_edits_a_relayed_request_turns_it_originated() {
    struct Spy(Arc<Mutex<Vec<(Provenance, EditScope)>>>);
    impl RequestGate for Spy {
        fn check(&self, q: &GateQuery<'_>) -> GateVerdict {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((q.provenance.policy(), q.provenance.edit()));
            GateVerdict::allow()
        }
    }
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut ex = exchange_with(
        one(Act {
            body: false,
            act: set_header,
        }),
        Arc::new(Spy(Arc::clone(&seen))),
        relayed(),
    );
    let run = drive(&mut ex, b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n", OK);
    // The gate saw an originated request with a content edit.
    assert_eq!(
        *seen.lock().unwrap_or_else(PoisonError::into_inner),
        vec![(Provenance::Originated, EditScope::Content)]
    );
    assert_eq!(ex.provenance().entered(), Provenance::Relayed);
    assert!(
        !ex.provenance().spends_unit(),
        "content edits spend no unit"
    );
    // The store hears of it: provenance update and the edit tag.
    assert!(run.captures().iter().any(|c| matches!(
        c,
        CaptureEvent::Update(u) if u.provenance == Some(Provenance::Originated)
    )));
    assert!(run.tags().contains(&EDITED_CONTENT_TAG.to_owned()));
    // The start was recorded relayed (fixed at entry), the update changes it.
    assert!(run.captures().iter().any(|c| matches!(
        c,
        CaptureEvent::Start(s) if s.provenance == Provenance::Relayed
    )));
    assert!(String::from_utf8_lossy(&run.upstream()).contains("X-Added: 1\r\n"));
}

#[test]
fn an_unchanged_relay_stays_relayed_with_a_stage_that_only_reads() {
    let stages = one(Recording(Arc::new(Log::default())));
    let mut ex = exchange_with(stages, Arc::new(UnboundGate), relayed());
    let run = drive(
        &mut ex,
        b"POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 2\r\n\r\nhi",
        OK,
    );
    assert_eq!(ex.provenance().policy(), Provenance::Relayed);
    assert_eq!(ex.provenance().edit(), EditScope::None);
    assert!(
        !run.captures()
            .iter()
            .any(|c| matches!(c, CaptureEvent::Update(u) if u.provenance.is_some()))
    );
    assert_eq!(run.end_state(), Some(FlowState::Complete));
}

/// bn-3k31k: a flow's scope is read from the store, so a second move, or one
/// back, is recorded like the first, all before the request is sent on.
#[test]
fn every_move_of_the_destination_is_recorded_before_the_request_is_sent() {
    fn to(edit: &mut RequestEdit<'_>, host: &str) -> StageOutcome {
        edit.set_destination(Destination {
            scheme: Scheme::Http,
            host: host.to_owned(),
            port: 80,
        });
        StageOutcome::Continue
    }
    type Move = fn(&mut RequestEdit<'_>) -> StageOutcome;
    let on: Move = |e| to(e, "b.test");
    let back: Move = |e| to(e, "h.test");
    for (second, last) in [(on, "b.test"), (back, "h.test")] {
        let first = Act {
            body: false,
            act: |e| to(e, "a.test"),
        };
        let second = Act {
            body: true,
            act: second,
        };
        let stages = Stages::new(vec![
            (StageSlot::Rules, Arc::new(first) as Arc<dyn Stage>),
            (StageSlot::Lua, Arc::new(second) as Arc<dyn Stage>),
        ]);
        let mut ex = exchange_with(stages, Arc::new(AllowAll), relayed());
        let run = drive(&mut ex, b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n", OK);
        let captures = run.captures();
        let sent = captures
            .iter()
            .position(|c| matches!(c, CaptureEvent::RequestHead(MessageKind::RequestSent, _)))
            .expect("sent");
        let hosts = |captures: &[&CaptureEvent]| -> Vec<String> {
            captures
                .iter()
                .filter_map(|c| match c {
                    CaptureEvent::Update(u) => u.destination.as_ref().map(|d| d.host.clone()),
                    _ => None,
                })
                .collect()
        };
        assert_eq!(hosts(&captures[..sent]), ["h.test", "a.test", last]);
        assert_eq!(hosts(&captures[sent..]), Vec::<String>::new());
        assert_eq!(run.dials().first().map(|d| d.host.as_str()), Some(last));
    }
}

#[test]
fn the_flow_records_whether_an_edit_changed_the_destination_or_only_the_content() {
    fn map_remote(edit: &mut RequestEdit<'_>) -> StageOutcome {
        edit.set_destination(Destination {
            scheme: Scheme::Http,
            host: "other.test".to_owned(),
            port: 8080,
        });
        StageOutcome::Continue
    }
    let mut ex = exchange_with(
        one(Act {
            body: false,
            act: map_remote,
        }),
        Arc::new(AllowAll),
        relayed(),
    );
    let run = drive(&mut ex, b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n", OK);
    assert_eq!(ex.provenance().edit(), EditScope::Destination);
    assert!(
        ex.provenance().spends_unit(),
        "a new destination is a new request"
    );
    assert_eq!(
        run.dials().first().map(|d| d.host.as_str()),
        Some("other.test")
    );
    assert!(run.tags().contains(&EDITED_DESTINATION_TAG.to_owned()));
    assert!(!run.tags().contains(&EDITED_CONTENT_TAG.to_owned()));
    assert!(run.captures().iter().any(|c| matches!(
        c,
        CaptureEvent::Update(u) if u.destination.as_ref().is_some_and(|d| d.port == 8080)
    )));

    let mut ex = exchange_with(
        one(Act {
            body: true,
            act: |e| {
                if let Some(body) = e.body_mut() {
                    *body = Some(b"changed".to_vec());
                }
                StageOutcome::Continue
            },
        }),
        Arc::new(AllowAll),
        relayed(),
    );
    let run = drive(
        &mut ex,
        b"POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 2\r\n\r\nhi",
        OK,
    );
    assert_eq!(ex.provenance().edit(), EditScope::Content);
    assert!(run.tags().contains(&EDITED_CONTENT_TAG.to_owned()));
    assert!(!run.tags().contains(&EDITED_DESTINATION_TAG.to_owned()));
}

#[test]
fn an_edited_relay_is_held_to_scope_by_the_default_gate() {
    let mut ex = exchange_with(
        one(Act {
            body: false,
            act: set_header,
        }),
        Arc::new(UnboundGate),
        relayed(),
    );
    let run = drive(&mut ex, b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n", OK);
    assert_eq!(run.dials(), Vec::<Destination>::new());
    assert!(run.client().contains("out-of-scope"), "{}", run.client());
}

#[test]
fn with_no_pass_relayed_is_allowed_and_originated_is_refused() {
    for (provenance, allowed) in [
        (relayed(), true),
        (
            FlowProvenance::from_listener(ListenerRole::Job(Origin::Crawl)),
            false,
        ),
        (FlowProvenance::from_listener(ListenerRole::Unknown), false),
        (
            FlowProvenance::originated(Origin::Replay, Some(FlowId(1))),
            false,
        ),
    ] {
        let mut ex = exchange_with(Stages::default(), Arc::new(UnboundGate), provenance);
        let run = drive(&mut ex, b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n", OK);
        assert_eq!(!run.dials().is_empty(), allowed);
        assert_eq!(!run.upstream().is_empty(), allowed);
    }
}

#[test]
fn the_request_as_received_and_as_sent_are_both_captured() {
    let stages = one(Act {
        body: true,
        act: |e| {
            e.headers_mut().push("X-Rule", "on");
            if let Some(body) = e.body_mut() {
                *body = Some(b"longer body".to_vec());
            }
            StageOutcome::Continue
        },
    });
    let mut ex = exchange_with(stages, Arc::new(AllowAll), relayed());
    let request = b"POST http://h.test/p HTTP/1.1\r\nHost: h.test\r\nProxy-Authorization: Basic eDp5\r\nContent-Length: 2\r\n\r\nhi";
    let run = drive(&mut ex, request, OK);
    let received = run.head(MessageKind::Request).expect("as received");
    assert_eq!(received.as_bytes(), &request[..request.len() - 2]);
    let sent = run.head(MessageKind::RequestSent).expect("as sent");
    assert_eq!(
        sent,
        "POST /p HTTP/1.1\r\nHost: h.test\r\nContent-Length: 11\r\nX-Rule: on\r\n\r\n"
    );
    assert_eq!(
        run.body(MessageKind::Request).map(|b| b.content.clone()),
        Some(BodyContent::Bytes(b"hi".to_vec()))
    );
    assert_eq!(
        run.body(MessageKind::RequestSent)
            .map(|b| b.content.clone()),
        Some(BodyContent::Bytes(b"longer body".to_vec()))
    );
    assert_eq!(run.upstream(), format!("{sent}longer body").into_bytes());
    // Response as received and as sent.
    assert!(run.head(MessageKind::Response).is_some());
    assert!(run.head(MessageKind::ResponseSent).is_some());
}

/// bn-347dj: a request's trailers go out as they came, whether its body is
/// streamed or held for a stage, and are on the record of what was sent.
#[test]
fn request_trailers_are_sent_on_the_streamed_and_the_buffered_path() {
    for buffered in [false, true] {
        for body in ["", "3\r\nabc\r\n"] {
            let stages = one(Act {
                body: buffered,
                act: |_| StageOutcome::Continue,
            });
            let mut ex = exchange_with(stages, Arc::new(AllowAll), relayed());
            let wire = format!(
                "POST /p HTTP/1.1\r\nHost: h.test\r\nTrailer: X-Sum\r\nTransfer-Encoding: chunked\r\n\r\n{body}0\r\nX-Sum: 1\r\nx-sum: 2\r\n\r\n"
            );
            let run = drive(&mut ex, wire.as_bytes(), OK);
            assert_eq!(
                String::from_utf8_lossy(&run.upstream()),
                wire,
                "buffered: {buffered}"
            );
            let sent = run.body(MessageKind::RequestSent).expect("sent body");
            let trailers = sent.trailers.as_ref().expect("its trailers");
            assert_eq!(trailers.get_all(b"x-sum").count(), 2, "{buffered}");
            assert_eq!(run.end_state(), Some(FlowState::Complete));
        }
    }
}

/// bn-347dj: a trailer the client's `Connection` names ends at teapot, as a
/// header it names does.
#[test]
fn a_trailer_for_this_connection_only_goes_no_further() {
    for buffered in [false, true] {
        let stages = one(Act {
            body: buffered,
            act: |_| StageOutcome::Continue,
        });
        let mut ex = exchange_with(stages, Arc::new(AllowAll), relayed());
        let run = drive(
            &mut ex,
            b"POST /p HTTP/1.1\r\nHost: h.test\r\nConnection: X-Hop\r\nX-Hop: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Hop: 2\r\nX-Sum: 1\r\n\r\n",
            OK,
        );
        assert_eq!(
            String::from_utf8_lossy(&run.upstream()),
            "POST /p HTTP/1.1\r\nHost: h.test\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Sum: 1\r\n\r\n",
            "buffered: {buffered}"
        );
    }
}

/// bn-347dj: a trailer that a server could take for framing, routing or a
/// connection field ends the request: the client is told, and the server
/// never reads its end.
#[test]
fn a_forbidden_request_trailer_is_refused_and_not_dropped() {
    for field in [
        "Content-Length: 5",
        "transfer-encoding: chunked",
        "Host: other.test",
        "Connection: close",
        "Trailer: X-A",
        "Proxy-Authorization: Basic eA==",
        "Cookie: cf_clearance=old",
        "authorization: Bearer x",
        "User-Agent: other",
        "Sec-CH-UA-Platform: x",
        "X-In-Head: 2",
        "X-Tenant: of a session",
    ] {
        for buffered in [false, true] {
            let stages = one(Act {
                body: buffered,
                act: |_| StageOutcome::Continue,
            });
            let mut ex = exchange_with(stages, Arc::new(AllowAll), relayed());
            let wire = format!(
                "POST /p HTTP/1.1\r\nHost: h.test\r\nX-In-Head: 1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Ok: 1\r\n{field}\r\n\r\n"
            );
            let run = drive(&mut ex, wire.as_bytes(), OK);
            let sent = String::from_utf8_lossy(&run.upstream()).into_owned();
            assert!(!sent.contains("0\r\n"), "{field} ({buffered}): {sent}");
            assert!(!buffered || sent.is_empty(), "{field}: {sent}");
            assert!(!run.client().starts_with("HTTP/1.1 200"), "{field}");
            let said = run.captures().iter().any(|c| {
                matches!(c, CaptureEvent::End(end)
                    if end.error.as_ref().is_some_and(|e| e.contains("not allowed in trailers")))
            });
            assert!(said, "{field} ({buffered}): {:?}", run.captures());
        }
    }
}

#[test]
fn a_removed_request_body_has_an_explicit_empty_sent_record() {
    let stages = one(Act {
        body: true,
        act: |e| {
            if let Some(body) = e.body_mut() {
                *body = None;
            }
            StageOutcome::Continue
        },
    });
    let mut ex = exchange_with(stages, Arc::new(AllowAll), relayed());
    let run = drive(
        &mut ex,
        b"POST /p HTTP/1.1\r\nHost: h.test\r\nContent-Length: 2\r\n\r\nhi",
        OK,
    );
    let body = run
        .body(MessageKind::RequestSent)
        .expect("explicit sent body");
    assert_eq!(body.content, BodyContent::Bytes(vec![]));
    assert_eq!(body.completeness, Completeness::Complete);
}

// ----- capture: recorder, uncaptured flows, store rows -------------------------------

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1_000 {
        if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
        std::thread::yield_now();
    }
    panic!("future did not finish");
}

/// A sink that keeps what it gets, fails after `fail_after` records, or
/// never has room.
#[derive(Default)]
struct FakeSink {
    got: Mutex<Vec<Record>>,
    starts: AtomicUsize,
    fail_after: Option<usize>,
    full_after: Option<usize>,
    full: bool,
}

impl RecordSink for Arc<FakeSink> {
    async fn start_flow(&self, _: FlowStart) -> Result<FlowId, SinkClosed> {
        if self.full {
            std::future::pending::<()>().await;
        }
        let n = self.starts.fetch_add(1, Ordering::SeqCst);
        Ok(FlowId(u64::try_from(n).unwrap_or(0) + 7))
    }

    async fn send(&self, record: Record) -> Result<(), SinkClosed> {
        {
            let mut got = self.got.lock().unwrap_or_else(PoisonError::into_inner);
            if self.fail_after.is_some_and(|n| got.len() >= n) {
                return Err(SinkClosed {
                    reason: "writer failed".to_owned(),
                });
            }
            if self.full_after.is_none_or(|n| got.len() < n) {
                got.push(record);
                return Ok(());
            }
            drop(got);
        }
        std::future::pending().await
    }
}

fn record_all<S: RecordSink>(recorder: &mut FlowRecorder<S>, run: &Run) -> Vec<Recorded> {
    run.captures()
        .into_iter()
        .map(|event| block_on(recorder.record(event.clone(), std::future::pending::<()>())))
        .collect()
}

#[test]
fn records_for_a_normal_exchange_carry_the_flow_id_in_order() {
    let mut ex = exchange_with(Stages::default(), Arc::new(AllowAll), relayed());
    let run = drive(&mut ex, b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n", OK);
    let sink = Arc::new(FakeSink::default());
    let counters = Arc::new(CaptureCounters::default());
    let mut recorder = FlowRecorder::new(Some(Arc::clone(&sink)), Arc::clone(&counters));
    let results = record_all(&mut recorder, &run);
    assert!(results.iter().all(|r| *r == Recorded::Captured));
    assert_eq!(recorder.flow(), Some(FlowId(7)));
    let got = std::mem::take(&mut *sink.got.lock().unwrap_or_else(PoisonError::into_inner));
    assert!(got.iter().all(|r| r.flow() == Some(FlowId(7))));
    let kinds: Vec<&str> = got
        .iter()
        .map(|r| match r {
            Record::Head(h) => h.kind.as_str(),
            Record::MessageDone(_) => "done",
            Record::BodyChunk(_) => "chunk",
            Record::Body(_) => "body",
            Record::FlowUpdate(_) => "update",
            Record::FlowEnd(_) => "end",
            Record::Annotate(_) => "tag",
            _ => "other",
        })
        .collect();
    assert_eq!(
        kinds,
        vec![
            "request",
            "update",
            // bn-3k31k: the request has no body.
            "done",
            "update",
            "request_sent",
            "response",
            "response_sent",
            // bn-2xer: the empty first piece that opens each streamed body.
            "chunk",
            "chunk",
            "chunk",
            "chunk",
            "body",
            "body",
            "end"
        ]
    );
    assert!(matches!(got.last(), Some(Record::FlowEnd(e)) if e.state == FlowState::Complete));
    assert_eq!(counters.counts(), super::capture::CaptureCounts::default());
}

/// bn-1jv, bn-3k31k: a message with no body section sends its end time as a
/// `MessageDone`, since no `Body` record carries it; one with a body does not.
#[test]
fn a_bodyless_message_records_its_end_time() {
    // The request, the response, and which of them has no body.
    let cases: [(&[u8], &[u8], [bool; 2]); 4] = [
        (
            b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\n\r\n",
            [true, true],
        ),
        (
            b"HEAD / HTTP/1.1\r\nHost: h.test\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
            [true, true],
        ),
        (b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n", OK, [true, false]),
        (
            b"POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 2\r\n\r\nhi",
            OK,
            [false, false],
        ),
    ];
    for (request, response, bodyless) in cases {
        let mut ex = exchange_with(Stages::default(), Arc::new(AllowAll), relayed());
        let run = drive(&mut ex, request, response);
        let sink = Arc::new(FakeSink::default());
        let counters = Arc::new(CaptureCounters::default());
        let mut recorder = FlowRecorder::new(Some(Arc::clone(&sink)), counters);
        record_all(&mut recorder, &run);
        let got = std::mem::take(&mut *sink.got.lock().unwrap_or_else(PoisonError::into_inner));
        for (kind, bodyless) in [MessageKind::Request, MessageKind::Response]
            .into_iter()
            .zip(bodyless)
        {
            let done = got
                .iter()
                .filter(|r| matches!(r, Record::MessageDone(d) if d.kind == kind))
                .count();
            let bodies = got
                .iter()
                .filter(|r| matches!(r, Record::Body(b) if b.kind == kind))
                .count();
            let expected = if bodyless { (1, 0) } else { (0, 1) };
            assert_eq!((done, bodies), expected, "{kind:?}");
        }
    }
}

#[test]
fn an_uncaptured_flow_is_relayed_and_counted() {
    let counters = Arc::new(CaptureCounters::default());
    let mut recorder: FlowRecorder<Arc<FakeSink>> = FlowRecorder::new(None, Arc::clone(&counters));
    let mut ex = exchange_with(Stages::default(), Arc::new(AllowAll), relayed());
    let run = drive(&mut ex, b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n", OK);
    assert!(
        record_all(&mut recorder, &run)
            .iter()
            .all(|r| *r == Recorded::Uncaptured)
    );
    assert!(run.client().ends_with("hello"), "relayed all the same");
    assert_eq!(counters.counts().not_captured, 1);
}

#[test]
fn a_writer_failing_mid_flow_stops_capture_and_is_counted() {
    let counters = Arc::new(CaptureCounters::default());
    let sink = Arc::new(FakeSink {
        fail_after: Some(2),
        ..FakeSink::default()
    });
    let mut recorder = FlowRecorder::new(Some(Arc::clone(&sink)), Arc::clone(&counters));
    let mut ex = exchange_with(Stages::default(), Arc::new(AllowAll), relayed());
    let run = drive(&mut ex, b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n", OK);
    let results = record_all(&mut recorder, &run);
    assert_eq!(&results[..3], &[Recorded::Captured; 3]);
    assert!(results[3..].iter().all(|r| *r == Recorded::Uncaptured));
    assert!(!recorder.is_capturing());
    assert_eq!(counters.counts().lost, 1);
}

#[test]
fn a_full_queue_waits_only_until_give_up() {
    let counters = Arc::new(CaptureCounters::default());
    let sink = Arc::new(FakeSink {
        full: true,
        ..FakeSink::default()
    });
    let mut recorder = FlowRecorder::new(Some(sink), Arc::clone(&counters));
    let event = CaptureEvent::Start(Box::new(FlowStart {
        http_version: None,
        h2_stream: None,
        origin: Origin::Proxy,
        provenance: Provenance::Relayed,
        parent: None,
        started_at: datetime!(2026-11-19 12:00 UTC),
        destination: None,
        connection: Box::default(),
    }));
    let outcome = block_on(recorder.record(event, std::future::ready(())));
    assert_eq!(outcome, Recorded::Uncaptured);
    assert_eq!(counters.counts().gave_up, 1);
    assert!(!recorder.is_capturing());
}

/// Ready on its second poll: a deadline that runs out while a record waits.
struct AfterOnePoll(bool);

impl Future for AfterOnePoll {
    type Output = ();

    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            return Poll::Ready(());
        }
        self.0 = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// bn-23vf (review cr-1btk0z): a gate cut's tag and the flow's end, when the
/// queue has no room for both at once and frees one slot before the cut's
/// budget runs out: the slot goes to the flow's end, never to the tag, so
/// the flow is not left live.
#[test]
fn a_cut_s_end_takes_the_one_free_slot_before_its_tag() {
    let counters = Arc::new(CaptureCounters::default());
    let sink = Arc::new(FakeSink {
        full_after: Some(1),
        ..FakeSink::default()
    });
    let mut recorder = FlowRecorder::new(Some(Arc::clone(&sink)), Arc::clone(&counters));
    let start = CaptureEvent::Start(Box::new(FlowStart {
        http_version: None,
        h2_stream: None,
        origin: Origin::Proxy,
        provenance: Provenance::Relayed,
        parent: None,
        started_at: datetime!(2026-11-19 12:00 UTC),
        destination: None,
        connection: Box::default(),
    }));
    let _ = block_on(recorder.record(start, std::future::pending::<()>()));
    let end = CaptureEvent::End(super::capture::FlowFinal {
        state: FlowState::Interrupted,
        ended_at: datetime!(2026-11-19 12:01 UTC),
        error: Some("cut".to_owned()),
    });
    let tag = CaptureEvent::Tag("browser-sandbox-unverified".to_owned());
    let _ = block_on(recorder.record_final(vec![tag], end, AfterOnePoll(false)));
    let got = std::mem::take(&mut *sink.got.lock().unwrap_or_else(PoisonError::into_inner));
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(matches!(got[0], Record::FlowEnd(_)), "{got:?}");
}

/// bn-23vf (review cr-1btk0z): a capture wait that waited, whose queue
/// frees as the gate's cut is seen, in the same poll: the cut wins and the
/// record is not queued. A deadline in the same poll loses to the room.
#[test]
fn a_cut_seen_with_room_in_the_same_poll_wins_once_the_wait_waited() {
    use super::capture::{GiveUp, race, race_cut_first};
    let cut = std::future::ready(GiveUp::Cut);
    assert_eq!(block_on(race(AfterOnePoll(false), cut)), Err(GiveUp::Cut));
    let deadline = async {
        AfterOnePoll(false).await;
        GiveUp::Lose
    };
    assert_eq!(block_on(race(AfterOnePoll(false), deadline)), Ok(()));
    // The first poll tries the room alone, unless the wait watches the
    // gate from its start.
    let cut = std::future::ready(GiveUp::Cut);
    assert_eq!(block_on(race(std::future::ready(()), cut)), Ok(()));
    let cut = std::future::ready(GiveUp::Cut);
    assert_eq!(
        block_on(race_cut_first(std::future::ready(()), cut)),
        Err(GiveUp::Cut)
    );
}

#[test]
fn websocket_batch_fallback_keeps_order_and_gives_up_at_the_full_record() {
    use teapot_core::flow::{Body, WsDirection, WsMessage, WsOpcode, WsProvenance};

    let at = FixedClock.now_utc();
    let counters = Arc::new(CaptureCounters::default());
    let sink = Arc::new(FakeSink {
        full_after: Some(1),
        ..FakeSink::default()
    });
    let mut recorder = FlowRecorder::new(Some(Arc::clone(&sink)), Arc::clone(&counters));
    let start = CaptureEvent::Start(Box::new(FlowStart {
        http_version: None,
        h2_stream: None,
        origin: Origin::Proxy,
        provenance: Provenance::Relayed,
        parent: None,
        started_at: at,
        destination: None,
        connection: Box::default(),
    }));
    assert_eq!(
        block_on(recorder.record(start, std::future::pending())),
        Recorded::Captured
    );
    let read = [0, 1, 2].into_iter().map(|seq| WsMessage {
        compression: None,
        wire_len: None,
        seq,
        direction: WsDirection::ClientToServer,
        opcode: WsOpcode::Text,
        payload: Body::complete_bytes(b"miss".to_vec()),
        provenance: WsProvenance::Relayed,
        received_payload: None,
        at,
    });
    let deadlines = AtomicUsize::new(0);
    block_on(recorder.record_websocket_batch(read, || {
        deadlines.fetch_add(1, Ordering::Relaxed);
        std::future::ready(())
    }));
    let got = sink.got.lock().expect("sink");
    assert!(matches!(got.as_slice(), [Record::WebSocket(first)] if first.seq == 0));
    drop(got);
    assert_eq!(deadlines.load(Ordering::Relaxed), 2);
    assert_eq!(counters.counts().gave_up, 1);
    assert!(!recorder.is_capturing());
}

#[test]
fn a_normal_exchange_lands_in_the_store() {
    use teapot_store::blob::BlobConfig;
    use teapot_store::open::open_read;
    use teapot_store::project::ProjectDir;
    use teapot_store::writer::{Writer, WriterConfig};

    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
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

    let stages = one(Act {
        body: false,
        act: set_header,
    });
    let mut ex = exchange_with(stages, Arc::new(AllowAll), relayed());
    let run = drive(
        &mut ex,
        b"POST /a HTTP/1.1\r\nHost: h.test\r\nContent-Length: 2\r\n\r\nhi",
        OK,
    );
    let counters = Arc::new(CaptureCounters::default());
    let mut recorder = FlowRecorder::new(Some(writer.sender()), counters);
    assert!(
        record_all(&mut recorder, &run)
            .iter()
            .all(|r| *r == Recorded::Captured)
    );
    let id = recorder.flow().and_then(FlowId::to_rowid).expect("id");
    writer.shutdown().expect("shutdown");

    let db = open_read(&dir).expect("read");
    let (state, provenance): (String, String) = db
        .query_row(
            "SELECT state, provenance FROM flows WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("flow row");
    assert_eq!(
        (state.as_str(), provenance.as_str()),
        ("complete", "originated")
    );
    let kinds: Vec<(String, Option<i64>, Option<i64>)> = {
        let mut stmt = db
            .prepare("SELECT kind, body_captured, body_observed FROM messages WHERE flow_id = ?1 ORDER BY kind")
            .expect("prepare");
        stmt.query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows")
    };
    assert_eq!(
        kinds,
        vec![
            ("request".to_owned(), Some(2), Some(2)),
            ("request_sent".to_owned(), Some(2), Some(2)),
            ("response".to_owned(), Some(5), Some(5)),
            ("response_sent".to_owned(), Some(5), Some(5)),
        ]
    );
    let raw: (Vec<u8>, Vec<u8>) = db
        .query_row(
            "SELECT (SELECT raw_head FROM messages WHERE flow_id = ?1 AND kind = 'request'), \
                    (SELECT raw_head FROM messages WHERE flow_id = ?1 AND kind = 'request_sent')",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("heads");
    assert!(!String::from_utf8_lossy(&raw.0).contains("X-Added"));
    assert!(String::from_utf8_lossy(&raw.1).contains("X-Added: 1"));
    let tag: String = db
        .query_row("SELECT tag FROM flow_tags WHERE flow_id = ?1", [id], |r| {
            r.get(0)
        })
        .expect("tag");
    assert_eq!(tag, EDITED_CONTENT_TAG);
}

// ----- property tests -------------------------------------------------------------------

/// Allows everything, and counts its answers.
#[derive(Default)]
struct CountingGate(AtomicUsize);

impl RequestGate for CountingGate {
    fn check(&self, _: &GateQuery<'_>) -> GateVerdict {
        self.0.fetch_add(1, Ordering::SeqCst);
        GateVerdict::allow()
    }
}

/// Checks the invariant over a run: nothing written upstream before a dial,
/// no dial before the gate allowed, at most one gate call, a finish last.
fn check_run(actions: &[Action], gate_calls_before: impl Fn(usize) -> usize) {
    let mut dialled = false;
    let mut started = false;
    for (i, action) in actions.iter().enumerate() {
        match action {
            Action::Dial(_) => {
                assert!(gate_calls_before(i) >= 1, "dial before the gate");
                dialled = true;
            }
            Action::WriteUpstream { .. } => assert!(dialled, "upstream write before the dial"),
            Action::Capture(CaptureEvent::Start(_)) => {
                assert!(!started, "a second flow start");
                started = true;
            }
            Action::Capture(_) => assert!(started, "a capture before the flow start"),
            _ => {}
        }
    }
}

#[test]
fn a_client_that_closes_before_a_request_captures_nothing() {
    let mut ex = exchange_with(Stages::default(), Arc::new(AllowAll), relayed());
    let actions = ex.handle(Input::ClientGone);
    assert!(
        !actions.iter().any(|a| matches!(a, Action::Capture(_))),
        "{actions:?}"
    );
    assert!(actions.iter().any(|a| matches!(a, Action::Finish(_))));
    assert_eq!(ex.wants(), Want::Nothing);
}

fn http_ish() -> impl Strategy<Value = Vec<u8>> {
    let pieces = prop::sample::select(vec![
        &b"GET / HTTP/1.1\r\n"[..],
        b"POST http://a.test/x HTTP/1.1\r\n",
        b"HTTP/1.1 200 OK\r\n",
        b"HTTP/1.1 100 Continue\r\n\r\n",
        b"HTTP/1.1 101 Switching\r\nUpgrade: x\r\nConnection: upgrade\r\n",
        b"Host: a.test\r\n",
        b"Content-Length: 3\r\n",
        b"Content-Length: 4\r\n",
        b"Transfer-Encoding: chunked\r\n",
        b"Expect: 100-continue\r\n",
        b"Content-Type: text/event-stream\r\n",
        b"\r\n",
        b"3\r\nabc\r\n",
        b"0\r\n\r\n",
        b"zz\r\n",
        b"abcd",
        b"\n",
        b" : \r\n",
    ]);
    prop::collection::vec(
        prop_oneof![
            pieces.prop_map(<[u8]>::to_vec),
            prop::collection::vec(any::<u8>(), 0..8),
        ],
        0..12,
    )
    .prop_map(|parts| parts.concat())
}

fn stage_mix() -> impl Strategy<Value = Stages> {
    prop_oneof![
        Just(Stages::default()),
        Just(one(Recording(Arc::new(Log::default())))),
        Just(one(Act {
            body: false,
            act: set_header
        })),
        Just(one(Act {
            body: true,
            act: |_| StageOutcome::Reply(LocalReply::text(200, "OK", "local")),
        })),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Whatever the client and the server send, the driver neither panics
    /// nor writes upstream before the gate allowed and the dial was asked.
    #[test]
    fn reader_events_never_panic_or_skip_the_gate(
        request in http_ish(),
        response in http_ish(),
        stages in stage_mix(),
        buffer_limit in 1_u64..16,
        step in 1_usize..64,
    ) {
        let gate = Arc::new(CountingGate::default());
        let mut p = parts(stages, Arc::clone(&gate) as Arc<dyn RequestGate>, relayed());
        p.limits = BodyLimits { buffer_limit, capture_cap: 8 };
        let mut ex = Exchange::new(p);
        let run = drive_cut(&mut ex, &request, &response, step);
        let calls = gate.0.load(Ordering::SeqCst);
        prop_assert!(calls <= 1);
        check_run(&run.actions, |_| calls);
        if !run.upstream().is_empty() {
            prop_assert_eq!(calls, 1);
        }
        prop_assert_eq!(ex.wants(), Want::Nothing);
        prop_assert!(matches!(run.actions.last(), Some(Action::Finish(_))));
    }

    /// Arbitrary inputs in arbitrary order (reader events included): no
    /// panic, no upstream write before the gate.
    #[test]
    fn arbitrary_inputs_never_panic_or_skip_the_gate(
        script in prop::collection::vec((0_u8..7, http_ish()), 0..24),
    ) {
        let gate = Arc::new(CountingGate::default());
        let mut ex = Exchange::new(parts(
            Stages::default(),
            Arc::clone(&gate) as Arc<dyn RequestGate>,
            relayed(),
        ));
        let mut client = MessageReader::requests(Limits::default());
        let mut upstream = MessageReader::responses(b"GET", Limits::default());
        let mut actions = Vec::new();
        let mut calls_at = Vec::new();
        for (kind, bytes) in script {
            let input = match kind {
                0 | 1 => match client.feed(&bytes) {
                    Step::Event { event, .. } => Input::Request(event),
                    _ => client.close().map_or(Input::ClientGone, Input::Request),
                },
                2 | 3 => match upstream.feed(&bytes) {
                    Step::Event { event, .. } => Input::Response(event),
                    _ => upstream.close().map_or(Input::UpstreamClosed, Input::Response),
                },
                4 => Input::Connected(Upstream { server_addr: server(), server_tls: None, off_pass: false }),
                5 => Input::ConnectFailed(ConnectFailure::Failed("x".to_owned())),
                _ => Input::Abort { reason: "stop".to_owned(), reply: None },
            };
            let out = ex.handle(input);
            let calls = gate.0.load(Ordering::SeqCst);
            calls_at.extend(std::iter::repeat_n(calls, out.len()));
            actions.extend(out);
        }
        check_run(&actions, |i| calls_at[i]);
    }
}

/// bn-1d7b (M4): the classify slot (challenge tags, bn-175c) runs first on
/// responses, so rules, Lua hooks, intercept and session learning see its
/// tags, and last (a no-op) on requests; the M2 and M3 order is unchanged.
#[test]
fn classify_runs_first_on_responses_and_last_on_requests() {
    struct Named(&'static str);
    impl Stage for Named {
        fn name(&self) -> &str {
            self.0
        }
    }
    let stage = |slot, name| (slot, Arc::new(Named(name)) as Arc<dyn Stage>);
    let stages = Stages::new(vec![
        stage(StageSlot::Session, "session"),
        stage(StageSlot::Intercept, "intercept"),
        stage(StageSlot::Classify, "classify"),
        stage(StageSlot::Lua, "lua"),
        stage(StageSlot::Rules, "rules"),
    ]);
    let request: Vec<&str> = stages.request_order().map(Stage::name).collect();
    assert_eq!(
        request,
        ["session", "rules", "lua", "intercept", "classify"]
    );
    let response: Vec<&str> = stages.response_order().map(Stage::name).collect();
    assert_eq!(
        response,
        ["classify", "rules", "lua", "intercept", "session"]
    );
}
