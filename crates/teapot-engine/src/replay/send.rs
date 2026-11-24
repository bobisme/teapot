//! Sending one request (stored flow plus edits, or a new request) through every
//! check in order; redirects followed only with `--follow`, each hop checked.
//!
//! [`ReplayClient::exchange`] is one request on one fresh connection, after
//! the checks of the module above passed: connect with the permit (the
//! gate's address check), use one unit, record the flow's start and the
//! request as given, write in pieces (each checked against the stop path and
//! counted), record the request as written, read the response with the
//! codec's framing rules (`MessageReader`), record it, close.
//!
//! The response head must arrive within `ReplaySettings::time.head` of the
//! last write, and each body read within `time.body_idle`; the connect is
//! bounded by the connector. A timeout or a lost connection after the first
//! write is an unknown outcome ([`Outcome::Unknown`]).
//!
//! # The next hop of a redirect
//!
//! [`redirect`] builds it from a complete `301`, `302`, `303`, `307` or
//! `308` response with a `Location` of printable ASCII (at most
//! [`MAX_LOCATION`] bytes; anything else is not followed and says why):
//!
//! - the target: an absolute URL, a scheme-relative `//host/path`, an
//!   absolute path, or a path relative to the current one; the fragment is
//!   dropped. The destination is the URL's scheme, host and port.
//! - the method: kept for `307` and `308`; `GET` for `303` (except `HEAD`)
//!   and for a `POST` answered `301` or `302`, as browsers do. A request
//!   that becomes a `GET` loses its body and the headers describing it.
//! - the headers: the current request's, with `Host` set to the new
//!   authority. To another origin (scheme, host or port), `Authorization`,
//!   `Cookie` and `Proxy-Authorization` are removed. When the completed hop
//!   was clearance-bound, its User-Agent and client hints are removed too;
//!   the next hop may receive only the new destination's live clearance.
//!
//! Owner: bn-2gv.

use std::future::{Future as _, poll_fn};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::time::{sleep, timeout};
use teapot_core::codec::event::Event;
use teapot_core::codec::framing::Framing;
use teapot_core::codec::reader::{MessageReader, Step};
use teapot_core::flow::{
    Completeness, ConnectionFacts, Delivery, Destination, FlowHttpVersion, FlowState, Headers,
    HttpVersion, Provenance, Request, RequestLine, Response, Scheme, Timing, WireBytes,
};
use teapot_core::names::canonical::{WireHost, canonicalize_server_name};
use teapot_store::budget::CaptureHandle;
use teapot_store::queue::Sender;
use teapot_store::record::{BodyContent, FlowStart, MessageKind};
use time::OffsetDateTime;

use super::outcome::{Answered, Hop, OUTCOME_UNKNOWN_TAG, Outcome, SendError};
use super::raw::HOST_NONCANONICAL_TAG;
use super::{Leg, Prepared, ReplayClient, hold, prepare_request};
use crate::allocator::{AllocError, Units};
use crate::capture::flow::FlowCapture;
use crate::gate::decide::Permit;
use crate::h2::upstream as h2;
use crate::pipeline::capture::{BodyRecord, CaptureEvent, FlowFinal};
use crate::pipeline::gate::{GateQuery, UNBOUND_TAG};
use crate::stop::{Interruption, Ticket};
use crate::stream::{read_some, write_all};
use crate::upstream::backend::Purpose;
use crate::upstream::connector::{
    ConnectRecord, Connected, Negotiated, RequestHead, Target, TlsRecord,
};
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// Longest `Location` a redirect is followed to.
pub const MAX_LOCATION: usize = 8 * 1024;

/// The next hop of a redirect.
pub(super) struct Next {
    pub(super) prepared: Prepared,
    pub(super) destination: Destination,
}

/// One flow's recorder: the store and the bus, never waiting longer than
/// the give-up time per record, nor past a stop.
struct Rec<'t> {
    capture: FlowCapture<Sender>,
    give_up: Duration,
    ticket: &'t Ticket,
    tags: Vec<String>,
}

impl Rec<'_> {
    /// Records `event`. A full queue (a stalled writer) is waited on until
    /// the give-up time or a stop, whichever comes first (bn-191: a stop
    /// during a writer stall left the replay waiting for its 30 s give-up,
    /// though it had sent nothing). The record is always tried first, so a
    /// queue with room takes it even after a stop: the interrupted end of a
    /// stopped flow is still captured.
    async fn put(&mut self, cx: &Cx, event: CaptureEvent) {
        let mut timer = pin!(sleep(cx.now(), self.give_up));
        let mut stopped = self.ticket.interrupted(cx);
        let give_up = poll_fn(move |task| {
            if Pin::new(&mut stopped).poll(task).is_ready() || timer.as_mut().poll(task).is_ready()
            {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        let _ = self.capture.record(event, give_up).await;
    }

    async fn tag(&mut self, cx: &Cx, tag: &str) {
        self.tags.push(tag.to_owned());
        self.put(cx, CaptureEvent::Tag(tag.to_owned())).await;
    }

    async fn body(
        &mut self,
        cx: &Cx,
        kind: MessageKind,
        content: (Option<&[u8]>, Option<Headers>),
        completeness: Completeness,
        observed: u64,
        at: OffsetDateTime,
    ) {
        let (bytes, trailers) = content;
        let event = bytes.map_or(CaptureEvent::MessageDone(kind, at), |bytes| {
            CaptureEvent::Body(Box::new(BodyRecord {
                kind,
                content: BodyContent::Bytes(bytes.to_vec()),
                observed_len: Some(observed),
                completeness,
                delivery: Delivery::Buffered,
                done_at: Some(at),
                trailers,
            }))
        });
        self.put(cx, event).await;
    }

    async fn end(&mut self, cx: &Cx, state: FlowState, at: OffsetDateTime, error: Option<String>) {
        self.put(
            cx,
            CaptureEvent::End(FlowFinal {
                state,
                ended_at: at,
                error,
            }),
        )
        .await;
    }
}

/// How the response read ended.
enum Read {
    /// The whole response.
    Complete,
    /// The response could not be read as one message.
    Malformed(String),
    /// No complete response: timeout or connection lost.
    Unknown(String),
    /// A stop cut it.
    Stopped(Interruption),
    /// bn-ubh3: a held request whose race ended before the release; the
    /// last byte was never written.
    Withheld(String),
    /// The peer guaranteed that it did not process the stream.
    Unprocessed {
        stream_id: u32,
        last_stream_id: u32,
        code: asupersync::http::h2::ErrorCode,
    },
}

/// The response as it is read.
#[derive(Default)]
struct Answer {
    response: Option<Response>,
    no_body: bool,
    body: Vec<u8>,
    observed: u64,
    trailers: Option<Headers>,
    /// bn-ubh3: the engine's monotonic time of the first byte read.
    first_byte_at: Option<Duration>,
}

impl Answer {
    fn take(&mut self, data: &[u8], cap: u64) {
        self.observed = self.observed.saturating_add(data.len() as u64);
        let cap = usize::try_from(cap).unwrap_or(usize::MAX);
        let room = cap.saturating_sub(self.body.len());
        self.body.extend_from_slice(&data[..data.len().min(room)]);
    }

    const fn completeness(&self, ended: bool) -> Completeness {
        if !ended {
            Completeness::Interrupted
        } else if (self.body.len() as u64) < self.observed {
            Completeness::Truncated
        } else {
            Completeness::Complete
        }
    }
}

/// The most body bytes a held request releases with the last byte of its
/// head.
///
/// Up to it, the held byte is the head's last (`\n` of the blank line), so
/// a server that acts on the head alone (it never reads the body) is held
/// too, and the release is one small write of that byte and the body. A
/// larger body would make the release a long write, so there the last byte
/// of the body is held instead.
pub const RELEASE_TAIL_MAX: usize = 16 * 1024;

/// Where a held request stops: everything before this offset is written
/// while staging, everything from it on at the release.
fn stage_point(prepared: &Prepared) -> usize {
    let total = prepared.bytes.len();
    let head = prepared.head_len.min(total);
    if head > 0 && total - head <= RELEASE_TAIL_MAX {
        head - 1
    } else {
        total.saturating_sub(1)
    }
}

/// The connector's target for `destination`.
fn target_of(destination: &Destination) -> Result<Target, SendError> {
    match canonicalize_server_name(destination.host.as_bytes()) {
        Ok(host @ (WireHost::Name(_) | WireHost::Address(_))) => {
            Ok(Target::new(destination.scheme, host, destination.port))
        }
        _ => Err(SendError::Destination(
            hallpass::display_safe(&destination.host).into_owned(),
        )),
    }
}

enum Transport<S> {
    Http1(Box<Connected<S>>),
    Http2(h2::ResponseStream, Box<ConnectRecord>),
}

impl<S> Transport<S> {
    fn facts(&self) -> (ConnectionFacts, Option<u32>) {
        let (record, backend, id) = match self {
            Self::Http1(conn) => (&conn.record, conn.backend(), None),
            Self::Http2(stream, record) => (
                record.as_ref(),
                teapot_core::flow::connection::UpstreamBackend::Native,
                Some(stream.id()),
            ),
        };
        let facts = ConnectionFacts {
            server_addr: record.connected,
            upstream_backend: Some(backend),
            server_tls: record.tls.as_ref().and_then(TlsRecord::server_tls),
            ..ConnectionFacts::default()
        };
        (facts, id)
    }
}

struct Outbound {
    sent: Request,
    sent_body_len: usize,
    written: u64,
    sent_complete: bool,
    recorded_at: OffsetDateTime,
}

struct Exchanged {
    outbound: Outbound,
    answer: Answer,
    read: Read,
    released_at: Option<Duration>,
    released_step: Option<u64>,
}

impl<R: Resolve + 'static, D: Dial> ReplayClient<R, D> {
    /// One request on a fresh connection (module docs).
    #[allow(
        clippy::too_many_lines,
        reason = "connect, record, write, read and end read best in order in one place"
    )]
    pub(super) async fn exchange(
        &self,
        cx: &Cx,
        leg: &Leg<'_>,
        ticket: &Arc<Ticket>,
        units: &mut Option<Units>,
        permit: &Permit,
    ) -> Result<Hop, SendError> {
        let Leg {
            prepared,
            destination,
            provenance,
            clearance,
            tags,
            keep,
            job,
            session,
            resend,
            hold,
            offer,
        } = *leg;
        let target = target_of(destination).inspect_err(|e| {
            if let Some(hold) = hold {
                hold.fail(e.to_string());
            }
        })?;
        let started = cx.now();
        let purpose = if prepared.raw {
            Purpose::Raw
        } else if hold.is_some() {
            Purpose::Race
        } else {
            Purpose::Http
        };
        let connected =
            if offer.allows_http2() && !prepared.raw && destination.scheme == Scheme::Https {
                Box::pin(self.connect_http2(cx, leg, &target, ticket, units, permit)).await?
            } else {
                let connect = self.connector.connect_request(
                    cx,
                    &target,
                    permit,
                    RequestHead::Prepared(&prepared.sent),
                    purpose,
                    false,
                );
                let conn = match ticket.cut(cx, connect).await {
                    Err(interruption) => {
                        if let Some(hold) = hold {
                            hold.fail(format!("stopped ({})", interruption.reason));
                        }
                        return Err(SendError::Stopped(Box::new(interruption)));
                    }
                    Ok(Err(error)) => {
                        let error = SendError::connect(&error);
                        if let Some(hold) = hold {
                            hold.fail(format!("a connection was refused or failed: {error}"));
                        }
                        return Err(error);
                    }
                    Ok(Ok(connected)) => connected,
                };
                Transport::Http1(Box::new(conn))
            };
        let mut connected = connected;
        if let Transport::Http1(conn) = &mut connected {
            if let Some(hold) = hold {
                match hold.connected(cx, ticket, &mut conn.stream).await {
                    Ok(()) => {}
                    Err(hold::Held::Stopped(interruption)) => {
                        return Err(SendError::Stopped(interruption));
                    }
                    Err(hold::Held::Aborted(reason)) => {
                        return Err(SendError::RaceAborted {
                            reason,
                            flow: None,
                            written: 0,
                        });
                    }
                }
            }
            units
                .as_mut()
                .ok_or(AllocError::Exhausted)
                .and_then(Units::use_one)?;
        }

        let now = self.clock.now_utc();
        let (facts, stream_id) = connected.facts();
        let mut rec = Rec {
            capture: FlowCapture::new(
                self.capture.as_ref().and_then(CaptureHandle::sender),
                std::sync::Arc::clone(&self.counters),
                &self.bus,
            ),
            give_up: self.settings.capture_give_up,
            ticket,
            tags: Vec::new(),
        };
        rec.put(
            cx,
            CaptureEvent::Start(Box::new(FlowStart {
                http_version: stream_id.map(|_| FlowHttpVersion::Http2),
                h2_stream: stream_id,
                origin: provenance.origin(),
                provenance: if clearance {
                    Provenance::Clearance
                } else {
                    provenance.policy()
                },
                parent: provenance.parent(),
                started_at: now,
                destination: Some(destination.clone()),
                connection: Box::new(facts),
            })),
        )
        .await;
        if !self.gate.is_bound() {
            rec.tag(cx, UNBOUND_TAG).await;
        }
        // bn-wef0: the session it was sent as and the job it was sent for.
        if let Some(hook) = session
            && let Some(name) = hook.0.name()
        {
            rec.put(cx, CaptureEvent::Session(name.to_owned())).await;
        }
        if let Some(job) = job.filter(|j| j.0 > 0) {
            rec.put(cx, CaptureEvent::Job(job.0)).await;
        }
        for tag in tags {
            rec.tag(cx, tag).await;
        }
        if prepared.raw && permit.noncanonical().is_some() {
            rec.tag(cx, HOST_NONCANONICAL_TAG).await;
        }
        let mut given = prepared.given.clone();
        given.timing = Timing {
            start: now,
            headers_done: Some(now),
            body_done: Some(now),
        };
        let kept_given = keep.then(|| given.clone());
        rec.put(
            cx,
            CaptureEvent::RequestHead(MessageKind::Request, Box::new(given)),
        )
        .await;
        let given_body = prepared.given_body.as_deref();
        let given_len = given_body.map_or(0, <[u8]>::len) as u64;
        rec.body(
            cx,
            MessageKind::Request,
            (given_body, None),
            Completeness::Complete,
            given_len,
            now,
        )
        .await;

        let exchanged = match connected {
            Transport::Http1(conn) => {
                Box::pin(self.exchange_http1(cx, leg, ticket, *conn, now, &mut rec)).await
            }
            Transport::Http2(stream, _) => {
                let exchanged =
                    Box::pin(self.exchange_http2(cx, ticket, prepared, stream, now)).await;
                Self::record_outbound(cx, &mut rec, prepared, &exchanged.outbound).await;
                exchanged
            }
        };
        let Exchanged {
            outbound,
            mut answer,
            read,
            released_at,
            released_step,
        } = exchanged;
        let written = outbound.written;
        let kept_sent = keep.then_some(outbound.sent);
        // bn-wef0: the session learns from every response head that came,
        // whatever happened to the body.
        if let (Some(hook), Some(response)) = (session, &answer.response)
            && !prepared.raw
        {
            hook.0.learn(&prepared.given, response, destination);
            // bn-1143: and the body read (CSRF tokens in a page or JSON).
            hook.0
                .learn_body(&prepared.given, response, &answer.body, destination);
        }
        let end = self.clock.now_utc();
        // bn-175c: classified as the classify stage does, on the decoded
        // prefix of the body read (only the prefix is decoded).
        let challenge = answer
            .response
            .as_ref()
            .and_then(|r| self.challenges.classify(r, &answer.body));
        // bn-2pcb: the session judges the answer (its logged-out rule) once
        // it is read and classified; a challenged one is never logged-out.
        if let (Some(hook), Some(response)) = (session, &answer.response)
            && !prepared.raw
        {
            hook.0.judge(&super::HopAnswer {
                request: &prepared.given,
                response,
                body: &answer.body,
                has_body: !answer.no_body,
                destination,
                flow: rec.capture.recorder().flow(),
                blocked: challenge.is_some(),
            });
        }
        let mut kept_body = None;
        let mut kept_complete = Completeness::Complete;
        if let Some(response) = &answer.response {
            let mut response = response.clone();
            response.timing.body_done = Some(end);
            rec.put(
                cx,
                CaptureEvent::ResponseHead(MessageKind::Response, Box::new(response)),
            )
            .await;
            let complete = matches!(read, Read::Complete);
            // Before the body is taken: `completeness` compares what was kept
            // with what was observed.
            let completeness = answer.completeness(complete);
            kept_complete = completeness;
            let event = if answer.no_body {
                CaptureEvent::MessageDone(MessageKind::Response, end)
            } else {
                if keep {
                    kept_body = Some(answer.body.clone());
                }
                CaptureEvent::Body(Box::new(BodyRecord {
                    kind: MessageKind::Response,
                    content: BodyContent::Bytes(std::mem::take(&mut answer.body)),
                    observed_len: Some(answer.observed),
                    completeness,
                    delivery: Delivery::Buffered,
                    done_at: Some(end),
                    trailers: answer.trailers.take(),
                }))
            };
            rec.put(cx, event).await;
        }
        if let Some(challenge) = &challenge {
            for tag in crate::challenge::tags_of(challenge) {
                rec.tag(cx, &tag).await;
            }
        }
        let (outcome, state) = match read {
            Read::Complete => {
                rec.end(cx, FlowState::Complete, end, None).await;
                (Outcome::Complete, FlowState::Complete)
            }
            Read::Malformed(reason) => {
                let outcome = Outcome::Unknown { reason };
                rec.tag(cx, OUTCOME_UNKNOWN_TAG).await;
                let error = outcome.stored_error(resend);
                rec.end(cx, FlowState::Malformed, end, Some(error)).await;
                (outcome, FlowState::Malformed)
            }
            Read::Unknown(reason) => {
                let outcome = Outcome::Unknown { reason };
                rec.tag(cx, OUTCOME_UNKNOWN_TAG).await;
                let error = outcome.stored_error(resend);
                rec.end(cx, FlowState::Interrupted, end, Some(error)).await;
                (outcome, FlowState::Interrupted)
            }
            Read::Unprocessed {
                stream_id,
                last_stream_id,
                code,
            } => {
                let error = SendError::H2Unprocessed {
                    stream_id,
                    last_stream_id,
                    code,
                    flow: rec.capture.recorder().flow(),
                };
                rec.tag(cx, "h2-unprocessed").await;
                rec.end(cx, FlowState::Interrupted, end, Some(error.to_string()))
                    .await;
                return Err(error);
            }
            Read::Withheld(reason) => {
                // The last byte was never written: no answer was asked
                // for, so this is no hop. The partial request is kept.
                rec.tag(cx, super::outcome::RACE_WITHHELD_TAG).await;
                let error = SendError::RaceAborted {
                    reason,
                    flow: rec.capture.recorder().flow(),
                    written,
                };
                rec.end(cx, FlowState::Interrupted, end, Some(error.to_string()))
                    .await;
                return Err(error);
            }
            Read::Stopped(interruption) => {
                for event in interruption.capture_events(end) {
                    if let CaptureEvent::Tag(tag) = &event {
                        rec.tags.push(tag.clone());
                    }
                    rec.put(cx, event).await;
                }
                (Outcome::Stopped { interruption }, FlowState::Interrupted)
            }
        };
        let status = answer.response.as_ref().and_then(Response::status);
        let location = answer.response.as_ref().and_then(|r| {
            r.headers
                .get(b"location")
                .filter(|l| l.len() <= MAX_LOCATION)
                .map(|l| String::from_utf8_lossy(l).into_owned())
        });
        Ok(Hop {
            flow: rec.capture.recorder().flow(),
            destination: destination.clone(),
            outcome,
            state,
            status,
            length: answer.response.as_ref().map(|_| answer.observed),
            sent_bytes: written,
            elapsed: Duration::from_nanos(cx.now().as_nanos().saturating_sub(started.as_nanos())),
            tags: rec.tags,
            clearance,
            blocked: challenge.map(crate::challenge::Blocked::from),
            location,
            released_at,
            released_step,
            first_byte_at: answer.first_byte_at,
            answer: kept_given.zip(kept_sent).map(|(request, request_sent)| {
                Box::new(Answered {
                    request,
                    request_body: prepared.given_body.clone(),
                    request_sent,
                    response: answer.response.clone(),
                    response_body: kept_body,
                    response_complete: kept_complete,
                })
            }),
        })
    }

    async fn connect_http2(
        &self,
        cx: &Cx,
        leg: &Leg<'_>,
        target: &Target,
        ticket: &Arc<Ticket>,
        units: &mut Option<Units>,
        permit: &Permit,
    ) -> Result<Transport<D::Stream>, SendError> {
        let prepared = leg.prepared;
        let headers = h2::request_headers(&prepared.sent, target.scheme)
            .map_err(|reason| SendError::Unsendable(reason.to_owned()))?;
        let trailers = prepared
            .given
            .trailers
            .as_ref()
            .map(h2::request_trailers)
            .transpose()
            .map_err(|reason| SendError::Unsendable(reason.to_owned()))?
            .unwrap_or_default();
        let connected = ticket
            .cut(
                cx,
                self.connector.negotiate_h2(
                    cx,
                    target,
                    permit,
                    &prepared.sent,
                    headers.authority(),
                ),
            )
            .await
            .map_err(|stop| SendError::Stopped(Box::new(stop)))?
            .map_err(|error| SendError::connect(&error))?;
        match connected {
            Negotiated::Http1(conn) => Ok(Transport::Http1(Box::new(conn))),
            Negotiated::Http2(conn) => {
                let unit = units.as_mut().ok_or(AllocError::Exhausted)?.split(1);
                let request = h2::Request {
                    headers,
                    body: asupersync::bytes::Bytes::copy_from_slice(
                        &prepared.bytes[prepared.head_len..],
                    ),
                    trailers,
                    streaming: false,
                };
                let gate = self.gate.clone();
                let gated_request = prepared.given.clone();
                let destination = leg.destination.clone();
                let provenance = leg.provenance.clone();
                let admission = h2::StreamAdmission {
                    permit: permit.clone(),
                    ticket: Some(ticket.clone()),
                    unit: Some(unit),
                    charge_required: true,
                    recheck: Box::new(move |authority| {
                        gate.permit_h2(
                            &GateQuery {
                                request: &gated_request,
                                destination: &destination,
                                provenance: &provenance,
                                facts: &ConnectionFacts::default(),
                            },
                            authority.as_bytes(),
                        )
                    }),
                };
                let opened = self.connector.open_h2(cx, &conn, request, admission);
                let stream = match ticket
                    .cut(cx, timeout(cx.now(), self.settings.time.head, opened))
                    .await
                {
                    Err(stop) => return Err(SendError::Stopped(Box::new(stop))),
                    Ok(Err(_)) => {
                        return Err(SendError::Connect(
                            "HTTP/2 stream open timed out".to_owned(),
                        ));
                    }
                    Ok(Ok(Err(h2::Failure::Budget(error)))) => return Err(error.into()),
                    Ok(Ok(Err(h2::Failure::Stopped(stop)))) => {
                        return Err(SendError::Stopped(stop));
                    }
                    Ok(Ok(Err(h2::Failure::Refused { code, message }))) => {
                        return Err(SendError::AddressRefused {
                            code: super::outcome::static_code(&code),
                            message: format!("{code}: {message}"),
                        });
                    }
                    Ok(Ok(Err(error))) => return Err(SendError::Connect(error.to_string())),
                    Ok(Ok(Ok(stream))) => stream,
                };
                Ok(Transport::Http2(stream, Box::new(conn.record)))
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn exchange_http1(
        &self,
        cx: &Cx,
        leg: &Leg<'_>,
        ticket: &Ticket,
        connected: Connected<D::Stream>,
        now: OffsetDateTime,
        rec: &mut Rec<'_>,
    ) -> Exchanged {
        let Leg { prepared, hold, .. } = *leg;
        // Write, in pieces, each checked and counted.
        let mut stream = connected.stream;
        let mut written = 0_usize;
        let mut failed: Option<Read> = None;
        let piece = self.settings.piece.max(1);
        // bn-ubh3: a held request keeps its last byte back ([`stage_point`]).
        let staged_to = if hold.is_some() {
            stage_point(prepared)
        } else {
            prepared.bytes.len()
        };
        for chunk in prepared.bytes[..staged_to].chunks(piece) {
            match self.write_piece(cx, ticket, hold, &mut stream, chunk).await {
                Ok(()) => written += chunk.len(),
                Err(read) => {
                    failed = Some(read);
                    break;
                }
            }
        }
        let mut released_at = None;
        let mut released_step = None;
        if let Some(hold) = hold {
            if let Some(read) = failed.take() {
                // Written short, the request is incomplete at the server
                // whatever stopped it: held, not unknown.
                let (reason, read) = match read {
                    Read::Stopped(i) => (format!("stopped ({})", i.reason), Read::Stopped(i)),
                    Read::Unknown(why) | Read::Malformed(why) | Read::Withheld(why) => {
                        (why.clone(), Read::Withheld(why))
                    }
                    Read::Complete | Read::Unprocessed { .. } => (
                        "a request failed".to_owned(),
                        Read::Withheld("a request failed".to_owned()),
                    ),
                };
                hold.fail(reason);
                failed = Some(read);
            } else {
                match hold.staged(cx, ticket, &mut stream).await {
                    Ok(()) => {
                        // The release: the last byte, now.
                        let last = &prepared.bytes[staged_to..];
                        match self
                            .write_piece(cx, ticket, Some(hold), &mut stream, last)
                            .await
                        {
                            Ok(()) => {
                                written += last.len();
                                released_at = Some(self.clock.monotonic());
                                released_step = Some(hold.rendezvous().step());
                            }
                            Err(read) => failed = Some(read),
                        }
                    }
                    Err(hold::Held::Stopped(interruption)) => {
                        failed = Some(Read::Stopped(*interruption));
                    }
                    Err(hold::Held::Aborted(reason)) => failed = Some(Read::Withheld(reason)),
                }
            }
        }

        let sent_at = self.clock.now_utc();
        let mut sent = prepared.sent.clone();
        let head_len = prepared.head_len.min(prepared.bytes.len());
        sent.raw_head = WireBytes(prepared.bytes[..written.min(head_len)].to_vec());
        sent.timing = Timing {
            start: now,
            headers_done: (written >= head_len).then_some(sent_at),
            body_done: (written == prepared.bytes.len()).then_some(sent_at),
        };
        let outbound = Outbound {
            sent,
            sent_body_len: written.saturating_sub(head_len),
            written: written as u64,
            sent_complete: written == prepared.bytes.len(),
            recorded_at: sent_at,
        };
        Self::record_outbound(cx, rec, prepared, &outbound).await;
        let mut answer = Answer::default();
        let read = match failed {
            Some(read) => read,
            None => {
                self.read_response(cx, ticket, &mut stream, prepared, &mut answer)
                    .await
            }
        };
        Exchanged {
            outbound,
            answer,
            read,
            released_at,
            released_step,
        }
    }

    async fn exchange_http2(
        &self,
        cx: &Cx,
        ticket: &Ticket,
        prepared: &Prepared,
        mut stream: h2::ResponseStream,
        now: OffsetDateTime,
    ) -> Exchanged {
        let mut answer = Answer::default();
        let mut reader = std::collections::VecDeque::new();
        let read = 'response: loop {
            let limit = if answer.response.is_some() {
                self.settings.time.body_idle
            } else {
                self.settings.time.head
            };
            let event = match ticket
                .cut(cx, timeout(cx.now(), limit, stream.next(cx)))
                .await
            {
                Err(stop) => break Read::Stopped(stop),
                Ok(Err(_)) => break Read::Unknown("HTTP/2 response timed out".to_owned()),
                Ok(Ok(event)) => event,
            };
            if let Err(error) = event.enqueue(&mut reader) {
                break h2_read_error(error);
            }
            while let Some(event) = reader.pop_front() {
                if answer.first_byte_at.is_none() && matches!(event, Event::Head(_)) {
                    answer.first_byte_at = Some(self.clock.monotonic());
                }
                if let Some(done) = self.on_event(event, &mut answer) {
                    break 'response done;
                }
            }
        };
        let wire = stream.sent();
        let mut sent = prepared.sent.clone();
        if let Some(line) = sent.line.as_mut() {
            line.version = HttpVersion::from_bytes(b"HTTP/2");
        }
        sent.raw_head = WireBytes(wire.raw_head);
        if wire.body_done {
            sent.trailers = prepared
                .given
                .trailers
                .as_ref()
                .filter(|trailers| !trailers.is_empty())
                .map(|trailers| h2::request_trailers(trailers).expect("validated at stream open"));
        }
        sent.timing = Timing {
            start: now,
            headers_done: wire.head_done.then(|| self.clock.now_utc()),
            body_done: wire.body_done.then(|| self.clock.now_utc()),
        };
        Exchanged {
            outbound: Outbound {
                sent,
                sent_body_len: wire.body_bytes,
                written: wire.wire_bytes,
                sent_complete: wire.body_done,
                recorded_at: self.clock.now_utc(),
            },
            answer,
            read,
            released_at: None,
            released_step: None,
        }
    }

    async fn record_outbound(cx: &Cx, rec: &mut Rec<'_>, prepared: &Prepared, outbound: &Outbound) {
        rec.put(
            cx,
            CaptureEvent::RequestHead(MessageKind::RequestSent, Box::new(outbound.sent.clone())),
        )
        .await;
        let head_len = prepared.head_len.min(prepared.bytes.len());
        let has_body = prepared.bytes.len() > head_len || prepared.given_body.is_some();
        let sent_body = &prepared.bytes[head_len..head_len + outbound.sent_body_len];
        rec.body(
            cx,
            MessageKind::RequestSent,
            (
                (has_body || outbound.sent.trailers.is_some()).then_some(sent_body),
                outbound.sent.trailers.clone(),
            ),
            if outbound.sent_complete {
                Completeness::Complete
            } else {
                Completeness::Interrupted
            },
            outbound.sent_body_len as u64,
            outbound.recorded_at,
        )
        .await;
    }

    /// Writes one piece of the request: the stop checked first, the write
    /// bounded by `time.head` and cut by a stop, counted on the ticket.
    async fn write_piece<S>(
        &self,
        cx: &Cx,
        ticket: &Ticket,
        hold: Option<&hold::HoldSlot>,
        stream: &mut S,
        chunk: &[u8],
    ) -> Result<(), Read>
    where
        S: asupersync::io::AsyncWrite + Unpin + Send,
    {
        ticket.check().map_err(Read::Stopped)?;
        let write = timeout(cx.now(), self.settings.time.head, write_all(stream, chunk));
        // bn-ubh3: a held request does not wait on a peer that takes no
        // bytes once its race is aborted.
        let write = async {
            let mut write = pin!(write);
            let mut gone = pin!(async {
                match hold {
                    Some(hold) => hold.aborted().await,
                    None => std::future::pending().await,
                }
            });
            poll_fn(|task| {
                if let Poll::Ready(done) = write.as_mut().poll(task) {
                    return Poll::Ready(Ok(done));
                }
                gone.as_mut().poll(task).map(Err)
            })
            .await
        };
        let write = match ticket.cut(cx, write).await {
            Ok(Ok(done)) => Ok(done),
            Ok(Err(reason)) => return Err(Read::Withheld(reason)),
            Err(interruption) => Err(interruption),
        };
        match write {
            Err(interruption) => Err(Read::Stopped(interruption)),
            Ok(Err(_)) => Err(Read::Unknown(format!(
                "the server took no more request bytes within {} s",
                self.settings.time.head.as_secs()
            ))),
            Ok(Ok(Err(error))) => Err(Read::Unknown(format!(
                "the connection failed while the request was written: {error}"
            ))),
            Ok(Ok(Ok(()))) => {
                ticket.sent(chunk.len() as u64);
                Ok(())
            }
        }
    }

    /// Reads the response (module docs): the head within `time.head`, each
    /// body read within `time.body_idle`, every wait cut by a stop.
    async fn read_response<S>(
        &self,
        cx: &Cx,
        ticket: &Ticket,
        stream: &mut S,
        prepared: &Prepared,
        answer: &mut Answer,
    ) -> Read
    where
        S: asupersync::io::AsyncRead + Unpin + Send,
    {
        let time = self.settings.time;
        let mut reader = MessageReader::responses(&prepared.method, self.settings.limits);
        let mut buf = vec![0_u8; self.settings.piece.max(1)];
        loop {
            let limit = if answer.response.is_none() {
                time.head
            } else {
                time.body_idle
            };
            let read = timeout(cx.now(), limit, read_some(stream, &mut buf));
            let n = match ticket.cut(cx, read).await {
                Err(interruption) => return Read::Stopped(interruption),
                Ok(Err(_)) if answer.response.is_none() => {
                    return Read::Unknown(format!(
                        "no response head within {} s of the request",
                        limit.as_secs()
                    ));
                }
                Ok(Err(_)) => {
                    return Read::Unknown(format!(
                        "the response body stopped for {} s",
                        limit.as_secs()
                    ));
                }
                Ok(Ok(Ok(n))) => {
                    if n > 0 && answer.first_byte_at.is_none() {
                        answer.first_byte_at = Some(self.clock.monotonic());
                    }
                    n
                }
                Ok(Ok(Err(error))) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                    // TLS without close_notify: an end of stream.
                    0
                }
                Ok(Ok(Err(error))) => {
                    return Read::Unknown(format!("the connection was lost: {error}"));
                }
            };
            if n == 0 {
                while let Some(event) = reader.close() {
                    if let Some(done) = self.on_event(event, answer) {
                        return done;
                    }
                }
                return if answer.response.is_some() {
                    Read::Unknown("the server closed the connection mid-response".to_owned())
                } else {
                    Read::Unknown("the server closed the connection without a response".to_owned())
                };
            }
            let mut input = &buf[..n];
            loop {
                match reader.feed(input) {
                    Step::NeedMore => break,
                    Step::Event {
                        event, leftover, ..
                    } => {
                        if let Some(done) = self.on_event(event, answer) {
                            return done;
                        }
                        input = leftover;
                    }
                    Step::Paused { .. } | Step::Stopped { .. } => {
                        return if answer.response.is_some() {
                            Read::Complete
                        } else {
                            Read::Unknown("no response was read".to_owned())
                        };
                    }
                }
            }
        }
    }

    /// One codec event; `Some` when the response read is over.
    fn on_event(&self, event: Event, answer: &mut Answer) -> Option<Read> {
        let now = self.clock.now_utc();
        match event {
            Event::Head(head) => {
                let status = head.start.status_line().map(|l| l.status);
                if status.is_some_and(|s| (100..200).contains(&s) && s != 101) {
                    // An interim answer: the final one follows.
                    return None;
                }
                answer.response = Some(head.into_response(Timing {
                    start: now,
                    headers_done: Some(now),
                    body_done: None,
                }));
                None
            }
            Event::HeadOverLimit(_) => Some(Read::Malformed(
                "the response head is over the head limit".to_owned(),
            )),
            Event::Framing(Framing::Ambiguous(anomaly)) => Some(Read::Malformed(format!(
                "the response's framing is ambiguous: {}",
                anomaly.kind
            ))),
            Event::Framing(Framing::Empty) => {
                answer.no_body = true;
                None
            }
            Event::Framing(Framing::Tunnel) => {
                // A protocol switch: the response is the head alone.
                answer.no_body = true;
                Some(Read::Complete)
            }
            Event::Framing(_) => None,
            Event::BodyChunk(data) => {
                answer.take(&data, self.settings.capture_cap);
                None
            }
            Event::End(end) => {
                answer.trailers = end.trailers.map(|t| t.headers);
                Some(Read::Complete)
            }
            Event::Malformed(malformed) => Some(Read::Malformed(format!(
                "the response body is malformed: {}",
                malformed.error
            ))),
            Event::Interrupted(_) => Some(Read::Unknown(
                "the server closed the connection mid-response".to_owned(),
            )),
            _ => Some(Read::Malformed("the response cannot be read".to_owned())),
        }
    }
}

fn h2_read_error(error: h2::Failure) -> Read {
    match error {
        h2::Failure::Invalid(reason) => Read::Malformed(reason.to_owned()),
        h2::Failure::Unprocessed {
            stream_id,
            last_stream_id,
            code,
        } => Read::Unprocessed {
            stream_id,
            last_stream_id,
            code,
        },
        h2::Failure::Stopped(stop) => Read::Stopped(*stop),
        error => Read::Unknown(error.to_string()),
    }
}

/// The next hop of `last`, a redirect, or `None` when it is not one to
/// follow (module docs). `Some(Err)` when it is a redirect that cannot be
/// followed.
pub(super) fn redirect(
    last: &Hop,
    current: &Prepared,
    destination: &Destination,
    now: OffsetDateTime,
) -> Option<Result<Next, SendError>> {
    if !last.outcome.is_complete() {
        return None;
    }
    let status = last.status?;
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let location = last.location.as_deref()?;
    let clearance_applied = last.clearance;
    Some(next_hop(
        status,
        location,
        current,
        destination,
        clearance_applied,
        now,
    ))
}

fn next_hop(
    status: u16,
    location: &str,
    current: &Prepared,
    destination: &Destination,
    clearance_applied: bool,
    now: OffsetDateTime,
) -> Result<Next, SendError> {
    let unreadable = || {
        SendError::Unsendable(
            "the redirect's Location is not a URL teapot can follow (printable ASCII, http or https)"
                .to_owned(),
        )
    };
    let line = current.given.line.as_ref().ok_or_else(unreadable)?;
    let current_target = String::from_utf8_lossy(&line.target.0).into_owned();
    let (next, target) =
        resolve_location(location, destination, &current_target).ok_or_else(unreadable)?;
    let method = line.method.0.as_slice();
    let to_get = match status {
        303 => method != b"HEAD",
        301 | 302 => method.eq_ignore_ascii_case(b"POST"),
        _ => false,
    };
    let mut headers = current.given.headers.clone();
    let mut body = current.given_body.clone();
    if to_get {
        body = None;
        for name in [
            &b"content-length"[..],
            b"transfer-encoding",
            b"content-type",
            b"content-encoding",
        ] {
            headers.remove_all(name);
        }
    }
    if (next.scheme, &next.host, next.port)
        != (destination.scheme, &destination.host, destination.port)
    {
        for name in [&b"authorization"[..], b"cookie", b"proxy-authorization"] {
            headers.remove_all(name);
        }
        if clearance_applied {
            teapot_core::session::strip_clearance_identity(&mut headers);
        }
    }
    let authority = authority_of(&next);
    if headers.get(b"host").is_some() {
        headers.set(b"Host", authority.into_bytes());
    } else {
        headers.push("Host", authority.into_bytes());
    }
    let request = Request {
        line: Some(RequestLine {
            method: if to_get {
                WireBytes::from("GET")
            } else {
                line.method.clone()
            },
            target: WireBytes::from(target.as_str()),
            version: if line.version == HttpVersion::Http10 {
                HttpVersion::Http10
            } else {
                HttpVersion::Http11
            },
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes::from(""),
        anomalies: Vec::new(),
        timing: Timing::starting(now),
    };
    let prepared = prepare_request(&request, body.as_deref(), now)?;
    Ok(Next {
        prepared,
        destination: next,
    })
}

/// `host[:port]` for `Host`, the port only when not the scheme's default.
fn authority_of(d: &Destination) -> String {
    let host = if d.host.contains(':') {
        format!("[{}]", d.host)
    } else {
        d.host.clone()
    };
    if d.port == default_port(d.scheme) {
        host
    } else {
        format!("{host}:{}", d.port)
    }
}

const fn default_port(scheme: Scheme) -> u16 {
    match scheme {
        Scheme::Https => 443,
        _ => 80,
    }
}

/// The destination and origin-form target `location` names, from
/// `destination` and `current` (the current target). `None` when it cannot
/// be read.
fn resolve_location(
    location: &str,
    destination: &Destination,
    current: &str,
) -> Option<(Destination, String)> {
    if location.is_empty()
        || location.len() > MAX_LOCATION
        || !location.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    let location = location.split('#').next().unwrap_or_default();
    let lower = location.to_ascii_lowercase();
    let (scheme, rest) = if lower.starts_with("http://") {
        (Scheme::Http, Some(&location["http://".len()..]))
    } else if lower.starts_with("https://") {
        (Scheme::Https, Some(&location["https://".len()..]))
    } else if let Some(rest) = location.strip_prefix("//") {
        (destination.scheme, Some(rest))
    } else {
        (destination.scheme, None)
    };
    let Some(rest) = rest else {
        // Another scheme (`ftp:`, `javascript:`) is not followed.
        let first = location.split(['/', '?']).next().unwrap_or_default();
        if first.contains(':') {
            return None;
        }
        // Same origin: an absolute or a relative path.
        let target = if location.starts_with('/') {
            location.to_owned()
        } else {
            let path = current.split(['?', '#']).next().unwrap_or("/");
            let dir = path.rfind('/').map_or("/", |at| &path[..=at]);
            let dir = if dir.starts_with('/') { dir } else { "/" };
            format!("{dir}{location}")
        };
        return Some((destination.clone(), target));
    };
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = split_authority(authority)?;
    let port = match port {
        Some(p) => p.parse::<u16>().ok().filter(|p| *p != 0)?,
        None => default_port(scheme),
    };
    let host = match canonicalize_server_name(host.as_bytes()).ok()? {
        WireHost::Name(name) => name.as_str().to_owned(),
        WireHost::Address(ip) => ip.to_canonical().to_string(),
        _ => return None,
    };
    let target = if path.is_empty() {
        "/".to_owned()
    } else if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_owned()
    };
    Some((Destination { scheme, host, port }, target))
}

/// `host` and the port text of an authority (`[v6]:port` too).
fn split_authority(authority: &str) -> Option<(&str, Option<&str>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':')?),
        };
        return Some((host, port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Some((host, Some(port))),
        Some(_) => None,
        None if authority.is_empty() => None,
        None => Some((authority, None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_TIME: OffsetDateTime = time::macros::datetime!(2026-11-23 0:00 UTC);

    fn dest(scheme: Scheme, host: &str, port: u16) -> Destination {
        Destination {
            scheme,
            host: host.to_owned(),
            port,
        }
    }

    fn redirect_source() -> Prepared {
        let mut headers = Headers::new();
        headers.push("Host", "app.example.test");
        headers.push("Cookie", "cf_clearance=redirect-cookie");
        headers.push("User-Agent", "redirect-agent");
        headers.push("Sec-CH-UA", "redirect-hint");
        headers.push("Accept", "text/plain");
        let request = Request {
            line: Some(RequestLine {
                method: WireBytes::from("GET"),
                target: WireBytes::from("/start"),
                version: HttpVersion::Http11,
            }),
            headers,
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: Timing::starting(TEST_TIME),
        };
        prepare_request(&request, None, TEST_TIME).expect("prepare")
    }

    #[test]
    fn locations_resolve_against_the_current_request() {
        let here = dest(Scheme::Http, "app.example.test", 80);
        let cases = [
            (
                "http://third.example.net/next?q=1#frag",
                dest(Scheme::Http, "third.example.net", 80),
                "/next?q=1",
            ),
            (
                "HTTPS://User:pw@Third.Example.NET:8443",
                dest(Scheme::Https, "third.example.net", 8443),
                "/",
            ),
            (
                "//[2001:db8::1]:81/x",
                dest(Scheme::Http, "2001:db8::1", 81),
                "/x",
            ),
            ("/abs", here.clone(), "/abs"),
            ("rel?x", here.clone(), "/a/rel?x"),
            (
                "http://h.example?only",
                dest(Scheme::Http, "h.example", 80),
                "/?only",
            ),
        ];
        for (location, want, target) in cases {
            let (d, t) = resolve_location(location, &here, "/a/b?y").expect(location);
            assert_eq!((d, t.as_str()), (want, target), "{location}");
        }
        for bad in [
            "",
            "http://",
            "http://h:0/",
            "http://h:99999/",
            "http://a b/",
            "http://h\u{e9}/",
            "ftp://h/",
            "javascript:alert(1)",
        ] {
            let got = resolve_location(bad, &here, "/");
            assert!(got.is_none(), "{bad:?}: {got:?}");
        }
    }

    #[test]
    fn authorities_show_the_port_only_when_needed() {
        assert_eq!(authority_of(&dest(Scheme::Http, "h", 80)), "h");
        assert_eq!(authority_of(&dest(Scheme::Https, "h", 80)), "h:80");
        assert_eq!(authority_of(&dest(Scheme::Https, "::1", 443)), "[::1]");
    }

    #[test]
    fn clearance_redirect_identity_stays_same_host_and_is_stripped_cross_host() {
        let current = redirect_source();
        let here = dest(Scheme::Https, "app.example.test", 443);
        let same = next_hop(302, "/same", &current, &here, true, TEST_TIME).expect("same host");
        for name in [b"cookie".as_slice(), b"user-agent", b"sec-ch-ua"] {
            assert!(same.prepared.given.headers.contains(name), "{name:?}");
        }

        let cross = next_hop(
            302,
            "https://other.example.test/next",
            &current,
            &here,
            true,
            TEST_TIME,
        )
        .expect("cross host");
        for name in [b"cookie".as_slice(), b"user-agent", b"sec-ch-ua"] {
            assert!(!cross.prepared.given.headers.contains(name), "{name:?}");
        }
        assert_eq!(
            cross.prepared.given.headers.get(b"accept"),
            Some(&b"text/plain"[..])
        );
    }

    #[test]
    fn ordinary_redirect_identity_remains_visible_but_https_downgrade_is_scrubbed() {
        let current = redirect_source();
        let here = dest(Scheme::Https, "app.example.test", 443);
        let ordinary = next_hop(
            302,
            "https://other.example.test/next",
            &current,
            &here,
            false,
            TEST_TIME,
        )
        .expect("ordinary cross host");
        assert!(!ordinary.prepared.given.headers.contains(b"cookie"));
        assert_eq!(
            ordinary.prepared.given.headers.get(b"user-agent"),
            Some(&b"redirect-agent"[..])
        );
        assert_eq!(
            ordinary.prepared.given.headers.get(b"sec-ch-ua"),
            Some(&b"redirect-hint"[..])
        );

        let downgrade = next_hop(
            302,
            "http://app.example.test/next",
            &current,
            &here,
            true,
            TEST_TIME,
        )
        .expect("downgrade parsed");
        assert_eq!(downgrade.destination.scheme, Scheme::Http);
        for name in [b"cookie".as_slice(), b"user-agent", b"sec-ch-ua"] {
            assert!(!downgrade.prepared.given.headers.contains(name), "{name:?}");
        }
    }
}
