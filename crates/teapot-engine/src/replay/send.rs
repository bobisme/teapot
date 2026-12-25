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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::AsyncWriteExt as _;
use asupersync::sync::Notify;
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
use crate::gate::start::Start;
use crate::gate::{Lease, Revoked};
use crate::h2::upstream as h2;
use crate::pipeline::capture::{BodyRecord, CaptureEvent, FlowChange, FlowFinal};
use crate::pipeline::gate::{GateQuery, UNBOUND_TAG};
use crate::stop::{Interruption, StopReason, Ticket};
use crate::stream::{read_some, write_all, write_all_unflushed};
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
    /// The live pass lease changed while this HTTP/1 exchange owned the wire.
    Revoked(Revoked),
    /// bn-ubh3: a held request whose race ended before the release; the
    /// last byte was never written.
    Withheld(String),
    /// bn-6rnb: the alternate transport failed before it started the
    /// request, and its cancellation won, so no server saw it.
    #[cfg(feature = "impersonate")]
    Unsent(String),
    /// bn-1wv04: a scope change withdrew it before it started.
    OutOfScope(Box<crate::gate::Refusal>),
    /// The peer guaranteed that it did not process the stream.
    Unprocessed {
        stream_id: u32,
        last_stream_id: u32,
        code: asupersync::http::h2::ErrorCode,
    },
}

fn gate_cut(ticket: &Ticket, revoked: Revoked) -> Read {
    match ticket.check() {
        Err(interruption) => Read::Stopped(interruption),
        Ok(()) => Read::Revoked(revoked),
    }
}

/// The cut behind a failed wait on the stream, if one came (bn-1ek8s).
///
/// [`Ticket::cut`] and [`Lease::cut`] ask for a cut before they poll the
/// stream. A cut that lands during that poll also cancels an alternate
/// transport, whose own error then ends the wait first. The cut is
/// published under the lock it cancels the transport under, so asking again
/// after the failure always finds it.
fn cut_behind_failure(ticket: &Ticket, pass_lease: &Lease) -> Option<Read> {
    ticket.interruption().map(Read::Stopped).or_else(|| {
        pass_lease
            .revocation()
            .map(|revoked| gate_cut(ticket, revoked))
    })
}

/// Why a request flush failed. The words depend on whether a server can
/// have been involved, which only the caller knows (bn-6rnb).
enum Flush {
    /// A stop or the pass lease cut the flush.
    Cut(Read),
    /// `time.head` ran out.
    TimedOut,
    /// The stream failed.
    Failed(String),
}

impl Flush {
    /// The flush of bytes the server may have received.
    fn read(self, head: Duration) -> Read {
        match self {
            Self::Cut(read) => read,
            Self::TimedOut => Read::Unknown(format!(
                "the server did not flush the request within {}",
                limit_text(head)
            )),
            Self::Failed(error) => Read::Unknown(format!(
                "the connection failed while the request was flushed: {error}"
            )),
        }
    }

    /// The flush of an impersonate transaction whose cancellation won before
    /// the worker started it: no server saw the request.
    #[cfg(feature = "impersonate")]
    fn unsent(self, head: Duration) -> Read {
        match self {
            Self::Cut(read) => read,
            Self::TimedOut => Read::Unsent(format!(
                "the alternate transport did not start the request within {}; nothing was sent",
                limit_text(head)
            )),
            Self::Failed(error) => Read::Unsent(format!(
                "the alternate transport ended before it started the request: {error}; nothing was sent"
            )),
        }
    }
}

/// A time limit in words: whole seconds, or milliseconds below a second.
pub(crate) fn limit_text(limit: Duration) -> String {
    if limit.subsec_nanos() == 0 {
        format!("{} s", limit.as_secs())
    } else {
        format!("{} ms", limit.as_millis())
    }
}

/// Whether a send's request is known to have left nothing: no byte written
/// and an exact count. Such a send ends before the send (a [`SendError`]) or
/// as a stop with zero bytes, never as an unknown outcome (bn-6rnb).
const fn known_unsent(written: u64, sent_bytes_known: bool) -> bool {
    written == 0 && sent_bytes_known
}

/// bn-6rnb: whether an impersonate transaction's evidence lets its request
/// have left teapot. Only `Started` and `ResponseHead` do. A `Dormant`
/// transaction whose cancellation won never reached a peer and never will,
/// so it ends known-unsent whatever cut it. Exhaustive on purpose: a new
/// evidence state must be judged here.
#[cfg(feature = "impersonate")]
const fn may_have_left(evidence: teapot_impersonate::TransactionEvidence) -> bool {
    use teapot_impersonate::TransactionEvidence as Evidence;
    match evidence {
        Evidence::Started | Evidence::ResponseHead => true,
        Evidence::Dormant => false,
    }
}

/// The read for a failed impersonate flush once its cancellation has fixed
/// `evidence`, and whether the physical byte count is unknown.
///
/// Dormant evidence always wins (bn-6rnb): a cut keeps its exact zero-byte
/// meaning, and a timeout or a failure is [`Read::Unsent`]. With evidence
/// that the request may have left, every cut is unknown, except the send's
/// own deadline (bn-1968), which the exchange's end makes unknown with its
/// tag.
#[cfg(feature = "impersonate")]
fn impersonate_flush_read(
    flush: Flush,
    evidence: teapot_impersonate::TransactionEvidence,
    head: Duration,
) -> (Read, bool) {
    if !may_have_left(evidence) {
        return (flush.unsent(head), false);
    }
    let read = match flush.read(head) {
        Read::Stopped(interruption) if interruption.reason != StopReason::Deadline => {
            Read::Unknown(format!(
                "{} after the alternate transport may have emitted the request; the physical byte count is unknown",
                interruption.message
            ))
        }
        Read::Revoked(revoked) => Read::Unknown(format!(
            "{} after the alternate transport may have emitted the request; the physical byte count is unknown",
            revoked.message()
        )),
        Read::Withheld(reason) => Read::Unknown(format!(
            "{reason} after the alternate transport may have emitted the request; the physical byte count is unknown"
        )),
        other => other,
    };
    (read, true)
}

/// bn-26unk: the read of an impersonate request whose `phase` ran out of
/// time, and whether the physical byte count is unknown. Without a turn or a
/// connection nothing left, as on a native connect that timed out.
#[cfg(feature = "impersonate")]
fn timed_out_read(
    phase: teapot_impersonate::Phase,
    why: String,
    evidence: teapot_impersonate::TransactionEvidence,
    head: Duration,
) -> (Read, bool) {
    use teapot_impersonate::Phase;
    match phase {
        Phase::Turn | Phase::Connect => (Read::Unsent(why), false),
        Phase::Head if may_have_left(evidence) => (Read::Unknown(why), true),
        // The worker never got to the start of the request.
        Phase::Head => (Flush::TimedOut.unsent(head), false),
    }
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

fn out_of_scope(refusal: crate::gate::Refusal) -> Read {
    Read::OutOfScope(Box::new(refusal))
}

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
            crate::text::display_safe(&destination.host).into_owned(),
        )),
    }
}

/// The one-write facts shared by every request of an HTTP/2 race.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct H2RaceRelease {
    pub(crate) at: Duration,
    pub(crate) final_frames: usize,
    pub(crate) released_streams: usize,
    pub(crate) ambiguous_streams: usize,
    pub(crate) written: Option<usize>,
    pub(crate) attempted: usize,
    pub(crate) reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct H2StreamRelease {
    group: H2RaceRelease,
    disposition: h2::RaceDisposition,
}

/// One exclusive HTTP/2 race. Slots submit fully checked stream openings;
/// the last submitter opens the sole fresh connection and dispatches one
/// response stream back to each slot.
#[derive(Clone)]
pub(crate) struct H2Race {
    inner: Arc<H2RaceInner>,
}

struct H2RaceInner {
    state: Mutex<H2RaceState>,
    notify: Notify,
}

struct H2RaceState {
    submissions: Vec<Option<H2Submission>>,
    results: Vec<Option<Result<H2Opened, SendError>>>,
    running: bool,
    release: Option<H2RaceRelease>,
    reason: Option<String>,
}

struct H2Submission {
    target: Target,
    sent: Request,
    request: h2::Request,
    admission: h2::StreamAdmission,
    ticket: Arc<Ticket>,
    expected_backend: Option<teapot_core::flow::connection::UpstreamBackend>,
}

struct H2Opened {
    stream: h2::ResponseStream,
    record: Box<ConnectRecord>,
    release: Option<H2StreamRelease>,
}

pub(crate) struct H2RaceSlot {
    group: H2Race,
    index: usize,
    settled: AtomicBool,
}

struct H2OwnerWait<'a> {
    group: &'a H2Race,
    lost_at: Duration,
    settled: bool,
}

impl<'a> H2OwnerWait<'a> {
    const fn new(group: &'a H2Race, lost_at: Duration) -> Self {
        Self {
            group,
            lost_at,
            settled: false,
        }
    }

    const fn settled(&mut self) {
        self.settled = true;
    }
}

impl Drop for H2OwnerWait<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.group.complete_owner_lost(self.lost_at);
        }
    }
}

impl std::fmt::Debug for H2Race {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state();
        f.debug_struct("H2Race")
            .field("expected", &state.submissions.len())
            .field("running", &state.running)
            .field("release", &state.release)
            .field("reason", &state.reason)
            .finish()
    }
}

impl std::fmt::Debug for H2RaceSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2RaceSlot")
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

impl H2Race {
    #[must_use]
    pub(crate) fn new(expected: usize) -> Self {
        let expected = expected.max(1);
        Self {
            inner: Arc::new(H2RaceInner {
                state: Mutex::new(H2RaceState {
                    submissions: (0..expected).map(|_| None).collect(),
                    results: (0..expected).map(|_| None).collect(),
                    running: false,
                    release: None,
                    reason: None,
                }),
                notify: Notify::new(),
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, H2RaceState> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub(crate) fn slot(&self, index: usize) -> H2RaceSlot {
        H2RaceSlot {
            group: self.clone(),
            index,
            settled: AtomicBool::new(false),
        }
    }

    #[must_use]
    pub(crate) fn release(&self) -> Option<H2RaceRelease> {
        self.state().release.clone()
    }

    #[must_use]
    pub(crate) fn reason(&self) -> Option<String> {
        self.state().reason.clone()
    }

    pub(crate) fn abort(&self, reason: impl Into<String>) {
        let reason = reason.into();
        {
            let mut state = self.state();
            if state.release.is_some() || state.reason.is_some() {
                return;
            }
            state.reason = Some(reason.clone());
            for result in &mut state.results {
                if result.is_none() {
                    *result = Some(Err(SendError::RaceAborted {
                        reason: reason.clone(),
                        flow: None,
                        written: 0,
                    }));
                }
            }
        }
        self.inner.notify.notify_waiters();
    }

    fn complete_error(&self, error: &SendError) {
        {
            let mut state = self.state();
            state.reason = Some(error.to_string());
            for result in &mut state.results {
                *result = Some(Err(error.clone()));
            }
        }
        self.inner.notify.notify_waiters();
    }

    fn complete_owner_lost(&self, at: Duration) {
        let reason =
            "the HTTP/2 race owner result channel closed after command handoff; terminal release is ambiguous"
                .to_owned();
        {
            let mut state = self.state();
            if state.release.is_some() {
                return;
            }
            let streams = state.results.len();
            state.release = Some(H2RaceRelease {
                at,
                final_frames: 0,
                released_streams: 0,
                ambiguous_streams: streams,
                written: None,
                attempted: 0,
                reason: Some(reason.clone()),
            });
            state.reason = Some(reason.clone());
            for result in &mut state.results {
                if result.is_none() {
                    *result = Some(Err(SendError::RaceAborted {
                        reason: reason.clone(),
                        flow: None,
                        written: 0,
                    }));
                }
            }
        }
        self.inner.notify.notify_waiters();
    }

    fn complete_release(&self, release: h2::RaceRelease, record: &ConnectRecord) {
        if release.streams.len() != self.state().results.len()
            || release.dispositions.len() != release.streams.len()
        {
            self.complete_error(&SendError::Connect(
                "the HTTP/2 race returned a different number of streams than it opened".to_owned(),
            ));
            return;
        }
        let meta = release.released_at.map(|at| H2RaceRelease {
            at,
            final_frames: release.final_frames,
            released_streams: release.released_streams,
            ambiguous_streams: release.ambiguous_streams,
            written: release.written,
            attempted: release.attempted,
            reason: release.reason.clone(),
        });
        {
            let mut state = self.state();
            if state.release.is_some() {
                return;
            }
            state.release.clone_from(&meta);
            if meta.is_none() {
                state.reason = Some("the HTTP/2 race stopped before release".to_owned());
            }
            for ((slot, stream), disposition) in state
                .results
                .iter_mut()
                .zip(release.streams)
                .zip(release.dispositions)
            {
                *slot = Some(Ok(H2Opened {
                    stream,
                    record: Box::new(record.clone()),
                    release: meta
                        .clone()
                        .map(|group| H2StreamRelease { group, disposition }),
                }));
            }
        }
        self.inner.notify.notify_waiters();
    }
}

impl H2RaceSlot {
    fn submit(&self, submission: H2Submission) -> Option<Vec<H2Submission>> {
        let mut state = self.group.state();
        if state.reason.is_some() {
            return None;
        }
        debug_assert!(state.submissions[self.index].is_none());
        state.submissions[self.index] = Some(submission);
        if !state.running && state.submissions.iter().all(Option::is_some) {
            state.running = true;
            return Some(
                state
                    .submissions
                    .iter_mut()
                    .filter_map(Option::take)
                    .collect(),
            );
        }
        None
    }

    async fn result(&self) -> Result<H2Opened, SendError> {
        loop {
            let mut notified = pin!(self.group.inner.notify.notified());
            notified.as_mut().enable();
            let result = self.group.state().results[self.index].take();
            if let Some(result) = result {
                self.settled.store(true, Ordering::Release);
                return result;
            }
            notified.await;
        }
    }
}

impl Drop for H2RaceSlot {
    fn drop(&mut self) {
        if !self.settled.load(Ordering::Acquire) {
            self.group.abort(format!(
                "HTTP/2 race member {} ended before the group settled",
                self.index + 1
            ));
        }
    }
}

enum Transport<S> {
    Http1(Box<Connected<S>>),
    Http2(
        h2::ResponseStream,
        Box<ConnectRecord>,
        Option<H2StreamRelease>,
    ),
}

impl<S> Transport<S> {
    fn facts(&self) -> (ConnectionFacts, Option<u32>) {
        let (record, backend, id) = match self {
            Self::Http1(conn) => (&conn.record, conn.backend(), None),
            Self::Http2(stream, record, _) => (
                record.as_ref(),
                teapot_core::flow::connection::UpstreamBackend::Native,
                Some(stream.id()),
            ),
        };
        let facts = ConnectionFacts {
            server_addr: record.connected,
            upstream_backend: Some(backend),
            upstream_profile: record.impersonate_profile.clone(),
            upstream_alpn: record.negotiated_alpn.clone().map(WireBytes),
            upstream_request_rebuilt: record.impersonate_profile.is_some(),
            upstream_response_representation: match &backend {
                teapot_core::flow::connection::UpstreamBackend::Native => {
                    teapot_core::flow::ResponseRepresentation::PhysicalUpstream
                }
                teapot_core::flow::connection::UpstreamBackend::Impersonate => {
                    teapot_core::flow::ResponseRepresentation::ParsedRebuilt
                }
                _ => teapot_core::flow::ResponseRepresentation::Unknown,
            },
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
    /// The transport may have emitted more than the recorded wire prefix.
    wire_unknown: bool,
    recorded_at: OffsetDateTime,
    /// bn-bpe4: set when the whole request was written (HTTP/1: the last
    /// byte written and flushed; HTTP/2: the frame that ended the stream
    /// written). bn-2xo4j: when that write began and finished, on the
    /// engine's clock ([`super::WriteSpan`]). `None` when it was not
    /// written whole or the transport cannot tell either time (the
    /// alternate transport, which counts no bytes).
    whole: Option<super::WriteSpan>,
}

impl Outbound {
    /// bn-bpe4: this attempt's report to the send's [`super::WriteClock`].
    const fn write_report(&self) -> super::Written {
        match self.whole {
            Some(span) => super::Written::Whole(span),
            None if self.written > 0 || self.wire_unknown => super::Written::Part,
            None => super::Written::Nothing,
        }
    }
}

/// bn-bpe4: one attempt's report to the send's [`super::WriteClock`]: an
/// attempt that ends before it reports (its future dropped mid-write) wrote
/// an unknown part.
struct Attempt<'a>(Option<&'a super::WriteClock>);

impl Attempt<'_> {
    fn report(mut self, written: super::Written) {
        if let Some(clock) = self.0.take() {
            clock.report(written);
        }
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if let Some(clock) = self.0.take() {
            clock.report(super::Written::Part);
        }
    }
}

struct Exchanged {
    outbound: Outbound,
    answer: Answer,
    read: Read,
    released_at: Option<Duration>,
    released_step: Option<u64>,
    release_ambiguous: bool,
    /// bn-2xtfq: the ALPN id an impersonated request went over, known once
    /// its response head came; `None` for every other transport.
    negotiated_alpn: Option<&'static [u8]>,
}

impl<R: Resolve + 'static, D: Dial> ReplayClient<R, D> {
    fn validate_clearance(
        leg: &Leg<'_>,
    ) -> Result<Option<teapot_core::session::EgressIdentity>, SendError> {
        match (leg.clearance, leg.session) {
            (Some(expected), Some(hook)) => hook
                .0
                .validate_hop(leg.destination, expected)
                .map_err(SendError::Hook),
            _ => Ok(None),
        }
    }

    /// bn-inr9: the hop must make the ALPN offer its clearance was earned
    /// with (`UpstreamOffer::for_hop` chose it). A send path that cannot make
    /// it refuses here, before any dial, so the site never sees the
    /// clearance under a `ClientHello` it did not issue it to. The
    /// impersonation backend makes its own offer (bn-2xtfq: `h2` first where
    /// the Host field is the TLS name, narrowed to `http/1.1` for a clearance
    /// earned under that); the lease checks it on the connection.
    fn check_clearance_offer(
        leg: &Leg<'_>,
        applied: &crate::clearance::Applied,
    ) -> Result<(), crate::clearance::ApplyError> {
        let earned = applied.alpn();
        let reason = if leg.offer.allows_http2() != earned.offers_h2() {
            Some("this send was prepared with another offer")
        } else if earned.offers_h2() && leg.hold.is_some() {
            Some("a held HTTP/1 race offers http/1.1 only")
        } else if earned.offers_h2() && leg.backend.is_some() {
            Some("a send on a fixed diagnostic backend offers http/1.1 only")
        } else if !earned.offers_h2() && leg.h2_race.is_some() {
            Some("an HTTP/2 single-packet race offers h2")
        } else {
            None
        };
        reason.map_or(Ok(()), |reason| {
            Err(crate::clearance::ApplyError::AlpnUnavailable { earned, reason })
        })
    }

    /// The exact-record lease for an HTTP/1 connection whose hello made the
    /// ALPN offer `wire` (bn-inr9: the final guard, in the lease).
    fn acquire_clearance(
        leg: &Leg<'_>,
        wire: Option<teapot_core::session::AlpnOffer>,
    ) -> Result<Option<crate::clearance::EmissionLease>, SendError> {
        match (leg.clearance, leg.emission) {
            (None, None) => Ok(None),
            (Some(_), Some(authorization)) => {
                authorization.acquire(wire).map(Some).map_err(|error| {
                    SendError::Hook(crate::replay::HookRefusal::new(
                        error.code(),
                        error.to_string(),
                    ))
                })
            }
            _ => Err(SendError::Hook(crate::replay::HookRefusal::new(
                "clearance-validation-unavailable",
                "the prepared clearance has no live validation source",
            ))),
        }
    }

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
            h2_race,
            offer,
            backend,
            pinned_addr,
            ..
        } = *leg;
        // An H2 race is an exact transport contract, not an H2 preference.
        // The shared race boundary rejects h2c before admission; keep this
        // lower defense so a future internal caller can never turn an H2
        // race slot into an ordinary cleartext HTTP/1 write.
        if h2_race.is_some() && destination.scheme != Scheme::Https {
            return Err(SendError::Unsendable(
                "HTTP/2 single-write races require https; cleartext h2c is not supported"
                    .to_owned(),
            ));
        }
        if let Some(applied) = clearance
            && let Err(error) = Self::check_clearance_offer(leg, applied)
        {
            if let Some(hold) = hold {
                hold.fail(error.to_string());
            }
            return Err(SendError::Hook(crate::replay::HookRefusal::new(
                error.code(),
                error.to_string(),
            )));
        }
        let egress = Self::validate_clearance(leg)?;
        let clearance_backend = egress
            .as_ref()
            .map(teapot_core::session::EgressIdentity::backend);
        if backend.is_some() && offer.allows_http2() {
            return Err(SendError::Unsendable(
                "an exact diagnostic backend cannot be combined with native HTTP/2 negotiation"
                    .to_owned(),
            ));
        }
        if backend.is_some() && clearance_backend.is_some() && backend != clearance_backend {
            return Err(SendError::Unsendable(
                "the diagnostic backend does not match the applied clearance backend".to_owned(),
            ));
        }
        let expected_backend = backend.or(clearance_backend);
        let target = target_of(destination).inspect_err(|e| {
            if let Some(hold) = hold {
                hold.fail(e.to_string());
            }
        })?;
        let started = cx.now();
        let purpose = if backend.is_some() {
            Purpose::Doctor
        } else if prepared.raw {
            Purpose::Raw
        } else if hold.is_some() || h2_race.is_some() {
            Purpose::Race
        } else {
            Purpose::Http
        };
        let connected = if offer.allows_http2()
            && !prepared.raw
            && destination.scheme == Scheme::Https
        {
            Box::pin(self.connect_http2(cx, leg, &target, ticket, units, permit, expected_backend))
                .await?
        } else {
            let head = prepared.alternate_head();
            let connect = self.connector.connect_request(
                cx,
                &target,
                permit,
                RequestHead::Prepared(&head),
                purpose,
                false,
                expected_backend,
                pinned_addr,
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
        // bn-2xtfq: before any lease, an impersonated hello makes the
        // http/1.1-only offer of a clearance earned under it.
        if let Transport::Http1(conn) = &mut connected {
            conn.fit_offer(leg.clearance.map(crate::clearance::Applied::alpn));
        }
        let pass_lease = match &connected {
            Transport::Http1(conn) => Some(self.gate.lease(
                conn.addr(),
                Some(permit),
                match &target.host {
                    WireHost::Name(name) => Some(name),
                    _ => None,
                },
            )),
            Transport::Http2(_, _, _) => None,
        };
        if let Some(revoked) = pass_lease.as_ref().and_then(Lease::revocation) {
            return Err(SendError::Gate(revoked.refusal));
        }
        // A held race must acquire every exact-record lease before any member
        // can pass the all-connected rendezvous and stage bytes. If a writer
        // queues between acquisitions, a later member refuses and dropping
        // its slot aborts the already-leased members with zero bytes emitted.
        let mut emission_lease = match &connected {
            Transport::Http1(conn) if hold.is_some() => {
                Self::acquire_clearance(leg, conn.alpn_offer())?
            }
            _ => None,
        };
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
            // Used with the first byte ([`Self::start`]).
            if units.as_ref().is_none_or(|units| units.left() == 0) {
                return Err(AllocError::Exhausted.into());
            }
        }

        let now = self.clock.now_utc();
        let (facts, stream_id) = connected.facts();
        let mut later_facts = facts.clone();
        let upstream_backend = facts.upstream_backend;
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
                http_version: recorded_version(&prepared.sent, &facts, stream_id),
                h2_stream: stream_id,
                origin: provenance.origin(),
                provenance: if clearance.is_some() {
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
        // A head teapot wrote itself went without a body when none was given,
        // whatever the caller's fields announce. Of raw bytes the head is all
        // that is known.
        let none = (!prepared.raw && prepared.given.announces_body()).then_some(&[][..]);
        let given_body = prepared.given_body.as_deref().or(none);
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

        // A provider/row may change while address resolution, connection
        // setup, race rendezvous or capture bookkeeping awaited. HTTP/1
        // acquires an exact-record lease for every request write/flush (and a
        // race's staging plus release). HTTP/2 acquires the same lease in its
        // wire owner after negotiation and before credential HEADERS.
        if emission_lease.is_none()
            && let Transport::Http1(conn) = &connected
        {
            emission_lease = Self::acquire_clearance(leg, conn.alpn_offer())?;
        }
        // bn-bpe4: from here bytes of the request may leave.
        let attempt = Attempt(leg.written);
        let exchanged = match connected {
            Transport::Http1(conn) => {
                Box::pin(self.exchange_http1(
                    cx,
                    leg,
                    ticket,
                    pass_lease.expect("HTTP/1 pass lease"),
                    *conn,
                    now,
                    &mut rec,
                    emission_lease,
                    (permit, units),
                ))
                .await?
            }
            Transport::Http2(stream, _, release) => {
                let mut exchanged =
                    Box::pin(self.exchange_http2(cx, ticket, prepared, stream, now)).await;
                if let Some(release) = release {
                    match release.disposition {
                        h2::RaceDisposition::Released => {
                            exchanged.released_at = Some(release.group.at);
                            exchanged.released_step = Some(1);
                        }
                        h2::RaceDisposition::Ambiguous => {
                            exchanged.release_ambiguous = true;
                        }
                        h2::RaceDisposition::Withheld => {}
                    }
                }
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
            release_ambiguous,
            negotiated_alpn,
        } = exchanged;
        // bn-2xtfq: the flow started before the protocol was known.
        if let Some(alpn) = negotiated_alpn
            && later_facts
                .upstream_alpn
                .as_ref()
                .is_none_or(|known| known.as_bytes() != alpn)
        {
            later_facts.upstream_alpn = Some(WireBytes(alpn.to_vec()));
            rec.put(
                cx,
                CaptureEvent::Update(Box::new(FlowChange {
                    connection: Some(later_facts),
                    ..FlowChange::default()
                })),
            )
            .await;
        }
        attempt.report(outbound.write_report());
        let written = outbound.written;
        let sent_bytes_known = !outbound.wire_unknown;
        let browser = crate::challenge::BrowserFit::of_headers(&outbound.sent.headers);
        let kept_sent = keep.then_some(outbound.sent);
        // bn-wef0: the session learns from every response head that came,
        // whatever happened to the body.
        if let (Some(hook), Some(response)) = (session, &answer.response)
            && !prepared.raw
        {
            hook.0.learn(&prepared.given, response, destination);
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
            let logged_out = hook.0.judge(&super::HopAnswer {
                request: &prepared.given,
                response,
                body: &answer.body,
                has_body: !answer.no_body,
                destination,
                flow: rec.capture.recorder().flow(),
                blocked: challenge.is_some(),
            });
            // bn-1143: the body read (CSRF tokens in a page or JSON). bn-20g8:
            // never from an answer the logged-out rule judged logged out.
            if !logged_out {
                hook.0
                    .learn_body(&prepared.given, response, &answer.body, destination);
            }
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
                let error = outcome.stored_error(resend && sent_bytes_known);
                rec.end(cx, FlowState::Malformed, end, Some(error)).await;
                (outcome, FlowState::Malformed)
            }
            Read::Unknown(reason) => {
                let outcome = Outcome::Unknown { reason };
                rec.tag(cx, OUTCOME_UNKNOWN_TAG).await;
                let error = outcome.stored_error(resend && sent_bytes_known);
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
            #[cfg(feature = "impersonate")]
            Read::Unsent(reason) => {
                // Known unsent, like a connection that was never made: no
                // hop, and the request is free to be sent again.
                let error = SendError::Connect(reason);
                rec.end(cx, FlowState::Error, end, Some(error.to_string()))
                    .await;
                return Err(error);
            }
            Read::OutOfScope(refusal) => {
                // bn-1wv04: refused as if its scope check came now.
                let error = SendError::Gate(refusal);
                rec.end(cx, FlowState::Error, end, Some(error.to_string()))
                    .await;
                return Err(error);
            }
            Read::Stopped(interruption)
                if interruption.reason == StopReason::Deadline
                    && known_unsent(written, sent_bytes_known) =>
            {
                // bn-6rnb: the deadline came before any byte left (on an
                // alternate transport: its cancellation won the start
                // decision). As `send_by` promises, that is a stop before the
                // send, with the deadline's tag on the flow.
                for event in interruption.capture_events(end) {
                    rec.put(cx, event).await;
                }
                return Err(SendError::Stopped(Box::new(interruption)));
            }
            Read::Stopped(interruption) if interruption.reason == StopReason::Deadline => {
                // bn-1968: the send's own deadline, not a stop. The request
                // went out (or, on an alternate transport, may have) and no
                // answer came in time: an unknown outcome, with the
                // deadline's tag beside it. Before the generic arm below,
                // so an unknown physical count keeps the tag too.
                let outcome = Outcome::Unknown {
                    reason: format!(
                        "{}; {}",
                        interruption.message,
                        super::outcome::physical_emission_description(
                            "the request",
                            written,
                            sent_bytes_known
                        )
                    ),
                };
                rec.tag(cx, interruption.reason.tag()).await;
                rec.tag(cx, OUTCOME_UNKNOWN_TAG).await;
                let error = outcome.stored_error(resend && sent_bytes_known);
                rec.end(cx, FlowState::Interrupted, end, Some(error)).await;
                (outcome, FlowState::Interrupted)
            }
            // bn-26unk: once the response head came the request was sent, so
            // a stop is a stop, as on native; how many bytes it was stays
            // unknown (`Interruption::sent_before_stop_known`).
            Read::Stopped(mut interruption) if !sent_bytes_known && answer.response.is_some() => {
                interruption.sent_before_stop_known = false;
                for event in interruption.capture_events(end) {
                    if let CaptureEvent::Tag(tag) = &event {
                        rec.tags.push(tag.clone());
                    }
                    rec.put(cx, event).await;
                }
                (Outcome::Stopped { interruption }, FlowState::Interrupted)
            }
            Read::Stopped(interruption) if !sent_bytes_known => {
                let outcome = Outcome::Unknown {
                    reason: format!(
                        "{} after the transport may have emitted the request; the physical byte count is unknown",
                        interruption.message
                    ),
                };
                rec.tag(cx, OUTCOME_UNKNOWN_TAG).await;
                let error = outcome.stored_error(resend && sent_bytes_known);
                rec.end(cx, FlowState::Interrupted, end, Some(error)).await;
                (outcome, FlowState::Interrupted)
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
            Read::Revoked(revoked) if known_unsent(written, sent_bytes_known) => {
                let error = SendError::Gate(revoked.refusal);
                rec.end(cx, FlowState::Error, end, Some(error.to_string()))
                    .await;
                return Err(error);
            }
            Read::Revoked(revoked) => {
                let outcome = Outcome::Unknown {
                    reason: revoked.message(),
                };
                rec.tag(cx, OUTCOME_UNKNOWN_TAG).await;
                let error = outcome.stored_error(resend && sent_bytes_known);
                rec.end(cx, FlowState::Interrupted, end, Some(error)).await;
                (outcome, FlowState::Interrupted)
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
            sent_bytes_known,
            elapsed: Duration::from_nanos(cx.now().as_nanos().saturating_sub(started.as_nanos())),
            tags: rec.tags,
            upstream_backend,
            challenge_notice: None,
            browser,
            clearance: clearance.is_some(),
            blocked: challenge.map(crate::challenge::Blocked::from),
            location,
            released_at,
            released_step,
            release_ambiguous,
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

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "the checked hop, permit, unit and clearance backend share H2 request translation"
    )]
    async fn connect_http2(
        &self,
        cx: &Cx,
        leg: &Leg<'_>,
        target: &Target,
        ticket: &Arc<Ticket>,
        units: &mut Option<Units>,
        permit: &Permit,
        expected_backend: Option<teapot_core::flow::connection::UpstreamBackend>,
    ) -> Result<Transport<D::Stream>, SendError> {
        let prepared = leg.prepared;
        let headers = h2::request_headers(&prepared.sent, target.scheme)
            .map_err(|reason| SendError::Unsendable(reason.to_owned()))?;
        let trailers = h2::request_trailers(&prepared.trailers)
            .map_err(|reason| SendError::Unsendable(reason.to_owned()))?;
        if let Some(slot) = leg.h2_race {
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
                recheck: Some(Box::new(move |authority| {
                    gate.permit_checked_for_wire(
                        &GateQuery {
                            request: &gated_request,
                            destination: &destination,
                            provenance: &provenance,
                            facts: &ConnectionFacts::default(),
                        },
                        Some(authority.as_bytes()),
                    )
                })),
                clearance: leg.emission.cloned(),
            };
            let submission = H2Submission {
                target: target.clone(),
                sent: prepared.sent.clone(),
                request,
                admission,
                ticket: ticket.clone(),
                expected_backend,
            };
            if let Some(submissions) = slot.submit(submission) {
                Box::pin(self.open_h2_race_group(cx, &slot.group, submissions)).await;
            }
            let opened = slot.result().await?;
            return Ok(Transport::Http2(
                opened.stream,
                opened.record,
                opened.release,
            ));
        }
        let head = prepared.alternate_head();
        let connected = ticket
            .cut(
                cx,
                self.connector.negotiate_h2(
                    cx,
                    target,
                    permit,
                    RequestHead::Prepared(&head),
                    headers.authority(),
                    expected_backend,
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
                    recheck: Some(Box::new(move |authority| {
                        gate.permit_checked_for_wire(
                            &GateQuery {
                                request: &gated_request,
                                destination: &destination,
                                provenance: &provenance,
                                facts: &ConnectionFacts::default(),
                            },
                            Some(authority.as_bytes()),
                        )
                    })),
                    clearance: leg.emission.cloned(),
                };
                Self::validate_clearance(leg)?;
                let stream = self
                    .connector
                    .open_h2(cx, &conn, request, admission, self.settings.time.head, None)
                    .await
                    .map_err(h2_failure)?;
                Ok(Transport::Http2(stream, Box::new(conn.record), None))
            }
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the group-wide target, egress and pass checks stay adjacent to its sole dial and owner handoff"
    )]
    async fn open_h2_race_group(
        &self,
        cx: &Cx,
        group: &H2Race,
        mut submissions: Vec<H2Submission>,
    ) {
        let Some(first) = submissions.first() else {
            group.complete_error(&SendError::Connect(
                "the HTTP/2 race had no stream openings".to_owned(),
            ));
            return;
        };
        let target = first.target.clone();
        for submission in &mut submissions {
            if submission.target != target {
                group.complete_error(&SendError::RaceAborted {
                    reason: "HTTP/2 race members resolved to different targets before dial"
                        .to_owned(),
                    flow: None,
                    written: 0,
                });
                return;
            }
            if let Err(error) = submission.admission.preflight(&submission.request) {
                group.complete_error(&h2_failure(error));
                return;
            }
        }
        let first = &submissions[0];
        let expected_backend = first.expected_backend;
        if submissions
            .iter()
            .any(|submission| submission.expected_backend != expected_backend)
        {
            group.complete_error(&SendError::RaceAborted {
                reason:
                    "HTTP/2 race members selected different clearance egress backends before dial"
                        .to_owned(),
                flow: None,
                written: 0,
            });
            return;
        }
        let race_ticket = first.ticket.clone();
        let permits: Vec<Permit> = submissions
            .iter()
            .map(|submission| submission.admission.permit.clone())
            .collect();
        let connected = first
            .ticket
            .cut(
                cx,
                self.connector.negotiate_h2_race(
                    cx,
                    &first.target,
                    &permits,
                    &first.sent,
                    first.request.headers.authority(),
                    expected_backend,
                ),
            )
            .await;
        let connected = match connected {
            Err(stop) => {
                group.complete_error(&SendError::Stopped(Box::new(stop)));
                return;
            }
            Ok(Err(error)) => {
                group.complete_error(&SendError::connect(&error));
                return;
            }
            Ok(Ok(Negotiated::Http1(_))) => {
                group.complete_error(&SendError::Connect(
                    "the peer did not negotiate HTTP/2 as required for the race".to_owned(),
                ));
                return;
            }
            Ok(Ok(Negotiated::Http2(connected))) => connected,
        };
        let requests = submissions
            .into_iter()
            .map(|submission| (submission.request, submission.admission))
            .collect();
        // Once the command is queued, its connection owner is the only task
        // allowed to cancel it. The owner applies both stop and deadline,
        // terminates the socket if release may have begun, and returns one
        // durable disposition before this group is settled.
        let mut owner_wait = H2OwnerWait::new(group, self.clock.monotonic());
        let opened = self
            .connector
            .open_h2_race(
                cx,
                &connected,
                requests,
                race_ticket,
                self.settings.time.head + hold::STAGE_WAIT,
            )
            .await;
        match opened {
            Err(h2::Failure::OwnerResultLost) => drop(owner_wait),
            Err(error) => {
                owner_wait.settled();
                group.complete_error(&h2_failure(error));
            }
            Ok(release) => {
                owner_wait.settled();
                group.complete_release(release, &connected.record);
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "the wire stream, capture and exact emission lease belong to one HTTP/1 exchange"
    )]
    async fn exchange_http1(
        &self,
        cx: &Cx,
        leg: &Leg<'_>,
        ticket: &Ticket,
        pass_lease: Lease,
        connected: Connected<D::Stream>,
        now: OffsetDateTime,
        rec: &mut Rec<'_>,
        #[cfg_attr(not(feature = "impersonate"), allow(unused_mut))] mut emission_lease: Option<
            crate::clearance::EmissionLease,
        >,
        (permit, units): (&Permit, &mut Option<Units>),
    ) -> Result<Exchanged, SendError> {
        let Leg { prepared, hold, .. } = *leg;
        let prepared = prepared.http1();
        // bn-inr9: what this connection's hello offered; every lease check
        // before a credential-bearing write compares it with the record.
        let wire = connected.alpn_offer();
        let rebuilt =
            connected.backend() == teapot_core::flow::connection::UpstreamBackend::Impersonate;
        #[cfg(feature = "impersonate")]
        let impersonate_transaction = connected.stream.is_impersonate();
        #[cfg(not(feature = "impersonate"))]
        let impersonate_transaction = false;
        if hold.is_none()
            && let Some(lease) = &emission_lease
        {
            lease.revalidate_on(wire).map_err(|error| {
                SendError::Hook(crate::replay::HookRefusal::new(
                    error.code(),
                    error.to_string(),
                ))
            })?;
        }
        // Write, in pieces, each checked and counted.
        // bn-2xo4j: the write's begin time is read before the first byte
        // goes: a peer can act on what it has read (and call back) before
        // this task runs again after its write.
        let began_at = self.clock.now_utc();
        let mut stream = connected.stream;
        #[cfg(feature = "impersonate")]
        stream.bind_transaction_controls(Some(ticket), &pass_lease);
        let mut written = 0_usize;
        let mut accepted = 0_usize;
        #[cfg(feature = "impersonate")]
        let mut wire_unknown = false;
        #[cfg(not(feature = "impersonate"))]
        let wire_unknown = false;
        let mut failed = ticket.check().err().map(Read::Stopped);
        if failed.is_none() && units.as_ref().is_none_or(|units| units.left() == 0) {
            failed = Some(Read::Withheld(AllocError::Exhausted.to_string()));
        }
        // bn-1wv04: the first write decides the scope and uses the unit
        // (`crate::gate::start`).
        let mut start = Start::default();
        let mut count = || {
            if let Some(units) = units.as_mut() {
                let _ = units.use_one();
            }
        };
        let decides = (!rebuilt).then_some(permit);
        let piece = self.settings.piece.max(1);
        // bn-ubh3: a held request keeps its last byte back ([`stage_point`]).
        let staged_to = if hold.is_some() {
            stage_point(prepared)
        } else {
            prepared.bytes.len()
        };
        for chunk in prepared.bytes[..staged_to].chunks(piece) {
            if failed.is_some() {
                break;
            }
            match self
                .write_piece(
                    cx,
                    ticket,
                    &pass_lease,
                    hold,
                    &mut start.on(&mut stream, decides, &mut count),
                    chunk,
                    !impersonate_transaction,
                    !impersonate_transaction,
                )
                .await
            {
                Ok(()) => {
                    accepted += chunk.len();
                    if !impersonate_transaction {
                        written = accepted;
                    }
                }
                Err(read) => failed = Some(start.refused().map_or(read, out_of_scope)),
            }
        }
        let mut released_at = None;
        let mut released_step = None;
        let release_ambiguous = false;
        if let Some(hold) = hold {
            if let Some(read) = failed.take() {
                // Written short, the request is incomplete at the server
                // whatever stopped it: held, not unknown.
                let (reason, read) = match read {
                    Read::Stopped(i) => (format!("stopped ({})", i.reason), Read::Stopped(i)),
                    Read::Revoked(revoked) => {
                        let reason = revoked.message();
                        (reason.clone(), Read::Withheld(reason))
                    }
                    Read::Unknown(why) | Read::Malformed(why) | Read::Withheld(why) => {
                        (why.clone(), Read::Withheld(why))
                    }
                    #[cfg(feature = "impersonate")]
                    Read::Unsent(why) => (why.clone(), Read::Withheld(why)),
                    // Nothing of this one was written (bn-1wv04).
                    Read::OutOfScope(refusal) => (refusal.line(), Read::OutOfScope(refusal)),
                    Read::Complete | Read::Unprocessed { .. } => (
                        "a request failed".to_owned(),
                        Read::Withheld("a request failed".to_owned()),
                    ),
                };
                hold.fail(reason);
                failed = Some(read);
            } else {
                let deadline = emission_lease
                    .as_ref()
                    .and_then(crate::clearance::EmissionLease::expires_at);
                if let Some(lease) = &emission_lease
                    && let Err(error) = lease.revalidate_on(wire)
                {
                    let reason = format!("{}: {}", error.code(), error);
                    hold.fail(reason.clone());
                    failed = Some(Read::Withheld(reason));
                }
                if failed.is_none() {
                    match hold.staged(cx, ticket, &mut stream, deadline).await {
                        Ok(()) => {
                            // The release: the last byte, now.
                            let last = &prepared.bytes[staged_to..];
                            match self
                                .write_piece(
                                    cx,
                                    ticket,
                                    &pass_lease,
                                    Some(hold),
                                    &mut start.on(&mut stream, decides, &mut count),
                                    last,
                                    !impersonate_transaction,
                                    !impersonate_transaction,
                                )
                                .await
                            {
                                Ok(()) => {
                                    accepted += last.len();
                                    if !impersonate_transaction {
                                        written = accepted;
                                    }
                                    released_at = Some(self.clock.monotonic());
                                    released_step = Some(hold.rendezvous().step());
                                }
                                Err(read) => {
                                    failed = Some(start.refused().map_or(read, out_of_scope));
                                }
                            }
                        }
                        Err(hold::Held::Stopped(interruption)) => {
                            failed = Some(Read::Stopped(*interruption));
                        }
                        Err(hold::Held::Aborted(reason)) => {
                            failed = Some(Read::Withheld(reason));
                        }
                    }
                }
            }
        }
        if failed.is_none() && accepted == prepared.bytes.len() {
            #[cfg(feature = "impersonate")]
            if impersonate_transaction
                && let Some(expires_at) = emission_lease
                    .as_ref()
                    .and_then(crate::clearance::EmissionLease::expires_at)
                && let Err(error) = stream.limit_transaction_until(expires_at, &self.clock)
            {
                failed = Some(Read::Withheld(error.to_string()));
            }
            if failed.is_none() {
                #[cfg(feature = "impersonate")]
                stream.yield_to_change(emission_lease.as_mut());
                // bn-26unk: an alternate transport's flush lasts until the
                // response head, and it bounds each phase itself.
                #[cfg(feature = "impersonate")]
                let limit = stream
                    .limit_response(
                        self.settings.time.head,
                        "`upstream-response-timeout-secs`, or `--timeout`",
                    )
                    .unwrap_or(self.settings.time.head);
                #[cfg(not(feature = "impersonate"))]
                let limit = self.settings.time.head;
                match self
                    .flush_request(cx, ticket, &pass_lease, &mut stream, limit)
                    .await
                {
                    Ok(()) if impersonate_transaction => {
                        // The alternate transport has a response-head-backed
                        // action witness, but its wreq serializer does not
                        // expose the physical request bytes. Preserve that
                        // distinction: never count the synthetic checked
                        // head as bytes written to the peer.
                        #[cfg(feature = "impersonate")]
                        {
                            wire_unknown = stream.transaction_evidence().is_some_and(may_have_left);
                        }
                        if !wire_unknown {
                            failed = Some(Read::Unknown(
                                "the alternate transport completed without physical send evidence"
                                    .to_owned(),
                            ));
                        }
                    }
                    Ok(()) => {}
                    Err(flush) => {
                        let head = limit;
                        #[cfg(feature = "impersonate")]
                        {
                            // Cancellation and the physical-send decision use
                            // one synchronized winner. A cut that lost that
                            // decision is no longer a pre-send refusal; one
                            // that won is exactly unsent (bn-6rnb).
                            let read = match stream.cancel_transaction() {
                                Some(evidence) if impersonate_transaction => {
                                    let (read, unknown) = match (&flush, stream.timed_out()) {
                                        (Flush::Failed(_), Some((phase, why))) => timed_out_read(
                                            phase,
                                            why,
                                            evidence,
                                            self.settings.time.head,
                                        ),
                                        _ => impersonate_flush_read(flush, evidence, head),
                                    };
                                    wire_unknown = unknown;
                                    match (read, stream.scope_refusal()) {
                                        (Read::Unsent(_), Some(refusal)) => {
                                            Read::OutOfScope(Box::new(refusal))
                                        }
                                        (read, _) => read,
                                    }
                                }
                                _ => flush.read(head),
                            };
                            failed = Some(read);
                        }
                        #[cfg(not(feature = "impersonate"))]
                        {
                            failed = Some(flush.read(head));
                        }
                    }
                }
            }
        }

        // bn-6rnb: an unknown physical count comes only from evidence that
        // the request may have left (Started or ResponseHead), never from a
        // dormant transaction. The evidence is monotonic, so it still holds.
        #[cfg(feature = "impersonate")]
        debug_assert!(
            !wire_unknown || stream.transaction_evidence().is_some_and(may_have_left),
            "wire-unknown without Started or ResponseHead evidence"
        );
        let sent_at = self.clock.now_utc();
        // bn-bpe4: whole only when every byte was written and flushed with
        // nothing failing, on a transport that counts what it wrote.
        // bn-2xo4j: from before its first byte to after its flush.
        let whole = (failed.is_none() && !wire_unknown && written == prepared.bytes.len())
            .then_some(super::WriteSpan {
                began: began_at,
                finished: sent_at,
            });
        let mut sent = prepared.sent.clone();
        let head_len = prepared.head_len.min(prepared.bytes.len());
        sent.raw_head = WireBytes(prepared.bytes[..written.min(head_len)].to_vec());
        if rebuilt {
            sent.raw_head = WireBytes::default();
        }
        sent.timing = Timing {
            start: now,
            headers_done: (written >= head_len).then_some(sent_at),
            body_done: (written == prepared.bytes.len()).then_some(sent_at),
        };
        if written < prepared.bytes.len() {
            sent.trailers = None;
        }
        let outbound = Outbound {
            sent,
            sent_body_len: written
                .saturating_sub(prepared.body.start)
                .min(prepared.body.len()),
            written: written as u64,
            sent_complete: written == prepared.bytes.len(),
            wire_unknown,
            recorded_at: sent_at,
            whole,
        };
        // Every request byte (including a held race's release byte) has
        // crossed or the bounded write failed. Response reading is outside
        // the clearance mutation lease.
        drop(emission_lease);
        Self::record_outbound(cx, rec, prepared, &outbound).await;
        let mut answer = Answer::default();
        let read = match failed {
            Some(read) => read,
            None => {
                self.read_response(cx, ticket, &pass_lease, &mut stream, prepared, &mut answer)
                    .await
            }
        };
        // bn-2xtfq: TLS only; plain HTTP has no ALPN.
        #[cfg(feature = "impersonate")]
        let negotiated_alpn = wire.and_then(|_| stream.negotiated_alpn());
        #[cfg(not(feature = "impersonate"))]
        let negotiated_alpn = None;
        Ok(Exchanged {
            outbound,
            answer,
            read,
            released_at,
            released_step,
            release_ambiguous,
            negotiated_alpn,
        })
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
                Ok(Err(_)) => {
                    let timed_out = "HTTP/2 response timed out";
                    break Read::Unknown(stream.starved(cx.now()).map_or_else(
                        || timed_out.to_owned(),
                        |starved| format!("{timed_out}: {starved}"),
                    ));
                }
                Ok(Ok(event)) => event,
            };
            if matches!(event, h2::ResponseEvent::Interim(_)) {
                continue;
            }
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
        sent.trailers = wire.trailers;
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
                wire_unknown: wire.open_evidence == h2::OpenEvidence::PossibleEmission,
                recorded_at: self.clock.now_utc(),
                // bn-2xo4j: both times or neither.
                whole: wire
                    .began_at
                    .zip(wire.body_done_at)
                    .filter(|_| wire.body_done && wire.open_evidence == h2::OpenEvidence::Counted)
                    .map(|(began, finished)| super::WriteSpan { began, finished }),
            },
            answer,
            read,
            released_at: None,
            released_step: None,
            release_ambiguous: false,
            negotiated_alpn: None,
        }
    }

    async fn record_outbound(cx: &Cx, rec: &mut Rec<'_>, prepared: &Prepared, outbound: &Outbound) {
        if outbound.wire_unknown {
            rec.tag(cx, super::WIRE_UNKNOWN_TAG).await;
        }
        rec.put(
            cx,
            CaptureEvent::RequestHead(MessageKind::RequestSent, Box::new(outbound.sent.clone())),
        )
        .await;
        let head_len = prepared.head_len.min(prepared.bytes.len());
        let has_body = prepared.bytes.len() > head_len || prepared.given_body.is_some();
        let sent_body = &prepared.bytes[prepared.body.start..][..outbound.sent_body_len];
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
    #[allow(
        clippy::too_many_arguments,
        reason = "the controlled write carries its live ticket, pass, hold, stream and flush policy"
    )]
    async fn write_piece<S>(
        &self,
        cx: &Cx,
        ticket: &Ticket,
        pass_lease: &Lease,
        hold: Option<&hold::HoldSlot>,
        stream: &mut S,
        chunk: &[u8],
        flush: bool,
        count_sent: bool,
    ) -> Result<(), Read>
    where
        S: asupersync::io::AsyncWrite + Unpin + Send,
    {
        ticket.check().map_err(Read::Stopped)?;
        let write = timeout(cx.now(), self.settings.time.head, async {
            if flush {
                write_all(stream, chunk).await
            } else {
                write_all_unflushed(stream, chunk).await
            }
        });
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
        let write = ticket
            .cut(cx, pass_lease.cut(cx, write))
            .await
            .map_err(Read::Stopped)?
            .map_err(|revoked| gate_cut(ticket, revoked))?;
        let write = write.map_err(Read::Withheld)?;
        match write {
            Err(_) => Err(Read::Unknown(format!(
                "the server took no more request bytes within {} s",
                self.settings.time.head.as_secs()
            ))),
            Ok(Err(error)) => Err(Read::Unknown(format!(
                "the connection failed while the request was written: {error}"
            ))),
            Ok(Ok(())) => {
                if count_sent {
                    ticket.sent(chunk.len() as u64);
                }
                Ok(())
            }
        }
    }

    /// Flushes a complete credential-bearing request while its emission
    /// lease is still held. This is especially important for TLS streams,
    /// whose plaintext write may otherwise only reach an internal buffer.
    async fn flush_request<S>(
        &self,
        cx: &Cx,
        ticket: &Ticket,
        pass_lease: &Lease,
        stream: &mut S,
        limit: Duration,
    ) -> Result<(), Flush>
    where
        S: asupersync::io::AsyncWrite + Unpin + Send,
    {
        ticket
            .check()
            .map_err(|interruption| Flush::Cut(Read::Stopped(interruption)))?;
        let flush = timeout(cx.now(), limit, stream.flush());
        let flush = ticket.cut(cx, pass_lease.cut(cx, flush)).await;
        match flush {
            Err(interruption) => Err(Flush::Cut(Read::Stopped(interruption))),
            Ok(Err(revoked)) => Err(Flush::Cut(gate_cut(ticket, revoked))),
            Ok(Ok(Err(_))) => Err(Flush::TimedOut),
            Ok(Ok(Ok(Err(error)))) => Err(cut_behind_failure(ticket, pass_lease)
                .map_or_else(|| Flush::Failed(error.to_string()), Flush::Cut)),
            Ok(Ok(Ok(Ok(())))) => Ok(()),
        }
    }

    /// Reads the response (module docs): the head within `time.head`, each
    /// body read within `time.body_idle`, every wait cut by a stop.
    async fn read_response<S>(
        &self,
        cx: &Cx,
        ticket: &Ticket,
        pass_lease: &Lease,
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
            let read_len = self.settings.hard_response_cap.map_or(buf.len(), |cap| {
                usize::try_from(cap.saturating_sub(answer.observed).saturating_add(1))
                    .unwrap_or(usize::MAX)
                    .min(buf.len())
                    .max(1)
            });
            let read = timeout(cx.now(), limit, read_some(stream, &mut buf[..read_len]));
            let read = ticket.cut(cx, pass_lease.cut(cx, read)).await;
            let n = match read {
                Err(interruption) => return Read::Stopped(interruption),
                Ok(Err(revoked)) => return gate_cut(ticket, revoked),
                Ok(Ok(Err(_))) if answer.response.is_none() => {
                    return Read::Unknown(format!(
                        "no response head within {} s of the request",
                        limit.as_secs()
                    ));
                }
                Ok(Ok(Err(_))) => {
                    return Read::Unknown(format!(
                        "the response body stopped for {} s",
                        limit.as_secs()
                    ));
                }
                Ok(Ok(Ok(Ok(n)))) => {
                    if n > 0 && answer.first_byte_at.is_none() {
                        answer.first_byte_at = Some(self.clock.monotonic());
                    }
                    n
                }
                Ok(Ok(Ok(Err(error)))) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                    // TLS without close_notify: an end of stream.
                    0
                }
                Ok(Ok(Ok(Err(error)))) => {
                    return cut_behind_failure(ticket, pass_lease).unwrap_or_else(|| {
                        Read::Unknown(format!("the connection was lost: {error}"))
                    });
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
                self.settings.hard_response_cap.and_then(|cap| {
                    (answer.observed > cap).then(|| {
                        Read::Unknown(format!(
                            "the response body exceeded the hard limit of {cap} bytes"
                        ))
                    })
                })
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
        h2::Failure::Withheld(reason) => Read::Withheld(reason),
        error @ h2::Failure::HeadersTooLarge { .. } => Read::Unknown(format!(
            "{error}; proxy.h2-max-header-list-bytes sets it for replays"
        )),
        error => Read::Unknown(error.to_string()),
    }
}

fn h2_failure(error: h2::Failure) -> SendError {
    match error {
        h2::Failure::Budget(error) => error.into(),
        h2::Failure::Stopped(stop) => SendError::Stopped(stop),
        h2::Failure::Gate(refusal) => SendError::Gate(refusal),
        h2::Failure::Refused { code, message } => SendError::AddressRefused {
            code: super::outcome::static_code(&code),
            message: format!("{code}: {message}"),
        },
        h2::Failure::Withheld(reason) => SendError::RaceAborted {
            reason,
            flow: None,
            written: 0,
        },
        error => SendError::Connect(error.to_string()),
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
    let mut trailers = current.given.trailers.clone();
    if to_get {
        body = None;
        trailers = None;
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
        // A credential may have any name (cr-i875vl).
        trailers = None;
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
        trailers,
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
        // The one RFC 3986 5.2 resolver: a query-only reference keeps the
        // page, a dot segment is removed (bn-39fr).
        let target = if location.starts_with('/') {
            location.to_owned()
        } else {
            teapot_core::session::logged_out::resolve_location(location, current)?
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

fn recorded_version(
    request: &Request,
    facts: &ConnectionFacts,
    h2_stream: Option<u32>,
) -> Option<FlowHttpVersion> {
    use teapot_core::flow::connection::UpstreamBackend;

    if h2_stream.is_some() {
        return Some(FlowHttpVersion::Http2);
    }
    if facts.upstream_backend == Some(UpstreamBackend::Impersonate) {
        // The backend rebuilds the request and the engine exchanges it as
        // HTTP/1.1; the protocol on the wire is `upstream_alpn` (bn-2xtfq).
        return Some(FlowHttpVersion::Http1_1);
    }
    request
        .line
        .as_ref()
        .and_then(|line| FlowHttpVersion::from_start_line(&line.version))
        .filter(|version| *version != FlowHttpVersion::Http2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::lab::{LabConfig, run_async_under_lab_with_config};
    use asupersync::runtime::yield_now;

    const TEST_TIME: OffsetDateTime = time::macros::datetime!(2026-11-23 0:00 UTC);

    #[test]
    fn dropping_one_pre_submit_member_aborts_and_wakes_every_waiter() {
        let config = LabConfig::new(0x5a82).worker_count(1).max_steps(10_000);
        let ((), report) = run_async_under_lab_with_config(config, |cx| async move {
            let group = H2Race::new(3);
            let first = group.slot(0);
            let cancelled = group.slot(1);
            let third = group.slot(2);
            let first_waiter = cx
                .spawn(move |_| async move { first.result().await })
                .expect("first waiter");
            let third_waiter = cx
                .spawn(move |_| async move { third.result().await })
                .expect("third waiter");
            yield_now().await;
            drop(cancelled);
            for mut waiter in [first_waiter, third_waiter] {
                let Err(error) = waiter.join(&cx).await.expect("waiter task") else {
                    panic!("group unexpectedly opened");
                };
                assert!(matches!(error, SendError::RaceAborted { written: 0, .. }));
            }
            assert!(
                group
                    .reason()
                    .is_some_and(|reason| reason.contains("member 2"))
            );
        });
        assert!(report.quiescent, "{report:?}");
    }

    #[test]
    fn cancelling_the_group_wait_aborts_every_member_without_a_leaked_task() {
        let config = LabConfig::new(0x5a83).worker_count(1).max_steps(10_000);
        let ((), report) = run_async_under_lab_with_config(config, |cx| async move {
            let group = H2Race::new(2);
            let task_group = group.clone();
            let mut running = cx
                .spawn(move |tcx| async move {
                    let first = task_group.slot(0);
                    let second = task_group.slot(1);
                    let mut first = Box::pin(first.result());
                    let mut second = Box::pin(second.result());
                    poll_fn(|task| {
                        if tcx.is_cancel_requested() {
                            task_group.abort("the HTTP/2 race was cancelled");
                        }
                        if first.as_mut().poll(task).is_ready()
                            && second.as_mut().poll(task).is_ready()
                        {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    })
                    .await;
                })
                .expect("group waiter");
            yield_now().await;
            running.abort();
            let _ = running.join(&cx).await;
            assert!(group.reason().is_some_and(|reason| {
                reason.contains("cancelled") || reason.contains("ended before the group settled")
            }));
        });
        assert!(report.quiescent, "{report:?}");
    }

    #[test]
    fn dropped_owner_result_is_conservatively_ambiguous_for_every_member() {
        let group = H2Race::new(3);
        {
            let _owner = H2OwnerWait::new(&group, Duration::from_millis(17));
        }
        let release = group.release().expect("durable owner-loss disposition");
        assert_eq!(release.at, Duration::from_millis(17));
        assert_eq!(release.released_streams, 0);
        assert_eq!(release.ambiguous_streams, 3);
        assert_eq!(release.written, None);
        assert!(
            release
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("result channel closed"))
        );
        assert!(group.state().results.iter().all(|result| {
            matches!(result, Some(Err(SendError::RaceAborted { written: 0, .. })))
        }));
    }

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
    fn originated_flow_records_the_transport_version_actually_used() {
        let mut request = redirect_source().sent;
        let native = ConnectionFacts::default();
        assert_eq!(
            recorded_version(&request, &native, None),
            Some(FlowHttpVersion::Http1_1)
        );
        assert_eq!(
            recorded_version(&request, &native, Some(7)),
            Some(FlowHttpVersion::Http2)
        );
        request.line.as_mut().expect("request line").version =
            teapot_core::flow::HttpVersion::Http10;
        assert_eq!(
            recorded_version(&request, &native, None),
            Some(FlowHttpVersion::Http1_0)
        );
        let impersonate = ConnectionFacts {
            upstream_backend: Some(teapot_core::flow::connection::UpstreamBackend::Impersonate),
            ..native
        };
        assert_eq!(
            recorded_version(&request, &impersonate, None),
            Some(FlowHttpVersion::Http1_1)
        );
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
            // The page itself, not its directory (RFC 3986 5.2).
            ("?next=1", here.clone(), "/a/b?next=1"),
            ("#done", here.clone(), "/a/b?y"),
            ("../z", here.clone(), "/z"),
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

    fn with_trailers(fields: &[(&str, &str)], body: Option<&[u8]>) -> Result<Prepared, SendError> {
        let mut request = redirect_source().given;
        request.line.as_mut().expect("line").method = "POST".into();
        request.headers.push("Content-Length", "9");
        request.trailers = Some(fields.iter().map(|(n, v)| (*n, v.as_bytes())).collect());
        prepare_request(&request, body, TEST_TIME)
    }

    /// bn-347dj: HTTP/1 sends a request's trailers after a chunked body, and
    /// nothing in its head; HTTP/2 has the same head and body without that
    /// framing. The body recorded as sent is the body.
    #[test]
    fn http1_sends_the_trailers_of_a_replayed_request() {
        for body in [Some(&b"hello"[..]), Some(b""), None] {
            let prepared = with_trailers(&[("X-Sum", "1")], body).expect("prepared");
            let wire = String::from_utf8(prepared.http1_bytes().to_vec()).expect("text");
            let (head, rest) = wire.split_once("\r\n\r\n").expect("a head");
            assert!(head.contains("\r\nTransfer-Encoding: chunked"), "{head}");
            assert!(!head.contains("Content-Length"), "{head}");
            assert!(!head.contains("X-Sum"), "{head}");
            let data = body.unwrap_or_default();
            let chunk = if data.is_empty() {
                ""
            } else {
                "5\r\nhello\r\n"
            };
            assert_eq!(rest, format!("{chunk}0\r\nX-Sum: 1\r\n\r\n"));
            let http1 = prepared.http1();
            assert_eq!(&http1.bytes[http1.body.clone()], data);
            // Held for a race, the request is not whole before its last write.
            assert!(stage_point(http1) < http1.head_len);

            assert_eq!(&prepared.bytes[prepared.head_len..], data);
            assert_eq!(&prepared.bytes[prepared.body.clone()], data);
            assert!(!prepared.sent.headers.contains(b"transfer-encoding"));
        }
        for name in [
            "Content-Length",
            "transfer-encoding",
            "Host",
            "Cookie",
            "Authorization",
            "User-Agent",
            "Sec-CH-UA",
            "Accept",
        ] {
            let refused = with_trailers(&[("X-Sum", "1"), (name, "5")], Some(b"hello"));
            let error = refused.expect_err("a forbidden trailer").to_string();
            assert!(error.contains("not allowed in trailers"), "{error}");
        }
    }

    /// bn-347dj (review cr-1ag8l5, th-eoqvc3): a trailer for the first
    /// connection only is left out for every protocol.
    #[test]
    fn a_trailer_the_head_names_in_connection_is_left_out_of_every_send() {
        let mut request = redirect_source().given;
        request.headers.push("Connection", "X-Local-Token");
        request.trailers = Some(
            [("X-Local-Token", &b"secret"[..]), ("X-Sum", b"1")]
                .into_iter()
                .collect(),
        );
        let prepared = prepare_request(&request, Some(b"a"), TEST_TIME).expect("prepared");
        let h2 = h2::request_trailers(&prepared.trailers).expect("HTTP/2 trailers");
        assert_eq!((h2.len(), h2.get(b"x-sum")), (1, Some(&b"1"[..])));
        assert!(!String::from_utf8_lossy(prepared.http1_bytes()).contains("secret"));
    }

    /// bn-347dj: a redirect that keeps the body keeps its trailers, but not to
    /// another origin (cr-i875vl); one that turns to `GET` has neither.
    #[test]
    fn a_redirect_keeps_the_trailers_with_the_body() {
        let sent = with_trailers(&[("X-Api-Key", "k")], Some(b"hello"));
        let current = sent.expect("prepared");
        let here = dest(Scheme::Https, "app.example.test", 443);
        let trailers = |status, to: &str| {
            let next = next_hop(status, to, &current, &here, false, TEST_TIME).expect("a hop");
            let wire = next.prepared.http1();
            wire.sent.trailers.as_ref().map_or(0, Headers::len)
        };
        assert_eq!(trailers(307, "/same"), 1);
        for other in [
            "https://other.example.test/",
            "http://app.example.test:443/",
        ] {
            assert_eq!(trailers(308, other), 0);
        }
        assert_eq!(trailers(303, "/same"), 0);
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

    /// bn-6rnb: every flush failure, crossed with what the impersonate
    /// transaction proved. Dormant evidence always wins: the read never
    /// claims the request may have left, and the exchange's end has an exact
    /// zero to judge. `Started` or `ResponseHead` evidence makes every failure
    /// unknown, except the send's own deadline, which keeps its tag.
    #[cfg(feature = "impersonate")]
    #[test]
    fn dormant_evidence_wins_every_flush_failure() {
        use crate::gate::lease::RevokeReason;
        use crate::gate::refusal::{Refusal, RefusalCode};
        use teapot_impersonate::TransactionEvidence as Evidence;

        fn stopped(reason: StopReason) -> Flush {
            Flush::Cut(Read::Stopped(Interruption {
                reason,
                message: format!("{reason} cut"),
                at: "2030-01-01T00:00:00Z".to_owned(),
                sent_before_stop: 0,
                sent_before_stop_known: true,
            }))
        }
        type Case = (&'static str, fn() -> Flush);
        let cases: [Case; 6] = [
            ("deadline", || stopped(StopReason::Deadline)),
            ("operator stop", || stopped(StopReason::Operator)),
            ("pass revoked stop", || stopped(StopReason::PassRevoked)),
            ("lease revoked", || {
                Flush::Cut(Read::Revoked(Revoked {
                    reason: RevokeReason::Stopped,
                    refusal: Box::new(Refusal::new(RefusalCode::NameUnreadable, "revoked")),
                }))
            }),
            ("head timer", || Flush::TimedOut),
            ("stream failed", || Flush::Failed("worker error".to_owned())),
        ];
        let head = Duration::from_millis(100);
        for (name, flush) in &cases {
            let (read, unknown) = impersonate_flush_read(flush(), Evidence::Dormant, head);
            assert!(!unknown, "{name}: dormant is never wire-unknown");
            assert!(known_unsent(0, !unknown), "{name}");
            match (*name, &read) {
                ("deadline", Read::Stopped(i)) => assert_eq!(i.reason, StopReason::Deadline),
                ("operator stop", Read::Stopped(i)) => assert_eq!(i.reason, StopReason::Operator),
                ("pass revoked stop", Read::Stopped(i)) => {
                    assert_eq!(i.reason, StopReason::PassRevoked);
                }
                ("lease revoked", Read::Revoked(_)) => {}
                ("head timer", Read::Unsent(why)) => assert_eq!(
                    why,
                    "the alternate transport did not start the request within 100 ms; nothing was sent"
                ),
                ("stream failed", Read::Unsent(why)) => {
                    assert!(why.ends_with("worker error; nothing was sent"), "{why}");
                }
                _ => panic!("{name}: dormant read {}", read_kind(&read)),
            }
            for evidence in [Evidence::Started, Evidence::ResponseHead] {
                let (read, unknown) = impersonate_flush_read(flush(), evidence, head);
                assert!(unknown, "{name} {evidence:?}: may have left");
                assert!(!known_unsent(0, !unknown), "{name} {evidence:?}");
                match (*name, &read) {
                    ("deadline", Read::Stopped(i)) => assert_eq!(i.reason, StopReason::Deadline),
                    ("deadline", _) => panic!("deadline {evidence:?}: {}", read_kind(&read)),
                    (_, Read::Unknown(_)) => {}
                    _ => panic!("{name} {evidence:?}: {}", read_kind(&read)),
                }
            }
        }
    }

    #[cfg(feature = "impersonate")]
    fn read_kind(read: &Read) -> &'static str {
        match read {
            Read::Complete => "complete",
            Read::Malformed(_) => "malformed",
            Read::Unknown(_) => "unknown",
            Read::Stopped(_) => "stopped",
            Read::Revoked(_) => "revoked",
            Read::Withheld(_) => "withheld",
            Read::Unsent(_) => "unsent",
            Read::OutOfScope(_) => "out-of-scope",
            Read::Unprocessed { .. } => "unprocessed",
        }
    }
}
