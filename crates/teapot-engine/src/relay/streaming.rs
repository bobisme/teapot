//! Streaming path and mid-body cutover: the body rules of the proxy loop.
//!
//! There is one driver: `super::http1` performs every exchange. This module
//! holds what it applies to bodies, so that a body is forwarded as it
//! arrives, recorded up to the capture cap, and never held whole unless a
//! stage asked for it (plan 5.4, 6.5, 6.6):
//!
//! - [`StreamSettings`]: the body limits, the piece size, the event-stream
//!   idle timeout and the stages, from section `proxy`, carried in
//!   `dispatch::ConnContext::streaming`;
//! - [`BodyCapture`]: capture beside the relay with a bounded wait;
//! - [`response_body_wait`]: the one place a wait for response body bytes
//!   gets its limit.
//!
//! The decision to stream (event stream, declared over the limit, a stage,
//! `Expect: 100-continue`) is `pipeline::headers_phase`'s; the cutover of a
//! body that grows past the limit, the skipped-stages tag, and keeping the
//! framing valid on both hops are `pipeline::driver`'s.
//!
//! # Backpressure, end to end
//!
//! The proxy loop is one task that does one thing at a time. It reads at most
//! [`StreamSettings::piece`] bytes from one side, hands the codec's events to
//! the exchange, and performs what comes back, in order: the write to the
//! other side and the capture of that piece, each awaited. Only then does it
//! read again. A slow reader on one side therefore stops reads from the
//! other, and nothing piles up in between. In the streamed phase a
//! connection holds at most, beside the codec's own bounded buffers:
//!
//! - one piece read and not yet delivered (at most `piece` per side);
//! - that piece as written for the next hop, waiting for the peer to take it
//!   (at most `piece` plus 18 bytes of chunk framing);
//! - its two capture copies (as received and as sent) until the store's
//!   queue takes them (at most 2 × `piece`);
//! - bytes a client sent ahead while its response is relayed (at most
//!   `ConnSettings::max_pipelined`).
//!
//! Body bytes read from one side and not yet written to the other never
//! exceed one piece. `tests/lab/streaming.rs` asserts this by counting the
//! bytes that crossed each end, up to a 1 GiB body. A buffered body adds at
//! most the buffer limit. At a cutover the buffered prefix is flushed once,
//! with its capture copies.
//!
//! # Capture beside the relay
//!
//! Each capture event is recorded before the next action, and each wait for
//! room in the store's queue is bounded by `RelayTimeouts::capture_give_up`
//! (the writer's stall limit, plan 5.4). The store can slow the relay, but a
//! wedged store cannot hold it. A piece of a body whose wait gives up is not
//! captured, nor is the rest of that body
//! (`FlowRecorder::record_chunk`). The body's end is still recorded, with its
//! full observed length and completeness `truncated`, and the flow goes on
//! being captured. The capture cap truncates what is recorded, never what is
//! relayed.
//!
//! # Time
//!
//! Every wait is on the `Cx` timer (virtual in the lab). The loop's timeouts
//! are `super::timeouts`'. The one this module adds is the event-stream idle
//! timeout: a `text/event-stream` response body is held to
//! [`StreamSettings::event_stream_idle`] instead of the upstream idle
//! timeout (`None` means no limit). A stream never ends for being long, only
//! for being quiet. The client is watched all the while (`super::client_watch`),
//! so a client that leaves ends the stream at once.
//!
//! Owner: bn-25s.

use std::future::Future;
use std::time::Duration;

use asupersync::Cx;

use teapot_core::codec::body::Interrupted;
use teapot_core::codec::event::Event;
use teapot_core::codec::head::Head;
use teapot_core::flow::Completeness;
use teapot_store::config::proxy::ProxySettings;
use teapot_store::record::MessageKind;

use crate::capture::flow::{FlowCapture, Marks};
use crate::pipeline::capture::{CaptureEvent, GiveUp, RecordSink, Recorded};
use crate::pipeline::headers_phase::{BodyLimits, DEFAULT_CAPTURE_CAP};
use crate::pipeline::stage::Stages;

/// The body settings of the proxy loop.
#[derive(Debug, Clone)]
pub struct StreamSettings {
    /// The buffer limit (`buffer-limit-bytes`) and the capture cap.
    pub limits: BodyLimits,
    /// The most bytes read from one side in one step (`stream-piece-bytes`).
    pub piece: usize,
    /// The longest silence of a `text/event-stream` response body. `None`
    /// means no limit (`event-stream-idle-timeout-secs = 0`).
    pub event_stream_idle: Option<Duration>,
    /// The stages every exchange runs.
    pub stages: Stages,
}

impl StreamSettings {
    /// The settings from section `proxy`, with the default capture cap and no
    /// stages.
    #[must_use]
    pub fn from_proxy(proxy: &ProxySettings) -> Self {
        Self {
            limits: BodyLimits {
                buffer_limit: proxy.buffer_limit,
                capture_cap: DEFAULT_CAPTURE_CAP,
            },
            piece: proxy.stream_piece,
            event_stream_idle: proxy.event_stream_idle_timeout,
            stages: Stages::default(),
        }
    }
}

impl Default for StreamSettings {
    fn default() -> Self {
        Self::from_proxy(&ProxySettings::default())
    }
}

/// True for a `text/event-stream` head.
#[must_use]
pub fn is_event_stream(head: &Head) -> bool {
    head.headers.get(b"content-type").is_some_and(|v| {
        let media = v.split(|&b| b == b';').next().unwrap_or_default();
        media
            .trim_ascii()
            .eq_ignore_ascii_case(b"text/event-stream")
    })
}

/// The limit of one wait for response body bytes: `upstream_idle`, or the
/// event-stream idle timeout for an event stream (`None`: no limit).
///
/// Every wait for a piece of a response body takes its limit from here.
/// The pass window is not a wait limit: bn-2iq's gate lease cuts each
/// upstream read itself (`Lease::cut` in `super::http1`), so a streamed body
/// ends when the pass ends even while it keeps flowing.
#[must_use]
pub const fn response_body_wait(
    settings: &StreamSettings,
    upstream_idle: Duration,
    event_stream: bool,
) -> Option<Duration> {
    if event_stream {
        settings.event_stream_idle
    } else {
        Some(upstream_idle)
    }
}

/// The reader's last event when the upstream stream ended: a read that
/// failed (a reset) cuts an until-close body short, so its end is
/// `Interrupted`, never `End`; the response is not forged complete.
#[must_use]
pub fn upstream_closed(event: Event, read_failed: bool) -> Event {
    match event {
        Event::End(_) if read_failed => Event::Interrupted(Box::new(Interrupted::Body {
            body_len: 0,
            wire_len: 0,
            expected: None,
        })),
        other => other,
    }
}

/// bn-23vf: the capture budget of a flow the browser's sandbox gate cut.
///
/// Its records of the cut (the tag and the end) get the whole budget,
/// whatever the records before them waited; those wait at most a third of
/// it, and only skip a record when they give up, so capture stays on for
/// the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finalize {
    evidence_by: u64,
    by: u64,
}

impl Finalize {
    /// From now: `give_up`, at most [`gate::FINALIZE_BUDGET`]. Tells the
    /// gated task's drain ([`gate::finalizing`]).
    ///
    /// [`gate::FINALIZE_BUDGET`]: crate::browser::gate::FINALIZE_BUDGET
    /// [`gate::finalizing`]: crate::browser::gate::finalizing
    #[must_use]
    pub fn start(cx: &Cx, give_up: Duration) -> Self {
        crate::browser::gate::finalizing();
        let budget = give_up.min(crate::browser::gate::FINALIZE_BUDGET);
        let now = cx.now().as_nanos();
        let nanos = |d: Duration| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        Self {
            evidence_by: now.saturating_add(nanos(budget / 3)),
            by: now.saturating_add(nanos(budget)),
        }
    }

    /// How long a record before the cut's own may still wait.
    #[must_use]
    pub fn evidence_wait(&self, cx: &Cx, give_up: Duration) -> Duration {
        Duration::from_nanos(self.evidence_by.saturating_sub(cx.now().as_nanos())).min(give_up)
    }

    /// How long the cut's own records may still wait.
    #[must_use]
    pub fn final_wait(&self, cx: &Cx) -> Duration {
        Duration::from_nanos(self.by.saturating_sub(cx.now().as_nanos()))
    }
}

/// bn-23vf: the give-up of one capture record of a gated flow, `wait` from
/// now.
///
/// Before the gate's cut (`finalize` none) it gives up as a deadline
/// does ([`GiveUp::Lose`]), or at once when the browser's sandbox gate
/// closes: then it skips this record and sets the task's refusal mark, so
/// the flow is cut and its end still recorded. After the cut it skips.
pub async fn capture_give_up(cx: &Cx, wait: Duration, finalize: Option<&Finalize>) -> GiveUp {
    if finalize.is_some() {
        asupersync::time::sleep(cx.now(), wait).await;
        return GiveUp::Skip;
    }
    match cut_give_up(cx, wait).await {
        GiveUp::Cut => GiveUp::Skip,
        other => other,
    }
}

/// bn-23vf: the give-up of a revocation-aware capture wait, `wait` from
/// now.
///
/// [`GiveUp::Lose`] at the deadline, or [`GiveUp::Cut`] first when the
/// browser's sandbox gate cuts the gated task (its refusal mark set), for
/// `pipeline::capture::race`. The revocation is polled before
/// the deadline, and `race` polls it before the work: a close and room
/// seen in the same poll are the cut. The caller records the gate's cut,
/// under its own budget ([`Finalize`]), in place of the record the wait
/// was for.
pub async fn cut_give_up(cx: &Cx, wait: Duration) -> GiveUp {
    let mut deadline = std::pin::pin!(asupersync::time::sleep(cx.now(), wait));
    let mut revoked = std::pin::pin!(crate::browser::gate::revoked());
    std::future::poll_fn(|task| {
        if revoked.as_mut().poll(task).is_ready() {
            return std::task::Poll::Ready(GiveUp::Cut);
        }
        deadline.as_mut().poll(task).map(|()| GiveUp::Lose)
    })
    .await
}

/// bn-23vf: the give-up of a capture wait that is already the gate's cut
/// (or needs no watch of it): [`GiveUp::Lose`] once `deadline` passes.
pub async fn deadline_give_up<G: Future<Output = ()>>(deadline: G) -> GiveUp {
    deadline.await;
    GiveUp::Lose
}

/// One flow's capture beside the relay (module docs). It remembers which
/// bodies lost a piece, so that no later piece of the same body is sent and
/// the body's end is recorded as truncated.
#[derive(Debug, Default)]
pub struct BodyCapture {
    skipped: [bool; 4],
}

impl BodyCapture {
    /// Records `event`, waiting at most until `give_up` for room.
    pub async fn record<S, G>(
        &mut self,
        recorder: &mut FlowCapture<S>,
        event: CaptureEvent,
        give_up: G,
    ) -> Recorded
    where
        S: RecordSink + Marks + Clone,
        G: Future,
        G::Output: Into<crate::pipeline::capture::GiveUp>,
    {
        match event {
            CaptureEvent::Chunk(kind, bytes) => {
                let i = slot(kind);
                if self.skipped[i] {
                    return Recorded::Skipped;
                }
                let give_up = async {
                    give_up.await;
                };
                let sent = recorder
                    .record_chunk(CaptureEvent::Chunk(kind, bytes), give_up)
                    .await;
                if sent == Recorded::Skipped {
                    self.skipped[i] = true;
                }
                sent
            }
            CaptureEvent::Body(mut body) => {
                if self.skipped[slot(body.kind)] && body.completeness == Completeness::Complete {
                    body.completeness = Completeness::Truncated;
                }
                let give_up = async { give_up.await.into() };
                recorder
                    .record_with(CaptureEvent::Body(body), give_up)
                    .await
            }
            other => {
                let give_up = async { give_up.await.into() };
                recorder.record_with(other, give_up).await
            }
        }
    }
}

const fn slot(kind: MessageKind) -> usize {
    match kind {
        MessageKind::Request => 0,
        MessageKind::RequestSent => 1,
        MessageKind::Response => 2,
        MessageKind::ResponseSent => 3,
    }
}

#[cfg(test)]
mod tests {
    use teapot_core::codec::limits::Limits;
    use teapot_core::codec::reader::{MessageReader, Step};

    use super::*;

    fn head(text: &str) -> Head {
        let mut reader = MessageReader::responses(b"GET", Limits::default());
        match reader.feed(text.as_bytes()) {
            Step::Event {
                event: Event::Head(head),
                ..
            } => *head,
            other => panic!("no head: {other:?}"),
        }
    }

    #[test]
    fn an_event_stream_is_known_by_its_media_type() {
        assert!(is_event_stream(&head(
            "HTTP/1.1 200 OK\r\nContent-Type: Text/Event-Stream; charset=utf-8\r\n\r\n"
        )));
        assert!(!is_event_stream(&head(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
        )));
        assert!(!is_event_stream(&head("HTTP/1.1 200 OK\r\n\r\n")));
    }

    #[test]
    fn an_event_stream_waits_by_its_own_timeout() {
        let idle = Duration::from_secs(60);
        let mut settings = StreamSettings::default();
        assert_eq!(response_body_wait(&settings, idle, false), Some(idle));
        assert_eq!(
            response_body_wait(&settings, idle, true),
            Some(Duration::from_secs(3600))
        );
        settings.event_stream_idle = None;
        assert_eq!(response_body_wait(&settings, idle, true), None);
    }

    #[test]
    fn the_settings_come_from_section_proxy() {
        let proxy = ProxySettings {
            buffer_limit: 4096,
            stream_piece: 1024,
            event_stream_idle_timeout: None,
            ..ProxySettings::default()
        };
        let settings = StreamSettings::from_proxy(&proxy);
        assert_eq!(settings.limits.buffer_limit, 4096);
        assert_eq!(settings.limits.capture_cap, DEFAULT_CAPTURE_CAP);
        assert_eq!(settings.piece, 1024);
        assert_eq!(settings.event_stream_idle, None);
    }
}
