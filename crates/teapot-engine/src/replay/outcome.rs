//! The result of a send: the new flow, or an unknown outcome when the connection
//! was lost after writing (never retried, plan 16.1 change 5), or a refusal.
//!
//! A send that wrote nothing ends in a [`SendError`]: refused by a check
//! (exit 4), or failed before the first byte (connect failed, exit 2). A
//! send that started writing always ends in a [`Hop`] with its flow, and
//! its [`Outcome`] says whether the server's answer is known:
//!
//! - [`Outcome::Complete`]: the whole response was read.
//! - [`Outcome::Unknown`]: bytes were written, or an alternate transport may
//!   have emitted the rebuilt request with an unknown physical byte count,
//!   but no complete response came (timeout, connection lost, a response that cannot be read). The flow
//!   ends `interrupted` (or `malformed`) with the tag [`OUTCOME_UNKNOWN_TAG`].
//!   The server may have acted on the request, so it is never sent again
//!   automatically.
//! - [`Outcome::Stopped`]: a stop cut it ([`crate::stop`]); the flow ends
//!   `interrupted` with the stop's tag. Never retried either.
//!
//! Owner: bn-2gv.

use std::time::Duration;

use serde::Serialize;
use teapot_api::registry::{Advice, CommandError, CommandLine, ErrorClass};
use teapot_core::codec::serialize::ForwardError;
use teapot_core::flow::{BodyGap, Completeness, Destination, FlowId, FlowState, Request, Response};

use crate::allocator::AllocError;
use crate::challenge::Blocked;
use crate::demo_containment::REFUSAL_CODE;
use crate::gate::refusal::Refusal;
use crate::gate::window::Refused;
use crate::relay::loop_guard::LOOP_DETECTED;
use crate::stop::Interruption;
use crate::upstream::connector::{ConnectError, ConnectErrorKind, NOT_PART, RefusedFor};
use crate::upstream::egress::EGRESS_BLOCKED;

/// The tag on a flow whose request was written or may have been emitted but
/// whose answer is not known (module docs).
pub const OUTCOME_UNKNOWN_TAG: &str = "outcome-unknown";

/// A request may have been emitted without a complete physical byte count.
/// `request_sent` may contain a recorded prefix or only the checked fields.
pub const WIRE_UNKNOWN_TAG: &str = "request-sent-wire-unknown";

/// Describes physical request-byte evidence without turning an unknown count
/// into a false zero-byte claim.
#[must_use]
pub fn physical_sent_description(sent_bytes: u64, sent_bytes_known: bool) -> String {
    if sent_bytes_known {
        format!("{sent_bytes} bytes written")
    } else {
        "physical byte count unknown".to_owned()
    }
}

/// Describes a possible emission when its full physical byte count is unknown.
#[must_use]
pub fn physical_emission_description(
    subject: &str,
    sent_bytes: u64,
    sent_bytes_known: bool,
) -> String {
    if sent_bytes_known {
        format!("{subject} was written ({sent_bytes} bytes written)")
    } else {
        format!("{subject} may have been emitted (physical byte count unknown)")
    }
}

/// bn-ubh3: the tag on the flow of a raced request that was held and never
/// completed ([`Outcome::Withheld`]).
pub const RACE_WITHHELD_TAG: &str = "race-withheld";

/// How one request ended once bytes were written or alternate dispatch may
/// have emitted it (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "kebab-case")]
pub enum Outcome {
    /// The whole response was read.
    Complete,
    /// The request was written in whole or part, or an alternate transport
    /// may have emitted it without an exact physical count, and no complete
    /// response came. Never retried.
    Unknown {
        /// What happened, in words.
        reason: String,
    },
    /// A stop cut the send. Never retried.
    Stopped {
        /// The stop, including exact bytes when known or explicit unknown
        /// physical-byte evidence for an alternate transport.
        interruption: Interruption,
    },
}

impl Outcome {
    /// True for [`Outcome::Complete`].
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }

    /// The error stored on the flow. bn-jo96: when the sender may send the
    /// request once more (`resend`: a job's `GET` or `HEAD` with
    /// `SendOptions::retry_unknown_once`), an unknown outcome does not say
    /// whether it was sent again; the retry's flow names this one as its
    /// parent, and `flows show` prints the link.
    #[must_use]
    pub fn stored_error(&self, resend: bool) -> String {
        match self {
            Self::Unknown { reason } if resend => format!(
                "the outcome is unknown: {reason}; the server may have acted on the request"
            ),
            other => other.to_string(),
        }
    }
}

/// One request written and its answer: a replay, or one redirect hop of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hop {
    /// The new flow (`None` while capture is off: the request was still
    /// sent, and the flow is counted as not captured).
    pub flow: Option<FlowId>,
    /// Where it went.
    pub destination: Destination,
    /// How it ended.
    pub outcome: Outcome,
    /// The flow's final state.
    pub state: FlowState,
    /// The response status, when a final response head arrived.
    pub status: Option<u16>,
    /// Response body bytes read (decoded of chunk framing), when a response
    /// head arrived.
    pub length: Option<u64>,
    /// Physical request bytes that were counted. With [`WIRE_UNKNOWN_TAG`]
    /// this may describe only a prefix, and zero can mean no count was available.
    pub sent_bytes: u64,
    /// Whether [`Self::sent_bytes`] is an exact known physical count.
    pub sent_bytes_known: bool,
    /// From the connection's start to the end of the exchange.
    #[serde(serialize_with = "millis")]
    pub elapsed: Duration,
    /// The tags put on the flow.
    pub tags: Vec<String>,
    /// The actual backend recorded when this hop's connection was opened.
    /// Internal retry policy uses this witness; command serialization reads
    /// the stored flow's connection facts instead.
    #[serde(skip)]
    pub(crate) upstream_backend: Option<teapot_core::flow::connection::UpstreamBackend>,
    /// First-challenge backend action to show in the command/TUI envelope.
    #[serde(skip)]
    pub(crate) challenge_notice: Option<crate::challenge::SwitchNotice>,
    /// bn-z11rw: whether the impersonate backend sends requests with the
    /// final headers this one had.
    #[serde(skip)]
    pub(crate) browser: crate::challenge::BrowserFit,
    /// Whether the hop's outgoing identity came from the clearance store.
    /// Kept out of command serialization; the stored flow provenance is the
    /// durable public record.
    #[serde(skip)]
    pub(crate) clearance: bool,
    /// bn-175c: the response was a challenge, not an answer to compare
    /// (`crate::challenge`); the flow is tagged `challenge` too. A job counts
    /// it per host (`challenge::HostBlocks`). An `egress-blocked` connect
    /// writes nothing, so it has no hop: [`SendError::blocked`] gives its
    /// verdict.
    // bn-wef0: `SessionSend` returns this hop as it is, verdict included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked: Option<Blocked>,
    /// The `Location` of a redirect response, as sent (lossy UTF-8, at most
    /// [`super::send::MAX_LOCATION`] bytes).
    pub location: Option<String>,
    /// bn-ubh3: the engine's monotonic time when the request's last byte
    /// was written, for a held (raced) request; `None` otherwise.
    #[serde(skip)]
    pub released_at: Option<Duration>,
    /// bn-ubh3: the race's step when the last byte was written
    /// ([`super::hold::Rendezvous::step`]).
    #[serde(skip)]
    pub released_step: Option<u64>,
    /// The terminal-frame write failed without a trustworthy accepted-byte
    /// count. The request may have completed, so it is never retried or
    /// described as withheld, but `released_at` remains unknown.
    #[serde(skip)]
    pub release_ambiguous: bool,
    /// bn-ubh3: the engine's monotonic time of the first response byte
    /// read; `None` when none came.
    #[serde(skip)]
    pub first_byte_at: Option<Duration>,
    /// The request and response, when the send asked for them
    /// ([`super::Send::keep_answer`]); `None` otherwise.
    #[serde(skip)]
    pub answer: Option<Box<Answered>>,
}

/// One hop's messages as recorded, kept for a caller that hands them on
/// without reading the store (`t.http.send`, bn-33ca).
///
/// It is the captured flow in memory, so it holds what a session put on
/// the request (bn-wef0): `Debug` shows sizes only.
#[derive(Clone, PartialEq, Eq)]
pub struct Answered {
    /// The request as given (the flow's `request`).
    pub request: Request,
    /// Its body, when it has one.
    pub request_body: Option<Vec<u8>>,
    /// The request as written (the flow's `request_sent`).
    pub request_sent: Request,
    /// The response head, when one arrived.
    pub response: Option<Response>,
    /// The response body as captured (chunk framing removed, content-coding
    /// kept); `None` when the response has no body section.
    pub response_body: Option<Vec<u8>>,
    /// Whether `response_body` is the whole body.
    pub response_complete: Completeness,
}

impl std::fmt::Debug for Answered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Answered")
            .field("request_headers", &self.request.headers.len())
            .field("request_sent_head", &self.request_sent.raw_head.0.len())
            .field("status", &self.response.as_ref().and_then(Response::status))
            .field("response_body", &self.response_body.as_ref().map(Vec::len))
            .field("response_complete", &self.response_complete)
            .finish_non_exhaustive()
    }
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's serialize_with passes a reference"
)]
fn millis<S: serde::Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_u64(u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// One replay: the request and every redirect hop followed, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replayed {
    /// The first is the request itself; the rest are redirect hops
    /// (`follow`).
    pub hops: Vec<Hop>,
    /// The check that refused the next redirect hop, when one did. That hop
    /// was not sent; the redirect response is kept in the last hop's flow.
    pub follow_refused: Option<SendError>,
}

impl Replayed {
    /// The last hop: the request's own answer, or the last redirect's.
    #[must_use]
    pub fn last(&self) -> Option<&Hop> {
        self.hops.last()
    }
}

/// `--times N`: the replays sent, in order, and what ended the run early.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Batch {
    /// Each replay sent.
    pub sent: Vec<Replayed>,
    /// The refusal that stopped the run before the next replay (the first
    /// replay's refusal is the send's error instead).
    pub ended_by: Option<SendError>,
}

/// Why the body of a stored request is not known (bn-16iwi), for a refusal.
const fn unknown_body(gap: BodyGap) -> &'static str {
    match gap {
        BodyGap::Open => {
            "the source request had not ended: its body, or the rest of it, may still come"
        }
        BodyGap::Lost => {
            "the source request's head announces a body that is not stored (the flow broke off before it was kept)"
        }
        BodyGap::NotStored => "the source request's head announces a body that is not stored",
    }
}

/// Nothing (more) was written: a check refused, or the request could not be
/// sent at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    /// The source flow's request body is only a prefix (plan 6.6): sending
    /// it would send another request.
    #[error(
        "the source request body is {0}: only part of it was captured, so a replay would send a different request; nothing was sent"
    )]
    BodyIncomplete(Completeness),
    /// bn-16iwi: the source flow holds no body, and its request has one or
    /// may still get one.
    #[error("{}, so a replay would send a different request; nothing was sent", unknown_body(*.0))]
    BodyNotKnown(BodyGap),
    /// The request cannot be written as one unambiguous HTTP/1 message.
    #[error("the request cannot be sent: {0}; nothing was sent")]
    Unsendable(String),
    /// A per-hop request editor (session or clearance) refused before the
    /// request was admitted or written.
    #[error(transparent)]
    Hook(#[from] super::HookRefusal),
    /// The destination's host is not a name or an address teapot can
    /// connect to.
    #[error("the destination host {0:?} cannot be connected to; nothing was sent")]
    Destination(String),
    /// The stop path or the window refused admission.
    #[error(transparent)]
    Admission(#[from] Refused),
    /// The scope or the pass refused the request (request-level), or every
    /// address was refused at connect.
    #[error("{}", .0.line())]
    Gate(Box<Refusal>),
    /// The allocator refused the request units.
    #[error(transparent)]
    Units(#[from] AllocError),
    /// A stop reached the send before its first byte was written.
    #[error("{}", .0.error())]
    Stopped(Box<Interruption>),
    /// bn-ubh3: the race this request belongs to was aborted while the
    /// request was held, before its last byte was written. The server
    /// never saw a complete request, so it did nothing (unlike
    /// [`Outcome::Unknown`]). When `flow` is set the partial request was
    /// recorded, tagged [`RACE_WITHHELD_TAG`].
    #[error(
        "the race was aborted before this request's last byte was written ({reason}); {written} bytes of an incomplete request were sent, so the server did nothing"
    )]
    RaceAborted {
        /// Why the race ended before its release.
        reason: String,
        /// The flow of the partial request; `None` when nothing was written.
        flow: Option<FlowId>,
        /// Request bytes written (never the last one).
        written: u64,
    },
    /// The gate refused every address the destination resolved to (or the
    /// sandbox did): nothing was dialled, or nothing was written.
    #[error("{message}")]
    AddressRefused {
        /// The first address's refusal code (`address-not-listed`,
        /// `loop-detected`, `egress-blocked`, ...).
        code: &'static str,
        /// What was refused, address by address.
        message: String,
    },
    /// GOAWAY excluded this stream, so the peer did not process it.
    #[error(
        "HTTP/2 stream {stream_id} was unprocessed (GOAWAY last stream {last_stream_id}, {code}); flow {flow:?}"
    )]
    H2Unprocessed {
        /// The attempted stream.
        stream_id: u32,
        /// The highest stream the peer may have processed.
        last_stream_id: u32,
        /// The peer's GOAWAY reason code.
        code: asupersync::http::h2::ErrorCode,
        /// The recorded flow, when capture was available.
        flow: Option<FlowId>,
    },
    /// bn-2zg9: the host's selected upstream backend cannot carry this
    /// request (`backend-refused`) or this kind of send must stay native
    /// (`native-required`). Nothing was sent and nothing fell back to native;
    /// `fix` returns the host to native.
    #[error("{message}")]
    BackendRefused {
        /// `backend-refused` or `native-required`.
        code: &'static str,
        /// What was refused, the host, and the way back to native.
        message: String,
        /// `teapot upstream override clear HOST` for a runtime override,
        /// `teapot upstream backend unset KEY` for a config entry.
        fix: Option<CommandLine>,
        /// bn-2dm1e: why, as a report groups it.
        why: Box<RefusedFor>,
    },
    /// The connection could not be made (nothing refused it: unreachable,
    /// unresolved, timed out, TLS failed). Nothing was written.
    #[error("{0}")]
    Connect(String),
}

/// bn-16w2u: a backend refusal as the relay tells it: to the job's record,
/// in the words of [`SendError::BackendRefused`], and to the client.
#[derive(Debug)]
pub(crate) struct BackendRefusal {
    /// `backend-refused` or `native-required`.
    pub code: &'static str,
    /// The operator's: the backend, the host, why, and the way to native.
    pub message: String,
    /// The command back to native.
    pub fix: Option<CommandLine>,
    /// The client's: only why, in fixed words.
    pub client: &'static str,
    /// bn-2dm1e: why, as a report groups it.
    pub why: RefusedFor,
}

impl BackendRefusal {
    /// `kind` when the backend refused the request; `None` for any other
    /// failed connect.
    ///
    /// A job's client may be a hostile page, so its text is
    /// [`RefusalReason::client`](crate::upstream::connector::RefusalReason).
    pub(crate) fn of(kind: &ConnectErrorKind) -> Option<Self> {
        let mut why = None;
        let (code, route, client) = match kind {
            ConnectErrorKind::BackendRefused { reason, route } => {
                why = Some(RefusedFor::of(route.backend, reason));
                (BACKEND_REFUSED, route, reason.client())
            }
            ConnectErrorKind::BackendUnavailable(_, route) => (BACKEND_REFUSED, route, NOT_PART),
            ConnectErrorKind::NativeRequired { route, .. } => (
                "native-required",
                route,
                "this kind of request requires the native upstream backend",
            ),
            _ => return None,
        };
        Some(Self {
            code,
            message: crate::text::display_safe(&kind.to_string()).into_owned(),
            fix: route.recovery_line(),
            client,
            why: why.unwrap_or_else(|| RefusedFor::new(route.backend, client)),
        })
    }
}

impl SendError {
    pub(super) fn gate(refusal: Refusal) -> Self {
        Self::Gate(Box::new(refusal))
    }

    pub(super) fn unsendable(error: &ForwardError) -> Self {
        Self::Unsendable(error.to_string())
    }

    /// A failed connect: every address refused (exit 4) or a failure
    /// (exit 2).
    pub(super) fn connect(error: &ConnectError) -> Self {
        let message = crate::text::display_safe(&error.to_string()).into_owned();
        if let Some(refusal) = BackendRefusal::of(&error.kind) {
            return Self::BackendRefused {
                code: refusal.code,
                message,
                fix: refusal.fix,
                why: Box::new(refusal.why),
            };
        }
        match &error.kind {
            ConnectErrorKind::OutOfScope(refusal) => Self::Gate(refusal.clone()),
            // bn-24i0: a refused upstream proxy address is a refusal too.
            ConnectErrorKind::Refused { .. } | ConnectErrorKind::ProxyRefused { .. } => {
                let code = error
                    .record
                    .reported_refusal()
                    .map_or(ADDRESS_REFUSED, |(code, _)| static_code(code));
                Self::AddressRefused { code, message }
            }
            ConnectErrorKind::EgressBlocked { .. } => Self::AddressRefused {
                code: EGRESS_BLOCKED,
                message,
            },
            _ => Self::Connect(message),
        }
    }

    /// bn-175c: the blocked verdict of a send that wrote nothing: a connect
    /// the sandbox refused after the gate allowed the address
    /// (`egress-blocked`) is blocked like a challenge, not a result. `None`
    /// for every other error.
    #[must_use]
    pub fn blocked(&self) -> Option<Blocked> {
        match self {
            Self::AddressRefused { code, .. } if *code == EGRESS_BLOCKED => {
                Some(Blocked::EgressBlocked)
            }
            _ => None,
        }
    }

    /// True for the refusals of a check (exit 4), false for failures.
    #[must_use]
    pub fn is_refusal(&self) -> bool {
        CommandError::from(self).class() == ErrorClass::Refused
    }
}

/// bn-2zg9: the `reason` of a request the selected backend cannot carry,
/// the same code the relay answers with.
pub const BACKEND_REFUSED: &str = "backend-refused";

/// The `reason` of an address refusal whose code teapot does not know.
const ADDRESS_REFUSED: &str = "address-refused";

/// The address refusal codes the connector can report, as static text for
/// the command's `reason`. An unknown code reads as [`ADDRESS_REFUSED`].
pub(super) fn static_code(code: &str) -> &'static str {
    use hallpass::RefusalCode as H;
    const KNOWN: [hallpass::RefusalCode; 10] = [
        H::NotYetValid,
        H::Expired,
        H::Revoked,
        H::WindowTooShort,
        H::EmbeddedIpv4,
        H::NetworkOrBroadcast,
        H::AddressNotListed,
        H::PortNotListed,
        H::NameRequired,
        H::NameNotListed,
    ];
    const TEAPOT: [&str; 6] = [
        "name-not-canonical",
        "name-unreadable",
        "pass-required",
        LOOP_DETECTED,
        EGRESS_BLOCKED,
        REFUSAL_CODE,
    ];
    KNOWN
        .iter()
        .map(|c| c.as_str())
        .chain(TEAPOT)
        .find(|known| *known == code)
        .unwrap_or(ADDRESS_REFUSED)
}

impl From<&SendError> for CommandError {
    /// Exit 4 for every refusal (scope and pass refusals through
    /// `CommandError::from(&Refusal)`, so an `out-of-scope` refusal carries
    /// the exact `teapot scope add` as fix and `next` advice); exit 2 for a
    /// failed connect; exit 1 for a request that cannot be written.
    fn from(error: &SendError) -> Self {
        match error {
            SendError::BodyIncomplete(_) => Self::refused("body-incomplete", error.to_string())
                .with_advice(Advice::next(
                    "edit the request (--set-body) or send a new one with teapot requests send",
                )),
            SendError::BodyNotKnown(gap) => Self::refused("body-incomplete", error.to_string())
                .with_advice(Advice::next(match gap {
                    BodyGap::Open => {
                        "run it again once the flow has ended (teapot flows show), or give flows replay the whole body with --body"
                    }
                    BodyGap::Lost | BodyGap::NotStored => {
                        "give flows replay the whole body with --body, or send a new request with teapot requests send"
                    }
                })),
            SendError::Unsendable(_) => Self::usage("request-unsendable", error.to_string()),
            SendError::Hook(refusal) => Self::refused(refusal.code, refusal.message.clone()),
            SendError::Destination(_) => Self::usage("destination-unusable", error.to_string()),
            SendError::Admission(refused) => refused.clone().into(),
            SendError::Gate(refusal) => Self::from(&**refusal),
            SendError::Units(alloc) => alloc.clone().into(),
            SendError::Stopped(interruption) => Self::new(
                ErrorClass::Refused,
                interruption.reason.as_str(),
                error.to_string(),
            ),
            SendError::RaceAborted { .. } => Self::system("race-aborted", error.to_string()),
            SendError::AddressRefused { code, message } => {
                Self::refused(code, message.clone()).with_fix("teapot pass show")
            }
            SendError::BackendRefused {
                code, message, fix, ..
            } => {
                let refused = Self::refused(code, message.clone());
                match fix {
                    Some(fix) => refused.with_fix(fix.clone()),
                    None => refused,
                }
            }
            SendError::H2Unprocessed { .. } => Self::system("h2-unprocessed", error.to_string()),
            SendError::Connect(_) => Self::system("connect-failed", error.to_string()),
        }
    }
}

impl From<SendError> for CommandError {
    fn from(error: SendError) -> Self {
        Self::from(&error)
    }
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Complete => f.write_str("complete"),
            Self::Unknown { reason } => write!(
                f,
                "the outcome is unknown: {reason}; the server may have acted on the request, so it was not sent again"
            ),
            Self::Stopped { interruption } => f.write_str(&interruption.error()),
        }
    }
}

impl std::error::Error for Outcome {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebuilt_request_does_not_turn_an_unknown_physical_count_into_zero() {
        assert_eq!(
            physical_sent_description(0, false),
            "physical byte count unknown"
        );
        assert_eq!(physical_sent_description(17, true), "17 bytes written");
        let emission = physical_emission_description("the request", 0, false);
        assert!(emission.contains("may have been emitted"), "{emission}");
        assert!(
            emission.contains("physical byte count unknown"),
            "{emission}"
        );
        assert!(!emission.contains("was written"), "{emission}");
        assert!(!emission.contains("0 bytes"), "{emission}");
        assert_eq!(
            physical_emission_description("the request", 17, true),
            "the request was written (17 bytes written)"
        );
        let outcome = Outcome::Unknown {
            reason: "alternate dispatch may have acted".to_owned(),
        };
        assert!(
            outcome.stored_error(false).contains("not sent again"),
            "wire-unknown calls must not promise an automatic retry"
        );
    }

    #[test]
    fn replay_reports_demo_backend_refusal_ahead_of_earlier_candidate_refusal() {
        let error = crate::upstream::connector::mixed_demo_refusal_for_test();
        assert!(matches!(
            SendError::connect(&error),
            SendError::AddressRefused {
                code: REFUSAL_CODE,
                ..
            }
        ));
    }
}
