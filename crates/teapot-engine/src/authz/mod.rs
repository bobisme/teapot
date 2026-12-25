//! `authz compare` as a job.
//!
//! Plan 9.3: select flows by filter, keep one per
//! endpoint shape unless `--all`, send the reference twice as its own
//! session (or `--reference`) and once as each listed session through
//! `SessionSend`, classify each with `teapot_core::authz`, store
//! `authz_results`. GET and HEAD only unless `--methods all --yes`.
//!
//! # Three parts
//!
//! - [`select`] reads the store (the filter, newest first, bounded by
//!   `MAX_SCANNED`), keeps one [`Target`] per endpoint shape (the key
//!   `teapot_core::shape` gives, the one the site map stores) and builds
//!   each request exactly as `flows replay` does with no edit
//!   (`commands::flows_replay::build`). Flows this command sent itself
//!   (tag `authz-compare`) are never selected; teapot's active flows
//!   (`Origin::ACTIVE`) are left out in SQL, before the bound counts them,
//!   unless `--all-origins` (bn-3a33).
//! - [`compare_flow`] is the comparison of ONE flow (lead, bn-22b: M5 runs
//!   it inside a scan with the scan's job): the reference sent twice, then
//!   each candidate session once, every send admitted by the job first
//!   ([`JobRef::admit`]) and sent through the session sender, every answer
//!   classified with [`teapot_core::authz::classify`]. bn-3twn:
//!   [`compare_flow_with`] is the same with a [`Sending`]: the scan's
//!   `authz.idor` sends as origin `scan`, takes three references and, on a
//!   small `different`, one confirming reference (lead, bn-22hg).
//! - [`run`] is the job loop: every target in turn, each flow's rows stored
//!   as soon as the flow is done ([`StoreSink`]), so a stop keeps what was
//!   done.
//!
//! # One send
//!
//! The request is the selected flow's request with every credential header
//! a session could have put there removed (`Cookie`, `Authorization` and
//! every session's extra header names: `Sessions::anon_strips`, the list
//! `anon` uses), then handed to the session sender with the session: the
//! sender applies that session's own cookies, headers and CSRF tokens per
//! hop, under its origins (`crate::sessions`). So a candidate never carries
//! the reference's credentials, and the references carry their session's
//! current ones, not the recorded ones. A CSRF token the recorded request
//! carried is replaced by the sending session's own by CSRF tracking when
//! the session has one; a GET the testbed protects with a CSRF token does
//! not exist, so that path is tested by `sessions::csrf`'s own tests, not
//! here.
//!
//! Before a candidate is sent: a paused session is `skipped`
//! (`session-paused`), and a session whose origins do not cover the flow's
//! destination is `skipped` (`session-origin`); nothing goes out for
//! either. A session paused while the run goes is refused by the sender
//! and is `skipped` the same way. bn-1lsm: a logged-out answer is logged in
//! again once by the sender and a GET sent once more (the retry rules,
//! `crate::sessions::sender`); the cell is classified from that final
//! answer. When the sender paused the session instead, that cell and every
//! later one of the session are `skipped` (`session-paused`).
//!
//! A send the gate refuses is `blocked` with the refusal's reason and costs
//! no unit (the admission is settled `refused`). An answer the pipeline classed as a challenge (`Hop::blocked`,
//! bn-175c) is `blocked` (`challenge`); it is never read again for that.
//!
//! # References
//!
//! Both reference answers must be 2xx (so of one status class); otherwise
//! every cell of the flow is `skipped` with `reference-not-ok` and no
//! candidate is sent (it saves units and avoids classes that mean nothing).
//! A challenged reference makes every cell `blocked`
//! (`reference-challenge`); a refused one, `blocked` with the refusal's
//! reason.
//!
//! # Bounds
//!
//! Each answer's body is decoded with the core decoder (at most
//! [`MAX_COMPARE_BODY`] bytes out) and handed to the classifier, which reads
//! at most that much and counts its work. Only the status, the length and
//! codes leave this module: no response text, no header value.
//!
//! Owner: bn-yur1 (M4, notes/m4-layout.md).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use teapot_api::commands::authz_compare::{MAX_FLOWS, MAX_SCANNED, Methods, TAG, reasons};
use teapot_api::commands::flows_replay::FlowsReplayArgs;
use teapot_api::registry::CommandError;
use teapot_core::authz::{Class, Context, MAX_COMPARE_BODY, OwnerCheck, Reply, classify};
use teapot_core::challenge::Matcher;
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::filter::Filter;
use teapot_core::flow::{Destination, Flow, FlowId, Headers, Origin};
use teapot_core::session::{SessionRef, SessionState};
use teapot_core::shape::{self, Input};
use teapot_store::authz::{InsertError, NewResult};
use teapot_store::budget::CaptureHandle;
use teapot_store::query::{BodyRead, FlowReader, ListOptions, Order, QueryError, SortKey};
use teapot_store::record::MessageKind;

use crate::challenge::{Blocked, HostStop};
use crate::clock::SharedClock;
use crate::jobs::{AdmitError, JobEnded, JobRef, RequestTarget};
use crate::replay::{Message, Outcome, Send};
use crate::scan::run::{Loss, Why};
use crate::sessions::{SendOptions, SessionRequest, SessionSend, SessionSendError};
use crate::stop::WorkKind;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

pub mod identity;

/// The longest a path is shown (characters).
const PATH_SHOWN: usize = 200;

/// Most request-body bytes read to decide a flow's shape.
const SHAPE_BODY: usize = 1024 * 1024;

/// A guard only: `Jobs::start` returns once the job's row is written
/// (bn-2tqj), so result rows never find it missing on the normal path.
/// When they do, the write is tried once more after this wait.
const ROW_GUARD_WAIT: Duration = Duration::from_millis(500);

/// One flow to compare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The selected flow.
    pub flow: FlowId,
    /// Its endpoint shape key.
    pub shape_key: String,
    /// Its method.
    pub method: String,
    /// Its path and query, escaped and clipped.
    pub path: String,
    /// The session the references go as; `None`: skipped
    /// (`no-reference-session`).
    pub reference: Option<SessionRef>,
    /// The request to send and where, or why it is skipped (`unsendable`, or
    /// the refusal's own reason: `body-incomplete`).
    pub request: Result<(Message, Destination), String>,
}

impl Target {
    /// Requests [`compare_flow`] sends for it with `candidates`: 2 for the
    /// references plus one per candidate other than the reference; 0 when
    /// it is skipped.
    #[must_use]
    pub fn units(&self, candidates: &[SessionRef]) -> u64 {
        match (&self.reference, &self.request) {
            (Some(reference), Ok(_)) => {
                2 + candidates.iter().filter(|c| *c != reference).count() as u64
            }
            _ => 0,
        }
    }
}

/// What [`select`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection {
    /// The flows to compare, newest first.
    pub targets: Vec<Target>,
    /// Flows the filter matched (of those read).
    pub matched: u64,
    /// Representatives past [`MAX_FLOWS`].
    pub not_taken: u64,
    /// Flows (one per shape) skipped for a state-changing method.
    pub skipped_state_changing: u64,
    /// Flows left out because the store does not hold the body their request
    /// had, or may still get: neither the request nor its shape is known.
    pub skipped_body_unknown: u64,
    /// Targets that broke off and do not say whether their request had a
    /// body ([`crate::replay::body_note`]): sent without one.
    pub body_not_known: u64,
    /// State-changing representatives taken (`--methods all`).
    pub state_changing: u64,
}

/// How to select.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectOptions<'a> {
    /// The filter text (already checked by the caller).
    pub filter: &'a str,
    /// `get` or `all`.
    pub methods: Methods,
    /// Every flow, not one per shape.
    pub all: bool,
    /// `--reference`.
    pub reference: Option<&'a SessionRef>,
    /// `--all-origins`: teapot's own active flows (`Origin::ACTIVE`: scan,
    /// fuzz, race, minimise) may be selected too. Off, they are left out
    /// in SQL before `MAX_SCANNED` counts a row (bn-3a33).
    pub all_origins: bool,
}

/// True for a method `--methods get` sends.
#[must_use]
pub const fn is_safe_method(method: &str) -> bool {
    method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")
}

/// Text from a flow, clipped. It stays as sent (JSON carries it intact);
/// the text formatter escapes it for a terminal.
fn shown(text: &str, max: usize) -> String {
    let mut out: String = text.chars().take(max).collect();
    if out.len() < text.len() {
        out.push_str("...");
    }
    out
}

/// Selects the targets (module docs).
///
/// # Errors
///
/// A filter that does not parse (the caller checked it first) or a store
/// read error, as text for the caller's error.
pub fn select(
    reader: &FlowReader,
    sessions: &crate::sessions::Sessions,
    options: &SelectOptions<'_>,
) -> Result<Selection, String> {
    let source = if options.filter.trim().is_empty() {
        format!("not tag:{TAG}")
    } else {
        format!("({}) and not tag:{TAG}", options.filter)
    };
    let filter = Filter::parse(&source).map_err(|e| e.to_string())?;
    let mut out = Selection::default();
    // One per shape: the newest flow of the shape with a reference, else
    // the newest flow of the shape (it is reported skipped).
    let mut by_shape: BTreeMap<String, usize> = BTreeMap::new();
    let mut changing_shapes: BTreeSet<String> = BTreeSet::new();
    let mut unsure: BTreeSet<FlowId> = BTreeSet::new();
    let mut after = None;
    let mut scanned = 0_usize;
    while scanned < MAX_SCANNED {
        let opts = ListOptions {
            sort: SortKey::Id,
            order: Order::NewestFirst,
            after,
            limit: (MAX_SCANNED - scanned).min(1_000),
            scan: teapot_store::query::ScanLimits::default(),
            skip_origins: if options.all_origins {
                &[]
            } else {
                Origin::ACTIVE
            },
        };
        let page = reader
            .list(&filter, &opts)
            .map_err(|e: QueryError| e.to_string())?;
        if page.flows.is_empty() {
            break;
        }
        for summary in &page.flows {
            scanned += 1;
            out.matched += 1;
            consider(
                reader,
                sessions,
                options,
                summary.id,
                &mut out,
                &mut by_shape,
                &mut changing_shapes,
                &mut unsure,
            )?;
        }
        match page.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    out.skipped_state_changing = changing_shapes.len() as u64;
    let sent = |t: &&Target| t.request.is_ok() && unsure.contains(&t.flow);
    out.body_not_known = out.targets.iter().filter(sent).count() as u64;
    Ok(out)
}

/// The reference a flow gets: `--reference`, else its own session when it
/// is a session that exists (`anon` is no owner).
fn reference_of(
    sessions: &crate::sessions::Sessions,
    given: Option<&SessionRef>,
    recorded: Option<&str>,
) -> Option<SessionRef> {
    if let Some(r) = given {
        return Some(r.clone());
    }
    match SessionRef::parse(recorded?).ok()? {
        SessionRef::Anon => None,
        SessionRef::Named(name) => sessions
            .with(&name, |_| ())
            .map(|()| SessionRef::Named(name)),
    }
}

/// The request a replay of `flow` sends and where, or the reason it cannot.
fn built(reader: &FlowReader, flow: &Flow) -> Result<(Message, Destination), String> {
    crate::commands::flows_replay::build(
        reader,
        flow.id,
        flow,
        &FlowsReplayArgs {
            flow: Some(flow.id.0.to_string()),
            ..FlowsReplayArgs::default()
        },
    )
    .map_err(|e| e.reason().to_owned())
    .and_then(|b| match b.message {
        Message::Request { .. } => Ok((b.message, b.destination)),
        Message::Raw(_) => Err(reasons::UNSENDABLE.to_owned()),
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "the selection's running state, passed down from one loop"
)]
fn consider(
    reader: &FlowReader,
    sessions: &crate::sessions::Sessions,
    options: &SelectOptions<'_>,
    id: FlowId,
    out: &mut Selection,
    by_shape: &mut BTreeMap<String, usize>,
    changing_shapes: &mut BTreeSet<String>,
    unsure: &mut BTreeSet<FlowId>,
) -> Result<(), String> {
    let Some(flow) = reader.get(id).map_err(|e| e.to_string())? else {
        return Ok(());
    };
    // bn-y140: a refused flow was never sent (no answer to compare, and the
    // gate refuses it again); it is no one's traffic (no session).
    if flow
        .error
        .as_deref()
        .is_some_and(|e| e.starts_with("refused ("))
    {
        return Ok(());
    }
    let (Some(destination), Some(line)) = (flow.destination.as_ref(), flow.request.line.as_ref())
    else {
        return Ok(());
    };
    if crate::replay::check_body(&flow, &flow.request).is_err() {
        out.skipped_body_unknown += 1;
        return Ok(());
    }
    let method = String::from_utf8_lossy(line.method.as_bytes()).into_owned();
    let body = if flow.request.body.is_some() {
        reader
            .read_body(
                id,
                MessageKind::Request,
                BodyRead {
                    decode: true,
                    max_bytes: SHAPE_BODY,
                },
            )
            .map_err(|e| e.to_string())?
            .map_or_else(Vec::new, |b| b.bytes)
    } else {
        Vec::new()
    };
    let Some(input) = Input::from_request(destination, &flow.request, &body) else {
        return Ok(());
    };
    let key = shape::analyze(&input).shape.key().as_str().to_owned();
    if !is_safe_method(&method) && options.methods == Methods::Get {
        changing_shapes.insert(key);
        return Ok(());
    }
    let reference = reference_of(
        sessions,
        options.reference,
        flow.annotations.session.as_deref(),
    );
    let existing = if options.all {
        None
    } else {
        by_shape.get(&key).copied()
    };
    if let Some(at) = existing {
        // A newer flow of the shape is taken; it is replaced only when it
        // has no reference, or cannot be sent, and this one does.
        let taken = &out.targets[at];
        if (taken.reference.is_some() && taken.request.is_ok()) || reference.is_none() {
            return Ok(());
        }
    } else if out.targets.len() >= MAX_FLOWS {
        out.not_taken += 1;
        return Ok(());
    }
    let built = built(reader, &flow);
    if existing.is_some_and(|at| out.targets[at].reference.is_some()) && built.is_err() {
        return Ok(());
    }
    if crate::replay::body_note(&flow).is_some() {
        unsure.insert(id);
    }
    let target = Target {
        flow: id,
        shape_key: key.clone(),
        method: shown(&method, 32),
        path: shown(&String::from_utf8_lossy(line.target.as_bytes()), PATH_SHOWN),
        reference,
        request: built,
    };
    if let Some(at) = existing {
        if !is_safe_method(&out.targets[at].method) {
            out.state_changing = out.state_changing.saturating_sub(1);
        }
        out.targets[at] = target;
    } else {
        by_shape.insert(key, out.targets.len());
        out.targets.push(target);
    }
    if !is_safe_method(&method) {
        out.state_changing += 1;
    }
    Ok(())
}

/// Most changed body regions of a `different` cell that one more reference
/// sample may confirm (lead, bn-22hg; [`Sending::confirm`]).
pub const CONFIRM_MAX_REGIONS: usize = 8;

/// How [`compare_flow_with`] sends and judges (bn-3twn). `authz compare`
/// uses [`Sending::compare`] (what [`compare_flow`] does); the scan's
/// built-in `authz.idor` (`crate::checks::authz`) its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sending {
    /// The origin of every flow sent.
    pub origin: Origin,
    /// The tags of every flow sent.
    pub tags: Vec<String>,
    /// The start of every send's label (`authz compare`).
    pub label: String,
    /// Reference answers taken before any candidate: at least 2, at most
    /// `baseline::MAX_SAMPLES - 1`.
    pub references: u32,
    /// When a judged cell is a small `different` (the same status, at most
    /// [`CONFIRM_MAX_REGIONS`] body regions changed outside what varies),
    /// send the reference ONCE more, rebuild the baseline with it and judge
    /// every cell again (lead, bn-22hg: a value that agreed by luck in every
    /// sample gets a second chance to show that it varies).
    pub confirm: bool,
}

impl Sending {
    /// `authz compare`'s: origin `replay`, tag `authz-compare`, two
    /// references, no confirming sample.
    #[must_use]
    pub fn compare() -> Self {
        Self {
            origin: Origin::Replay,
            tags: vec![TAG.to_owned()],
            label: "authz compare".to_owned(),
            references: 2,
            confirm: false,
        }
    }

    fn reference_count(&self) -> u32 {
        let most = u32::try_from(teapot_core::baseline::MAX_SAMPLES.saturating_sub(1)).unwrap_or(2);
        self.references.clamp(2, most.max(2))
    }
}

/// What [`compare_flow`] needs besides the job.
#[derive(Debug)]
pub struct CompareEnv<'a, R, D: Dial> {
    /// The session sender (`ctx.sessions`).
    pub sender: &'a SessionSend<R, D>,
    /// The challenge signatures in force (`ctx.challenges.matcher()`).
    pub matcher: Arc<Matcher>,
    /// `[authz] same-similarity`.
    pub same_similarity: f64,
    /// bn-28z2: each session's own identity values ([`identity::derive`]),
    /// kept in step with each session (review cr-2htawl: a send that
    /// learns a cookie or logs in again changes it); empty masks nothing.
    pub identities: Arc<identity::Live>,
}

/// One answer, as far as the comparison needs it.
#[derive(Debug, Clone)]
struct Answer {
    flow: Option<FlowId>,
    status: Option<u16>,
    length: Option<u64>,
    headers: Headers,
    /// The decoded body, at most [`MAX_COMPARE_BODY`] bytes.
    body: Vec<u8>,
    /// `body` is the whole answer: captured whole and decoded whole within
    /// [`MAX_COMPARE_BODY`] (lead review of bn-28z2: the identity pass
    /// decides no class on a part).
    complete: bool,
    blocked: Option<Blocked>,
    /// The candidate session's logged-out rule, when the engine judged the
    /// answer logged out.
    logged_out: Option<String>,
}

/// How one send went.
#[derive(Debug)]
enum Sent {
    Answer(Box<Answer>),
    /// Written, and no complete answer (unknown outcome): never sent again.
    NoAnswer,
    /// Cut by a stop while in flight.
    Stopped,
    /// Refused before a byte was written: no unit; and why, as a loss.
    Refused(String, Why),
    /// The session is paused.
    Paused,
    /// bn-1lsm: written, the answer was logged-out and the sender paused the
    /// session (logged out again after its login and one retry, or no login
    /// it can run in a job): the answer is not the session's to judge.
    PausedBySend,
    /// The job stopped work on the host, and why.
    HostBlocked(Option<HostStop>),
    /// bn-3m6r: the job found the target down (connect failures in a row).
    HostUnreachable,
    /// The job is over.
    Ended(JobEnded),
}

/// A send that gave no answer to judge, as a cell sees it.
#[derive(Debug)]
struct Missed {
    class: &'static str,
    reason: String,
    /// The request was written (it counts as sent).
    written: bool,
    ended: Option<JobEnded>,
    /// bn-34b72, bn-3hyqs: what the compare lost with it; `None` when the job's
    /// end or a target that is down says it.
    lost: Option<Box<Loss>>,
}

impl Sent {
    fn refused(reason: &str) -> Self {
        Self::Refused(reason.to_owned(), Why::Refused(reason.to_owned()))
    }

    /// The answer, or what the cell says instead. `reference`: a reference
    /// send, whose unknown outcome makes the flow `reference-not-ok`.
    fn answer(self, job: &JobRef, reference: bool) -> Result<Box<Answer>, Missed> {
        let missed = |class, reason: &str, written, lost: Option<Why>| Missed {
            class,
            reason: reason.to_owned(),
            written,
            ended: None,
            lost: lost.map(|why| Box::new(Loss::one(why, true))),
        };
        let paused = || Some(Why::Refused(reasons::SESSION_PAUSED.to_owned()));
        Err(match self {
            Self::Answer(a) => return Ok(a),
            Self::NoAnswer => {
                let word = if reference {
                    reasons::REFERENCE_NOT_OK
                } else {
                    reasons::NO_ANSWER
                };
                missed("skipped", word, true, Some(Why::NoAnswer))
            }
            Self::Stopped => {
                let ended = job.ending().map(|state| JobEnded {
                    id: job.id().0,
                    state,
                    reason: "stopped".to_owned(),
                    message: "a stop cut the send in flight".to_owned(),
                });
                let lost = ended.is_none().then_some(Why::NoAnswer);
                Missed {
                    ended,
                    ..missed("skipped", reasons::STOPPED, true, lost)
                }
            }
            Self::Refused(reason, why) => missed("blocked", &reason, false, Some(why)),
            Self::Paused => missed("skipped", reasons::SESSION_PAUSED, false, paused()),
            // bn-1lsm: the request (and the login, and the retry) went.
            Self::PausedBySend => missed("skipped", reasons::SESSION_PAUSED, true, paused()),
            Self::HostBlocked(stop) => Missed {
                lost: Some(Box::new(Loss::host_stopped(stop.map(|stop| stop.blocked)))),
                ..missed("skipped", reasons::HOST_BLOCKED, false, None)
            },
            Self::HostUnreachable => missed(
                "skipped",
                crate::jobs::unreachable::HOST_UNREACHABLE,
                false,
                None,
            ),
            Self::Ended(ended) => Missed {
                ended: Some(ended),
                ..missed("skipped", reasons::JOB_ENDED, false, None)
            },
        })
    }
}

/// One cell: a flow as one session.
#[derive(Debug, Clone, PartialEq)]
pub struct Cell {
    /// The session (`anon` for no credentials).
    pub session: String,
    /// `same`, `different`, `denied`, `blocked`, `skipped`.
    pub class: &'static str,
    /// The reason code of a denied, blocked or skipped cell.
    pub reason: Option<String>,
    /// The candidate's status.
    pub status: Option<u16>,
    /// The candidate's body length.
    pub length: Option<u64>,
    /// The similarity of a `different` cell.
    pub similarity: Option<f64>,
    /// The references' variation was masked.
    pub masked: bool,
    /// Review cr-2htawl of bn-28z2: the identity check was partial (a cap,
    /// a cut answer, a session identity cut while it was made). A review
    /// flag beside the class and the reason: it only ever adds a review
    /// signal, never removes a finding or a control.
    pub identity_partial: bool,
    /// bn-2xgm: the structured owner evidence of a cell whose class would
    /// be `same` or `own-data` (`teapot_core::authz::owner`): found (the
    /// cell is `own-data`, reason `owner-evidence`, and cleared) or why
    /// not (the cell keeps its class and its review signal). In memory
    /// only: shown in the compare's rows and the scan's finding detail.
    pub owner: Option<teapot_core::authz::OwnerCheck>,
    /// The candidate flow.
    pub candidate: Option<FlowId>,
}

impl Cell {
    fn skipped(session: String, reason: &str) -> Self {
        Self::not_judged(session, "skipped", reason)
    }

    fn not_judged(session: String, class: &'static str, reason: &str) -> Self {
        Self {
            session,
            class,
            reason: Some(reason.to_owned()),
            status: None,
            length: None,
            similarity: None,
            masked: false,
            identity_partial: false,
            owner: None,
            candidate: None,
        }
    }
}

/// What [`compare_flow`] did for one flow.
#[derive(Debug, Clone, PartialEq)]
pub struct FlowOutcome {
    /// The reference flows sent.
    pub references: Vec<FlowId>,
    /// One cell per candidate session (the reference session excluded).
    pub cells: Vec<Cell>,
    /// Requests written.
    pub sent: u64,
    /// The job ended during (or before) this flow.
    pub ended: Option<JobEnded>,
    /// bn-3twn: a confirming reference was taken and every cell judged
    /// again with it ([`Sending::confirm`]).
    pub confirmed: bool,
    /// bn-34b72, bn-3hyqs: what the compare asked for and did not get, noted at
    /// each request, once. Never read back from a cell: its reason may be the
    /// identity pass's word, and one reference answer is behind every cell
    /// (reviews th-qzbb9c, th-1qts9r of cr-39o2bp).
    pub lost: Vec<Loss>,
}

impl FlowOutcome {
    /// Notes a challenge in place of the answer `a`, whoever sees it: the
    /// sender, or the classifier with the same signatures.
    fn challenged(&mut self, a: &Answer, matcher: &Matcher) {
        let by = a.blocked.clone().or_else(|| {
            let found = matcher.classify(a.status.unwrap_or(0), &a.headers, &a.body);
            found.map(Blocked::from)
        });
        if let Some(by) = by {
            Loss::one(Why::Blocked(by), true).add_to(&mut self.lost);
        }
    }

    /// Notes what a send that gave no answer lost.
    fn missed(&mut self, missed: &mut Missed) {
        self.sent += u64::from(missed.written);
        self.ended = missed.ended.take();
        if let Some(loss) = missed.lost.take() {
            loss.add_to(&mut self.lost);
        }
    }

    /// Notes a session that was not sent as because of `reason`, when that is a
    /// loss: a paused session is, one that has no credentials for the
    /// destination is how it was set up.
    fn not_sent(&mut self, reason: &str) {
        if reason == reasons::SESSION_PAUSED {
            Loss::one(Why::Refused(reason.to_owned()), true).add_to(&mut self.lost);
        }
    }
}

/// The decoded body, at most [`MAX_COMPARE_BODY`] bytes, and whether it is
/// the whole decoded body (a coding that did not decode is never whole).
fn decoded(headers: &Headers, wire: &[u8]) -> (Vec<u8>, bool) {
    let limits = DecodeLimits {
        max_output: MAX_COMPARE_BODY,
        ..DecodeLimits::default()
    };
    match decode_body(headers, wire, &limits) {
        Ok(d) if !d.codings.is_empty() => {
            let whole = d.is_complete();
            (d.data, whole)
        }
        Ok(_) => (
            wire.get(..MAX_COMPARE_BODY).unwrap_or(wire).to_vec(),
            wire.len() <= MAX_COMPARE_BODY,
        ),
        Err(_) => (wire.get(..MAX_COMPARE_BODY).unwrap_or(wire).to_vec(), false),
    }
}

/// The request of `target` with every credential header removed
/// (module docs, "One send").
fn stripped(message: &Message, strip: &[String]) -> Message {
    let mut message = message.clone();
    if let Message::Request { request, .. } = &mut message {
        for name in strip {
            request.headers.remove_all(name.as_bytes());
        }
    }
    message
}

/// One admission and one send through the session sender.
async fn send_one<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &CompareEnv<'_, R, D>,
    how: &Sending,
    job: &JobRef,
    target: &Target,
    session: &SessionRef,
    role: &str,
) -> Sent {
    let Ok((message, destination)) = &target.request else {
        return Sent::refused(reasons::UNSENDABLE);
    };
    let request_target = RequestTarget::new(
        destination.scheme.as_str(),
        destination.host.clone(),
        destination.port,
    );
    let label = format!(
        "{} flow {} as {} ({role})",
        how.label,
        target.flow.0,
        session.as_str()
    );
    let admission = match job.admit(cx, label.clone(), &request_target).await {
        Ok(a) => a,
        Err(AdmitError::Ended(ended)) => return Sent::Ended(ended),
        Err(AdmitError::Skipped(s)) if s.reason == crate::jobs::unreachable::HOST_UNREACHABLE => {
            return Sent::HostUnreachable;
        }
        Err(AdmitError::Skipped(_)) => {
            return Sent::HostBlocked(job.stopped_host(&request_target.host));
        }
    };
    let strip = env.sender.sessions().anon_strips();
    let mut send = Send::replay(
        stripped(message, &strip),
        destination.clone(),
        Some(target.flow),
    );
    send.origin = how.origin;
    send.kind = WorkKind::Job;
    send.label = label;
    send.follow = 0;
    send.keep_answer = true;
    send.tags.clone_from(&how.tags);
    send.job = Some(job.id());
    let listed = format!("{} {}", target.method, target.path);
    let options = SendOptions::default().in_job(job.clone());
    let request = SessionRequest::new(send, Some(session.clone())).with_options(options);
    // Boxed: a send's future is large (clippy large_futures).
    let result = Box::pin(env.sender.send(cx, request)).await;
    // Review cr-2htawl of bn-28z2: the send (its answer, a login in it) may
    // have changed the session; what its new tokens name is known from now.
    if let SessionRef::Named(name) = session {
        env.identities.refresh(env.sender.sessions(), name.as_str());
    }
    let answered = match result {
        Ok(answered) => answered,
        Err(error) => {
            let e = CommandError::from(&error);
            admission.refused(e.reason(), &listed);
            if let Some(blocked) = error.blocked() {
                job.record_block(&request_target.host, Some(&blocked));
            }
            return match &error {
                SessionSendError::Paused { .. } => Sent::Paused,
                _ => Sent::Refused(e.reason().to_owned(), Why::of(&error)),
            };
        }
    };
    admission.sent();
    let blocked = answered.blocked().cloned();
    if !answered.job_block_accounted() {
        job.record_block(&request_target.host, blocked.as_ref());
    }
    // bn-1lsm: the retry rules ran in the send. A logged-out answer was
    // logged in again once and a GET sent once more: `answered` is that
    // final answer (its hop, its flow, its logged-out verdict), and the cell
    // is classified from it. When it was still logged-out and the session
    // is paused now, the cell is `skipped` (`session-paused`), as is every
    // later cell of the session (`before_send`).
    if answered.relogin.as_ref().is_some_and(|used| used.paused) {
        return Sent::PausedBySend;
    }
    let logged_out = answered.logged_out.as_ref().map(|l| l.rule.clone());
    let Some(hop) = answered.replayed.hops.into_iter().next() else {
        job.error();
        return Sent::NoAnswer;
    };
    match &hop.outcome {
        Outcome::Complete => {}
        Outcome::Unknown { .. } => {
            job.error();
            return Sent::NoAnswer;
        }
        Outcome::Stopped { .. } => return Sent::Stopped,
    }
    let answer = hop.answer.as_deref();
    let response = answer.and_then(|a| a.response.as_ref());
    let headers = response.map_or_else(Headers::default, |r| r.headers.clone());
    // Fail closed: whole only when the capture says so and the decoding
    // ended within its cap.
    let captured =
        answer.is_some_and(|a| a.response_complete == teapot_core::flow::Completeness::Complete);
    let (body, decoded_whole) = answer
        .and_then(|a| a.response_body.as_deref())
        .map_or_else(|| (Vec::new(), true), |wire| decoded(&headers, wire));
    Sent::Answer(Box::new(Answer {
        flow: hop.flow,
        status: hop.status,
        length: hop.length,
        headers,
        body,
        complete: captured && decoded_whole,
        blocked,
        logged_out,
    }))
}

const fn is_success(status: Option<u16>) -> bool {
    matches!(status, Some(200..=299))
}

/// Why a candidate cannot be sent before anything goes: paused, or the
/// destination is outside the session's origins.
fn before_send(
    sessions: &crate::sessions::Sessions,
    candidate: &SessionRef,
    destination: Option<&Destination>,
) -> Option<&'static str> {
    let SessionRef::Named(name) = candidate else {
        return None;
    };
    let (paused, covers) = sessions.with(name, |s| {
        // A cookie-only session goes by cookie matching alone; one with
        // headers would go without them off its origins (the sender
        // withholds them), so its answer would not be its own.
        let covers = s.headers().is_empty()
            || destination
                .is_none_or(|d| s.sends_credentials_to(d.scheme.as_str(), &d.host, d.port));
        (matches!(s.state, SessionState::Paused { .. }), covers)
    })?;
    if paused {
        Some(reasons::SESSION_PAUSED)
    } else if !covers {
        Some(reasons::SESSION_ORIGIN)
    } else {
        None
    }
}

/// An answer as the classifier reads it.
const fn reply(a: &Answer) -> Reply<'_> {
    Reply {
        status: a.status,
        headers: &a.headers,
        body: a.body.as_slice(),
    }
}

/// How [`judged`] judges: the challenge signatures, the threshold, and the
/// identities of the reference session and of every candidate.
#[derive(Clone, Copy)]
struct Judge<'a> {
    matcher: &'a Matcher,
    same_similarity: f64,
    identities: &'a identity::Identities,
    /// The reference session's name.
    reference: &'a str,
}

/// The classification of one answered candidate against the reference
/// answers `refs` (at least two: the caller checked).
fn judged(session: String, refs: &[Answer], candidate: &Answer, judge: Judge<'_>) -> Cell {
    let (Some(reference), Some(second)) = (refs.first(), refs.get(1)) else {
        return Cell::skipped(session, reasons::REFERENCE_NOT_OK);
    };
    let more: Vec<Reply<'_>> = refs.iter().skip(2).map(reply).collect();
    let mut cell = Cell {
        session,
        class: "blocked",
        reason: None,
        status: candidate.status,
        length: candidate.length,
        similarity: None,
        masked: false,
        identity_partial: false,
        owner: None,
        candidate: candidate.flow,
    };
    // bn-28z2: both sessions' own identity values are masked first (`anon`
    // has none).
    let none = teapot_core::authz::Identity::default();
    let own = |name: &str| judge.identities.get(name).unwrap_or(&none);
    let identities = teapot_core::authz::Identities {
        reference: own(judge.reference),
        candidate: own(&cell.session),
    };
    let ctx = Context {
        logged_out: candidate.logged_out.as_deref(),
        egress_blocked: false,
        challenge: Some(judge.matcher),
        second_reference: Some(reply(second)),
        more_references: &more,
        same_similarity: judge.same_similarity,
        identities: Some(identities),
        incomplete: !(candidate.complete && refs.iter().all(|r| r.complete)),
        ..Context::default()
    };
    // The pipeline's verdict decides a challenge (bn-175c). Review
    // cr-uxh733: the identity pass still runs; the class stays `blocked`.
    if let Some(blocked) = &candidate.blocked {
        let pass = teapot_core::authz::identity_pass(reply(reference), reply(candidate), &ctx);
        cell.reason = stored_reason(pass, Some(blocked.reason()));
        cell.identity_partial = pass.partial;
        return cell;
    }
    let verdict = classify(reply(reference), reply(candidate), &ctx);
    cell.masked = verdict.masked;
    let pass = verdict.identity();
    let undeclared = verdict.identity_undeclared;
    let own = match verdict.class {
        Class::Same => {
            cell.class = "same";
            None
        }
        Class::Different { similarity } => {
            cell.class = "different";
            cell.similarity = Some(similarity.clamp(0.0, 1.0));
            None
        }
        Class::OwnData { similarity } => {
            cell.class = "own-data";
            cell.similarity = Some(similarity.clamp(0.0, 1.0));
            // The stored row's provenance (review cr-uxh733): structured
            // owner evidence (bn-2xgm, the cell is cleared) or the
            // declared identities (a hint for review).
            if verdict
                .owner
                .as_ref()
                .and_then(OwnerCheck::evidence)
                .is_some()
            {
                Some(reasons::OWNER_EVIDENCE)
            } else {
                Some(reasons::DECLARED_IDENTITY)
            }
        }
        // Review cr-uxh733: the class keeps the denial or the block
        // visible; the identity pass's word, when it has one, is the
        // reason.
        Class::Denied { why } => {
            cell.class = "denied";
            Some(why.reason.as_str())
        }
        Class::Blocked { why } => {
            cell.class = "blocked";
            Some(why.reason.as_str())
        }
    };
    let own = own.or_else(|| undeclared.then_some(reasons::IDENTITY_UNDECLARED));
    cell.reason = stored_reason(pass, own);
    cell.identity_partial = pass.partial;
    cell.owner = verdict.owner;
    cell
}

/// The reason a judged cell is stored with, for every path that ran the
/// identity pass (review cr-uxh733 of bn-28z2: no path keeps one half of
/// the pass and drops the other): `other-identity` when the pass found
/// one session's identity in the other's answer; else the path's own
/// reason. A cut pass never replaces it (review cr-2htawl): it is
/// [`Cell::identity_partial`], a review flag beside the reason.
fn stored_reason(pass: teapot_core::authz::IdentityPass, own: Option<&str>) -> Option<String> {
    if pass.other {
        Some(reasons::OTHER_IDENTITY.to_owned())
    } else {
        own.map(str::to_owned)
    }
}

/// Whether a `different` candidate is one more reference sample may
/// confirm ([`Sending::confirm`]): the reference's status, at most
/// [`CONFIRM_MAX_REGIONS`] body regions changed outside what varies in
/// `refs`, and none of them the status.
fn small_difference(refs: &[Answer], candidate: &Answer, matcher: &Matcher) -> bool {
    use teapot_core::baseline::{
        Baseline, Class as BaseClass, Options as BaseOptions, Region, Sample,
    };
    if refs.iter().any(|r| r.status != candidate.status) {
        return false;
    }
    let samples: Vec<Sample<'_>> = refs
        .iter()
        .map(|r| Sample::new(r.status, &r.headers, &r.body))
        .collect();
    let options = BaseOptions {
        challenge: Some(matcher),
    };
    let Ok(base) = Baseline::of_with(&samples, &options) else {
        return false;
    };
    let verdict = base.differs_with(
        &Sample::new(candidate.status, &candidate.headers, &candidate.body),
        &options,
    );
    match verdict.class {
        BaseClass::Different { changes, more } => {
            let body = changes
                .iter()
                .filter(|c| !matches!(c.region, Region::Header { .. }))
                .count();
            !more
                && body <= CONFIRM_MAX_REGIONS
                && !changes.iter().any(|c| c.region == Region::Status)
        }
        _ => false,
    }
}

/// Judges every answered candidate (`answered`: the index of its cell and
/// its answer) against `refs`.
fn judge_all(
    out: &mut FlowOutcome,
    answered: &[(usize, Answer)],
    refs: &[Answer],
    judge: Judge<'_>,
) {
    for (at, answer) in answered {
        if let Some(cell) = out.cells.get_mut(*at) {
            let session = std::mem::take(&mut cell.session);
            *cell = judged(session, refs, answer, judge);
        }
    }
}

/// Compares ONE flow (module docs).
///
/// The reference twice, then each candidate other than the reference
/// session. Never fails: everything that goes wrong is a cell's class and
/// reason. [`compare_flow_with`] with [`Sending::compare`].
pub async fn compare_flow<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &CompareEnv<'_, R, D>,
    job: &JobRef,
    target: &Target,
    candidates: &[SessionRef],
) -> FlowOutcome {
    Box::pin(compare_flow_with(
        cx,
        env,
        &Sending::compare(),
        job,
        target,
        candidates,
    ))
    .await
}

/// [`compare_flow`] as `how` says (bn-3twn): its origin and tags, its
/// number of references, and the confirming sample. Every send is still
/// admitted by `job` first and goes through the session sender.
#[allow(
    clippy::too_many_lines,
    reason = "the references, the candidates and the confirming sample in order, with the end checks between them"
)]
pub async fn compare_flow_with<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &CompareEnv<'_, R, D>,
    how: &Sending,
    job: &JobRef,
    target: &Target,
    candidates: &[SessionRef],
) -> FlowOutcome {
    let mut out = FlowOutcome {
        references: Vec::new(),
        cells: Vec::new(),
        sent: 0,
        ended: None,
        confirmed: false,
        lost: Vec::new(),
    };
    let Some(reference) = &target.reference else {
        out.cells = candidates
            .iter()
            .map(|c| Cell::skipped(c.as_str().to_owned(), reasons::NO_REFERENCE_SESSION))
            .collect();
        return out;
    };
    let others: Vec<&SessionRef> = candidates.iter().filter(|c| *c != reference).collect();
    let all = |out: &mut FlowOutcome, class: &'static str, reason: &str| {
        out.cells = others
            .iter()
            .map(|c| Cell::not_judged(c.as_str().to_owned(), class, reason))
            .collect();
    };
    if let Err(why) = &target.request {
        all(&mut out, "skipped", why);
        return out;
    }
    if let Some(why) = before_send(env.sender.sessions(), reference, None) {
        out.not_sent(why);
        all(&mut out, "skipped", why);
        return out;
    }
    let mut answers: Vec<Answer> = Vec::new();
    for n in 1..=how.reference_count() {
        let role = format!("reference {n}");
        match send_one(cx, env, how, job, target, reference, &role)
            .await
            .answer(job, true)
        {
            Ok(a) => {
                out.sent += 1;
                if let Some(id) = a.flow {
                    out.references.push(id);
                }
                out.challenged(&a, &env.matcher);
                answers.push(*a);
            }
            Err(mut missed) => {
                out.missed(&mut missed);
                all(&mut out, missed.class, &missed.reason);
                return out;
            }
        }
    }
    if answers.len() < 2 {
        all(&mut out, "skipped", reasons::REFERENCE_NOT_OK);
        return out;
    }
    if answers.iter().any(|a| a.blocked.is_some()) {
        all(&mut out, "blocked", "reference-challenge");
        return out;
    }
    if !answers.iter().all(|a| is_success(a.status)) {
        all(&mut out, "skipped", reasons::REFERENCE_NOT_OK);
        return out;
    }
    let mut answered: Vec<(usize, Answer)> = Vec::new();
    for candidate in others {
        let name = candidate.as_str().to_owned();
        if out.ended.is_some() {
            out.cells.push(Cell::skipped(name, reasons::JOB_ENDED));
            continue;
        }
        let destination = target.request.as_ref().ok().map(|(_, d)| d);
        if let Some(why) = before_send(env.sender.sessions(), candidate, destination) {
            out.not_sent(why);
            out.cells.push(Cell::skipped(name, why));
            continue;
        }
        let cell = match send_one(cx, env, how, job, target, candidate, "candidate")
            .await
            .answer(job, false)
        {
            Ok(a) => {
                out.sent += 1;
                out.challenged(&a, &env.matcher);
                // Judged once every candidate answered (`judge_all`).
                answered.push((out.cells.len(), *a));
                Cell::skipped(name, reasons::NO_ANSWER)
            }
            Err(mut missed) => {
                out.missed(&mut missed);
                Cell::not_judged(name, missed.class, &missed.reason)
            }
        };
        out.cells.push(cell);
    }
    // Review cr-2htawl of bn-28z2: each session's identity as it is now.
    let names: Vec<&str> = std::iter::once(reference.as_str())
        .chain(
            answered
                .iter()
                .filter_map(|(at, _)| out.cells.get(*at).map(|c| c.session.as_str())),
        )
        .collect();
    let identities = env.identities.current(env.sender.sessions(), names);
    let judge = Judge {
        matcher: &env.matcher,
        same_similarity: env.same_similarity,
        identities: &identities,
        reference: reference.as_str(),
    };
    judge_all(&mut out, &answered, &answers, judge);
    let doubtful = answered.iter().any(|(at, a)| {
        out.cells.get(*at).is_some_and(|c| c.class == "different")
            && small_difference(&answers, a, &env.matcher)
    });
    if how.confirm
        && doubtful
        && out.ended.is_none()
        && answers.len() < teapot_core::baseline::MAX_SAMPLES
    {
        match send_one(cx, env, how, job, target, reference, "reference confirm")
            .await
            .answer(job, true)
        {
            Ok(a) => {
                out.sent += 1;
                if let Some(id) = a.flow {
                    out.references.push(id);
                }
                // A challenged or refused confirmation proves nothing: the
                // cells stay as judged.
                out.challenged(&a, &env.matcher);
                if a.blocked.is_none() && is_success(a.status) {
                    answers.push(*a);
                    out.confirmed = true;
                    // The confirming send may have changed the reference.
                    let names: Vec<&str> =
                        std::iter::once(reference.as_str())
                            .chain(answered.iter().filter_map(|(at, _)| {
                                out.cells.get(*at).map(|c| c.session.as_str())
                            }))
                            .collect();
                    let identities = env.identities.current(env.sender.sessions(), names);
                    judge_all(
                        &mut out,
                        &answered,
                        &answers,
                        Judge {
                            identities: &identities,
                            ..judge
                        },
                    );
                }
            }
            Err(mut missed) => out.missed(&mut missed),
        }
    }
    out
}

/// The mark on each cell of one flow: `other-identity`, `public`,
/// `seen-only-as` or `check`.
///
/// A `same` of a session other than the reference is marked (module docs
/// of `teapot_api::commands::authz_compare`); when anonymous got the same
/// answer too, every such cell is `public`. A cell with the reason
/// `other-identity` is marked so whatever its class (bn-28z2).
///
/// bn-10kq: the rule is `teapot_core::authz::surprise`, which `authz
/// matrix` applies for its `surprising` flag, so the two never disagree on
/// which cells are marked. bn-32pm: with `seen_in`, the site map's
/// sessions seen for the shape (what the matrix reads), the code is the
/// one the matrix shows: `public`, `seen-only-as` or `check`.
#[must_use]
pub fn notes(
    reference: Option<&SessionRef>,
    cells: &[Cell],
    seen_in: Option<&[String]>,
) -> Vec<Option<teapot_core::authz::Surprise>> {
    let anon_same = cells
        .iter()
        .any(|c| c.session == teapot_core::session::ANON && c.class == "same");
    cells
        .iter()
        .map(|c| {
            teapot_core::authz::surprise(&teapot_core::authz::CellFacts {
                session: &c.session,
                class: c.class,
                reference: reference.map(SessionRef::as_str),
                anon_same,
                seen_in,
                other_identity: c.reason.as_deref() == Some(reasons::OTHER_IDENTITY),
                identity_partial: c.identity_partial,
                owner_evidence: c.reason.as_deref() == Some(reasons::OWNER_EVIDENCE),
            })
        })
        .collect()
}

/// Writes result rows through the store writer.
#[derive(Debug, Clone)]
pub struct StoreSink {
    writer: crate::capture::EvidenceWriter,
}

impl StoreSink {
    /// A sink over the engine's capture (`ctx.capture`).
    #[must_use]
    pub const fn new(capture: CaptureHandle) -> Self {
        Self {
            writer: crate::capture::EvidenceWriter::new(capture),
        }
    }

    /// Completes real store I/O at the virtual lab's calling thread, preserving
    /// the lab's timing for the retry policy.
    #[doc(hidden)]
    #[must_use]
    pub const fn with_simulated_scheduler(mut self) -> Self {
        self.writer.use_simulated_scheduler();
        self
    }

    /// Writes `rows`. The job's own row is written already (`Jobs::start`);
    /// should it be missing, the write is tried once more after
    /// [`ROW_GUARD_WAIT`].
    ///
    /// # Errors
    ///
    /// The writer's error, as text (capture not running, the job's row
    /// not written).
    pub async fn write(&self, cx: &Cx, rows: Vec<NewResult>) -> Result<usize, String> {
        if rows.is_empty() {
            return Ok(0);
        }
        let rows = Arc::new(rows);
        for last in [false, true] {
            let batch = Arc::clone(&rows);
            let done = self
                .writer
                .write(cx, move |conn| {
                    teapot_store::writer::WriterJobOutcome::no_flow_change(
                        teapot_store::authz::insert(conn, &batch),
                    )
                })
                .await
                .map_err(|e| e.to_string())?;
            match done {
                Ok(n) => return Ok(n),
                Err(InsertError::JobNotRecorded(_)) if !last => {
                    tracing::warn!("authz compare: the job's row is missing; trying once more");
                    asupersync::time::sleep(cx.now(), ROW_GUARD_WAIT).await;
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        Err("the job's row was not written".to_owned())
    }
}

/// What [`run`] did.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RunOutcome {
    /// One per target, in order: the targets not reached have none.
    pub flows: Vec<FlowOutcome>,
    /// Requests written.
    pub sent: u64,
    /// Rows written to `authz_results`.
    pub stored: u64,
    /// Rows that could not be written (the log says why).
    pub unstored: u64,
    /// The job ended before all targets were done.
    pub ended: Option<JobEnded>,
}

/// The rows of one flow (bn-3twn: the scan's `authz.idor` stores its cells
/// the same way, under the scan's job).
pub(crate) fn rows_of(
    job: &JobRef,
    target: &Target,
    flow: &FlowOutcome,
    clock: &SharedClock,
) -> Vec<NewResult> {
    let at = clock.now_utc();
    flow.cells
        .iter()
        .map(|c| NewResult {
            job: job.id().0,
            shape_key: target.shape_key.clone(),
            flow: Some(target.flow.0),
            session: c.session.clone(),
            class: c.class.to_owned(),
            status: c.status,
            length: c.length,
            similarity: c.similarity,
            reason: c.reason.clone(),
            identity_partial: c.identity_partial,
            candidate_flow: c.candidate.map(|f| f.0),
            reference_flows: flow.references.iter().map(|f| f.0).collect(),
            at,
        })
        .collect()
}

/// The job loop (module docs): every target in order; each flow's rows are
/// stored once it is done. After the job ended, the targets left get
/// `skipped` (`job-ended`) cells and nothing more is sent.
#[allow(
    clippy::too_many_arguments,
    reason = "the job, its sender, its targets, its sink and its clock"
)]
pub async fn run<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &CompareEnv<'_, R, D>,
    job: &JobRef,
    targets: &[Target],
    candidates: &[SessionRef],
    sink: Option<&StoreSink>,
    clock: &SharedClock,
) -> RunOutcome {
    let mut out = RunOutcome::default();
    for target in targets {
        let flow = if let Some(ended) = out.ended.clone() {
            let reference = target.reference.as_ref();
            FlowOutcome {
                references: Vec::new(),
                cells: candidates
                    .iter()
                    .filter(|c| reference != Some(*c))
                    .map(|c| Cell::skipped(c.as_str().to_owned(), reasons::JOB_ENDED))
                    .collect(),
                sent: 0,
                ended: Some(ended),
                confirmed: false,
                lost: Vec::new(),
            }
        } else {
            // Boxed: one flow's sends make a large future.
            Box::pin(compare_flow(cx, env, job, target, candidates)).await
        };
        out.sent += flow.sent;
        if out.ended.is_none() {
            out.ended.clone_from(&flow.ended);
        }
        if let Some(sink) = sink {
            // The flows the rows name are readable first.
            env.sender.committed().await;
            let rows = rows_of(job, target, &flow, clock);
            let n = rows.len() as u64;
            match sink.write(cx, rows).await {
                Ok(written) => out.stored += written as u64,
                Err(error) => {
                    tracing::warn!(job = job.id().0, flow = target.flow.0, %error, "authz compare: result rows not stored");
                    out.unstored += n;
                }
            }
        }
        out.flows.push(flow);
    }
    out
}

/// One judged cell from answers given as (status, content type, body):
/// the owner `alice`'s references and `bob`'s candidate, with `identities`
/// (for the scan's tests, review cr-2htawl of bn-28z2).
#[cfg(test)]
pub(crate) fn judged_for_test(
    references: &[(u16, &str, &[u8])],
    candidate: (u16, &str, &[u8]),
    identities: &identity::Identities,
) -> Cell {
    judged_as_for_test("bob", references, candidate, identities)
}

/// [`judged_for_test`] with the candidate session `session`.
#[cfg(test)]
pub(crate) fn judged_as_for_test(
    session: &str,
    references: &[(u16, &str, &[u8])],
    candidate: (u16, &str, &[u8]),
    identities: &identity::Identities,
) -> Cell {
    let answer = |(status, kind, body): (u16, &str, &[u8])| {
        let mut headers = Headers::default();
        headers.push("content-type", kind);
        Answer {
            flow: None,
            status: Some(status),
            length: Some(body.len() as u64),
            headers,
            body: body.to_vec(),
            complete: true,
            blocked: None,
            logged_out: None,
        }
    };
    let refs: Vec<Answer> = references.iter().copied().map(answer).collect();
    judged(
        session.to_owned(),
        &refs,
        &answer(candidate),
        Judge {
            matcher: Matcher::bundled(),
            same_similarity: teapot_core::authz::DEFAULT_SAME_SIMILARITY,
            identities,
            reference: "alice",
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cell(session: &str, class: &'static str) -> Cell {
        Cell {
            session: session.to_owned(),
            class,
            reason: None,
            status: Some(200),
            length: Some(10),
            similarity: None,
            masked: true,
            identity_partial: false,
            owner: None,
            candidate: None,
        }
    }

    #[test]
    fn a_same_of_another_session_is_marked_and_anonymous_same_makes_it_public() {
        use teapot_core::authz::Surprise;
        let bob = SessionRef::parse("bob").expect("name");
        let cells = [
            cell("alice", "same"),
            cell("anon", "denied"),
            cell("admin", "different"),
        ];
        let marked = notes(Some(&bob), &cells, None);
        assert_eq!(marked, vec![Some(Surprise::Check), None, None]);
        // bn-32pm: seen only in bob's traffic: the matrix's `seen-only-as`.
        let seen = ["bob".to_owned()];
        let marked = notes(Some(&bob), &cells, Some(&seen));
        assert_eq!(marked, vec![Some(Surprise::SeenOnlyAs), None, None]);
        let public = notes(
            Some(&bob),
            &[cell("alice", "same"), cell("anon", "same")],
            Some(&seen),
        );
        assert!(public.iter().all(|n| *n == Some(Surprise::Public)));
        // bn-28z2: another session's identity in a `different` answer.
        let mut leak = cell("admin", "different");
        leak.reason = Some(reasons::OTHER_IDENTITY.to_owned());
        let marked = notes(Some(&bob), &[leak], None);
        assert_eq!(marked, vec![Some(Surprise::OtherIdentity)]);
    }

    #[test]
    fn units_are_two_references_and_one_per_other_session() {
        let alice = SessionRef::parse("alice").expect("name");
        let bob = SessionRef::parse("bob").expect("name");
        let mut target = Target {
            flow: FlowId(1),
            shape_key: "s1-x".to_owned(),
            method: "GET".to_owned(),
            path: "/".to_owned(),
            reference: Some(bob.clone()),
            request: Ok((
                Message::Raw(Vec::new()),
                Destination {
                    scheme: teapot_core::flow::Scheme::Http,
                    host: "127.0.0.1".to_owned(),
                    port: 80,
                },
            )),
        };
        assert_eq!(target.units(&[alice.clone(), bob, SessionRef::Anon]), 4);
        target.reference = None;
        assert_eq!(target.units(&[alice]), 0);
    }

    /// The testbed's record of `user` at `step` as an answer.
    fn record_answer(user: &str, step: u64, status: u16) -> Answer {
        let (body, date) =
            teapot_testbed::endpoints::app::race::record(user, step).expect("a record");
        let mut headers = Headers::default();
        headers.push("content-type", "application/json");
        headers.push("date", date.as_bytes());
        let body = body.to_string().into_bytes();
        Answer {
            flow: None,
            status: Some(status),
            length: Some(body.len() as u64),
            headers,
            body,
            complete: true,
            blocked: None,
            logged_out: None,
        }
    }

    #[test]
    fn a_small_difference_with_the_same_status_is_confirmed_and_a_refusal_is_not() {
        let matcher = Matcher::bundled();
        let refs: Vec<Answer> = (0..3).map(|s| record_answer("alice", s, 200)).collect();
        // `ref` agreed by luck in the references (bn-22hg's row).
        assert!(small_difference(
            &refs,
            &record_answer("alice", 3, 200),
            matcher
        ));
        // Another status is never confirmed.
        assert!(!small_difference(
            &refs,
            &record_answer("alice", 3, 403),
            matcher
        ));
        // The same answer is not a difference.
        assert!(!small_difference(
            &refs,
            &record_answer("alice", 2, 200),
            matcher
        ));
        // The judge with the confirming answer: same for alice, not for bob.
        let mut four = refs;
        four.push(record_answer("alice", 4, 200));
        let none = identity::Identities::default();
        let judge = Judge {
            matcher,
            same_similarity: 0.95,
            identities: &none,
            reference: "alice",
        };
        let same = judged(
            "bob".to_owned(),
            &four,
            &record_answer("alice", 3, 200),
            judge,
        );
        assert_eq!(same.class, "same");
        let other = judged(
            "bob".to_owned(),
            &four,
            &record_answer("bob", 3, 200),
            judge,
        );
        assert_eq!(other.class, "different");
    }

    /// A JSON answer with `body`, for the identity tests.
    fn json_answer(status: u16, body: Vec<u8>, complete: bool, blocked: Option<Blocked>) -> Answer {
        let mut headers = Headers::default();
        headers.push("content-type", "application/json");
        Answer {
            flow: None,
            status: Some(status),
            length: Some(body.len() as u64),
            headers,
            body,
            complete,
            blocked,
            logged_out: None,
        }
    }

    /// Review cr-uxh733 of bn-28z2: every judged path stores the whole
    /// identity pass. A challenge the pipeline judged, and a 403, whose
    /// body fills the match cap with bob's longer value before alice's are
    /// flagged `identity_partial` (the cap hid the leak) beside their own
    /// reason, as is a denial whose capture was cut; a leak in the part read
    /// is `other-identity`. The class stays, and each is surprising.
    #[test]
    fn a_cut_identity_pass_is_stored_on_a_challenge_and_a_denial() {
        use teapot_core::authz::{Identity, Surprise};
        let answer = json_answer;
        let reference = br#"{"email":"alice@shop.test","orders":[1001,1002]}"#.to_vec();
        let refs: Vec<Answer> = (0..2)
            .map(|_| answer(200, reference.clone(), true, None))
            .collect();
        let ids: identity::Identities = Arc::new(BTreeMap::from([
            (
                "alice".to_owned(),
                Identity::of(["alice@shop.test"], Vec::<&str>::new()),
            ),
            (
                "bob".to_owned(),
                Identity::of(["bobby.tables@shop.test"], Vec::<&str>::new()),
            ),
        ]));
        let judge = Judge {
            matcher: Matcher::bundled(),
            same_similarity: 0.95,
            identities: &ids,
            reference: "alice",
        };
        let challenge = || {
            Some(Blocked::Challenge {
                vendor: "cloudflare".to_owned(),
                signature: "test".to_owned(),
            })
        };
        let mut capped = String::from(r#"{"error":"forbidden","seen":""#);
        capped.push_str(&"bobby.tables@shop.test ".repeat(teapot_core::authz::identity::MAX_HITS));
        capped.push_str(r#"","owner":"alice@shop.test"}"#);
        let capped = capped.into_bytes();
        let leaky = br#"{"error":"forbidden","owner":"alice@shop.test"}"#.to_vec();
        let plain = br#"{"error":"forbidden"}"#.to_vec();
        let owner = SessionRef::parse("alice").expect("name");
        // Review cr-2htawl (round 20): a cut pass keeps the path's own
        // reason and sets the flag beside it.
        for (what, candidate, class, reason, partial) in [
            (
                "capped challenge",
                answer(403, capped.clone(), true, challenge()),
                "blocked",
                "challenge",
                true,
            ),
            (
                "capped 403",
                answer(403, capped, true, None),
                "denied",
                "forbidden",
                true,
            ),
            (
                "cut 403",
                answer(403, plain.clone(), false, None),
                "denied",
                "forbidden",
                true,
            ),
            (
                "cut 403 with a leak read",
                answer(403, leaky.clone(), false, None),
                "denied",
                reasons::OTHER_IDENTITY,
                true,
            ),
            (
                "leaky challenge",
                answer(403, leaky, true, challenge()),
                "blocked",
                reasons::OTHER_IDENTITY,
                false,
            ),
        ] {
            let cell = judged("bob".to_owned(), &refs, &candidate, judge);
            assert_eq!(cell.class, class, "{what}");
            assert_eq!(cell.reason.as_deref(), Some(reason), "{what}");
            assert_eq!(cell.identity_partial, partial, "{what}");
            let flagged = notes(Some(&owner), std::slice::from_ref(&cell), None);
            let expected = if reason == reasons::OTHER_IDENTITY {
                Surprise::OtherIdentity
            } else {
                Surprise::IdentityPartial
            };
            assert_eq!(flagged, vec![Some(expected)], "{what}");
        }
        // The controls: a whole challenge and a whole 403 with no identity
        // keep their own reasons and are not surprising.
        for (candidate, class, reason) in [
            (
                answer(403, plain.clone(), true, challenge()),
                "blocked",
                "challenge",
            ),
            (answer(403, plain, true, None), "denied", "forbidden"),
        ] {
            let cell = judged("bob".to_owned(), &refs, &candidate, judge);
            assert_eq!((cell.class, cell.reason.as_deref()), (class, Some(reason)));
            assert_eq!(notes(Some(&owner), &[cell], None), vec![None]);
        }
    }

    #[test]
    fn the_compare_sending_is_what_authz_compare_always_did() {
        let how = Sending::compare();
        assert_eq!(how.origin, Origin::Replay);
        assert_eq!(how.tags, [TAG]);
        assert_eq!(how.reference_count(), 2);
        assert!(!how.confirm);
        let most = Sending {
            references: 100,
            ..Sending::compare()
        };
        assert_eq!(
            most.reference_count() as usize,
            teapot_core::baseline::MAX_SAMPLES - 1,
            "room for the confirming sample"
        );
    }

    #[test]
    fn methods_get_sends_only_get_and_head() {
        assert!(is_safe_method("GET") && is_safe_method("head"));
        assert!(!is_safe_method("POST") && !is_safe_method("DELETE"));
    }

    #[test]
    fn shown_text_is_clipped_and_otherwise_kept() {
        assert_eq!(shown("/a\u{1b}[31m", 200), "/a\u{1b}[31m");
        assert_eq!(shown(&"x".repeat(300), 5), "xxxxx...");
    }
}
