//! The race engine (plan 9.9): HTTP/1 last-byte synchronisation.
//!
//! [`race`] sends N requests so that the server gets them at the same
//! moment: it opens N connections, writes every request except its last
//! byte, and only when all N are staged writes the N last bytes together.
//! Owner: bn-ubh3 (M5, notes/m5-layout.md). The command is bn-31fz's
//! (`flows race`, job kind [`JOB_KIND`]); the HTTP/2 single packet is M6.
//!
//! # What happens, in order
//!
//! 1. **Shape.** 2 to [`MAX_RACE`] requests, all to one host (scheme, name
//!    and port): the race holds that host, so a race across hosts is N
//!    races. Anything else is refused ([`RaceError::Size`],
//!    [`RaceError::MixedHosts`]).
//! 2. **Every check, nothing spent** (`SessionSend::check_held`): the
//!    session applied, the stop path, the window, the scope and the pass,
//!    for every request. A refusal on any one refuses the race whole.
//! 3. **All units, or none.** One reservation of N units
//!    (`Allocator::reserve(Draw::units(N))`, in the job): with fewer than N
//!    left the race is refused with both numbers
//!    ([`RaceError::Units`]) and nothing is dialled. A pass with no
//!    `requests` ceiling hands N units that spend nothing; they still count
//!    in the job's `units`.
//! 4. **The host, exclusively.** The race takes the host the way a timing
//!    lane does (`JobRef::timing_lane`): it drains what is in flight to the
//!    host and holds every other request of every job to it until the race
//!    is over. Then it admits all N requests as one group
//!    (`TimingLane::admit_group`): the job's request budget (room for N or
//!    refused whole), its checks, ONE turn at the host's rate for the whole
//!    group, and N slots of `[jobs] max-concurrency` at once. The host's own
//!    `concurrency` does not apply (the exclusive hold keeps everyone else
//!    away; N at once is the point). Every release path drops the lane.
//! 5. **Connect, stage, release** (`replay::hold`). Each request runs the
//!    replay client's one exchange (no second HTTP client) with a place in a
//!    rendezvous: connect (the gate asks about every address and name),
//!    wait for all N connections, write all but the last byte of the head
//!    (`\n` of the blank line: a server that acts on the head alone is
//!    held too; the body goes with the release, up to
//!    `replay::send::RELEASE_TAIL_MAX`, above which the body's last byte is
//!    the held one), wait for all N, then write the last bytes. All N
//!    exchanges are polled by this one
//!    task, so the N last-byte writes happen in one poll with no other task
//!    between them. The release time and the first response byte of every
//!    request are read off the engine clock ([`RaceItem`]); their spread is
//!    [`RaceResult::release_spread_ns`], so a caller can tell whether the
//!    race was tight.
//! 6. **Ends.** Any stop (`jobs stop`, `teapot stop`, a revoked pass, the
//!    end of the window) or any failure before the release (a refused
//!    connection, a connection that closed, a timeout) aborts the race:
//!    every connection is closed with its last byte unwritten, so the
//!    server never sees a complete request ([`ItemState::Withheld`]).
//!
//! # Outcomes
//!
//! A request whose last byte was written and whose answer never came is
//! [`ItemState::OutcomeUnknown`]: the server may have acted. It is stored as
//! a flow like every job send (origin `race`, `flows.job` the job's id, the
//! tag `outcome-unknown`) and never sent again: no retry rule, no re-login,
//! no redirect is followed. A request held and never completed is stored
//! with the tag `race-withheld` and is certain not to have been acted on.
//!
//! # Not done here
//!
//! No CSRF source fetch (it would be a request outside the reserved units:
//! a race sends its requests as given, with the session's cookies and
//! headers applied). `--macro` earlier steps' units are the command's to
//! reserve. `--once` and the `race-condition` finding are the command's, on
//! [`RaceResult::successes`] and [`RaceResult::groups`].
//!
//! # For HTTP/2 (M6)
//!
//! One connection carrying N streams is one slot and one `staged` point,
//! and the release is one write of N completed frames. `replay::hold` is
//! the seam; `race` keeps its shape and takes a sender that builds N
//! streams on one connection.

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use serde::Serialize;
use teapot_api::registry::{CommandError, ErrorClass, Failure};
use teapot_core::flow::{Destination, FlowId, Origin};

pub use teapot_core::flow::RaceProtocol;

use crate::allocator::{AllocError, Allocator, Draw};
use crate::jobs::lanes::HostKey;
use crate::jobs::{Admission, AdmitError, GroupError, JobRef, RequestTarget};
use crate::replay::hold::{self, Phase, Rendezvous};
use crate::replay::{Outcome, SendError};
use crate::sessions::{
    CheckedSend, SendOptions, SessionRequest, SessionSend, SessionSendError, SessionSent,
};
use crate::stop::WorkKind;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// The job kind of a race (`jobs list`).
pub const JOB_KIND: &str = "race";

/// The most requests one race sends.
pub const MAX_RACE: usize = 100;

/// The fewest: one request is not a race.
pub const MIN_RACE: usize = 2;

/// The requests to race, and how to name the job's work.
#[derive(Debug, Clone)]
pub struct RaceSpec {
    /// The N requests, in order. Each is sent as given, with its session
    /// applied. The race sets what makes them a race's: origin `race`, the
    /// job, no redirects followed, no retry.
    pub requests: Vec<SessionRequest>,
    /// A short label for the stop path and `jobs list` (`race of flow
    /// 412`). Never captured bytes.
    pub label: String,
    /// The transport procedure. Constructors default to HTTP/1.
    pub protocol: RaceProtocol,
}

impl RaceSpec {
    /// `n` copies of `request`.
    #[must_use]
    pub fn copies(request: &SessionRequest, n: usize, label: impl Into<String>) -> Self {
        Self {
            requests: vec![request.clone(); n],
            label: label.into(),
            protocol: RaceProtocol::default(),
        }
    }

    /// Different requests raced against each other (`--with`).
    #[must_use]
    pub fn of(requests: Vec<SessionRequest>, label: impl Into<String>) -> Self {
        Self {
            requests,
            label: label.into(),
            protocol: RaceProtocol::default(),
        }
    }
}

/// A race that was not run: nothing was written, no connection was opened
/// (except [`RaceError::Group`] and [`RaceError::Job`] after the host was
/// being held, which open none either).
#[derive(Debug, thiserror::Error)]
pub enum RaceError {
    /// Fewer than [`MIN_RACE`] or more than [`MAX_RACE`] requests.
    #[error("a race needs {min} to {max} requests; {asked} were asked for; nothing was sent")]
    Size {
        /// The requests asked for.
        asked: usize,
        /// [`MIN_RACE`].
        min: usize,
        /// [`MAX_RACE`].
        max: usize,
    },
    /// The requests do not all go to one host.
    #[error(
        "a race holds one host, and its requests go to {first} and {other}; race each host apart; nothing was sent"
    )]
    MixedHosts {
        /// The first request's host.
        first: String,
        /// A request that goes elsewhere.
        other: String,
    },
    /// A check refused request `index` (scope, pass, window, stop, session).
    #[error("request {} of the race was refused: {error}", .index + 1)]
    Refused {
        /// Which request (0 based).
        index: usize,
        /// The check's refusal.
        error: SessionSendError,
    },
    /// The pass has fewer units than the race needs, or the allocator
    /// refused them.
    #[error(
        "the race needs {wanted} request units and {} ({error}); the race was refused whole and nothing was sent",
        units_left(.left.as_ref())
    )]
    Units {
        /// The units the race needs.
        wanted: u64,
        /// The units left, when the pass counts them.
        left: Option<u64>,
        /// Why the reservation failed.
        error: AllocError,
    },
    /// The job cannot take the race: it ended, or its host is stopped.
    #[error(transparent)]
    Job(#[from] AdmitError),
    /// The group was not admitted (budget, concurrency cap, lane).
    #[error(transparent)]
    Group(#[from] GroupError),
}

impl RaceError {
    /// The stable reason.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Size { .. } => "race-size",
            Self::MixedHosts { .. } => "race-mixed-hosts",
            Self::Refused { error, .. } => reason_of(error),
            Self::Units { error, .. } => error.reason(),
            Self::Job(_) | Self::Group(GroupError::Probe(_)) => "job-ended",
            Self::Group(GroupError::Budget { .. }) => "race-over-budget",
            Self::Group(GroupError::Concurrency { .. }) => "race-over-concurrency",
        }
    }
}

/// What the pass has left, in words.
fn units_left(left: Option<&u64>) -> String {
    left.map_or_else(
        || "the pass's units could not be counted".to_owned(),
        |left| format!("the pass has {left} left"),
    )
}

fn reason_of(error: &SessionSendError) -> &'static str {
    reason_of_command(&CommandError::from(error))
}

impl From<&RaceError> for CommandError {
    /// Exit 4 for every refusal (the checks, the units, the budget, the
    /// host), exit 1 for a race that cannot be shaped, exit 2 never.
    fn from(error: &RaceError) -> Self {
        match error {
            RaceError::Size { .. } => Self::usage("race-size", error.to_string()),
            RaceError::MixedHosts { .. } => Self::usage("race-mixed-hosts", error.to_string()),
            RaceError::Refused { error: inner, .. } => {
                let inner = Self::from(inner);
                let mut out =
                    Self::new(inner.class(), reason_of_command(&inner), error.to_string());
                if let Some(fix) = inner.fix() {
                    out = out.with_fix(fix);
                }
                out
            }
            RaceError::Units { error: alloc, .. } => {
                let mut out = Self::new(alloc.class(), alloc.reason(), error.to_string());
                if let Some(fix) = alloc.fix() {
                    out = out.with_fix(fix);
                }
                out
            }
            RaceError::Job(_) | RaceError::Group(GroupError::Probe(_)) => {
                Self::new(ErrorClass::Refused, "job-ended", error.to_string())
            }
            // No fix command: the command (bn-31fz) knows its own flags and
            // names them (`--max-requests`, `[jobs] max-concurrency`).
            RaceError::Group(GroupError::Budget { .. }) => {
                Self::new(ErrorClass::Refused, "race-over-budget", error.to_string())
            }
            RaceError::Group(GroupError::Concurrency { .. }) => Self::new(
                ErrorClass::Refused,
                "race-over-concurrency",
                error.to_string(),
            ),
        }
    }
}

impl From<RaceError> for CommandError {
    fn from(error: RaceError) -> Self {
        Self::from(&error)
    }
}

/// The reason of a command error as a static string the race can pass on
/// (the kebab reasons the checks use are fixed codes; anything unexpected
/// reads `refused`).
fn reason_of_command(error: &CommandError) -> &'static str {
    const KNOWN: &[&str] = &[
        "out-of-scope",
        "pass-required",
        "ceiling-reached",
        "session-paused",
        "session-unknown",
        "session-raw",
        "body-incomplete",
        "request-unsendable",
        "destination-unusable",
        "window-too-short",
        "expired",
        "revoked",
        "pass-stop",
        "address-not-listed",
        "port-not-listed",
        "name-not-listed",
        "name-required",
    ];
    KNOWN
        .iter()
        .find(|known| **known == error.reason())
        .copied()
        .unwrap_or("refused")
}

/// How one request of a race ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ItemState {
    /// The last byte was written and a whole response was read.
    Answered,
    /// The last byte was written (or the request was written whole) and no
    /// complete answer came: the server may have acted. Never retried.
    OutcomeUnknown,
    /// The race ended before the release: the request was held, its last
    /// byte never written, the server did nothing.
    Withheld,
    /// A stop cut it. When [`RaceItem::released_at_ns`] is `None` the last
    /// byte was never written.
    Stopped,
    /// A check refused its connection (the address, the name): nothing of
    /// it was written.
    Refused,
    /// Its connection could not be made: nothing of it was written.
    Failed,
}

/// One request of a race, as the caller reports it. All times are the
/// engine clock's monotonic reading in nanoseconds (virtual time in the
/// lab).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RaceItem {
    /// Which request (0 based, the order of [`RaceSpec::requests`]).
    pub index: usize,
    /// How it ended.
    pub state: ItemState,
    /// Its flow, when something of it was recorded.
    pub flow: Option<FlowId>,
    /// The response status, when a final response head arrived.
    pub status: Option<u16>,
    /// Response body bytes read, when a response head arrived.
    pub length: Option<u64>,
    /// When its last byte was written; `None` when it never was.
    pub released_at_ns: Option<u64>,
    /// When the first response byte was read.
    pub first_byte_at_ns: Option<u64>,
    /// First response byte less release, when both are known.
    pub answer_after_ns: Option<u64>,
    /// The step of the race's task when the last byte was written. Equal
    /// steps on every request mean all the last bytes were written in one
    /// poll, with no other task between them.
    pub release_step: Option<u64>,
    /// Request bytes written.
    pub sent_bytes: u64,
    /// The response was a challenge, not an answer to compare.
    pub blocked: bool,
    /// Why, for every state but [`ItemState::Answered`].
    pub reason: Option<String>,
}

/// Responses grouped as the plan's table does ("19 x 409, 1 x 200").
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResponseGroup {
    /// How the requests of the group ended.
    pub state: ItemState,
    /// Their status.
    pub status: Option<u16>,
    /// Their response body length.
    pub length: Option<u64>,
    /// How many.
    pub count: usize,
    /// Their flows, in request order.
    pub flows: Vec<FlowId>,
}

/// How the race as a whole ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "end", rename_all = "kebab-case")]
pub enum RaceEnd {
    /// Every last byte was written together.
    Released,
    /// A stop reached the race before the release; no last byte was
    /// written.
    Stopped {
        /// The stop's reason.
        reason: String,
    },
    /// The race was given up before the release (a refused or failed
    /// connection, a connection that closed, a timeout); no last byte was
    /// written.
    Aborted {
        /// Why.
        reason: String,
    },
}

/// The result of a race that ran (or was aborted after it opened
/// connections): JSON-ready, for the command to print.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RaceResult {
    /// The transport procedure used.
    pub protocol: RaceProtocol,
    /// The job it ran in.
    pub job: u64,
    /// The host it held (`scheme://host:port`).
    pub host: String,
    /// The requests asked for.
    pub requested: usize,
    /// How it ended.
    #[serde(flatten)]
    pub end: RaceEnd,
    /// One entry per request, in request order.
    pub items: Vec<RaceItem>,
    /// Requests whose last byte was written.
    pub released: usize,
    /// The engine's time at the release, once released.
    pub release_at_ns: Option<u64>,
    /// Latest last-byte write less earliest, over the released requests:
    /// how tight the race was. In the lab it is 0 (one poll, no time
    /// between).
    pub release_spread_ns: Option<u64>,
    /// Latest `release_step` less earliest: 0 when every last byte was
    /// written in one poll of the race's task (what the engine does).
    pub release_steps_apart: Option<u64>,
    /// Requests of a relayed client to this host that went through while it
    /// was held (they are never held): a nonzero count means other traffic
    /// may have disturbed the race.
    pub relayed_during: u64,
    /// Request units reserved for the race.
    pub units: u64,
}

impl RaceResult {
    /// The answered requests whose status is 2xx (`--once` without
    /// `--success`).
    #[must_use]
    pub fn successes(&self) -> usize {
        self.items
            .iter()
            .filter(|i| {
                i.state == ItemState::Answered && i.status.is_some_and(|s| (200..300).contains(&s))
            })
            .count()
    }

    /// The responses grouped by outcome, status and body length, the
    /// largest group last (so an anomaly reads first): "19 x 409, 1 x 200".
    #[must_use]
    pub fn groups(&self) -> Vec<ResponseGroup> {
        let mut by: BTreeMap<(ItemState, Option<u16>, Option<u64>), ResponseGroup> =
            BTreeMap::new();
        for item in &self.items {
            let group = by
                .entry((item.state, item.status, item.length))
                .or_insert_with(|| ResponseGroup {
                    state: item.state,
                    status: item.status,
                    length: item.length,
                    count: 0,
                    flows: Vec::new(),
                });
            group.count += 1;
            group.flows.extend(item.flow);
        }
        let mut groups: Vec<ResponseGroup> = by.into_values().collect();
        groups.sort_by_key(|g| g.count);
        groups
    }
}

/// The host a send goes to, as the limiter keys it.
fn host_of(destination: &Destination) -> HostKey {
    HostKey::new(
        destination.scheme.as_str(),
        &destination.host,
        destination.port,
    )
}

/// Runs the race (module docs).
///
/// `job` is the running job of kind [`JOB_KIND`] the command started;
/// `allocator` is the engine's (`Jobs::allocator`). The job is not ended:
/// the command finishes it with the result.
///
/// # Errors
///
/// [`RaceError`]: nothing was written. A race that opened connections and
/// was then aborted is an `Ok` result whose [`RaceResult::end`] says so.
pub async fn race<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    sender: &SessionSend<R, D>,
    allocator: &Allocator,
    job: &JobRef,
    spec: RaceSpec,
) -> Result<RaceResult, RaceError> {
    let RaceSpec {
        requests, label, ..
    } = spec;
    let n = requests.len();
    if !(MIN_RACE..=MAX_RACE).contains(&n) {
        return Err(RaceError::Size {
            asked: n,
            min: MIN_RACE,
            max: MAX_RACE,
        });
    }
    let first = host_of(&requests[0].send.destination);
    if let Some(other) = requests
        .iter()
        .map(|r| host_of(&r.send.destination))
        .find(|k| *k != first)
    {
        return Err(RaceError::MixedHosts {
            first: first.to_string(),
            other: other.to_string(),
        });
    }
    let wanted = u32::try_from(n).unwrap_or(u32::MAX);
    if wanted > job.max_group() {
        return Err(GroupError::Concurrency {
            wanted,
            most: job.max_group(),
        }
        .into());
    }
    // Every check of every request first; nothing is reserved or spent.
    let checked = check_all(sender, job, requests, &label)?;
    // All N units, or the race is refused whole.
    let mut units = allocator
        .reserve(cx, Draw::units(n as u64).in_job(job.id()))
        .await
        .map_err(|error| RaceError::Units {
            wanted: n as u64,
            left: allocator.left(),
            error,
        })?;
    // The host, exclusively, then all N admissions as one group.
    let destination = &checked[0].send().destination;
    let target = RequestTarget::new(
        destination.scheme.as_str(),
        destination.host.clone(),
        destination.port,
    );
    let span = sender.replay().settings().time.needed() + hold::CONNECT_WAIT + hold::STAGE_WAIT;
    let lane = job.timing_lane(cx, label.clone(), &target, span).await?;
    let relayed_before = lane.relayed_seen();
    let (admissions, slot) = lane.admit_group(cx, label.clone(), wanted).await?;
    // Connect, stage, release.
    let rendezvous = Rendezvous::new(n, sender.replay().clock().clone());
    let mut runs: Vec<Run<'_>> = Vec::with_capacity(n);
    for send in checked {
        let prepared = send.into_prepared(units.split(1), rendezvous.slot());
        runs.push(Box::pin(sender.send_prepared(cx, prepared)));
    }
    drop(units);
    let outputs = together(cx, runs, &rendezvous).await;
    let relayed_during = lane.relayed_seen().saturating_sub(relayed_before);
    let result = settle(
        job,
        &first,
        &rendezvous,
        admissions,
        outputs,
        relayed_during,
        n,
    );
    if result.released > 0 {
        slot.sent();
    } else {
        drop(slot);
    }
    lane.release();
    Ok(result)
}

/// One request's run: its exchange, in a rendezvous.
type Run<'a> = Pin<Box<dyn Future<Output = Result<SessionSent, SessionSendError>> + Send + 'a>>;

/// Sets what makes a request a race's and checks it (module docs, step 2).
fn check_all<R: Resolve + 'static, D: Dial>(
    sender: &SessionSend<R, D>,
    job: &JobRef,
    requests: Vec<SessionRequest>,
    label: &str,
) -> Result<Vec<CheckedSend>, RaceError> {
    let n = requests.len();
    let mut checked = Vec::with_capacity(n);
    for (index, mut request) in requests.into_iter().enumerate() {
        request.send.origin = Origin::Race;
        request.send.kind = WorkKind::Job;
        request.send.job = Some(job.id());
        // A raced request is never followed and never retried.
        request.send.follow = 0;
        request.send.keep_answer = true;
        request.send.label = format!("{label} ({} of {n})", index + 1);
        request.options = SendOptions {
            retry_unknown_once: false,
            job: None,
            ..request.options
        };
        checked.push(
            sender
                .check_held(request)
                .map_err(|error| RaceError::Refused { index, error })?,
        );
    }
    Ok(checked)
}

/// Polls every run in this one task until all are done. When the
/// rendezvous changes phase during a poll (the release), every run is
/// polled again at once, so the last bytes of all N are written in one
/// poll of this task, with no other task between them.
async fn together<T>(
    cx: &Cx,
    mut runs: Vec<Pin<Box<dyn Future<Output = T> + Send + '_>>>,
    rendezvous: &Rendezvous,
) -> Vec<T> {
    let mut outputs: Vec<Option<T>> = runs.iter().map(|_| None).collect();
    poll_fn(|task| {
        rendezvous.next_step();
        // The task running the race was cancelled (a job region ends it):
        // nothing more is written, and every run ends.
        if cx.is_cancel_requested() {
            rendezvous.abort("the race was cancelled");
        }
        loop {
            let epoch = rendezvous.epoch();
            for (run, out) in runs.iter_mut().zip(outputs.iter_mut()) {
                if out.is_none()
                    && let Poll::Ready(done) = run.as_mut().poll(task)
                {
                    *out = Some(done);
                }
            }
            if outputs.iter().all(Option::is_some) {
                return Poll::Ready(());
            }
            if rendezvous.epoch() == epoch {
                return Poll::Pending;
            }
        }
    })
    .await;
    outputs.into_iter().flatten().collect()
}

fn ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// Settles every admission and builds the result.
fn settle(
    job: &JobRef,
    host: &HostKey,
    rendezvous: &Rendezvous,
    admissions: Vec<Admission>,
    outputs: Vec<Result<SessionSent, SessionSendError>>,
    relayed_during: u64,
    n: usize,
) -> RaceResult {
    let mut items = Vec::with_capacity(n);
    for (index, (admission, output)) in admissions.into_iter().zip(outputs).enumerate() {
        let item = item_of(job, host, index, admission, output);
        items.push(item);
    }
    let released: Vec<u64> = items.iter().filter_map(|i| i.released_at_ns).collect();
    let steps: Vec<u64> = items.iter().filter_map(|i| i.release_step).collect();
    let end = end_of(rendezvous, &items);
    RaceResult {
        protocol: RaceProtocol::default(),
        job: job.id().0,
        host: host.to_string(),
        requested: n,
        end,
        released: released.len(),
        release_at_ns: rendezvous.released_at().map(ns),
        release_spread_ns: released
            .iter()
            .min()
            .zip(released.iter().max())
            .map(|(lo, hi)| hi - lo),
        release_steps_apart: steps
            .iter()
            .min()
            .zip(steps.iter().max())
            .map(|(lo, hi)| hi - lo),
        items,
        relayed_during,
        units: n as u64,
    }
}

fn end_of(rendezvous: &Rendezvous, items: &[RaceItem]) -> RaceEnd {
    let reason = rendezvous
        .reason()
        .unwrap_or_else(|| "the race ended before the release".to_owned());
    match rendezvous.phase() {
        Phase::Released => RaceEnd::Released,
        _ if items.iter().any(|i| i.state == ItemState::Stopped) => RaceEnd::Stopped { reason },
        _ => RaceEnd::Aborted { reason },
    }
}

/// One request's item, and its admission settled: sent once its last byte
/// was written, refused when a check refused it, else dropped (nothing
/// counted).
fn item_of(
    job: &JobRef,
    host: &HostKey,
    index: usize,
    admission: Admission,
    output: Result<SessionSent, SessionSendError>,
) -> RaceItem {
    let mut item = RaceItem {
        index,
        state: ItemState::Failed,
        flow: None,
        status: None,
        length: None,
        released_at_ns: None,
        first_byte_at_ns: None,
        answer_after_ns: None,
        release_step: None,
        sent_bytes: 0,
        blocked: false,
        reason: None,
    };
    match output {
        Ok(sent) => {
            let blocked = sent.blocked().cloned();
            let Some(hop) = sent.replayed.hops.into_iter().next() else {
                item.reason = Some("the send recorded no hop".to_owned());
                return item;
            };
            item.flow = hop.flow;
            item.status = hop.status;
            item.length = hop.length;
            item.sent_bytes = hop.sent_bytes;
            item.released_at_ns = hop.released_at.map(ns);
            item.release_step = hop.released_step;
            item.first_byte_at_ns = hop.first_byte_at.map(ns);
            item.answer_after_ns = hop
                .released_at
                .zip(hop.first_byte_at)
                .map(|(r, f)| ns(f.saturating_sub(r)));
            item.blocked = blocked.is_some();
            item.state = match &hop.outcome {
                Outcome::Complete => ItemState::Answered,
                Outcome::Unknown { reason } => {
                    item.reason = Some(reason.clone());
                    job.error();
                    ItemState::OutcomeUnknown
                }
                Outcome::Stopped { interruption } => {
                    item.reason = Some(interruption.error());
                    ItemState::Stopped
                }
            };
            job.record_block(&host.host, blocked.as_ref());
            if hop.released_at.is_some() {
                admission.sent();
            } else {
                drop(admission);
            }
        }
        Err(error) => {
            item.reason = Some(error.to_string());
            if let SessionSendError::Send(send) = &error {
                match send {
                    SendError::RaceAborted { flow, written, .. } => {
                        item.state = ItemState::Withheld;
                        item.flow = *flow;
                        item.sent_bytes = *written;
                    }
                    SendError::Stopped(_) => item.state = ItemState::Stopped,
                    SendError::AddressRefused { code, .. } => {
                        item.state = ItemState::Refused;
                        if let Some(blocked) = send.blocked() {
                            job.record_block(&host.host, Some(&blocked));
                        }
                        admission.refused(code, &host.to_string());
                        return item;
                    }
                    _ => {}
                }
            }
            drop(admission);
        }
    }
    item
}
