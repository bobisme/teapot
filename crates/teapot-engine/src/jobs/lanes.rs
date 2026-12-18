//! The per-host rate and concurrency limiter every job shares (plan 7.2,
//! 9.2; notes/m5-plan-fixes.md fix 11, question 16).
//!
//! One [`Lanes`] per engine, owned by [`super::Jobs`]: a crawl and a scan of
//! one host draw on the same limits, so they never add up. `JobRef::admit`
//! waits here after the job's own checks (budgets, stop, window: the gate
//! first), so a request the gate refuses never takes a turn. What it holds
//! per host:
//!
//! - **rate**: at most `[jobs] rate` requests a second (default 10), every job
//!   together. The requests are spaced: one every `1 s / rate` (a bucket of
//!   one token, so there is never a burst above the rate).
//! - **concurrency**: at most `[jobs] concurrency` requests at once (default
//!   4), every job together. The slot is held by the job's `Admission` until
//!   it is settled or dropped.
//! - **max-concurrency**: at most `[jobs] max-concurrency` requests at once in
//!   all (default 32), every host together.
//!
//! A job may ask for less (`JobSpec::rate`, `JobSpec::concurrency`), never
//! more: [`Lanes::lane`] refuses that when the job starts.
//!
//! # The host key
//!
//! [`HostKey`]: the scheme, the host as `teapot_core::names` canonicalizes it
//! (ASCII lower case, no trailing dot, `xn--` labels; an IP literal is its
//! own key, never the name that resolved to it), and the port.
//!
//! # Order, fairness and waiting
//!
//! Waiters queue per host and are served first come first served: the first
//! waiter whose own job's limits let it go takes the turn (a job that asked
//! for a lower rate waits for its own spacing without holding up another
//! job on the host). A host at its limits never delays another host: each
//! host has its own queue, and a host's requests can hold at most
//! `concurrency` of the `max-concurrency` slots. When the total cap is
//! reached, a freed slot goes to the earliest waiter, on any host, that
//! could go now, so no host starves another. Waiting is on the engine's
//! clock (`SharedClock`, virtual time in the lab) and is cancellable: the
//! caller waits inside the request's stop ticket, so `teapot stop`, `jobs
//! stop`, the time budget and engine stop release every waiter at once, and
//! a waiter whose future is dropped leaves the queue.
//!
//! A wait for a turn or a hold that lasts past [`WAIT_WARN_AFTER`] (30 s)
//! logs one warning with the host and the cause (bn-mnt4), never a second
//! for the same wait, and one info line when it ends; both are in the
//! engine's log (`docs/troubleshooting.md`).
//!
//! A turn that is not used (the request was refused after `admit`, or the
//! admission was dropped unsettled) is given back when nothing was granted
//! on that host since, so a refused request costs no rate.
//!
//! # Bounds
//!
//! At most [`MAX_HOSTS`] (4,096) hosts are tracked. A host with nothing in
//! flight, nobody waiting and its next turn already due is idle; it is dropped
//! when it is released, or when a new host needs room. When all 4,096 are
//! busy (requests in flight, waiters, or a turn not yet due: at most one
//! rate period), a request to a new host waits until one goes idle, so a page
//! naming 100,000 hosts never grows the table past 4,096 and never breaks
//! another host's rate. Status lists at most [`LANES_LISTED`] hosts and, per
//! job, at most [`WAITING_LISTED`].
//!
//! # The timing lane (bn-2umc)
//!
//! A timing check measures a host's answer time, so nothing else may send
//! to the host while it measures (plan 9.2). [`JobRef::timing_lane`] takes
//! the host's **exclusive lane** ([`Lanes::exclusive`] underneath):
//!
//! 1. It queues for the host. Holds of one host are granted first come
//!    first served, across jobs.
//! 2. Once it is first, no new request of any job (its own job too) gets a
//!    turn on the host, and it waits until the host's requests in flight
//!    have ended (the drain). **The drain is bounded** (bn-30ze): when the
//!    requests in flight have not all ended [`MAX_DRAIN`] (30 s) after it
//!    started holding new turns, the hold lapses ([`LANE_DRAIN_EXPIRED`]):
//!    it leaves the queue, the host opens, and [`JobRef::timing_lane`]
//!    answers `Skipped` with that reason, so the timing check reports a
//!    refused measurement (never a verdict). A request in flight may wait
//!    on something else while it holds its slot (a session's CSRF turn,
//!    its login, a turn on another host); without the bound one such wait
//!    held every new turn of the host for as long as it lasted.
//! 3. Then it holds the host for at most its `hold` (never more than
//!    [`MAX_HOLD`], 60 s, from the grant). Its probes go through
//!    [`TimingLane::admit`] one at a time: a probe's turn comes only while
//!    nothing else is in flight to the host, and still at the host's rate
//!    and within the job's budgets, stop and window, as any request.
//! 4. It ends when the [`TimingLane`] is dropped or released (a cancelled
//!    or panicking task drops it), when any stop reaches the job (`teapot
//!    stop`, `jobs stop`, the time budget, a revoked or edited pass, the end
//!    of the window: the lane's own ticket on the stop path), or at its
//!    `hold`. A probe after that is refused with [`LaneLapsed`]
//!    (`lane-stopped`, `lane-expired`) and sends nothing.
//! 5. **The host opens only once its timed connections are closed**
//!    (bn-3h1n). A probe still in flight when the lane ends (a stop lapses
//!    it from the stopping thread at once, the hold's time runs out, the
//!    holder lets go) keeps the host closed to every other request, and to
//!    the next hold's drain, until the probe's turn is settled. Its sender
//!    closes the connection before it settles (`replay::send` drops the
//!    stream before the hop returns; a cancelled send drops it with the
//!    send's future, before the admission), so no byte of another request
//!    to the host is written while a timed connection to it is open. When
//!    the peer reads that close is the peer's business.
//!
//! **Fairness, stated.** A request held by a lane waits for at most one
//! hold (at most [`MAX_HOLD`]) plus its drain (at most [`MAX_DRAIN`]):
//! when a hold ends or lapses, every
//! request that was waiting on the host then is served before the next
//! hold of the host may start draining. A job that asks for the lane again
//! queues behind every hold already asked for. So a job asking for the
//! lane in a loop gets at most one hold in turn, and between two of its
//! holds the other jobs' waiting requests all go.
//!
//! A request made inside a probe's held admission to the same host
//! ([`JobRef::nested_for_host`]: a session's retry) takes no turn, as
//! everywhere.
//!
//! # Waits made while holding a slot (bn-30ze)
//!
//! A request holds its slot on its host for the whole send, and a send may
//! wait for more while it holds it: the session's CSRF turn, its login
//! turn, a turn on another host for a request it makes (the CSRF source
//! page, a login step). The slots of different hosts are taken in no fixed
//! order (each sender's own host first, whatever it is), so no lock order
//! over hosts exists, and a wait for a second host's turn while holding a
//! first's can close a cycle (sender X holds B and waits for A, Y holds A
//! and waits for B; or Y waits for B while the senders holding B's slots
//! wait for a turn of the session that Y holds). So:
//!
//! - **A request made inside a held admission never waits unbounded.** To
//!   the caller's own host it borrows the caller's slot (no turn, no wait:
//!   [`JobRef::nested_for_host`]); to any other host it takes its ordinary
//!   turn there (rate, slots, timing holds: never a bypass) and waits at
//!   most [`NESTED_WAIT`] for it; then it is skipped
//!   ([`TURN_WAIT_EXPIRED`], nothing sent, nothing spent) and the outer
//!   send goes on without it. That bound breaks every cycle through the
//!   limiter.
//! - **A timing hold's drain is bounded** ([`MAX_DRAIN`], above): a hold
//!   never stalls its host behind a slot holder that waits on something.
//! - **The session's turns come after the limiter's** (`sessions/csrf.rs`,
//!   `sessions/login.rs`): the CSRF turn is never held while waiting for a
//!   limiter turn, and a sender waiting for the login turn stops waiting
//!   when the login waits for a turn on the host whose slot it holds. These
//!   keep the bound above for the rare cycle that is left, instead of the
//!   common one.
//!
//! **Relayed traffic is never held** (the proxy cannot hold a browser).
//! The relay reports each request it lets through ([`Lanes::relayed`],
//! from `relay::http1`); one to the held host (matched by canonical host,
//! any scheme and port) is counted on the lane, and
//! [`TimingLane::relayed_seen`] gives the count, so a timing confirmation
//! that saw relayed traffic during its probes can say so and repeat once.
//!
//! # A race takes the host the same way (bn-ubh3)
//!
//! A race needs the opposite shape of a probe: N requests released
//! together. It takes the same exclusive hold ([`JobRef::timing_lane`]), so
//! nothing else interleaves, and then admits all N as ONE group
//! ([`TimingLane::admit_group`]): the job's request budget (room for N or
//! refused whole), one turn at the host's rate, and N slots of the total
//! `max-concurrency` cap at once. The host's own `concurrency` does not
//! apply to the group (the hold is what keeps everyone else away). Relayed
//! traffic is never held, exactly as for a timing lane
//! ([`TimingLane::relayed_seen`]); a race reports it.
//!
//! # Not here
//!
//! This is not the pass's limits nor the allocator: a request still needs
//! both. The timing measurement itself (`ctx:timing`) is bn-bgg0's, in
//! `scan/timing.rs`.
//!
//! Owner: bn-32mb (M4, notes/m4-layout.md); the timing lane bn-2umc (M5,
//! notes/m5-layout.md).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::sync::Notify;
use serde::Serialize;
use teapot_core::names::canonical::{WireHost, canonicalize_server_name};
use teapot_store::config::jobs::JobLimits;

use super::{Admission, AdmitError, JobRef, RequestTarget, Skipped};
use crate::clock::SharedClock;
use crate::stop::{JobId, Ticket};

/// Most hosts the limiter tracks at once.
pub const MAX_HOSTS: usize = 4_096;
/// The longest one exclusive hold of a host lasts, from its grant.
pub const MAX_HOLD: Duration = Duration::from_secs(60);
/// bn-30ze: the longest a hold drains its host.
///
/// It holds every new turn of the host while it waits for the requests in
/// flight there to end, counted from when it started holding them. Then it
/// lapses ([`LANE_DRAIN_EXPIRED`]).
pub const MAX_DRAIN: Duration = Duration::from_secs(30);
/// bn-30ze: the longest a nested request waits for a turn on another host.
///
/// A nested request is made inside another request's held admission
/// (module docs, "Waits made while holding a slot"). The bound is long
/// enough for one timing hold there to drain and run out, the longest an
/// unbusy host keeps a turn back.
pub const NESTED_WAIT: Duration = Duration::from_secs(MAX_DRAIN.as_secs() + MAX_HOLD.as_secs());
/// [`LaneLapsed::reason`], and the timing lane's `Skipped` reason: the hold
/// was not granted within [`MAX_DRAIN`] of holding its host.
pub const LANE_DRAIN_EXPIRED: &str = "lane-drain-expired";
/// The `Skipped` reason of a request made inside a held admission that did
/// not get its turn on another host within [`NESTED_WAIT`].
pub const TURN_WAIT_EXPIRED: &str = "turn-wait-expired";
/// [`LaneLapsed::reason`]: the hold reached its end.
pub const LANE_EXPIRED: &str = "lane-expired";
/// [`LaneLapsed::reason`]: a stop reached the job (or the lane was released).
pub const LANE_STOPPED: &str = "lane-stopped";
/// Most hosts listed in `proxy status` under `jobs.lanes.busiest`.
pub const LANES_LISTED: usize = 32;
/// Most hosts listed per job under `waiting_on`.
pub const WAITING_LISTED: usize = 16;
/// The longest one wait sleeps before it looks again (a task cancelled
/// without a stop still leaves within this).
const RECHECK: Duration = Duration::from_secs(1);

/// bn-mnt4: how long a request waits for a turn before it logs a warning.
///
/// The warning names the host and the cause ([`Lanes::waits_of`]'s words),
/// once for that wait; when the wait ends later, one info line says so. The
/// scan stall of bn-29t8 took hours to find because nothing said a request
/// was waiting.
pub const WAIT_WARN_AFTER: Duration = Duration::from_secs(30);

/// The engine's limits, from `[jobs]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LaneLimits {
    /// Requests a second to one host.
    pub rate: u32,
    /// Requests at once to one host.
    pub concurrency: u32,
    /// Requests at once in all.
    pub max_concurrency: u32,
}

impl LaneLimits {
    /// The limits in `[jobs]`.
    #[must_use]
    pub fn of(limits: &JobLimits) -> Self {
        Self {
            rate: limits.rate.max(1),
            concurrency: limits.concurrency.max(1),
            max_concurrency: limits.max_concurrency.max(1),
        }
    }
}

/// What one job may use of a host: the engine's limits or less.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct JobLane {
    /// Requests a second to one host.
    pub rate: u32,
    /// Requests at once to one host.
    pub concurrency: u32,
}

/// A job asked for more than the engine allows.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the job asks for {asked} {what} per host; the most is {most} ([jobs] {key})")]
pub struct LaneError {
    /// `requests a second` or `requests at once`.
    pub what: &'static str,
    /// `rate` or `concurrency`.
    pub key: &'static str,
    /// What the job asked for.
    pub asked: u32,
    /// The engine's limit.
    pub most: u32,
}

impl LaneError {
    /// The stable reason: `rate-above-limit` or `concurrency-above-limit`.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        if self.key == "rate" {
            "rate-above-limit"
        } else {
            "concurrency-above-limit"
        }
    }

    /// The fix: ask for less, or raise the key.
    #[must_use]
    pub fn fix(&self) -> teapot_api::registry::CommandLine {
        use teapot_api::registry::{ArgClass, CommandLine};
        CommandLine::with_classed(
            "ask for at most {} (--{} {}), or raise the limit: teapot config set jobs.{} {}",
            &[
                (ArgClass::Kept, &self.most),
                (ArgClass::Kept, &self.key),
                (ArgClass::Kept, &self.most),
                (ArgClass::Kept, &self.key),
                (ArgClass::Kept, &self.asked),
            ],
        )
    }
}

/// The canonical host of a limiter or blocked-host key.
///
/// The name as `teapot_core::names` canonicalizes it, an IP literal as its
/// address. A
/// host that does not canonicalize (the gate refuses it anyway) is its text
/// in ASCII lower case.
#[must_use]
pub fn canonical_host(host: &str) -> String {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    match canonicalize_server_name(bare.as_bytes()) {
        Ok(WireHost::Name(name)) => name.as_str().to_owned(),
        Ok(WireHost::Address(ip)) => ip.to_string(),
        Ok(_) | Err(_) => bare.to_ascii_lowercase(),
    }
}

/// One host as the limiter keys it (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct HostKey {
    /// `http` or `https`.
    pub scheme: String,
    /// The canonical host ([`canonical_host`]).
    pub host: String,
    /// The port.
    pub port: u16,
}

impl HostKey {
    /// The key of `scheme://host:port`.
    #[must_use]
    pub fn new(scheme: &str, host: &str, port: u16) -> Self {
        Self {
            scheme: scheme.to_ascii_lowercase(),
            host: canonical_host(host),
            port,
        }
    }
}

impl std::fmt::Display for HostKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') {
            write!(f, "{}://[{}]:{}", self.scheme, self.host, self.port)
        } else {
            write!(f, "{}://{}:{}", self.scheme, self.host, self.port)
        }
    }
}

/// One host in `proxy status` (`jobs.lanes.busiest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostLane {
    /// `scheme://host:port`.
    pub host: String,
    /// Requests in flight there.
    pub in_flight: u32,
    /// Requests waiting for their turn there.
    pub waiting: u64,
}

/// The limiter in `proxy status` (`jobs.lanes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LanesStatus {
    /// The limits in force.
    pub limits: LaneLimits,
    /// Hosts tracked now (at most `max_hosts`).
    pub hosts: u64,
    /// [`MAX_HOSTS`].
    pub max_hosts: u64,
    /// Requests in flight, all hosts.
    pub in_flight: u32,
    /// Requests waiting, all hosts.
    pub waiting: u64,
    /// Idle hosts dropped to make room.
    pub evicted: u64,
    /// The busiest hosts (in flight plus waiting), at most [`LANES_LISTED`].
    pub busiest: Vec<HostLane>,
}

/// What one job is waiting for (its `ActiveJob` in `proxy status`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct JobWaiting {
    /// Its requests waiting for a turn.
    pub waiting: u64,
    /// The hosts they wait on (`scheme://host:port`), at most
    /// [`WAITING_LISTED`].
    pub hosts: Vec<String>,
}

/// bn-30ze: a mark on the turns some work waits for (a session's login
/// run, `JobRef::tagged`), so another task can ask whether that work waits
/// for a turn on a host ([`Lanes::waits_tagged`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WaitTag(u64);

impl WaitTag {
    /// A tag no other has.
    #[must_use]
    pub fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        Self(NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
    }
}

impl Default for WaitTag {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Default)]
struct PerJob {
    /// Earliest time of this job's next turn on the host.
    next: Duration,
    in_flight: u32,
}

#[derive(Debug, Default)]
struct Host {
    /// Earliest time of the host's next turn.
    next: Duration,
    in_flight: u32,
    /// Waiter ids, in arrival order.
    queue: VecDeque<u64>,
    jobs: HashMap<JobId, PerJob>,
    /// bn-2umc: exclusive holds asked for, in arrival order; the first is
    /// draining the host or holding it.
    holds: VecDeque<u64>,
    /// bn-2umc: the waiters that were queued when the last hold ended: they
    /// go before the next hold starts (fairness, module docs).
    first: Vec<u64>,
    /// bn-3h1n: slots of probes in flight (of any hold, held or ended).
    /// While one is, nothing else goes to the host (module docs).
    probes: u32,
}

impl Host {
    /// Nothing to remember: dropping it changes nothing.
    fn idle(&self, now: Duration) -> bool {
        self.in_flight == 0
            && self.queue.is_empty()
            && self.holds.is_empty()
            && self.next <= now
            && self
                .jobs
                .values()
                .all(|j| j.in_flight == 0 && j.next <= now)
    }

    /// When it goes idle if nothing more is granted: `None` while requests
    /// are in flight or waiting.
    fn idle_at(&self) -> Option<Duration> {
        (self.in_flight == 0 && self.queue.is_empty() && self.holds.is_empty()).then(|| {
            self.jobs
                .values()
                .map(|j| j.next)
                .fold(self.next, Duration::max)
        })
    }
}

#[derive(Debug)]
struct Waiter {
    job: JobId,
    lane: JobLane,
    key: HostKey,
    queued: bool,
    /// bn-2umc: a probe of this hold (the only requests a held host takes).
    probe: Option<u64>,
    /// bn-ubh3: the slots the turn takes at once: 1, or a race's N on its
    /// own held host ([`TimingLane::admit_group`]).
    weight: u32,
    /// bn-30ze: when it gives up (a request made inside a held admission,
    /// [`NESTED_WAIT`]); `None`: it waits until it is cancelled.
    deadline: Option<Duration>,
    /// bn-30ze: the work it waits for ([`WaitTag`]).
    tag: Option<WaitTag>,
    /// bn-30ze: when it began to wait.
    since: Duration,
}

/// What one wait for a turn asks for ([`Lanes::acquire_as`]).
#[derive(Debug, Clone, Copy)]
pub(super) struct Ask {
    /// bn-2umc: a probe of this hold.
    pub(super) probe: Option<u64>,
    /// bn-ubh3: the slots it takes at once.
    pub(super) weight: u32,
    /// bn-30ze: the longest it waits ([`Turn::Expired`] after).
    pub(super) within: Option<Duration>,
    /// bn-30ze: the work it waits for.
    pub(super) tag: Option<WaitTag>,
}

impl Ask {
    /// One ordinary turn.
    pub(super) const fn one() -> Self {
        Self {
            probe: None,
            weight: 1,
            within: None,
            tag: None,
        }
    }
}

/// bn-2umc: one exclusive hold of a host, asked for or granted.
#[derive(Debug)]
struct Hold {
    key: HostKey,
    /// How long it lasts once granted (at most [`MAX_HOLD`]).
    span: Duration,
    /// In its host's `holds` queue.
    queued: bool,
    /// When it ends, once granted.
    until: Option<Duration>,
    /// bn-30ze: when it began to hold its host's new turns while it waits
    /// for the drain; it lapses [`MAX_DRAIN`] later if not granted.
    drain_from: Option<Duration>,
    /// Why it ended before its holder let go; it is out of its host's queue
    /// then and stays here only for the holder to read.
    lapsed: Option<LaneLapsed>,
    /// Relayed requests to the host seen while it was held.
    relayed: u64,
}

impl Hold {
    /// bn-30ze: when it stops holding its host at the latest: the end of
    /// its hold once granted, else [`MAX_DRAIN`] after its drain began;
    /// `None` before either.
    fn end(&self) -> Option<Duration> {
        self.until
            .or_else(|| self.drain_from.map(|from| from.saturating_add(MAX_DRAIN)))
    }
}

/// A probe asked for a turn on a lane that has ended: nothing was sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct LaneLapsed {
    /// The lane's host (`scheme://host:port`).
    pub host: String,
    /// [`LANE_EXPIRED`] or [`LANE_STOPPED`].
    pub reason: &'static str,
    /// In words.
    pub message: String,
}

impl LaneLapsed {
    fn expired(key: &HostKey) -> Self {
        Self {
            host: key.to_string(),
            reason: LANE_EXPIRED,
            message: format!(
                "the timing lane of {key} reached the end of its hold (at most {} s); the probe was not sent",
                MAX_HOLD.as_secs()
            ),
        }
    }

    /// bn-30ze: the drain ran past [`MAX_DRAIN`].
    fn drain_expired(key: &HostKey, in_flight: u32) -> Self {
        let s = if in_flight == 1 { "" } else { "s" };
        Self {
            host: key.to_string(),
            reason: LANE_DRAIN_EXPIRED,
            message: format!(
                "the timing lane of {key} was not granted: {in_flight} request{s} in flight to it did not end within {} s while it held the host, so it let the host go; the timing check was skipped and nothing was sent",
                MAX_DRAIN.as_secs()
            ),
        }
    }

    fn stopped(key: &HostKey, why: &str) -> Self {
        Self {
            host: key.to_string(),
            reason: LANE_STOPPED,
            message: format!("the timing lane of {key} ended ({why}); the probe was not sent"),
        }
    }
}

/// A probe's turn did not come: the job's own refusal, or its lane ended.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProbeError {
    /// As [`JobRef::admit`]: the job is over, or its host is stopped.
    #[error(transparent)]
    Admit(#[from] AdmitError),
    /// The lane ended ([`LaneLapsed`]); take it again to go on.
    #[error(transparent)]
    Lapsed(#[from] LaneLapsed),
}

/// bn-ubh3: a race's group of admissions did not come ([`TimingLane::admit_group`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GroupError {
    /// The job is over, its host is stopped, or the lane ended
    /// ([`ProbeError`]).
    #[error(transparent)]
    Probe(#[from] ProbeError),
    /// The job's request budget has fewer than the group needs; the job
    /// goes on.
    #[error(
        "the job's request budget has room for {left} more requests and the race needs {wanted}"
    )]
    Budget {
        /// What the group needs.
        wanted: u64,
        /// What the budget has left.
        left: u64,
    },
    /// More requests at once than `[jobs] max-concurrency` allows.
    #[error(
        "{wanted} requests at once are more than [jobs] max-concurrency allows ({most}); nothing was sent"
    )]
    Concurrency {
        /// What the group needs.
        wanted: u32,
        /// `[jobs] max-concurrency`.
        most: u32,
    },
}

/// What a granted turn changed, so an unused one can be given back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Grant {
    host_prev: Duration,
    host_set: Duration,
    job_prev: Duration,
    job_set: Duration,
    /// bn-ubh3: the slots it holds ([`Waiter::weight`]).
    weight: u32,
    /// bn-3h1n: a probe's turn (counted in [`Host::probes`]).
    probe: bool,
}

#[derive(Debug, Clone)]
enum Step {
    Granted(Grant),
    /// Look again after this long, or when the limiter changes (`None`).
    Wait(Option<Duration>),
    /// bn-2umc: a probe whose lane ended; it left the queue.
    Lapsed(LaneLapsed),
}

/// bn-2umc: what asking for a hold gave.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HoldStep {
    /// Held until then.
    Granted(Duration),
    /// Look again after this long, or when the limiter changes (`None`).
    Wait(Option<Duration>),
    /// bn-30ze: its drain ran past [`MAX_DRAIN`]; it left the queue.
    Lapsed(LaneLapsed),
}

fn period(rate: u32) -> Duration {
    Duration::from_secs(1) / rate.max(1)
}

/// Whole seconds, rounded up (so a wait still running never reads 0 s).
fn secs_up(d: Duration) -> u64 {
    d.as_secs() + u64::from(d.subsec_nanos() > 0)
}

#[derive(Debug, Default)]
struct State {
    hosts: HashMap<HostKey, Host>,
    in_flight: u32,
    waiters: BTreeMap<u64, Waiter>,
    /// bn-2umc: holds asked for, granted, or lapsed and not yet let go.
    holds: BTreeMap<u64, Hold>,
    next_waiter: u64,
    evicted: u64,
}

impl State {
    /// bn-2umc: the hold that closes `host` to everything but its own
    /// probes now: the first one asked for, once the requests that waited
    /// through the last hold have gone, and not past its end.
    fn active_hold(&self, host: &Host, now: Duration) -> Option<u64> {
        if host.first.iter().any(|w| self.waiters.contains_key(w)) {
            return None;
        }
        let id = *host.holds.front()?;
        let hold = self.holds.get(&id)?;
        match hold.end() {
            // bn-30ze: past its hold, or past its drain's bound.
            Some(end) if end <= now => None,
            _ => Some(id),
        }
    }

    /// bn-30ze: when hold `id` stops holding its host at the latest: the
    /// end of its hold once granted, else of its drain once that began.
    fn hold_end(&self, id: u64) -> Option<Duration> {
        self.holds.get(&id).and_then(Hold::end)
    }

    /// bn-29t8: why a request of `job` (its lane `lane`) waits on `host`
    /// now, in words.
    fn wait_cause(
        &self,
        host: &Host,
        job: JobId,
        lane: JobLane,
        limits: LaneLimits,
        now: Duration,
    ) -> String {
        if let Some(id) = self.active_hold(host, now) {
            let hold = self.holds.get(&id);
            return hold.and_then(|h| h.until).map_or_else(
                || {
                    let s = if host.in_flight == 1 { "" } else { "s" };
                    // bn-30ze: the drain is bounded; say when it lapses.
                    let left = hold
                        .and_then(Hold::end)
                        .map_or(MAX_DRAIN, |end| end.saturating_sub(now));
                    format!(
                        "a timing hold waits for {} request{s} in flight to it to end and holds every new turn until then, for at most {} s more (then the hold lapses and its timing check is skipped)",
                        host.in_flight,
                        secs_up(left)
                    )
                },
                |until| {
                    format!(
                        "a timing hold has the host for {} s more",
                        until.saturating_sub(now).as_secs()
                    )
                },
            );
        }
        if host.probes > 0 {
            return "a timing probe is still in flight to it".to_owned();
        }
        let own = host.jobs.get(&job).map_or(0, |pj| pj.in_flight);
        if own >= lane.concurrency || host.in_flight >= limits.concurrency {
            return format!("its slots are all in use ({} in flight)", host.in_flight);
        }
        if self.in_flight >= limits.max_concurrency {
            return format!(
                "[jobs] max-concurrency is reached ({} in flight in all)",
                self.in_flight
            );
        }
        "its rate".to_owned()
    }

    /// bn-29t8: [`State::wait_cause`] for the requests of `job` on `key`
    /// ("its turn" when the host is no longer tracked).
    fn cause_of(
        &self,
        key: &HostKey,
        job: JobId,
        lane: JobLane,
        limits: LaneLimits,
        now: Duration,
    ) -> String {
        self.hosts.get(key).map_or_else(
            || "its turn".to_owned(),
            |host| self.wait_cause(host, job, lane, limits, now),
        )
    }

    /// bn-mnt4: why the waiter `id` waits now, in words.
    fn waiter_cause(&self, id: u64, limits: LaneLimits, now: Duration) -> String {
        self.waiters.get(&id).map_or_else(
            || "its turn".to_owned(),
            |w| self.cause_of(&w.key, w.job, w.lane, limits, now),
        )
    }

    /// bn-mnt4: why hold `id` is not granted yet, in words.
    fn hold_cause(&self, id: u64, now: Duration) -> String {
        let Some(hold) = self.holds.get(&id) else {
            return "its hold".to_owned();
        };
        let Some(host) = self.hosts.get(&hold.key) else {
            return "its hold".to_owned();
        };
        if host.holds.front() != Some(&id) {
            return "another timing hold of the host comes first".to_owned();
        }
        let left = hold.end().map_or(MAX_DRAIN, |end| end.saturating_sub(now));
        format!(
            "it waits for {} request{} in flight to the host to end, for at most {} s more",
            host.in_flight,
            if host.in_flight == 1 { "" } else { "s" },
            secs_up(left)
        )
    }

    /// bn-2umc: why probe `hold` may not go any more, if it may not.
    fn probe_lapsed(&self, key: &HostKey, hold: u64, now: Duration) -> Option<LaneLapsed> {
        let Some(h) = self.holds.get(&hold) else {
            return Some(LaneLapsed::stopped(key, "it was released"));
        };
        if let Some(lapsed) = &h.lapsed {
            return Some(lapsed.clone());
        }
        match h.until {
            Some(until) if until <= now => Some(LaneLapsed::expired(key)),
            Some(_) => None,
            None => Some(LaneLapsed::stopped(key, "it was not granted")),
        }
    }

    /// bn-2umc: ends the host's first hold when its time is up. bn-30ze:
    /// notes when it began to drain (to hold the host's new turns), and
    /// ends it, not granted, [`MAX_DRAIN`] later.
    fn tidy(&mut self, key: &HostKey, now: Duration) {
        let Some(host) = self.hosts.get(key) else {
            return;
        };
        let Some(id) = host.holds.front().copied() else {
            return;
        };
        let in_flight = host.in_flight;
        let draining = self.active_hold(host, now) == Some(id);
        let Some(hold) = self.holds.get_mut(&id) else {
            return;
        };
        if hold.lapsed.is_some() {
            return;
        }
        let lapsed = match (hold.until, hold.drain_from) {
            (Some(until), _) => (until <= now).then(|| LaneLapsed::expired(key)),
            (None, Some(from)) => (from.saturating_add(MAX_DRAIN) <= now)
                .then(|| LaneLapsed::drain_expired(key, in_flight)),
            (None, None) => {
                if draining {
                    hold.drain_from = Some(now);
                }
                None
            }
        };
        if let Some(lapsed) = lapsed {
            self.end_hold(id, Some(lapsed));
        }
    }

    /// bn-2umc: takes hold `id` out of its host's queue. `lapsed`: it ended
    /// before its holder let go (kept for the holder to read); `None`: let go
    /// (forgotten). The waiters queued now go before the next hold.
    fn end_hold(&mut self, id: u64, lapsed: Option<LaneLapsed>) {
        let key = match lapsed {
            Some(l) => {
                let Some(hold) = self.holds.get_mut(&id) else {
                    return;
                };
                if hold.lapsed.is_some() {
                    return;
                }
                hold.lapsed = Some(l);
                hold.key.clone()
            }
            None => match self.holds.remove(&id) {
                Some(hold) => hold.key,
                None => return,
            },
        };
        let waiters = &self.waiters;
        if let Some(host) = self.hosts.get_mut(&key) {
            let was_first = host.holds.front() == Some(&id);
            host.holds.retain(|h| *h != id);
            if was_first {
                host.first = host
                    .queue
                    .iter()
                    .copied()
                    .filter(|w| waiters.get(w).is_some_and(|w| w.probe.is_none()))
                    .collect();
            }
        }
    }

    /// Makes room for `key` in the table; else when to look again.
    fn room_for(&mut self, key: &HostKey, now: Duration) -> Result<(), Option<Duration>> {
        if self.hosts.contains_key(key) {
            return Ok(());
        }
        if self.hosts.len() >= MAX_HOSTS {
            self.sweep(now);
        }
        if self.hosts.len() >= MAX_HOSTS {
            // Room comes when a host goes idle.
            let soonest = self.hosts.values().filter_map(Host::idle_at).min();
            return Err(soonest.map(|at| at.saturating_sub(now)));
        }
        self.hosts.insert(key.clone(), Host::default());
        Ok(())
    }

    /// bn-2umc: hold `id` looks for its grant: first in its host's queue,
    /// the requests that waited through the last hold gone, nothing in
    /// flight to the host.
    fn try_hold(&mut self, id: u64, now: Duration) -> HoldStep {
        let Some(hold) = self.holds.get(&id) else {
            return HoldStep::Wait(None);
        };
        let (key, queued, span) = (hold.key.clone(), hold.queued, hold.span);
        if !queued {
            if let Err(wait) = self.room_for(&key, now) {
                return HoldStep::Wait(wait);
            }
            if let Some(host) = self.hosts.get_mut(&key) {
                host.holds.push_back(id);
            }
            if let Some(h) = self.holds.get_mut(&id) {
                h.queued = true;
            }
        }
        self.tidy(&key, now);
        // bn-30ze: its drain ran past its bound; the host is open again.
        if let Some(lapsed) = self.holds.get(&id).and_then(|h| h.lapsed.clone()) {
            return HoldStep::Lapsed(lapsed);
        }
        let Some(host) = self.hosts.get(&key) else {
            return HoldStep::Wait(None);
        };
        if host.holds.front() != Some(&id) {
            // The hold before it ends by its time at the latest.
            let ahead = host
                .holds
                .front()
                .and_then(|f| self.holds.get(f))
                .and_then(|h| h.until);
            return HoldStep::Wait(ahead.map(|u| u.saturating_sub(now)));
        }
        if self.active_hold(host, now) != Some(id) || host.in_flight > 0 {
            // Draining: look again at its bound at the latest (bn-30ze).
            return HoldStep::Wait(self.hold_end(id).map(|end| end.saturating_sub(now)));
        }
        let until = now + span;
        if let Some(host) = self.hosts.get_mut(&key) {
            host.first.clear();
        }
        if let Some(h) = self.holds.get_mut(&id) {
            h.until = Some(until);
        }
        HoldStep::Granted(until)
    }

    /// bn-2umc: counts a relayed request to `host` on every hold of it now
    /// held. True when one was.
    fn relayed(&mut self, host: &str, now: Duration) -> bool {
        let mut counted = false;
        for hold in self.holds.values_mut() {
            if hold.key.host == host && hold.lapsed.is_none() && hold.until.is_some_and(|u| u > now)
            {
                hold.relayed += 1;
                counted = true;
            }
        }
        counted
    }

    /// Drops every idle host.
    fn sweep(&mut self, now: Duration) {
        let before = self.hosts.len();
        self.hosts.retain(|_, host| !host.idle(now));
        self.evicted = self
            .evicted
            .saturating_add((before - self.hosts.len()) as u64);
    }

    /// True when `job` may go on `host` as far as its own lane goes; else
    /// when it may (`Some` time) or `None` (when a slot frees).
    fn job_allows(
        host: &Host,
        job: JobId,
        lane: JobLane,
        now: Duration,
    ) -> Result<(), Option<Duration>> {
        match host.jobs.get(&job) {
            Some(pj) if pj.in_flight >= lane.concurrency => Err(None),
            Some(pj) if pj.next > now => Err(Some(pj.next.saturating_sub(now))),
            _ => Ok(()),
        }
    }

    /// Whether queued waiter `id` could go now as far as its host and its
    /// job go (the total cap aside); else when to look again (`None`: when
    /// the limiter changes).
    #[allow(
        clippy::too_many_arguments,
        reason = "one waiter's fields, passed apart so the loop over others can borrow"
    )]
    fn readiness(
        &self,
        id: u64,
        key: &HostKey,
        job: JobId,
        lane: JobLane,
        probe: Option<u64>,
        limits: LaneLimits,
        now: Duration,
    ) -> Result<(), Option<Duration>> {
        let Some(host) = self.hosts.get(key) else {
            return Err(None);
        };
        let held = self.active_hold(host, now);
        match (probe, held) {
            // bn-2umc: a probe of the hold holding the host goes alone:
            // nothing else in flight to it, at the host's rate.
            (Some(p), Some(h)) if p == h && self.probe_lapsed(key, p, now).is_none() => {
                if host.in_flight > 0 {
                    return Err(None);
                }
            }
            // A probe of a hold that does not hold the host (try_take
            // turns it away).
            (Some(_), _) => return Err(None),
            // bn-2umc: the host is held (or draining for a hold): every
            // other request waits, until the hold's end at the latest (or
            // its drain's bound, bn-30ze).
            (None, Some(h)) => {
                return Err(self.hold_end(h).map(|u| u.saturating_sub(now)));
            }
            // bn-3h1n: a probe is still in flight to the host after its
            // hold ended: its connection may still be open, so nothing
            // else goes until it is settled (that frees it after the close).
            (None, None) if host.probes > 0 => return Err(None),
            (None, None) => {
                // First come first served among the waiters whose own lane
                // allows (a probe left behind by its lane leaves at once).
                for other in &host.queue {
                    if *other == id {
                        break;
                    }
                    if let Some(w) = self.waiters.get(other)
                        && w.probe.is_none()
                        && Self::job_allows(host, w.job, w.lane, now).is_ok()
                    {
                        return Err(None);
                    }
                }
            }
        }
        let mut until: Option<Duration> = None;
        let mut slot = false;
        match Self::job_allows(host, job, lane, now) {
            Ok(()) => {}
            Err(None) => slot = true,
            Err(Some(d)) => until = Some(d),
        }
        if host.in_flight >= limits.concurrency {
            slot = true;
        }
        if host.next > now {
            until = Some(until.unwrap_or_default().max(host.next.saturating_sub(now)));
        }
        if slot {
            return Err(None);
        }
        until.map_or(Ok(()), |d| Err(Some(d)))
    }

    fn try_take(&mut self, id: u64, limits: LaneLimits, now: Duration) -> Step {
        let Some(waiter) = self.waiters.get(&id) else {
            return Step::Wait(None);
        };
        let (job, lane, key, queued, probe, weight) = (
            waiter.job,
            waiter.lane,
            waiter.key.clone(),
            waiter.queued,
            waiter.probe,
            waiter.weight,
        );
        // bn-2umc: a lane ends by its time on the next look at its host.
        self.tidy(&key, now);
        if let Some(hold) = probe
            && let Some(lapsed) = self.probe_lapsed(&key, hold, now)
        {
            self.cancel(id, now);
            return Step::Lapsed(lapsed);
        }
        if !queued {
            if let Err(wait) = self.room_for(&key, now) {
                return Step::Wait(wait);
            }
            if let Some(host) = self.hosts.get_mut(&key) {
                host.queue.push_back(id);
            }
            if let Some(w) = self.waiters.get_mut(&id) {
                w.queued = true;
            }
        }
        if let Err(wait) = self.readiness(id, &key, job, lane, probe, limits, now) {
            return Step::Wait(wait);
        }
        // bn-ubh3: a group needs all its slots at once.
        if self.in_flight.saturating_add(weight) > limits.max_concurrency {
            return Step::Wait(None);
        }
        // A free slot in all goes to the earliest waiter, any host, that
        // could go now: no host starves another at the total cap.
        let earlier_ready = self.waiters.range(..id).any(|(other, w)| {
            w.queued
                && self
                    .readiness(*other, &w.key, w.job, w.lane, w.probe, limits, now)
                    .is_ok()
        });
        if earlier_ready {
            return Step::Wait(None);
        }
        // Granted.
        self.waiters.remove(&id);
        self.in_flight += weight;
        let Some(host) = self.hosts.get_mut(&key) else {
            return Step::Wait(None);
        };
        host.queue.retain(|w| *w != id);
        host.in_flight += weight;
        if probe.is_some() {
            host.probes += weight;
        }
        let host_prev = host.next;
        host.next = now + period(limits.rate);
        let pj = host.jobs.entry(job).or_default();
        pj.in_flight += weight;
        let job_prev = pj.next;
        pj.next = now + period(lane.rate);
        Step::Granted(Grant {
            host_prev,
            host_set: host.next,
            job_prev,
            job_set: pj.next,
            weight,
            probe: probe.is_some(),
        })
    }

    fn release(&mut self, key: &HostKey, job: JobId, grant: Grant, used: bool, now: Duration) {
        self.in_flight = self.in_flight.saturating_sub(grant.weight);
        let Some(host) = self.hosts.get_mut(key) else {
            return;
        };
        host.in_flight = host.in_flight.saturating_sub(grant.weight);
        if grant.probe {
            host.probes = host.probes.saturating_sub(grant.weight);
        }
        // An unused turn is given back when nothing was granted since.
        if !used && host.next == grant.host_set {
            host.next = grant.host_prev;
        }
        if let Some(pj) = host.jobs.get_mut(&job) {
            pj.in_flight = pj.in_flight.saturating_sub(grant.weight);
            if !used && pj.next == grant.job_set {
                pj.next = grant.job_prev;
            }
            if pj.in_flight == 0 && pj.next <= now {
                host.jobs.remove(&job);
            }
        }
        if host.idle(now) {
            self.hosts.remove(key);
        }
    }

    fn cancel(&mut self, id: u64, now: Duration) {
        let Some(waiter) = self.waiters.remove(&id) else {
            return;
        };
        if let Some(host) = self.hosts.get_mut(&waiter.key) {
            host.queue.retain(|w| *w != id);
            if host.idle(now) {
                self.hosts.remove(&waiter.key);
            }
        }
    }
}

struct Inner {
    limits: LaneLimits,
    clock: SharedClock,
    state: Mutex<State>,
    notify: Notify,
}

/// The engine's limiter (module docs). Clones share it.
#[derive(Clone)]
pub struct Lanes {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Lanes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lanes")
            .field("limits", &self.inner.limits)
            .field("hosts", &self.state().hosts.len())
            .finish_non_exhaustive()
    }
}

impl Lanes {
    /// A limiter with `limits` on `clock`.
    #[must_use]
    pub fn new(limits: LaneLimits, clock: SharedClock) -> Self {
        Self {
            inner: Arc::new(Inner {
                limits,
                clock,
                state: Mutex::new(State::default()),
                notify: Notify::new(),
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The limits in force.
    #[must_use]
    pub fn limits(&self) -> LaneLimits {
        self.inner.limits
    }

    /// The lane of a job asking for `rate` and `concurrency` (`None`: the
    /// engine's).
    ///
    /// # Errors
    ///
    /// [`LaneError`] when it asks for more than the engine allows.
    pub fn lane(&self, rate: Option<u32>, concurrency: Option<u32>) -> Result<JobLane, LaneError> {
        let limits = self.inner.limits;
        let rate = rate.unwrap_or(limits.rate).max(1);
        if rate > limits.rate {
            return Err(LaneError {
                what: "requests a second",
                key: "rate",
                asked: rate,
                most: limits.rate,
            });
        }
        let concurrency = concurrency.unwrap_or(limits.concurrency).max(1);
        if concurrency > limits.concurrency {
            return Err(LaneError {
                what: "requests at once",
                key: "concurrency",
                asked: concurrency,
                most: limits.concurrency,
            });
        }
        Ok(JobLane { rate, concurrency })
    }

    /// Waits for a turn of `job` on `key` (module docs). Run it inside the
    /// request's stop ticket (`ticket.cut`): dropping the future leaves the
    /// queue. `None` when the task was cancelled while it waited.
    pub async fn acquire(
        &self,
        cx: &Cx,
        key: HostKey,
        job: JobId,
        lane: JobLane,
    ) -> Option<LaneSlot> {
        match self.acquire_as(cx, key, job, lane, Ask::one()).await {
            Turn::Slot(slot) => Some(slot),
            Turn::Cancelled | Turn::Lapsed(_) | Turn::Expired => None,
        }
    }

    /// [`Lanes::acquire`] as `ask` says: with a probe, the turn of a probe
    /// of that hold (bn-2umc: it goes alone on the held host, and ends
    /// [`Turn::Lapsed`] once the hold has ended); with `within` (bn-30ze),
    /// it gives up after that long ([`Turn::Expired`]), its place in the
    /// queue left.
    pub(super) async fn acquire_as(
        &self,
        cx: &Cx,
        key: HostKey,
        job: JobId,
        lane: JobLane,
        ask: Ask,
    ) -> Turn {
        let start = self.inner.clock.monotonic();
        let deadline = ask.within.map(|within| start.saturating_add(within));
        let id = {
            let mut state = self.state();
            state.next_waiter += 1;
            let id = state.next_waiter;
            state.waiters.insert(
                id,
                Waiter {
                    job,
                    lane,
                    key: key.clone(),
                    queued: false,
                    probe: ask.probe,
                    weight: ask.weight.max(1),
                    deadline,
                    tag: ask.tag,
                    since: start,
                },
            );
            id
        };
        let mut guard = WaitGuard::new(
            self,
            id,
            false,
            Some(job),
            if ask.probe.is_some() { "probe" } else { "turn" },
        );
        loop {
            let mut notified = pin!(self.inner.notify.notified());
            notified.as_mut().enable();
            let now = self.inner.clock.monotonic();
            let step = self.state().try_take(id, self.inner.limits, now);
            let mut wait = match step {
                Step::Granted(grant) => {
                    guard.done = true;
                    guard.outcome = "the turn was granted";
                    self.inner.notify.notify_waiters();
                    return Turn::Slot(LaneSlot {
                        lanes: self.clone(),
                        key,
                        job,
                        grant,
                        settled: false,
                    });
                }
                Step::Lapsed(lapsed) => {
                    guard.done = true;
                    guard.outcome = "the lane lapsed";
                    self.inner.notify.notify_waiters();
                    return Turn::Lapsed(lapsed);
                }
                Step::Wait(Some(d)) => d.min(RECHECK),
                Step::Wait(None) => RECHECK,
            };
            // bn-mnt4: past `WAIT_WARN_AFTER`, one warning with the cause.
            guard.warn_if_due(&key, start, now, || {
                self.state().waiter_cause(id, self.inner.limits, now)
            });
            if let Some(due) = guard.warn_in(start, now) {
                wait = wait.min(due);
            }
            // bn-30ze: a bounded wait ends at its bound; the guard leaves
            // the queue.
            if let Some(deadline) = deadline {
                if now >= deadline {
                    guard.outcome = "it gave up (its bound ran out)";
                    return Turn::Expired;
                }
                wait = wait.min(deadline.saturating_sub(now));
            }
            // A sleep ends early when the task is cancelled.
            let _ = asupersync::time::timeout(cx.now(), wait, notified).await;
            if cx.is_cancel_requested() {
                guard.outcome = "it was cancelled";
                return Turn::Cancelled;
            }
        }
    }

    /// bn-2umc: waits for the exclusive lane of `key` for `job` (module
    /// docs, "The timing lane"): first come first served among holds, then
    /// until nothing is in flight to the host while every other request to
    /// it waits; then held for `hold` (at most [`MAX_HOLD`]) or until the
    /// [`HostHold`] is dropped. [`Exclusive::Cancelled`] when the task was
    /// cancelled while it waited (dropping the future leaves the queue);
    /// [`Exclusive::Lapsed`] (bn-30ze) when the drain did not end within
    /// [`MAX_DRAIN`] of holding the host: it let the host go.
    ///
    /// The building block of [`JobRef::timing_lane`], which a job uses: it
    /// ties the hold to the job's stop path and admits its probes. Do not
    /// wait for it while holding an admission to the same host: the drain
    /// would wait for that admission until it lapses.
    pub async fn exclusive(&self, cx: &Cx, key: HostKey, hold: Duration) -> Exclusive {
        self.exclusive_as(cx, key, hold, None).await
    }

    /// [`Lanes::exclusive`] for `job` (bn-mnt4: named in the log when the
    /// wait is long).
    pub(super) async fn exclusive_as(
        &self,
        cx: &Cx,
        key: HostKey,
        hold: Duration,
        job: Option<JobId>,
    ) -> Exclusive {
        let id = {
            let mut state = self.state();
            state.next_waiter += 1;
            let id = state.next_waiter;
            state.holds.insert(
                id,
                Hold {
                    key: key.clone(),
                    span: hold.min(MAX_HOLD),
                    queued: false,
                    until: None,
                    drain_from: None,
                    lapsed: None,
                    relayed: 0,
                },
            );
            id
        };
        let mut guard = WaitGuard::new(self, id, true, job, "hold");
        let start = self.inner.clock.monotonic();
        loop {
            let mut notified = pin!(self.inner.notify.notified());
            notified.as_mut().enable();
            let now = self.inner.clock.monotonic();
            let step = self.state().try_hold(id, now);
            let mut wait = match step {
                HoldStep::Granted(until) => {
                    guard.done = true;
                    guard.outcome = "the hold was granted";
                    // The requests it held see it now holds the host.
                    self.inner.notify.notify_waiters();
                    return Exclusive::Held(HostHold {
                        lanes: self.clone(),
                        id,
                        key,
                        until,
                    });
                }
                HoldStep::Lapsed(lapsed) => {
                    // The guard forgets the hold; the requests it held see
                    // the host open.
                    guard.outcome = "the hold lapsed";
                    drop(guard);
                    self.inner.notify.notify_waiters();
                    return Exclusive::Lapsed(lapsed);
                }
                HoldStep::Wait(Some(d)) => d.min(RECHECK),
                HoldStep::Wait(None) => RECHECK,
            };
            // bn-mnt4: the same one warning for a wait for a hold.
            guard.warn_if_due(&key, start, now, || self.state().hold_cause(id, now));
            if let Some(due) = guard.warn_in(start, now) {
                wait = wait.min(due);
            }
            let _ = asupersync::time::timeout(cx.now(), wait, notified).await;
            if cx.is_cancel_requested() {
                guard.outcome = "it was cancelled";
                return Exclusive::Cancelled;
            }
        }
    }

    /// bn-2umc: the relay saw a relayed request to `host` and let it go (it
    /// is never held). Counted on every lane of the host held now (any
    /// scheme and port); true when one was (the relay ignores it).
    #[allow(
        clippy::must_use_candidate,
        reason = "the relay calls it for the count; the answer is for tests"
    )]
    pub fn relayed(&self, host: &str) -> bool {
        let host = canonical_host(host);
        let now = self.inner.clock.monotonic();
        self.state().relayed(&host, now)
    }

    /// bn-2umc: hold `id` ended before its holder let go (a stop reached its
    /// job): the host opens to the others at once.
    fn lapse(&self, id: u64, why: &str) {
        {
            let mut state = self.state();
            let Some(key) = state.holds.get(&id).map(|h| h.key.clone()) else {
                return;
            };
            state.end_hold(id, Some(LaneLapsed::stopped(&key, why)));
        }
        self.inner.notify.notify_waiters();
    }

    /// bn-2umc: hold `id` let go (granted or not).
    fn release_hold(&self, id: u64) {
        let now = self.inner.clock.monotonic();
        {
            let mut state = self.state();
            let key = state.holds.get(&id).map(|h| h.key.clone());
            state.end_hold(id, None);
            if let Some(key) = key
                && state.hosts.get(&key).is_some_and(|h| h.idle(now))
            {
                state.hosts.remove(&key);
            }
        }
        self.inner.notify.notify_waiters();
    }

    fn release(&self, key: &HostKey, job: JobId, grant: Grant, used: bool) {
        let now = self.inner.clock.monotonic();
        self.state().release(key, job, grant, used, now);
        self.inner.notify.notify_waiters();
    }

    fn cancel(&self, id: u64) {
        let now = self.inner.clock.monotonic();
        self.state().cancel(id, now);
        self.inner.notify.notify_waiters();
    }

    /// Requests in flight, all hosts.
    #[must_use]
    pub fn in_flight(&self) -> u32 {
        self.state().in_flight
    }

    /// Hosts tracked now (at most [`MAX_HOSTS`]).
    #[must_use]
    pub fn tracked_hosts(&self) -> usize {
        self.state().hosts.len()
    }

    /// What `job` is waiting for.
    #[must_use]
    pub fn waiting_of(&self, job: JobId) -> JobWaiting {
        let mut hosts = BTreeSet::new();
        let mut waiting = 0_u64;
        for w in self.state().waiters.values().filter(|w| w.job == job) {
            waiting += 1;
            if hosts.len() < WAITING_LISTED {
                hosts.insert(w.key.to_string());
            }
        }
        JobWaiting {
            waiting,
            hosts: hosts.into_iter().collect(),
        }
    }

    /// bn-29t8: why `job`'s requests wait, one line per host they wait on
    /// (at most [`WAITING_LISTED`] hosts), in words: a timing hold that
    /// drains or holds the host, a timing probe still in flight, the slots
    /// all in use, the total cap, or the rate.
    #[must_use]
    pub fn waits_of(&self, job: JobId) -> Vec<String> {
        let now = self.inner.clock.monotonic();
        let limits = self.inner.limits;
        let state = self.state();
        // Per host: the waiters, the lane, and (bn-30ze) the bounded ones
        // with the soonest bound.
        let mut by_host: BTreeMap<&HostKey, (u64, JobLane, u64, Option<Duration>)> =
            BTreeMap::new();
        for w in state.waiters.values().filter(|w| w.job == job) {
            if by_host.len() >= WAITING_LISTED && !by_host.contains_key(&w.key) {
                continue;
            }
            let entry = by_host.entry(&w.key).or_insert((0, w.lane, 0, None));
            entry.0 += 1;
            if let Some(deadline) = w.deadline {
                entry.2 += 1;
                entry.3 = Some(entry.3.map_or(deadline, |d| d.min(deadline)));
            }
        }
        let waits = by_host
            .into_iter()
            .map(|(key, (n, lane, bounded, soonest))| {
                let cause = state.cause_of(key, job, lane, limits, now);
                let (s, verb) = if n == 1 { ("", "waits") } else { ("s", "wait") };
                let bound = soonest.map_or_else(String::new, |deadline| {
                    let left = secs_up(deadline.saturating_sub(now));
                    if bounded == n && n == 1 {
                        format!(
                            " (made inside another request: it gives up in at most {left} s)"
                        )
                    } else if bounded == n {
                        format!(
                            " (made inside other requests: they give up in at most {left} s)"
                        )
                    } else {
                        format!(
                            " ({bounded} of them made inside other requests give up in at most {left} s)"
                        )
                    }
                });
                format!("{n} request{s} {verb} for a turn on {key}: {cause}{bound}")
            })
            .collect();
        drop(state);
        waits
    }

    /// bn-30ze: true when work tagged `tag` (`JobRef::tagged`) has waited at
    /// least `for_at_least` for a turn on `key`.
    #[must_use]
    pub fn waits_tagged(&self, tag: WaitTag, key: &HostKey, for_at_least: Duration) -> bool {
        let now = self.inner.clock.monotonic();
        self.state().waiters.values().any(|w| {
            w.tag == Some(tag) && &w.key == key && now.saturating_sub(w.since) >= for_at_least
        })
    }

    /// The limiter for `proxy status`.
    #[must_use]
    pub fn status(&self) -> LanesStatus {
        let state = self.state();
        let mut waiting_by: HashMap<&HostKey, u64> = HashMap::new();
        for w in state.waiters.values() {
            *waiting_by.entry(&w.key).or_default() += 1;
        }
        let mut busy: Vec<HostLane> = state
            .hosts
            .iter()
            .map(|(key, host)| HostLane {
                host: key.to_string(),
                in_flight: host.in_flight,
                waiting: waiting_by.get(key).copied().unwrap_or(0),
            })
            .filter(|h| h.in_flight > 0 || h.waiting > 0)
            .collect();
        busy.sort_by(|a, b| {
            (u64::from(b.in_flight) + b.waiting)
                .cmp(&(u64::from(a.in_flight) + a.waiting))
                .then_with(|| a.host.cmp(&b.host))
        });
        busy.truncate(LANES_LISTED);
        LanesStatus {
            limits: self.inner.limits,
            hosts: state.hosts.len() as u64,
            max_hosts: MAX_HOSTS as u64,
            in_flight: state.in_flight,
            waiting: state.waiters.len() as u64,
            evicted: state.evicted,
            busiest: busy,
        }
    }
}

/// Leaves the queue when a wait ends without a turn (or, `hold`, without
/// the hold).
struct WaitGuard<'a> {
    lanes: &'a Lanes,
    id: u64,
    hold: bool,
    done: bool,
    /// bn-mnt4: the job that waits (`None` for a hold asked for with no job).
    job: Option<JobId>,
    /// bn-mnt4: what it waits for, for the log: `turn`, `probe` or `hold`.
    lane: &'static str,
    /// bn-mnt4: the host and the start of a wait that logged its warning;
    /// the end of that wait is logged once, when the guard goes.
    warned: Option<(HostKey, Duration)>,
    /// bn-mnt4: how the wait ended, for that line.
    outcome: &'static str,
}

impl<'a> WaitGuard<'a> {
    const fn new(
        lanes: &'a Lanes,
        id: u64,
        hold: bool,
        job: Option<JobId>,
        lane: &'static str,
    ) -> Self {
        Self {
            lanes,
            id,
            hold,
            done: false,
            job,
            lane,
            warned: None,
            outcome: "left the queue",
        }
    }

    /// bn-mnt4: the job's id for a log line (`none` for no job).
    fn job_text(&self) -> String {
        self.job
            .map_or_else(|| "none".to_owned(), |job| job.0.to_string())
    }

    /// bn-mnt4: how long until this wait must log its warning (zero when it
    /// is due now), `None` once it has. A sleep never runs past it, so the
    /// line comes at [`WAIT_WARN_AFTER`], not up to a recheck later.
    fn warn_in(&self, start: Duration, now: Duration) -> Option<Duration> {
        self.warned
            .is_none()
            .then(|| WAIT_WARN_AFTER.saturating_sub(now.saturating_sub(start)))
    }

    /// bn-mnt4: logs the one warning of this wait when it is due; `cause` is
    /// only built then.
    ///
    /// The warning and the line that ends the wait name the job, the kind of
    /// turn and the cause, never the host: a host name is for DEBUG
    /// (`mask`, `[log] level`). The host is in a DEBUG event beside each, and
    /// `waits_of` (`scan status`) names it for the operator.
    fn warn_if_due(
        &mut self,
        key: &HostKey,
        start: Duration,
        now: Duration,
        cause: impl FnOnce() -> String,
    ) {
        if self.warn_in(start, now) != Some(Duration::ZERO) {
            return;
        }
        let cause = cause();
        let job = self.job_text();
        let lane = self.lane;
        tracing::warn!(
            job = %job,
            lane,
            waited_secs = now.saturating_sub(start).as_secs(),
            %cause,
            "a request of job {job} has waited {} s for a {lane}: {cause} (this is logged once for this wait; another line says when it ends)",
            WAIT_WARN_AFTER.as_secs()
        );
        tracing::debug!(job = %job, lane, host = %key, "the host of the wait logged as long");
        self.warned = Some((key.clone(), start));
    }
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        if let Some((key, start)) = self.warned.take() {
            let now = self.lanes.inner.clock.monotonic();
            let waited = now.saturating_sub(start).as_secs();
            let job = self.job_text();
            let lane = self.lane;
            tracing::info!(
                job = %job,
                lane,
                waited_secs = waited,
                outcome = self.outcome,
                "the wait of job {job} for a {lane} that was logged as long ended after {waited} s: {}",
                self.outcome
            );
            tracing::debug!(job = %job, lane, host = %key, "the host of the wait that ended");
        }
        if self.done {
            return;
        }
        if self.hold {
            self.lanes.release_hold(self.id);
        } else {
            self.lanes.cancel(self.id);
        }
    }
}

/// What [`Lanes::acquire_as`] gave.
pub(super) enum Turn {
    /// The turn.
    Slot(LaneSlot),
    /// The task was cancelled while it waited.
    Cancelled,
    /// bn-2umc: the probe's lane ended.
    Lapsed(LaneLapsed),
    /// bn-30ze: a bounded wait ([`Ask::within`]) ran out; it left the queue.
    Expired,
}

/// What [`Lanes::exclusive`] gave.
#[derive(Debug)]
pub enum Exclusive {
    /// The host, held.
    Held(HostHold),
    /// The task was cancelled while it waited.
    Cancelled,
    /// bn-30ze: the drain did not end within [`MAX_DRAIN`]; it let the host
    /// go ([`LANE_DRAIN_EXPIRED`]).
    Lapsed(LaneLapsed),
}

/// bn-2umc: one granted exclusive hold of a host ([`Lanes::exclusive`]).
/// Dropping it lets the host go.
pub struct HostHold {
    lanes: Lanes,
    id: u64,
    key: HostKey,
    /// The end of the hold on the engine's monotonic clock.
    until: Duration,
}

impl std::fmt::Debug for HostHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostHold")
            .field("host", &self.key)
            .field("id", &self.id)
            .field("until", &self.until)
            .finish_non_exhaustive()
    }
}

impl HostHold {
    /// The host held.
    #[must_use]
    pub const fn key(&self) -> &HostKey {
        &self.key
    }

    /// How much of the hold is left (zero once it ended by its time).
    #[must_use]
    pub fn left(&self) -> Duration {
        self.until
            .saturating_sub(self.lanes.inner.clock.monotonic())
    }

    /// Relayed requests to the host seen while it was held (they are never
    /// held themselves). It only grows.
    #[must_use]
    pub fn relayed_seen(&self) -> u64 {
        self.lanes
            .state()
            .holds
            .get(&self.id)
            .map_or(0, |h| h.relayed)
    }

    /// Why the hold ended, once it has: its time is up, or a stop reached
    /// its job. `None` while it holds the host.
    #[must_use]
    pub fn lapsed(&self) -> Option<LaneLapsed> {
        let now = self.lanes.inner.clock.monotonic();
        self.lanes.state().probe_lapsed(&self.key, self.id, now)
    }
}

impl Drop for HostHold {
    fn drop(&mut self) {
        self.lanes.release_hold(self.id);
    }
}

/// bn-2umc: a job's exclusive timing lane of one host.
///
/// Taken with [`JobRef::timing_lane`] (module docs, "The timing lane"). While it is
/// held nothing else is sent to the host by any job; its probes go one at a
/// time through [`TimingLane::admit`]. Dropping it (or
/// [`TimingLane::release`]) lets the host go; so does any stop of the job,
/// and the end of its hold.
pub struct TimingLane {
    job: JobRef,
    target: RequestTarget,
    hold: HostHold,
    /// The lane's own work on the stop path: a stop of the job ends the
    /// lane even while nothing waits.
    ticket: Ticket,
}

impl std::fmt::Debug for TimingLane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TimingLane")
            .field("job", &self.job.id())
            .field("hold", &self.hold)
            .finish_non_exhaustive()
    }
}

impl JobRef {
    /// bn-2umc: takes the exclusive timing lane of `target`'s host for this
    /// job (module docs, "The timing lane"): waits (first come first served
    /// among holds) until nothing is in flight to the host, every other
    /// request of every job to it held meanwhile, then holds it for `hold`
    /// (at most [`MAX_HOLD`], from the grant). The wait is cut by any stop
    /// of the job and counts toward its time budget; nothing is sent and no
    /// unit or request budget is used for the lane itself.
    ///
    /// Do not call it while holding an [`Admission`] to the same host.
    ///
    /// # Errors
    ///
    /// As [`JobRef::admit`]: [`AdmitError::Ended`] (the job is over, or a
    /// stop reached it while it waited), [`AdmitError::Skipped`] (the job
    /// stopped work on this host; or, bn-30ze, [`LANE_DRAIN_EXPIRED`]: the
    /// requests in flight to the host did not end within [`MAX_DRAIN`] of
    /// the hold holding it, so it let the host go. Nothing was sent: the
    /// timing check reports the measurement refused, never a verdict).
    pub async fn timing_lane(
        &self,
        cx: &Cx,
        label: impl Into<String>,
        target: &RequestTarget,
        hold: Duration,
    ) -> Result<TimingLane, AdmitError> {
        let key = HostKey::new(&target.scheme, &target.host, target.port);
        self.host_check(&key)?;
        let ticket = self.window_ticket(label)?;
        let lanes = &self.jobs.inner.lanes;
        let host = key.host.clone();
        match ticket
            .cut(cx, lanes.exclusive_as(cx, key, hold, Some(self.id())))
            .await
        {
            Ok(Exclusive::Held(hold)) => {
                // Any stop of the job from now on ends the lane at once (the
                // callback runs after the stop's own locks are released).
                let on_stop = lanes.clone();
                let id = hold.id;
                ticket.on_interrupt(Box::new(move |interruption| {
                    on_stop.lapse(id, interruption.reason.as_str());
                }));
                Ok(TimingLane {
                    job: Self {
                        nested_host: None,
                        ..self.clone()
                    },
                    target: target.clone(),
                    hold,
                    ticket,
                })
            }
            Ok(Exclusive::Cancelled) => Err(self.ended().into()),
            // bn-30ze: skipped, as data; the job goes on.
            Ok(Exclusive::Lapsed(lapsed)) => Err(Skipped {
                host,
                reason: lapsed.reason,
                message: lapsed.message,
            }
            .into()),
            Err(interruption) => {
                let (state, reason) = super::end_of_stop(interruption.reason);
                self.shared.end_with(state, reason, &interruption.message);
                Err(self.ended().into())
            }
        }
    }
}

impl JobRef {
    /// bn-ubh3: the most requests a group may take at once
    /// ([`TimingLane::admit_group`]): `[jobs] max-concurrency`.
    #[must_use]
    pub fn max_group(&self) -> u32 {
        self.jobs.inner.lanes.limits().max_concurrency
    }
}

impl TimingLane {
    /// Admits one probe: what [`JobRef::admit`] checks (the job, its
    /// budgets, the stop, the window), then the lane's one probe turn: it
    /// comes when nothing else is in flight to the host, at the host's
    /// rate. Settle the [`Admission`] as any (`sent`, `refused`, drop). A
    /// timing probe is never retried (plan 9.3): send it without
    /// `retry_unknown_once`.
    ///
    /// # Errors
    ///
    /// [`ProbeError::Admit`] as `admit`; [`ProbeError::Lapsed`] once the
    /// lane has ended (its time, or a stop): nothing was sent.
    pub async fn admit(&self, cx: &Cx, label: impl Into<String>) -> Result<Admission, ProbeError> {
        if let Some(lapsed) = self.hold.lapsed() {
            return Err(lapsed.into());
        }
        self.job
            .admit_as(
                cx,
                label.into(),
                &self.target,
                Some(self.hold.id),
                None,
                false,
            )
            .await
    }

    /// bn-ubh3: admits `n` requests at once on the held host, for a race
    /// (plan 9.9: every request is admitted before the first byte of any is
    /// written). All or none:
    ///
    /// - the job's request budget must have room for `n` (else
    ///   [`GroupError::Budget`], and the job goes on), and each of the `n`
    ///   goes through the job's checks (not ended, the stop, the window,
    ///   the time budget) as [`JobRef::admit`] does;
    /// - then ONE turn of the host for the whole group, taken when nothing
    ///   else is in flight to it and at the host's rate (one turn, not
    ///   `n`: the group is one burst by design), and `n` slots of the
    ///   total concurrency cap at once (`n` must be at most `[jobs]
    ///   max-concurrency`, else [`GroupError::Concurrency`]). The host's
    ///   own `concurrency` does not apply: the exclusive hold is what
    ///   keeps every other request away, and the point of a race is `n` at
    ///   once.
    ///
    /// Settle each [`Admission`] as any (`sent` once its request was
    /// written, or drop it: nothing is counted); the [`LaneSlot`] frees the
    /// host's slots when it is dropped or [`LaneSlot::sent`].
    ///
    /// # Errors
    ///
    /// [`GroupError`]; nothing was admitted, nothing may be sent.
    pub async fn admit_group(
        &self,
        cx: &Cx,
        label: impl Into<String>,
        n: u32,
    ) -> Result<(Vec<Admission>, LaneSlot), GroupError> {
        let label = label.into();
        let n = n.max(1);
        if let Some(lapsed) = self.hold.lapsed() {
            return Err(ProbeError::from(lapsed).into());
        }
        let most = self.job.jobs.inner.lanes.limits().max_concurrency;
        if n > most {
            return Err(GroupError::Concurrency { wanted: n, most });
        }
        let key = self.hold.key.clone();
        self.job.host_check(&key).map_err(ProbeError::from)?;
        let left = self.job.shared.account().requests_left();
        if left < u64::from(n) {
            return Err(GroupError::Budget {
                wanted: u64::from(n),
                left,
            });
        }
        // bn-3rvui: every member counts toward the target's stop like any
        // job send.
        let target = super::unreachable::target_key(&key.host, key.port);
        let mut admissions = Vec::with_capacity(n as usize);
        for i in 1..=n {
            let admission = self
                .job
                .admit_now(format!("{label} ({i} of {n})"), false)
                .map_err(|e| ProbeError::from(AdmitError::from(e)))?;
            // Without `may_wait` an admission or the job's end comes back.
            let Some(admission) = admission else {
                return Err(ProbeError::from(AdmitError::from(self.job.ended())).into());
            };
            admissions.push(admission);
        }
        let job = &self.job;
        let turn = job.jobs.inner.lanes.acquire_as(
            cx,
            key,
            job.shared.id,
            job.shared.lane,
            Ask {
                probe: Some(self.hold.id),
                weight: n,
                ..Ask::one()
            },
        );
        let ticket = admissions.first().map(Admission::ticket);
        let turn = match ticket {
            Some(ticket) => ticket.cut(cx, turn).await,
            None => Ok(turn.await),
        };
        match turn {
            Ok(Turn::Slot(slot)) => {
                // The connects come after the wait: newer than every
                // failure counted so far.
                let since = job
                    .shared
                    .downs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .mark();
                for admission in &mut admissions {
                    admission.target = Some(target.clone());
                    admission.since = since;
                }
                Ok((admissions, slot))
            }
            Ok(Turn::Lapsed(lapsed)) => {
                drop(admissions);
                Err(ProbeError::from(lapsed).into())
            }
            // No bound on a probe's turn: `Expired` cannot come.
            Ok(Turn::Cancelled | Turn::Expired) => {
                drop(admissions);
                Err(ProbeError::from(AdmitError::from(job.ended())).into())
            }
            Err(interruption) => {
                let (state, reason) = super::end_of_stop(interruption.reason);
                job.shared.end_with(state, reason, &interruption.message);
                drop(admissions);
                Err(ProbeError::from(AdmitError::from(job.ended())).into())
            }
        }
    }

    /// The host held.
    #[must_use]
    pub const fn host(&self) -> &HostKey {
        self.hold.key()
    }

    /// The job holding it.
    #[must_use]
    pub fn job(&self) -> JobId {
        self.job.id()
    }

    /// How much of the hold is left.
    #[must_use]
    pub fn left(&self) -> Duration {
        self.hold.left()
    }

    /// Relayed requests to the host seen since the lane was granted (module
    /// docs): read it before and after a round of probes; a rise means the
    /// round shared the host with relayed traffic.
    #[must_use]
    pub fn relayed_seen(&self) -> u64 {
        self.hold.relayed_seen()
    }

    /// Why the lane ended, once it has.
    #[must_use]
    pub fn lapsed(&self) -> Option<LaneLapsed> {
        self.hold.lapsed()
    }

    /// Lets the host go now (as dropping it does).
    pub fn release(self) {
        drop(self);
    }

    /// The lane's ticket on the stop path (held for the lane's life).
    #[must_use]
    pub const fn ticket(&self) -> &Ticket {
        &self.ticket
    }
}

/// One granted turn: a concurrency slot on its host (and in all) until it
/// is settled or dropped.
pub struct LaneSlot {
    lanes: Lanes,
    key: HostKey,
    job: JobId,
    grant: Grant,
    settled: bool,
}

impl std::fmt::Debug for LaneSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaneSlot")
            .field("host", &self.key)
            .field("job", &self.job)
            .finish_non_exhaustive()
    }
}

impl LaneSlot {
    /// The host.
    #[must_use]
    pub const fn key(&self) -> &HostKey {
        &self.key
    }

    /// The request was sent: the slot frees and the turn stays used.
    pub fn sent(mut self) {
        self.settled = true;
        self.lanes.release(&self.key, self.job, self.grant, true);
    }
}

impl Drop for LaneSlot {
    /// Not sent: the slot frees and the turn is given back if it can be.
    fn drop(&mut self) {
        if !self.settled {
            self.lanes.release(&self.key, self.job, self.grant, false);
        }
    }
}

#[cfg(test)]
mod tests;
