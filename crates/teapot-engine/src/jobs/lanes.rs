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
//! # Not here
//!
//! This is not the pass's limits nor the allocator: a request still needs
//! both. The exclusive timing lane (M5, bn-2umc) goes at
//! [`exclusive_timing_lane`], the one seam left for it.
//!
//! Owner: bn-32mb. M4, notes/m4-layout.md.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::sync::Notify;
use serde::Serialize;
use teapot_core::names::canonical::{WireHost, canonicalize_server_name};
use teapot_store::config::jobs::JobLimits;

use crate::clock::SharedClock;
use crate::stop::JobId;

/// Most hosts the limiter tracks at once.
pub const MAX_HOSTS: usize = 4_096;
/// Most hosts listed in `proxy status` under `jobs.lanes.busiest`.
pub const LANES_LISTED: usize = 32;
/// Most hosts listed per job under `waiting_on`.
pub const WAITING_LISTED: usize = 16;
/// The longest one wait sleeps before it looks again (a task cancelled
/// without a stop still leaves within this).
const RECHECK: Duration = Duration::from_secs(1);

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
    pub fn fix(&self) -> String {
        format!(
            "ask for at most {} (--{} {}), or raise the limit: teapot config set jobs.{} {}",
            self.most, self.key, self.most, self.key, self.asked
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
}

impl Host {
    /// Nothing to remember: dropping it changes nothing.
    fn idle(&self, now: Duration) -> bool {
        self.in_flight == 0
            && self.queue.is_empty()
            && self.next <= now
            && self
                .jobs
                .values()
                .all(|j| j.in_flight == 0 && j.next <= now)
    }

    /// When it goes idle if nothing more is granted: `None` while requests
    /// are in flight or waiting.
    fn idle_at(&self) -> Option<Duration> {
        (self.in_flight == 0 && self.queue.is_empty()).then(|| {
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
}

/// What a granted turn changed, so an unused one can be given back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Grant {
    host_prev: Duration,
    host_set: Duration,
    job_prev: Duration,
    job_set: Duration,
}

#[derive(Debug, Clone, Copy)]
enum Step {
    Granted(Grant),
    /// Look again after this long, or when the limiter changes (`None`).
    Wait(Option<Duration>),
}

fn period(rate: u32) -> Duration {
    Duration::from_secs(1) / rate.max(1)
}

/// bn-2umc (M5): the exclusive timing lane. A timing-sensitive check will
/// hold a host alone here (no other job's request in flight to it while it
/// measures). Until then every request may go.
const fn exclusive_timing_lane(_host_in_flight: u32, _job: JobId) -> bool {
    true
}

#[derive(Debug, Default)]
struct State {
    hosts: HashMap<HostKey, Host>,
    in_flight: u32,
    waiters: BTreeMap<u64, Waiter>,
    next_waiter: u64,
    evicted: u64,
}

impl State {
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
    fn readiness(
        &self,
        id: u64,
        key: &HostKey,
        job: JobId,
        lane: JobLane,
        limits: LaneLimits,
        now: Duration,
    ) -> Result<(), Option<Duration>> {
        let Some(host) = self.hosts.get(key) else {
            return Err(None);
        };
        // First come first served among the waiters whose own lane allows.
        for other in &host.queue {
            if *other == id {
                break;
            }
            if let Some(w) = self.waiters.get(other)
                && Self::job_allows(host, w.job, w.lane, now).is_ok()
            {
                return Err(None);
            }
        }
        let mut until: Option<Duration> = None;
        let mut slot = false;
        match Self::job_allows(host, job, lane, now) {
            Ok(()) => {}
            Err(None) => slot = true,
            Err(Some(d)) => until = Some(d),
        }
        if host.in_flight >= limits.concurrency || !exclusive_timing_lane(host.in_flight, job) {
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
        let (job, lane, key, queued) = (waiter.job, waiter.lane, waiter.key.clone(), waiter.queued);
        if !queued {
            if !self.hosts.contains_key(&key) {
                if self.hosts.len() >= MAX_HOSTS {
                    self.sweep(now);
                }
                if self.hosts.len() >= MAX_HOSTS {
                    // Room comes when a host goes idle.
                    let soonest = self.hosts.values().filter_map(Host::idle_at).min();
                    return Step::Wait(soonest.map(|at| at.saturating_sub(now)));
                }
                self.hosts.insert(key.clone(), Host::default());
            }
            if let Some(host) = self.hosts.get_mut(&key) {
                host.queue.push_back(id);
            }
            if let Some(w) = self.waiters.get_mut(&id) {
                w.queued = true;
            }
        }
        if let Err(wait) = self.readiness(id, &key, job, lane, limits, now) {
            return Step::Wait(wait);
        }
        if self.in_flight >= limits.max_concurrency {
            return Step::Wait(None);
        }
        // A free slot in all goes to the earliest waiter, any host, that
        // could go now: no host starves another at the total cap.
        let earlier_ready = self.waiters.range(..id).any(|(other, w)| {
            w.queued
                && self
                    .readiness(*other, &w.key, w.job, w.lane, limits, now)
                    .is_ok()
        });
        if earlier_ready {
            return Step::Wait(None);
        }
        // Granted.
        self.waiters.remove(&id);
        self.in_flight += 1;
        let Some(host) = self.hosts.get_mut(&key) else {
            return Step::Wait(None);
        };
        host.queue.retain(|w| *w != id);
        host.in_flight += 1;
        let host_prev = host.next;
        host.next = now + period(limits.rate);
        let pj = host.jobs.entry(job).or_default();
        pj.in_flight += 1;
        let job_prev = pj.next;
        pj.next = now + period(lane.rate);
        Step::Granted(Grant {
            host_prev,
            host_set: host.next,
            job_prev,
            job_set: pj.next,
        })
    }

    fn release(&mut self, key: &HostKey, job: JobId, grant: Grant, used: bool, now: Duration) {
        self.in_flight = self.in_flight.saturating_sub(1);
        let Some(host) = self.hosts.get_mut(key) else {
            return;
        };
        host.in_flight = host.in_flight.saturating_sub(1);
        // An unused turn is given back when nothing was granted since.
        if !used && host.next == grant.host_set {
            host.next = grant.host_prev;
        }
        if let Some(pj) = host.jobs.get_mut(&job) {
            pj.in_flight = pj.in_flight.saturating_sub(1);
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
                },
            );
            id
        };
        let mut guard = WaitGuard {
            lanes: self,
            id,
            done: false,
        };
        loop {
            let mut notified = pin!(self.inner.notify.notified());
            notified.as_mut().enable();
            let now = self.inner.clock.monotonic();
            let step = self.state().try_take(id, self.inner.limits, now);
            let wait = match step {
                Step::Granted(grant) => {
                    guard.done = true;
                    self.inner.notify.notify_waiters();
                    return Some(LaneSlot {
                        lanes: self.clone(),
                        key,
                        job,
                        grant,
                        settled: false,
                    });
                }
                Step::Wait(Some(d)) => d.min(RECHECK),
                Step::Wait(None) => RECHECK,
            };
            // A sleep ends early when the task is cancelled.
            let _ = asupersync::time::timeout(cx.now(), wait, notified).await;
            if cx.is_cancel_requested() {
                return None;
            }
        }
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

/// Leaves the queue when a wait ends without a turn.
struct WaitGuard<'a> {
    lanes: &'a Lanes,
    id: u64,
    done: bool,
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.lanes.cancel(self.id);
        }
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
