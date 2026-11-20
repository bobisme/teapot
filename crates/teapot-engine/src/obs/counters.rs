//! Lock-free health counters, shared by every connection (`Arc<Counters>` in
//! [`crate::dispatch::ConnContext`] and [`crate::engine::EngineCtx`]).
//!
//! Connection counts (accepted, active, over the cap, how they ended) are the
//! listener's own [`crate::listener::ListenerStats`]; this struct holds what
//! the layers above the listener count. Each is one relaxed atomic add: a
//! counter is a number for `proxy status`, never a synchronisation point.
//! `*_open` gauges rise and fall through a guard that gives back on drop, so
//! a task that ends any way (panic and cancellation included) is not left
//! counted (spike 1's leak check: `clients_open`, `upstreams_open`).
//!
//! Who counts what (the seams):
//!
//! | Counter | Counted by |
//! |---|---|
//! | `flows.*` | the flow pipeline, once per flow ([`Counters::flow`]; bn-3ad, bn-2g9) |
//! | `upstream.dials`, `dial_failures` | the dial path (the stand-in in `dispatch.rs` now; bn-3as `connector`) |
//! | `upstream.open` | the upstream pool, a guard per pooled connection ([`Counters::upstream_opened`]; bn-3as) |
//! | `tls.*` | TLS interception and the upstream client (bn-3cn, bn-3as) |
//! | `gate_refusals` | the hallpass gate (bn-3e1) |
//! | `events_dropped` | the event bus, for lossy notifications (bn-32s) |
//!
//! Owner: bn-1du.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

/// How a flow ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowOutcome {
    /// The response was relayed to the end.
    Completed,
    /// The client went away before the end.
    ClientGone,
    /// The upstream could not be reached, or failed mid-flow.
    UpstreamFailed,
    /// A timeout ended it.
    TimedOut,
    /// Refused before any byte went upstream (gate, scope, loop guard).
    Refused,
    /// Answered by teapot itself (setup page, a local error reply).
    LocalReply,
    /// Cancelled (shutdown).
    Cancelled,
}

/// Which TLS handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsSide {
    /// teapot acting as the server, to an intercepted client.
    Client,
    /// teapot acting as the client, to the upstream.
    Upstream,
}

/// The counters; see the module docs.
#[derive(Debug, Default)]
pub struct Counters {
    flows: [AtomicU64; 7],
    dials: AtomicU64,
    dial_failures: AtomicU64,
    upstream_open: AtomicU64,
    tls_client: AtomicU64,
    tls_client_failed: AtomicU64,
    tls_upstream: AtomicU64,
    tls_upstream_failed: AtomicU64,
    gate_refusals: AtomicU64,
    events_dropped: AtomicU64,
}

fn add(counter: &AtomicU64, n: u64) {
    counter.fetch_add(n, Ordering::Relaxed);
}

const fn flow_index(outcome: FlowOutcome) -> usize {
    match outcome {
        FlowOutcome::Completed => 0,
        FlowOutcome::ClientGone => 1,
        FlowOutcome::UpstreamFailed => 2,
        FlowOutcome::TimedOut => 3,
        FlowOutcome::Refused => 4,
        FlowOutcome::LocalReply => 5,
        FlowOutcome::Cancelled => 6,
    }
}

impl Counters {
    /// A fresh set, shared.
    #[must_use]
    pub fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// One flow ended with `outcome`.
    pub fn flow(&self, outcome: FlowOutcome) {
        add(&self.flows[flow_index(outcome)], 1);
    }

    /// An upstream dial began.
    pub fn dial_started(&self) {
        add(&self.dials, 1);
    }

    /// An upstream dial failed (refused, unreachable, timed out).
    pub fn dial_failed(&self) {
        add(&self.dial_failures, 1);
    }

    /// An upstream connection is open (pooled or in use) until the guard is
    /// dropped.
    #[must_use]
    pub fn upstream_opened(self: &Arc<Self>) -> OpenGuard {
        add(&self.upstream_open, 1);
        OpenGuard(Arc::clone(self))
    }

    /// A TLS handshake on `side` finished, successfully or not.
    pub fn tls_handshake(&self, side: TlsSide, ok: bool) {
        let (done, failed) = match side {
            TlsSide::Client => (&self.tls_client, &self.tls_client_failed),
            TlsSide::Upstream => (&self.tls_upstream, &self.tls_upstream_failed),
        };
        add(if ok { done } else { failed }, 1);
    }

    /// The gate refused a destination.
    pub fn gate_refused(&self) {
        add(&self.gate_refusals, 1);
    }

    /// `n` notifications were dropped because a listener fell behind.
    pub fn events_dropped(&self, n: u64) {
        add(&self.events_dropped, n);
    }

    /// A copy of every counter. Each is read on its own, so a snapshot taken
    /// while traffic flows may be a few counts apart between fields.
    #[must_use]
    pub fn snapshot(&self) -> CountersSnapshot {
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let f = |o| l(&self.flows[flow_index(o)]);
        CountersSnapshot {
            flows: FlowCounts {
                completed: f(FlowOutcome::Completed),
                client_gone: f(FlowOutcome::ClientGone),
                upstream_failed: f(FlowOutcome::UpstreamFailed),
                timed_out: f(FlowOutcome::TimedOut),
                refused: f(FlowOutcome::Refused),
                local_reply: f(FlowOutcome::LocalReply),
                cancelled: f(FlowOutcome::Cancelled),
            },
            upstream: UpstreamCounts {
                dials: l(&self.dials),
                dial_failures: l(&self.dial_failures),
                open: l(&self.upstream_open),
            },
            tls: TlsCounts {
                client_handshakes: l(&self.tls_client),
                client_failures: l(&self.tls_client_failed),
                upstream_handshakes: l(&self.tls_upstream),
                upstream_failures: l(&self.tls_upstream_failed),
            },
            gate_refusals: l(&self.gate_refusals),
            events_dropped: l(&self.events_dropped),
        }
    }
}

/// Holds one `upstream.open` count; gives it back on drop.
#[derive(Debug)]
pub struct OpenGuard(Arc<Counters>);

impl Drop for OpenGuard {
    fn drop(&mut self) {
        self.0.upstream_open.fetch_sub(1, Ordering::Relaxed);
    }
}

/// [`Counters`] at one moment, as `proxy status --json` shows them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct CountersSnapshot {
    /// Flows by how they ended.
    pub flows: FlowCounts,
    /// Upstream connections.
    pub upstream: UpstreamCounts,
    /// TLS handshakes.
    pub tls: TlsCounts,
    /// Destinations the gate refused.
    pub gate_refusals: u64,
    /// Notifications dropped for slow listeners.
    pub events_dropped: u64,
}

/// Flows by outcome.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct FlowCounts {
    /// [`FlowOutcome::Completed`].
    pub completed: u64,
    /// [`FlowOutcome::ClientGone`].
    pub client_gone: u64,
    /// [`FlowOutcome::UpstreamFailed`].
    pub upstream_failed: u64,
    /// [`FlowOutcome::TimedOut`].
    pub timed_out: u64,
    /// [`FlowOutcome::Refused`].
    pub refused: u64,
    /// [`FlowOutcome::LocalReply`].
    pub local_reply: u64,
    /// [`FlowOutcome::Cancelled`].
    pub cancelled: u64,
}

impl FlowCounts {
    /// Every flow that ended.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.completed
            + self.client_gone
            + self.upstream_failed
            + self.timed_out
            + self.refused
            + self.local_reply
            + self.cancelled
    }
}

/// Upstream connections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct UpstreamCounts {
    /// Dials begun.
    pub dials: u64,
    /// Dials that failed.
    pub dial_failures: u64,
    /// Open now (pooled or in use).
    pub open: u64,
}

/// TLS handshakes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TlsCounts {
    /// With intercepted clients, completed.
    pub client_handshakes: u64,
    /// With intercepted clients, failed.
    pub client_failures: u64,
    /// With upstreams, completed.
    pub upstream_handshakes: u64,
    /// With upstreams, failed.
    pub upstream_failures: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_increments_are_all_counted() {
        const THREADS: u64 = 8;
        const EACH: u64 = 10_000;
        let counters = Counters::shared();
        std::thread::scope(|scope| {
            for t in 0..THREADS {
                let counters = &counters;
                scope.spawn(move || {
                    for i in 0..EACH {
                        counters.flow(if i % 2 == 0 {
                            FlowOutcome::Completed
                        } else {
                            FlowOutcome::ClientGone
                        });
                        counters.dial_started();
                        if i % 10 == 0 {
                            counters.dial_failed();
                        }
                        counters.tls_handshake(TlsSide::Client, t % 2 == 0);
                        counters.gate_refused();
                        counters.events_dropped(2);
                        let guard = counters.upstream_opened();
                        drop(guard);
                    }
                });
            }
        });
        let s = counters.snapshot();
        let all = THREADS * EACH;
        assert_eq!(s.flows.completed, all / 2);
        assert_eq!(s.flows.client_gone, all / 2);
        assert_eq!(s.flows.total(), all);
        assert_eq!(s.upstream.dials, all);
        assert_eq!(s.upstream.dial_failures, all / 10);
        assert_eq!(s.upstream.open, 0);
        assert_eq!(s.tls.client_handshakes, all / 2);
        assert_eq!(s.tls.client_failures, all / 2);
        assert_eq!(s.gate_refusals, all);
        assert_eq!(s.events_dropped, 2 * all);
    }

    #[test]
    fn open_guards_count_while_held() {
        let counters = Counters::shared();
        let a = counters.upstream_opened();
        let b = counters.upstream_opened();
        assert_eq!(counters.snapshot().upstream.open, 2);
        drop(a);
        assert_eq!(counters.snapshot().upstream.open, 1);
        drop(b);
        assert_eq!(counters.snapshot().upstream.open, 0);
        let json = serde_json::to_value(counters.snapshot()).expect("json");
        assert_eq!(json["upstream"]["open"], 0);
        assert_eq!(json["flows"]["local_reply"], 0);
    }
}
