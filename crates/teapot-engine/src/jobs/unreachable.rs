//! A job's count of connect failures per host (bn-3m6r).
//!
//! A target that stops answering (its process crashed, its listener is
//! gone) makes every later request fail at the connect. Without a bound a
//! scan sends all of them, lists each as a refusal and ends `completed`. A
//! job counts connect failures in a row per host; at `[jobs]
//! max-connect-failures` it stops work on the host ([`HostDown`]) and the
//! command says so in its result. Other hosts are not touched.
//!
//! "In a row" is in the order the connects were made, not the order their
//! results come back (bn-3rvui). A request that connected settles when its
//! answer is read, which can be long after failures of connects made later:
//! an answer from a server that died meanwhile proves nothing about the
//! connects after it. So each request carries the [`Mark`] of the failures
//! counted when it was admitted, and its connect starts the target's count
//! again only when no failure at that target was counted since. A stop
//! holds for the rest of the job: no request to a stopped target is
//! admitted, so every answer that comes after the stop is on a connect
//! made before the failure that stopped it. The count a stop shows is the
//! one that reached the limit.
//!
//! The tracker is bounded and fails closed ([`super::streaks`]): it holds
//! at most [`MAX_TRACKED_HOSTS`] counts and stops together and never drops
//! one. A count goes only when its target answers; a stop never goes. When
//! the tracker is full, admission skips a target it does not hold
//! ([`HostDowns::untrackable`], [`TRACKER_FULL`]), so the scan ends
//! incomplete and the result says why.
//!
//! The same shape as `challenge::HostBlocks`, which counts blocked
//! responses: pure, no I/O.

use super::lanes;
use super::streaks::Streaks;

/// Most targets one [`HostDowns`] holds, counts and stops together.
pub const MAX_TRACKED_HOSTS: usize = 16_384;

/// Why a target is skipped when the tracker cannot record it: it cannot be
/// counted, so it is not sent to (bn-3rvui).
pub const TRACKER_FULL: &str = "not sent: the job's count of connect failures is full (or the target's name is longer than a host name), so this target could not be tracked";

/// The reason of a request skipped because its job found the host down.
pub const HOST_UNREACHABLE: &str = "host-unreachable";

/// The key of a target: the canonical host and the port, `host:port`
/// (`[::1]:80` for an IPv6 address). One service going away says nothing of
/// another port on the same host.
#[must_use]
pub fn target_key(host: &str, port: u16) -> String {
    let host = lanes::canonical_host(host);
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// A host a job stopped work on because it did not answer a connect.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct HostDown {
    /// The target, `host:port` ([`target_key`]).
    pub host: String,
    /// Connect failures in a row that stopped it.
    pub consecutive: u32,
    /// The last failure, in words.
    pub last_error: String,
}

impl HostDown {
    /// The line for the job's result.
    #[must_use]
    pub fn describe(&self) -> String {
        format!(
            "stopped work on {} after {} connect failures in a row; the last was: {}",
            self.host, self.consecutive, self.last_error
        )
    }
}

/// What [`HostDowns::failed`] makes of one connect failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownVerdict {
    /// Failed, `consecutive` in a row, still under the limit.
    Failing {
        /// Failures in a row.
        consecutive: u32,
    },
    /// The limit was reached now: the job stops work on this host.
    Down(HostDown),
    /// The host was already down.
    AlreadyDown,
    /// Not counted: the tracker cannot record the target. Admission skips
    /// it from now on ([`HostDowns::untrackable`]).
    Untracked,
}

/// The failures a job had counted when a request was admitted
/// ([`HostDowns::mark`]): what its connect is newer than.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mark(u64);

/// One target's failures in a row, under the limit.
#[derive(Debug, Clone)]
struct Run {
    consecutive: u32,
    last_error: String,
    /// The [`Mark`] just after its latest failure was counted.
    latest: Mark,
}

/// One job's connect failures in a row per host.
#[derive(Debug, Clone)]
pub struct HostDowns {
    limit: u32,
    /// Failures counted, every target: the order an answer is weighed in.
    counted: Mark,
    /// Failures in a row per target not yet down, and the targets stopped
    /// in the order they were. A stop holds for the rest of the job (module
    /// docs).
    table: Streaks<Run, HostDown>,
    /// A target could not be tracked: it was skipped, so a report must
    /// treat every target as possibly lost.
    overflow: bool,
}

/// `host` and `port` of a [`target_key`].
#[must_use]
pub fn split_key(key: &str) -> (String, u16) {
    let (host, port) = key.rsplit_once(':').unwrap_or((key, "0"));
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    (host.to_owned(), port.parse().unwrap_or(0))
}

impl HostDowns {
    /// A count that stops a host after `limit` (at least 1) failures in a
    /// row.
    #[must_use]
    pub fn new(limit: u32) -> Self {
        Self::with_cap(limit, MAX_TRACKED_HOSTS)
    }

    /// As [`Self::new`], holding at most `cap` targets: tests reach the cap
    /// with a small one.
    #[must_use]
    pub(crate) fn with_cap(limit: u32, cap: usize) -> Self {
        Self {
            limit: limit.max(1),
            counted: Mark::default(),
            table: Streaks::new(cap),
            overflow: false,
        }
    }

    /// The failures counted so far: a request admitted now carries it, and
    /// its connect starts a target's count again only when no failure at
    /// that target came after it ([`Self::answered`]).
    #[must_use]
    pub const fn mark(&self) -> Mark {
        self.counted
    }

    /// The hosts stopped, in the order they were.
    #[must_use]
    pub fn down(&self) -> &[HostDown] {
        self.table.stops()
    }

    /// Every target that reached the limit (a stop holds for the job), and
    /// whether the tracker overflowed, so the set may be partial.
    #[must_use]
    pub fn ever(&self) -> (Vec<HostDown>, bool) {
        (self.table.stops().to_vec(), self.overflow)
    }

    /// Targets the job holds state for (runs and stops): at most
    /// [`MAX_TRACKED_HOSTS`].
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.table.len()
    }

    /// Whether admission must skip `key`: the tracker holds no count or
    /// stop for it and cannot record one ([`Streaks::untrackable`]).
    #[must_use]
    pub fn untrackable(&self, key: &str) -> bool {
        self.table.untrackable(key)
    }

    /// Whether a target was skipped, or not counted, because the tracker
    /// could not record it.
    #[must_use]
    pub const fn overflowed(&self) -> bool {
        self.overflow
    }

    /// A target was skipped because the tracker cannot record it
    /// ([`Self::untrackable`]): the record says the set of lost targets
    /// may be partial.
    pub const fn note_untracked(&mut self) {
        self.overflow = true;
    }

    /// The stop of `host`, when it is down.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&HostDown> {
        self.table.stop(key)
    }

    /// The failures in a row at `key` and the last one: the count that
    /// stopped it, or the count still under the limit.
    #[must_use]
    pub fn state(&self, key: &str) -> Option<(u32, String)> {
        self.get(key)
            .map(|d| (d.consecutive, d.last_error.clone()))
            .or_else(|| {
                self.table
                    .run(key)
                    .map(|r| (r.consecutive, r.last_error.clone()))
            })
    }

    /// A connect to `key` ([`target_key`]) failed (`error`: in words).
    pub fn failed(&mut self, key: &str, error: &str) -> DownVerdict {
        if self.table.stop(key).is_some() {
            return DownVerdict::AlreadyDown;
        }
        let counted = Mark(self.counted.0.saturating_add(1));
        let Some(run) = self.table.touch(key, || Run {
            consecutive: 0,
            last_error: String::new(),
            latest: Mark::default(),
        }) else {
            // The tracker cannot record it: not counted. Fail closed:
            // admission skips the target from now on, and the record says
            // so.
            self.overflow = true;
            return DownVerdict::Untracked;
        };
        self.counted = counted;
        // bn-13yf round 11: an error may quote a URL; whole, or withheld
        // when a cut could hide a value.
        let last_error = teapot_core::redact::cut_for_message(error, 200);
        run.consecutive = run.consecutive.saturating_add(1);
        run.last_error.clone_from(&last_error);
        run.latest = self.counted;
        let consecutive = run.consecutive;
        if consecutive < self.limit {
            return DownVerdict::Failing { consecutive };
        }
        let down = HostDown {
            host: key.to_owned(),
            consecutive,
            last_error,
        };
        // The stop takes its run's place, so it always fits.
        let stopped = self.table.add_stop(key, down.clone());
        debug_assert!(stopped, "a run becomes its stop");
        DownVerdict::Down(down)
    }

    /// A request to `key` admitted at `since` connected: the target's count
    /// starts again, unless a failure there was counted after `since` (the
    /// connect is older than that failure and says nothing of it), or the
    /// target is stopped (module docs).
    pub fn answered(&mut self, key: &str, since: Mark) {
        if self.table.run(key).is_some_and(|run| run.latest <= since) {
            self.table.end_run(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stop_and_its_count_hold_and_the_tracker_stays_bounded() {
        let mut d = HostDowns::new(1);
        for _ in 0..10_000 {
            let since = d.mark();
            let _ = d.failed("a.test:80", "x");
            d.answered("a.test:80", since);
            d.answered("a.test:80", d.mark());
        }
        assert_eq!(d.tracked(), 1);
        assert_eq!(d.ever().0.len(), 1);
        assert_eq!(d.state("a.test:80"), Some((1, "x".to_owned())));
        // Many targets: capped, and the overflow says the set is partial.
        for n in 0..(MAX_TRACKED_HOSTS + 50) {
            let key = format!("h{n}.test:80");
            let _ = d.failed(&key, "x");
            d.answered(&key, d.mark());
        }
        assert!(d.tracked() <= MAX_TRACKED_HOSTS, "{}", d.tracked());
        assert!(d.ever().0.len() <= MAX_TRACKED_HOSTS);
        assert!(d.ever().1, "the overflow is recorded");
    }

    /// bn-3rvui: the answer to a request admitted before the failures comes
    /// after the stop (a server that died with the request in hand still
    /// sends its answer). It neither lifts the stop nor changes the count
    /// the stop shows; the failures that come after it are not counted.
    #[test]
    fn an_answer_on_a_connect_older_than_the_stop_does_not_lift_it() {
        let mut d = HostDowns::new(2);
        let before = d.mark();
        assert_eq!(
            d.failed("a.test:80", "x"),
            DownVerdict::Failing { consecutive: 1 }
        );
        let between = d.mark();
        assert!(matches!(
            d.failed("a.test:80", "refused"),
            DownVerdict::Down(_)
        ));
        d.answered("a.test:80", before);
        d.answered("a.test:80", between);
        assert!(d.get("a.test:80").is_some(), "the stop holds");
        assert_eq!(d.failed("a.test:80", "x"), DownVerdict::AlreadyDown);
        assert_eq!(d.state("a.test:80"), Some((2, "refused".to_owned())));
        assert_eq!(d.ever().0.len(), 1);
    }

    /// bn-3rvui: under the limit, an answer resets the count only when its
    /// request was admitted after the target's latest failure. A failure at
    /// another target does not make it stale.
    #[test]
    fn an_answer_resets_the_count_only_when_its_connect_is_newer_than_the_failures() {
        let mut d = HostDowns::new(3);
        let old = d.mark();
        assert_eq!(
            d.failed("a.test:80", "x"),
            DownVerdict::Failing { consecutive: 1 }
        );
        assert_eq!(
            d.failed("a.test:80", "x"),
            DownVerdict::Failing { consecutive: 2 }
        );
        // Admitted before both failures: stale, the run goes on.
        d.answered("a.test:80", old);
        assert_eq!(d.state("a.test:80"), Some((2, "x".to_owned())));
        // Admitted after them, with another target failing meanwhile: the
        // run starts again.
        let new = d.mark();
        assert_eq!(
            d.failed("b.test:80", "x"),
            DownVerdict::Failing { consecutive: 1 }
        );
        d.answered("a.test:80", new);
        assert_eq!(d.state("a.test:80"), None);
        assert_eq!(d.state("b.test:80"), Some((1, "x".to_owned())));
    }

    /// bn-3rvui (review cr-1m8c0f): the reviewer's sweep. One failure at
    /// `extra`, then a cap's worth of other targets, three times over. No
    /// count is evicted, so the sweeps cannot erase extra's: its third
    /// failure stops it, or, once the tracker is full, it is the other
    /// targets that are not recorded and admission skips them.
    #[test]
    fn a_sweep_of_other_targets_never_erases_a_count() {
        const CAP: usize = 64;
        let mut d = HostDowns::with_cap(3, CAP);
        let mut verdicts = Vec::new();
        for round in 0..3 {
            verdicts.push(d.failed("extra.test:80", "connect-failed"));
            for i in 0..CAP {
                let _ = d.failed(&format!("h{round}-{i}.test:80"), "connect-failed");
            }
        }
        assert_eq!(
            &verdicts[..2],
            &[
                DownVerdict::Failing { consecutive: 1 },
                DownVerdict::Failing { consecutive: 2 }
            ]
        );
        assert!(
            matches!(&verdicts[2], DownVerdict::Down(h) if h.consecutive == 3),
            "{verdicts:?}"
        );
        assert!(d.get("extra.test:80").is_some(), "a fourth is skipped");
        assert_eq!(d.tracked(), CAP, "nothing grows past the cap");
        assert!(
            d.untrackable("h2-0.test:80"),
            "a target not held is skipped"
        );
        assert!(d.overflowed(), "the result says the tracker was full");
    }

    /// bn-3rvui: a tracker full of counts, with no stop, records no new
    /// target: admission skips it, and no count is dropped. An answer frees
    /// its count's room.
    #[test]
    fn a_tracker_full_of_counts_fails_closed_and_drops_none() {
        let mut d = HostDowns::with_cap(3, 4);
        for n in 0..4 {
            let _ = d.failed(&format!("h{n}.test:80"), "connect-failed");
        }
        assert_eq!(
            d.failed("extra.test:80", "connect-failed"),
            DownVerdict::Untracked
        );
        assert!(d.untrackable("extra.test:80"));
        assert!(!d.untrackable("h0.test:80"), "a target held still counts");
        assert_eq!(
            d.failed("h0.test:80", "connect-failed"),
            DownVerdict::Failing { consecutive: 2 }
        );
        assert_eq!(d.tracked(), 4);
        assert!(d.overflowed());
        d.answered("h1.test:80", d.mark());
        assert!(!d.untrackable("extra.test:80"), "the answer made room");
        assert_eq!(
            d.failed("extra.test:80", "connect-failed"),
            DownVerdict::Failing { consecutive: 1 }
        );
    }

    /// bn-3rvui: full of stops, the same: nothing new is recorded and no
    /// stop is dropped. At the real cap.
    #[test]
    fn a_tracker_full_of_stops_fails_closed_at_the_cap() {
        let mut full = HostDowns::new(1);
        for n in 0..MAX_TRACKED_HOSTS {
            assert!(matches!(
                full.failed(&format!("h{n}.test:80"), "connect-failed"),
                DownVerdict::Down(_)
            ));
        }
        assert_eq!(
            full.failed("extra.test:80", "connect-failed"),
            DownVerdict::Untracked
        );
        assert!(full.untrackable("extra.test:80"), "admission skips it");
        assert!(
            !full.untrackable("h0.test:80"),
            "a stop is skipped as a stop"
        );
        assert!(full.get("h0.test:80").is_some(), "no stop is dropped");
        assert_eq!(full.tracked(), MAX_TRACKED_HOSTS);
        assert!(full.overflowed());
    }

    #[test]
    fn the_key_is_canonical_with_its_port() {
        assert_eq!(target_key("App.Test", 8080), "app.test:8080");
        assert_eq!(target_key("::1", 80), "[::1]:80");
    }

    #[test]
    fn a_host_is_down_after_the_limit_in_a_row_and_an_answer_resets_the_count() {
        let mut d = HostDowns::new(3);
        assert_eq!(
            d.failed("a.test:80", "x"),
            DownVerdict::Failing { consecutive: 1 }
        );
        d.answered("a.test:80", d.mark());
        assert_eq!(
            d.failed("a.test:80", "x"),
            DownVerdict::Failing { consecutive: 1 }
        );
        assert_eq!(
            d.failed("a.test:80", "x"),
            DownVerdict::Failing { consecutive: 2 }
        );
        assert!(
            matches!(d.failed("a.test:80", "refused"), DownVerdict::Down(h) if h.consecutive == 3)
        );
        assert_eq!(d.failed("a.test:80", "x"), DownVerdict::AlreadyDown);
        assert!(d.get("a.test:80").is_some());
        assert!(d.get("b.test:80").is_none());
        assert_eq!(
            d.failed("b.test:80", "x"),
            DownVerdict::Failing { consecutive: 1 }
        );
    }
}
