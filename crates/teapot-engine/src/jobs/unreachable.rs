//! A job's count of connect failures per host (bn-3m6r).
//!
//! A target that stops answering (its process crashed, its listener is
//! gone) makes every later request fail at the connect. Without a bound a
//! scan sends all of them, lists each as a refusal and ends `completed`. A
//! job counts connect failures in a row per host; at `[jobs]
//! max-connect-failures` it stops work on the host ([`HostDown`]) and the
//! command says so in its result. Any connect that works starts the host's
//! count again. Other hosts are not touched.
//!
//! The same shape as `challenge::HostBlocks`, which counts blocked
//! responses: pure, no I/O.

use std::collections::HashMap;

use super::lanes;

/// Most hosts one [`HostDowns`] tracks; a job that meets more counts the
/// rest as one untracked failure each.
pub const MAX_TRACKED_HOSTS: usize = 1_024;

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
}

/// One job's connect failures in a row per host.
#[derive(Debug, Clone)]
pub struct HostDowns {
    limit: u32,
    /// Failures in a row and the last one, per target not yet down.
    runs: HashMap<String, (u32, String)>,
    down: Vec<HostDown>,
    /// Every target that ever reached the limit, one entry each (the latest
    /// stop and how often an answer lifted it), at most
    /// [`MAX_TRACKED_HOSTS`]. Sticky: a lifted stop does not remove it, so
    /// the scan stays incomplete (bn-3m6r).
    ever: std::collections::BTreeMap<String, Ever>,
    /// A target reached the limit when `ever` was full: the set is not
    /// complete, and a report must treat every target as possibly lost.
    overflow: bool,
}

/// One target that reached the limit, as the job remembers it.
#[derive(Debug, Clone)]
struct Ever {
    down: HostDown,
    lifts: u32,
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
        Self {
            limit: limit.max(1),
            runs: HashMap::new(),
            down: Vec::new(),
            ever: std::collections::BTreeMap::new(),
            overflow: false,
        }
    }

    /// The hosts stopped, in the order they were.
    #[must_use]
    pub fn down(&self) -> &[HostDown] {
        &self.down
    }

    /// Every target that ever reached the limit, by key, and whether the
    /// set overflowed.
    #[must_use]
    pub fn ever(&self) -> (Vec<HostDown>, bool) {
        (
            self.ever.values().map(|e| e.down.clone()).collect(),
            self.overflow,
        )
    }

    /// Whether `key` ever reached the limit.
    #[must_use]
    pub fn ever_has(&self, key: &str) -> bool {
        self.ever.contains_key(key)
    }

    /// Targets the job holds state for (runs, stops, history): bounded.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.runs.len() + self.down.len() + self.ever.len()
    }

    /// The stop of `host`, when it is down.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&HostDown> {
        self.down.iter().find(|d| d.host == key)
    }

    /// The failures in a row at `key` and the last one: the stop, or the
    /// count still under the limit.
    #[must_use]
    pub fn state(&self, key: &str) -> Option<(u32, String)> {
        self.get(key)
            .map(|d| (d.consecutive, d.last_error.clone()))
            .or_else(|| self.runs.get(key).cloned())
            .or_else(|| {
                self.ever
                    .get(key)
                    .map(|e| (e.down.consecutive, e.down.last_error.clone()))
            })
    }

    /// A connect to `key` ([`target_key`]) failed (`error`: in words).
    pub fn failed(&mut self, key: &str, error: &str) -> DownVerdict {
        let key = key.to_owned();
        if self.down.iter().any(|d| d.host == key) {
            return DownVerdict::AlreadyDown;
        }
        if !self.runs.contains_key(&key) && self.runs.len() + self.down.len() >= MAX_TRACKED_HOSTS {
            // Not tracked, so not counted: it may be down. Fail closed: the
            // record says it lost track of targets.
            self.overflow = true;
            return DownVerdict::Failing { consecutive: 1 };
        }
        // bn-13yf round 11: an error may quote a URL; whole, or withheld
        // when a cut could hide a value.
        let last_error = teapot_core::redact::cut_for_message(error, 200);
        let run = self.runs.entry(key.clone()).or_insert((0, String::new()));
        run.0 = run.0.saturating_add(1);
        run.1.clone_from(&last_error);
        let consecutive = run.0;
        if consecutive < self.limit {
            return DownVerdict::Failing { consecutive };
        }
        self.runs.remove(&key);
        let down = HostDown {
            host: key,
            consecutive,
            last_error,
        };
        self.down.push(down.clone());
        if let Some(e) = self.ever.get_mut(&down.host) {
            e.down = down.clone();
        } else if self.ever.len() < MAX_TRACKED_HOSTS {
            self.ever.insert(
                down.host.clone(),
                Ever {
                    down: down.clone(),
                    lifts: 0,
                },
            );
        } else {
            self.overflow = true;
        }
        DownVerdict::Down(down)
    }

    /// A connect to `key` worked: its count starts again, and a stop in
    /// force is lifted (the answer shows the target is up).
    pub fn connected(&mut self, key: &str) {
        self.runs.remove(key);
        if let Some(at) = self.down.iter().position(|d| d.host == key) {
            let lifted = self.down.remove(at);
            if let Some(e) = self.ever.get_mut(&lifted.host) {
                e.lifts = e.lifts.saturating_add(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_stops_and_lifts_keep_one_entry_per_target_and_stay_bounded() {
        let mut d = HostDowns::new(1);
        for _ in 0..10_000 {
            assert!(matches!(d.failed("a.test:80", "x"), DownVerdict::Down(_)));
            d.connected("a.test:80");
        }
        assert_eq!(d.tracked(), 1);
        assert_eq!(d.ever().0.len(), 1);
        // Many targets: capped, and the overflow says the set is partial.
        for n in 0..(MAX_TRACKED_HOSTS + 50) {
            let key = format!("h{n}.test:80");
            let _ = d.failed(&key, "x");
            d.connected(&key);
        }
        assert!(d.tracked() <= 2 * MAX_TRACKED_HOSTS + 1, "{}", d.tracked());
        assert!(d.ever().0.len() <= MAX_TRACKED_HOSTS);
        assert!(d.ever().1, "the overflow is recorded");
    }

    #[test]
    fn an_answer_lifts_a_stop_and_the_history_keeps_it() {
        let mut d = HostDowns::new(2);
        assert_eq!(
            d.failed("a.test:80", "x"),
            DownVerdict::Failing { consecutive: 1 }
        );
        assert!(matches!(
            d.failed("a.test:80", "refused"),
            DownVerdict::Down(_)
        ));
        d.connected("a.test:80");
        assert!(d.get("a.test:80").is_none());
        assert_eq!(d.state("a.test:80"), Some((2, "refused".to_owned())));
        assert_eq!(
            d.failed("a.test:80", "x"),
            DownVerdict::Failing { consecutive: 1 }
        );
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
        d.connected("a.test:80");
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
