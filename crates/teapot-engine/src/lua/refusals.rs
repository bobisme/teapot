//! A record of each script send the pass or the scope refused (bn-17me).
//!
//! `t.http.send` and `send_all` to a destination the scope or the pass
//! refuses return a caught error to the script, dial nothing and spend no
//! unit (bn-33ca). The proxy stores a refused flow and a CLI `requests
//! send` leaves an audit row with exit 4; this module gives a script's
//! refused send its record too, so a script probing destinations outside
//! the engagement is seen.
//!
//! # The record
//!
//! An audit row (the `events` table), not a flow: nothing was sent, and a
//! flow per refusal would let a script fill the flows table. Command
//! [`COMMAND`], client `lua` with id `script:<name>`, exit 4, `reason` the
//! refusal's code (`out-of-scope`, `address-not-listed`, ...), the pass in
//! force, and these arguments:
//!
//! - `script`, `job` (the job of the first refusal in the row; null when
//!   the caller had none) and `last_job`;
//! - `destination`: scheme, host and port only. Never the path, the query
//!   or the body: they may hold secrets;
//! - `count`: the exact number of refusals the row stands for;
//! - `first_at`, `last_at`: the first and last of them (engine clock);
//! - `repeats`: false for the row written at the first refusal, true for a
//!   row of counted repeats; `other`: true for the row of pairs past the cap.
//!
//! # The bound
//!
//! A script that loops over refusals must not flood the store. Per script,
//! refusals are kept per (reason, destination) pair:
//!
//! - the first refusal of a pair is written at once (count 1);
//! - repeats are counted in memory and written as one row with the exact
//!   count: on a period ([`FLUSH_PERIOD`], measured by the engine clock;
//!   checked at each refusal and at each look of the trust watcher), when
//!   scripts are reloaded or a script is disabled, and at engine stop
//!   ([`Refusals::flush_all`]);
//! - past [`MAX_PAIRS`] pairs a script's further pairs fall into one
//!   `other` pair (reason `other`, no destination) with an exact count, and
//!   past [`MAX_SCRIPTS`] scripts the further scripts share one entry,
//!   [`OTHER_SCRIPTS`].
//!
//! So a pair writes at most one row at once plus one per period and one per
//! reload, disable or stop, whatever the script does, and memory is fixed by
//! the caps. No refusal is uncounted: a row the writer does not take (its
//! queue is full, capture is off) goes back into its pair's count and is
//! written by a later flush; what is still unwritten at engine stop is
//! logged with its exact count. The counts since the engine started are in
//! `scripts list` (`refused_sends`, and the last refusal in the note) and
//! in `proxy status` (`health.script_refusals`).
//!
//! # Who calls it
//!
//! `ops/http.rs` calls [`Refusals::record`] for a send refused by the gate
//! (scope or pass, request-level or at connect); not for a stop, the window,
//! the allocator or a failed connect, which are not the engagement's
//! refusals. The recorder takes a job id but knows nothing of jobs: the M4
//! jobs (crawl, authz, macros) record their refusals in the job result
//! (bn-241n), not here.
//!
//! Owner: bn-17me.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use serde::Serialize;
use serde_json::{Value, json};
use teapot_api::registry::{
    AuditRecord, AuditSink, Client, ClientKind, Confirmation, Destructive, Exit, PassInForce,
};
use teapot_core::flow::Destination;
use teapot_lua::ops::JobId;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::clock::SharedClock;
use crate::obs::mask;

/// The audit row's command: what the script tried.
pub const COMMAND: &str = "lua.http.send";
/// How long repeats of a pair are counted before they are written.
pub const FLUSH_PERIOD: Duration = Duration::from_secs(60);
/// The most (reason, destination) pairs kept per script; the rest are its
/// `other` pair.
pub const MAX_PAIRS: usize = 64;
/// The most scripts kept; the rest share [`OTHER_SCRIPTS`].
pub const MAX_SCRIPTS: usize = super::health::MAX_SCRIPTS;
/// The reason of the pair past the cap.
pub const OTHER: &str = "other";
/// The script name of the entry the scripts past the cap share (no script
/// file stem has a space and parentheses).
pub const OTHER_SCRIPTS: &str = "(other scripts)";
/// The audit client id's prefix, as for `t.cmd` (`script:<name>`).
const CLIENT_PREFIX: &str = "script:";

/// One refused send.
#[derive(Debug, Clone, Copy)]
pub struct Refused<'a> {
    /// The script that made it (`eval` for `lua eval`).
    pub script: &'a str,
    /// Its job, when it ran in one.
    pub job: Option<JobId>,
    /// Where it would have gone.
    pub destination: &'a Destination,
    /// The refusal's code.
    pub reason: &'a str,
    /// When, by the engine clock.
    pub at: OffsetDateTime,
    /// When, by the engine clock's monotonic reading (the period).
    pub monotonic: Duration,
}

/// Where rows go: bound by the engine at `Lua::attach`.
pub struct Sink {
    /// The engine clock (the row's time and the period).
    pub clock: SharedClock,
    /// The audit writer (`EngineAudit` in the engine).
    pub audit: Arc<dyn AuditSink>,
    /// The pass in force at the write.
    pub pass: Arc<dyn Fn() -> Option<PassInForce> + Send + Sync>,
}

impl std::fmt::Debug for Sink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sink")
    }
}

/// The last refusal of a script, as `scripts list` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LastRefusal {
    /// The refusal's code.
    pub reason: String,
    /// `scheme://host:port`.
    pub destination: String,
    /// When (RFC 3339).
    pub at: String,
}

/// One script's refused sends since the engine started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScriptRefusals {
    /// How many.
    pub refused: u64,
    /// The last one.
    pub last: Option<LastRefusal>,
}

/// What `proxy status --json` carries under `health.script_refusals`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct RefusalsStatus {
    /// Script sends the pass or the scope refused since the engine started.
    pub total: u64,
    /// Audit rows written for them.
    pub rows: u64,
    /// Refusals counted and not yet in a written row.
    pub pending: u64,
    /// Rows the audit writer did not take (their counts went back to be
    /// written later).
    pub failed_writes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Key {
    reason: String,
    /// `None` for the `other` pair.
    destination: Option<Destination>,
}

#[derive(Debug)]
struct Pair {
    key: Key,
    /// Refusals not yet in a written row.
    pending: u64,
    /// The first and last of them, with their jobs.
    first: Option<(OffsetDateTime, Option<JobId>)>,
    last: Option<(OffsetDateTime, Option<JobId>)>,
    /// A row of this pair was handed to the writer.
    written: bool,
    /// The monotonic time of the last row handed over.
    written_at: Duration,
}

impl Pair {
    const fn new(key: Key) -> Self {
        Self {
            key,
            pending: 0,
            first: None,
            last: None,
            written: false,
            written_at: Duration::ZERO,
        }
    }

    /// Takes the pending refusals as a row of `script`, marks it written.
    fn take(&mut self, script: &str, monotonic: Duration) -> Option<Row> {
        if self.pending == 0 {
            return None;
        }
        let row = Row {
            script: script.to_owned(),
            key: self.key.clone(),
            count: self.pending,
            first: self.first?,
            last: self.last?,
            repeats: self.written,
        };
        self.pending = 0;
        self.first = None;
        self.last = None;
        self.written = true;
        self.written_at = monotonic;
        Some(row)
    }

    /// Puts back the count of a row the writer did not take.
    fn restore(&mut self, row: &Row) {
        self.pending += row.count;
        self.first = Some(match self.first {
            Some(first) if first.0 < row.first.0 => first,
            _ => row.first,
        });
        self.last = Some(match self.last {
            Some(last) if last.0 >= row.last.0 => last,
            _ => row.last,
        });
        if !row.repeats {
            self.written = false;
        }
    }

    fn due(&self, monotonic: Duration) -> bool {
        self.pending > 0
            && (!self.written || monotonic.saturating_sub(self.written_at) >= FLUSH_PERIOD)
    }
}

#[derive(Debug)]
struct Script {
    name: String,
    pairs: Vec<Pair>,
    other: Option<Pair>,
    refused: u64,
    last: Option<(String, String, OffsetDateTime)>,
}

impl Script {
    const fn new(name: String) -> Self {
        Self {
            name,
            pairs: Vec::new(),
            other: None,
            refused: 0,
            last: None,
        }
    }

    fn pairs_mut(&mut self) -> impl Iterator<Item = &mut Pair> {
        self.pairs.iter_mut().chain(self.other.as_mut())
    }

    /// The pair `key` counts in: its own, a new one under the cap, or `other`.
    fn pair_for(&mut self, key: Key) -> &mut Pair {
        if let Some(at) = self.pairs.iter().position(|p| p.key == key) {
            return &mut self.pairs[at];
        }
        if self.pairs.len() < MAX_PAIRS {
            self.pairs.push(Pair::new(key));
            let at = self.pairs.len() - 1;
            return &mut self.pairs[at];
        }
        self.other.get_or_insert_with(|| {
            Pair::new(Key {
                reason: OTHER.to_owned(),
                destination: None,
            })
        })
    }
}

/// One audit row to write.
#[derive(Debug, Clone)]
struct Row {
    script: String,
    key: Key,
    count: u64,
    first: (OffsetDateTime, Option<JobId>),
    last: (OffsetDateTime, Option<JobId>),
    repeats: bool,
}

/// The engine's record of refused script sends (module docs).
#[derive(Debug, Default)]
pub struct Refusals {
    scripts: Mutex<Vec<Script>>,
    sink: OnceLock<Sink>,
    total: AtomicU64,
    rows: AtomicU64,
    failed_writes: AtomicU64,
}

impl Refusals {
    /// An empty record that writes nothing until [`Self::bind`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Writes rows to `sink` from now on (once; later calls are ignored).
    pub fn bind(&self, sink: Sink) {
        let _ = self.sink.set(sink);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Script>> {
        self.scripts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts one refused send and writes what is due: the first refusal of
    /// its pair at once, and any pair of any script whose period is over.
    pub fn record(&self, refused: &Refused<'_>) {
        self.total.fetch_add(1, Ordering::Relaxed);
        let mut scripts = self.lock();
        let at = scripts
            .iter()
            .position(|s| s.name == refused.script)
            .or_else(|| {
                (scripts.len() < MAX_SCRIPTS).then(|| {
                    scripts.push(Script::new(refused.script.to_owned()));
                    scripts.len() - 1
                })
            })
            .unwrap_or_else(|| {
                scripts
                    .iter()
                    .position(|s| s.name == OTHER_SCRIPTS)
                    .unwrap_or_else(|| {
                        scripts.push(Script::new(OTHER_SCRIPTS.to_owned()));
                        scripts.len() - 1
                    })
            });
        let script = &mut scripts[at];
        script.refused += 1;
        script.last = Some((
            refused.reason.to_owned(),
            show(refused.destination),
            refused.at,
        ));
        let pair = script.pair_for(Key {
            reason: refused.reason.to_owned(),
            destination: Some(refused.destination.clone()),
        });
        pair.pending += 1;
        let stamp = (refused.at, refused.job);
        pair.first.get_or_insert(stamp);
        pair.last = Some(stamp);
        let rows = take(
            &mut scripts,
            |p| p.due(refused.monotonic),
            refused.monotonic,
        );
        drop(scripts);
        self.write(rows);
    }

    /// Writes the pairs whose period is over (the trust watcher's look).
    pub fn flush_due(&self) {
        let Some(sink) = self.sink.get() else {
            return;
        };
        let now = sink.clock.monotonic();
        let rows = take(&mut self.lock(), |p| p.due(now), now);
        self.write(rows);
    }

    /// Writes every pending count now: scripts were reloaded, a script was
    /// disabled, or the engine stops. Returns the refusals still unwritten
    /// after it (the writer did not take them).
    pub fn flush_all(&self) -> u64 {
        let now = self
            .sink
            .get()
            .map_or(Duration::ZERO, |s| s.clock.monotonic());
        let rows = take(&mut self.lock(), |p| p.pending > 0, now);
        self.write(rows);
        self.pending()
    }

    /// At engine stop: [`Self::flush_all`], and a log line with the exact
    /// count of what the writer did not take.
    pub fn stop(&self) {
        let left = self.flush_all();
        if left > 0 {
            tracing::warn!(
                unwritten = left,
                total = self.total.load(Ordering::Relaxed),
                "refused script sends were counted but the audit log did not take their rows"
            );
        }
    }

    fn pending(&self) -> u64 {
        self.lock()
            .iter_mut()
            .flat_map(Script::pairs_mut)
            .map(|p| p.pending)
            .sum()
    }

    /// Hands `rows` to the sink; a row it does not take goes back.
    fn write(&self, rows: Vec<Row>) {
        if rows.is_empty() {
            return;
        }
        let Some(sink) = self.sink.get() else {
            self.restore(&rows);
            return;
        };
        let mut failed = Vec::new();
        for row in rows {
            if !row.repeats {
                tracing::info!(
                    script = %mask::escaped(row.script.as_bytes()),
                    reason = %row.key.reason,
                    destination = %row.key.destination.as_ref().map_or_else(|| OTHER.to_owned(), show),
                    "a script's send was refused; it is in the audit log (repeats are counted)"
                );
            }
            match sink.audit.write(&record(sink, &row)) {
                Ok(()) => {
                    self.rows.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => {
                    tracing::debug!(error = %e, "a refused-send row was not taken; its count is kept");
                    self.failed_writes.fetch_add(1, Ordering::Relaxed);
                    failed.push(row);
                }
            }
        }
        self.restore(&failed);
    }

    fn restore(&self, rows: &[Row]) {
        if rows.is_empty() {
            return;
        }
        let mut scripts = self.lock();
        for row in rows {
            let Some(script) = scripts.iter_mut().find(|s| s.name == row.script) else {
                continue;
            };
            let pair = if row.key.destination.is_none() {
                script.other.as_mut()
            } else {
                script.pairs.iter_mut().find(|p| p.key == row.key)
            };
            if let Some(pair) = pair {
                pair.restore(row);
            }
        }
        drop(scripts);
    }

    /// The refused sends of `script` since the engine started.
    #[must_use]
    pub fn of_script(&self, script: &str) -> Option<ScriptRefusals> {
        let (refused, last) = self
            .lock()
            .iter()
            .find(|s| s.name == script)
            .map(|found| (found.refused, found.last.clone()))?;
        Some(ScriptRefusals {
            refused,
            last: last.map(|(reason, destination, at)| LastRefusal {
                reason,
                destination,
                at: rfc3339(at),
            }),
        })
    }

    /// The totals for `proxy status`.
    #[must_use]
    pub fn status(&self) -> RefusalsStatus {
        RefusalsStatus {
            total: self.total.load(Ordering::Relaxed),
            rows: self.rows.load(Ordering::Relaxed),
            pending: self.pending(),
            failed_writes: self.failed_writes.load(Ordering::Relaxed),
        }
    }
}

/// Takes a row from each pair `due` says, under the lock.
fn take(scripts: &mut [Script], due: impl Fn(&Pair) -> bool, now: Duration) -> Vec<Row> {
    let mut rows = Vec::new();
    for script in scripts {
        let name = script.name.clone();
        for pair in script.pairs_mut() {
            if due(pair)
                && let Some(row) = pair.take(&name, now)
            {
                rows.push(row);
            }
        }
    }
    rows
}

/// The audit record of `row`.
fn record(sink: &Sink, row: &Row) -> AuditRecord {
    AuditRecord {
        at: sink.clock.now_utc(),
        command: COMMAND.to_owned(),
        client: Client {
            kind: ClientKind::Lua,
            id: Some(format!("{CLIENT_PREFIX}{}", row.script)),
        },
        args: args(row),
        destructive: Destructive::Reversible,
        confirmation: Confirmation::None,
        pass: (sink.pass)(),
        exit: Exit::Refused,
        reason: Some(row.key.reason.clone()),
    }
}

/// The row's arguments (module docs): no path, query or body.
fn args(row: &Row) -> Value {
    let job = |j: Option<JobId>| j.map(|j| j.0);
    json!({
        "script": row.script,
        "job": job(row.first.1),
        "last_job": job(row.last.1),
        "destination": row.key.destination.as_ref().map(|d| json!({
            "scheme": d.scheme.as_str(),
            "host": d.host,
            "port": d.port,
        })),
        "reason": row.key.reason,
        "count": row.count,
        "first_at": rfc3339(row.first.0),
        "last_at": rfc3339(row.last.0),
        "repeats": row.repeats,
        "other": row.key.destination.is_none(),
    })
}

/// `scheme://host:port`, brackets around an IPv6 literal.
fn show(destination: &Destination) -> String {
    let host = if destination.host.contains(':') {
        format!("[{}]", destination.host)
    } else {
        destination.host.clone()
    };
    format!(
        "{}://{host}:{}",
        destination.scheme.as_str(),
        destination.port
    )
}

fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&Rfc3339)
        .unwrap_or_else(|_| at.unix_timestamp().to_string())
}

impl super::Lua {
    /// The record of refused script sends (bn-17me).
    #[must_use]
    pub const fn refusals(&self) -> &Arc<Refusals> {
        &self.refusals
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use teapot_api::registry::{AuditError, MemorySink};
    use teapot_core::flow::Scheme;

    use super::*;
    use crate::clock::Clock as _;

    /// A clock the test moves.
    #[derive(Debug, Default)]
    struct Manual(Mutex<Duration>);

    impl crate::clock::Clock for Manual {
        fn now_utc(&self) -> OffsetDateTime {
            time::macros::datetime!(2030-01-01 00:00 UTC) + *self.0.lock().expect("clock")
        }

        fn monotonic(&self) -> Duration {
            *self.0.lock().expect("clock")
        }
    }

    impl Manual {
        fn advance(&self, by: Duration) {
            *self.0.lock().expect("clock") += by;
        }
    }

    /// A sink that refuses while `full` is set.
    #[derive(Default)]
    struct Flaky {
        inner: MemorySink,
        full: AtomicBool,
    }

    impl AuditSink for Flaky {
        fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
            if self.full.load(Ordering::Relaxed) {
                return Err(AuditError("full".to_owned()));
            }
            self.inner.write(record)
        }
    }

    fn bound() -> (Refusals, Arc<Manual>, Arc<Flaky>) {
        let clock = Arc::new(Manual::default());
        let sink = Arc::new(Flaky::default());
        let r = Refusals::new();
        r.bind(Sink {
            clock: Arc::clone(&clock) as SharedClock,
            audit: Arc::clone(&sink) as Arc<dyn AuditSink>,
            pass: Arc::new(|| None),
        });
        (r, clock, sink)
    }

    fn dest(host: &str) -> Destination {
        Destination {
            scheme: Scheme::Http,
            host: host.to_owned(),
            port: 80,
        }
    }

    fn refuse(r: &Refusals, clock: &Manual, script: &str, host: &str, reason: &str) {
        r.record(&Refused {
            script,
            job: Some(JobId(7)),
            destination: &dest(host),
            reason,
            at: clock.now_utc(),
            monotonic: clock.monotonic(),
        });
    }

    fn rows(sink: &Flaky) -> Vec<AuditRecord> {
        sink.inner.records()
    }

    fn counted(rows: &[AuditRecord]) -> u64 {
        rows.iter()
            .map(|r| r.args["count"].as_u64().expect("count"))
            .sum()
    }

    #[test]
    fn the_first_refusal_is_written_at_once_and_repeats_are_one_row_per_period() {
        let (r, clock, sink) = bound();
        refuse(&r, &clock, "probe", "a.test", "out-of-scope");
        let written = rows(&sink);
        assert_eq!(written.len(), 1);
        let row = &written[0];
        assert_eq!(row.command, COMMAND);
        assert_eq!(row.client.id.as_deref(), Some("script:probe"));
        assert_eq!(row.exit, Exit::Refused);
        assert_eq!(row.reason.as_deref(), Some("out-of-scope"));
        assert_eq!(
            row.args["destination"],
            json!({"scheme": "http", "host": "a.test", "port": 80})
        );
        assert_eq!(
            (&row.args["count"], &row.args["repeats"]),
            (&json!(1), &json!(false))
        );
        assert_eq!(row.args["job"], json!(7));
        for _ in 0..999 {
            clock.advance(Duration::from_millis(10));
            refuse(&r, &clock, "probe", "a.test", "out-of-scope");
        }
        // 9.99 s: within the period, nothing more.
        assert_eq!(rows(&sink).len(), 1);
        clock.advance(FLUSH_PERIOD);
        r.flush_due();
        let written = rows(&sink);
        assert_eq!(written.len(), 2);
        assert_eq!(written[1].args["count"], json!(999));
        assert_eq!(written[1].args["repeats"], json!(true));
        assert_eq!(counted(&written), 1000);
        assert_eq!(
            r.status(),
            RefusalsStatus {
                total: 1000,
                rows: 2,
                pending: 0,
                failed_writes: 0
            }
        );
    }

    #[test]
    fn each_pair_is_its_own_row_and_past_the_cap_pairs_are_one_other_row() {
        let (r, clock, sink) = bound();
        let hosts = MAX_PAIRS + 500;
        for i in 0..hosts {
            refuse(&r, &clock, "probe", &format!("h{i}.test"), "out-of-scope");
        }
        // The first refusal of each pair under the cap, then the first
        // `other` one: written at once.
        assert_eq!(rows(&sink).len(), MAX_PAIRS + 1);
        r.flush_all();
        let written = rows(&sink);
        assert_eq!(written.len(), MAX_PAIRS + 2, "one more `other` row");
        assert_eq!(counted(&written), hosts as u64);
        let other: Vec<AuditRecord> = written
            .iter()
            .filter(|w| w.args["other"] == json!(true))
            .cloned()
            .collect();
        assert_eq!(counted(&other), 500);
        assert_eq!(r.of_script("probe").expect("probe").refused, hosts as u64);
    }

    #[test]
    fn a_row_the_writer_refuses_is_kept_and_written_later_with_its_count() {
        let (r, clock, sink) = bound();
        sink.full.store(true, Ordering::Relaxed);
        for _ in 0..10 {
            refuse(&r, &clock, "probe", "a.test", "address-not-listed");
        }
        assert_eq!(rows(&sink).len(), 0);
        assert_eq!(r.status().pending, 10);
        assert_eq!(r.status().failed_writes, 10, "each was tried at once");
        sink.full.store(false, Ordering::Relaxed);
        refuse(&r, &clock, "probe", "a.test", "address-not-listed");
        let written = rows(&sink);
        assert_eq!(written.len(), 1);
        assert_eq!(written[0].args["count"], json!(11));
        assert_eq!(written[0].args["repeats"], json!(false));
        assert_eq!(r.status().pending, 0);
    }

    #[test]
    fn unbound_it_counts_and_a_later_flush_writes_nothing_lost() {
        let r = Refusals::new();
        let clock = Manual::default();
        for _ in 0..5 {
            refuse(&r, &clock, "probe", "a.test", "out-of-scope");
        }
        assert_eq!(r.flush_all(), 5);
        assert_eq!(r.status().total, 5);
    }

    #[test]
    fn scripts_past_the_cap_share_one_entry() {
        let (r, clock, sink) = bound();
        for i in 0..MAX_SCRIPTS + 3 {
            refuse(&r, &clock, &format!("s{i}"), "a.test", "out-of-scope");
        }
        r.flush_all();
        let shared = r.of_script(OTHER_SCRIPTS).expect("shared");
        assert_eq!(shared.refused, 3);
        assert_eq!(counted(&rows(&sink)), (MAX_SCRIPTS + 3) as u64);
        let last = r.of_script("s0").and_then(|s| s.last).expect("last");
        assert_eq!(
            (last.reason.as_str(), last.destination.as_str()),
            ("out-of-scope", "http://a.test:80")
        );
    }
}
