//! The engine's `teapot_lua::access` implementations (plan 8; bn-1gbx).
//!
//! - [`KvStore`] (`t.store`): every script's store in memory, behind one
//!   lock held only for a map operation, so the hook thread reads and writes
//!   without waiting on I/O. A write changes the memory at once (both states
//!   see it when `set` returns) and marks the key dirty; a flusher thread
//!   writes the dirty keys to the project's `script_store` table through the
//!   store writer (`CaptureHandle::run_on_writer`), off the hot path, many
//!   writes of one key folded into its last value. The table is read into
//!   memory once, when the engine attaches ([`Access::bind`]), before any
//!   script loads; `scripts reload` does not touch the memory, so values
//!   survive it; [`Access::stop`] writes what is left, after both Lua
//!   threads have stopped and before capture drains, so values survive a
//!   clean restart. Across a crash (SIGKILL, power loss) a value survives
//!   once its write reached the table (the flusher is woken by the change,
//!   so normally within one store-writer batch); one changed just before
//!   the crash may be lost, and the restart reads the last value written
//!   (bn-2f2m, `crates/teapot/tests/cli/lua_faults.rs`). A write the writer refused (capture paused) is kept and
//!   tried again with the next write or at stop. Caps: 256 bytes per key,
//!   64 KiB per value, 1 MiB per script (`teapot_lua::api::store`).
//! - [`ScopeAccess`] (`t.scope`): reads `ctx.scope`, the confirmed scope.
//! - [`LogAccess`] (`t.log`): one line in the engine's log (target
//!   [`LOG_TARGET`], field `script`), its text escaped like captured data
//!   ([`crate::obs::mask::escaped_up_to`]: only printable ASCII passes) and
//!   cut at [`LOG_SHOWN`] bytes, rate-limited per script by the engine's
//!   clock ([`LOG_BURST`] lines, then [`LOG_PER_SECOND`] a second); dropped
//!   lines are counted in the next line that passes.
//!
//! Owner: bn-1gbx.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::Value;
use teapot_core::flow::ConnectionFacts;
use teapot_core::names::canonical::canonicalize_authority;
use teapot_lua::access::{
    EngineAccess, LogLevel, ScopeView, ScriptLog, ScriptStore, SessionView, StoreError,
};
use teapot_lua::api::store::{SCRIPT_MAX, VALUE_MAX, check_key, entry_size};
use teapot_store::budget::CaptureHandle;
use teapot_store::script_store::{Change, Row};

use crate::clock::SharedClock;
use crate::gate::scope::ScopeSnapshot;
use crate::obs::mask;

/// The `tracing` target of `t.log` lines.
pub const LOG_TARGET: &str = "teapot::script";

/// Most bytes of a `t.log` line's text that the log shows (escaped).
pub const LOG_SHOWN: usize = 1024;

/// Lines a script may log at once before the rate applies.
pub const LOG_BURST: u64 = 50;

/// Lines a second a script may log after its burst.
pub const LOG_PER_SECOND: u64 = 10;

/// Where the store's changes are written (the store writer in the engine;
/// tests give their own).
pub trait Persist: Send + Sync {
    /// Writes `changes` in order, all or none.
    ///
    /// # Errors
    ///
    /// Why nothing was written; the store keeps the changes for the next try.
    fn write(&self, changes: Vec<Change>) -> Result<(), String>;
}

/// [`Persist`] through the store writer's own connection: the one writer
/// stays the only writer (bn-pfv).
pub struct WriterPersist(pub CaptureHandle);

impl fmt::Debug for WriterPersist {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WriterPersist")
    }
}

impl Persist for WriterPersist {
    fn write(&self, changes: Vec<Change>) -> Result<(), String> {
        self.0
            .run_on_writer(move |conn, _, _, _| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(
                    teapot_store::script_store::apply(conn, &changes),
                )
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
    }
}

/// What [`Access::bind`] connects the services to.
pub struct Binding {
    /// The engine's clock (the log's rate limit).
    pub clock: SharedClock,
    /// The confirmed scope.
    pub scope: ScopeSnapshot,
    /// The stored values, read from the project at start.
    pub rows: Vec<Row>,
    /// Where changes are written.
    pub persist: Arc<dyn Persist>,
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Binding")
            .field("rows", &self.rows.len())
            .finish_non_exhaustive()
    }
}

/// The engine's services for both Lua states (the `Lua` host's field).
#[derive(Debug, Default)]
pub struct Access {
    store: Arc<KvStore>,
    scope: Arc<ScopeAccess>,
    log: Arc<LogAccess>,
    // bn-1vwh: the sessions a hook reads (`ops/sessions.rs`), bound in `attach`.
    sessions: Arc<super::ops::sessions::SessionsAccess>,
}

impl Access {
    /// The sessions `t.sessions` reads in a hook; bound by [`super::Lua::attach`].
    #[must_use]
    pub const fn sessions(&self) -> &Arc<super::ops::sessions::SessionsAccess> {
        &self.sessions
    }

    /// Services with nothing bound: an empty store kept in memory only, an
    /// empty scope, and a log with no rate limit, until [`Self::bind`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Counts `t.log` lines per script in `health` (bn-30oe).
    pub fn count_lines_in(&self, health: std::sync::Arc<super::health::Health>) {
        let _ = self.log.health.set(health);
    }

    /// What each state is given at its start (`teapot_lua::access::attach`).
    #[must_use]
    pub fn engine_access(&self) -> EngineAccess {
        EngineAccess {
            store: Arc::clone(&self.store) as Arc<dyn ScriptStore>,
            scope: Arc::clone(&self.scope) as Arc<dyn ScopeView>,
            log: Arc::clone(&self.log) as Arc<dyn ScriptLog>,
            // bn-1vwh: what a hook reads of the sessions (no values).
            sessions: Some(Arc::clone(&self.sessions) as Arc<dyn SessionView>),
        }
    }

    /// Connects the services to the engine: loads `rows` into the store,
    /// starts writing changes to `persist`, reads the scope and the clock.
    /// Called once, before any script loads; a second call is ignored.
    pub fn bind(&self, binding: Binding) {
        let Binding {
            clock,
            scope,
            rows,
            persist,
        } = binding;
        if self.scope.snapshot.set(scope).is_err() {
            tracing::warn!("the Lua services were bound twice; the second binding is ignored");
            return;
        }
        let _ = self.log.clock.set(clock);
        self.store.bind(rows, persist);
    }

    /// Writes what is left and stops the flusher. Called in teardown after
    /// both Lua threads have stopped (nothing writes any more).
    pub fn stop(&self) {
        self.store.stop();
    }

    /// The store, for tests and status.
    #[must_use]
    pub fn store(&self) -> &KvStore {
        &self.store
    }

    /// The log, for tests.
    #[must_use]
    pub fn log(&self) -> &LogAccess {
        &self.log
    }
}

/// Counters of the store.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StoreStats {
    /// Keys in memory, all scripts.
    pub keys: usize,
    /// Keys changed and not yet written.
    pub pending: usize,
    /// Batches written.
    pub written: u64,
    /// Batches the writer refused (kept and tried again).
    pub failed: u64,
}

/// One script's values.
#[derive(Debug, Default)]
struct ScriptValues {
    /// The values and their JSON sizes.
    entries: BTreeMap<String, (Arc<Value>, usize)>,
    /// What the entries count against the cap ([`entry_size`]).
    bytes: usize,
}

#[derive(Default)]
struct KvState {
    scripts: HashMap<String, ScriptValues>,
    /// Changes not yet written: the last value of each key, `None` for a
    /// delete.
    dirty: BTreeMap<(String, String), Option<Arc<Value>>>,
    /// The last write failed: wait for a new change (or stop) before trying
    /// again.
    held: bool,
    persist: Option<Arc<dyn Persist>>,
    stopping: bool,
    /// A batch was taken and its write has not returned.
    inflight: bool,
    written: u64,
    failed: u64,
}

/// `t.store`: see the module doc.
#[derive(Default)]
pub struct KvStore {
    state: Mutex<KvState>,
    wake: Condvar,
    flusher: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for KvStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KvStore")
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl KvStore {
    fn lock(&self) -> MutexGuard<'_, KvState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counters now.
    #[must_use]
    pub fn stats(&self) -> StoreStats {
        let state = self.lock();
        StoreStats {
            keys: state.scripts.values().map(|s| s.entries.len()).sum(),
            pending: state.dirty.len(),
            written: state.written,
            failed: state.failed,
        }
    }

    /// Whether every change made so far has reached the table: nothing is
    /// waiting to be written and no batch is being written. This is the
    /// barrier the passive follower awaits before it commits its watermark,
    /// so a restart never finds the watermark ahead of the values the checks
    /// stored for the flows below it. A store with nothing to persist to
    /// (not bound) has nothing to order and counts as durable.
    #[must_use]
    pub fn is_durable(&self) -> bool {
        let state = self.lock();
        state.persist.is_none() || (state.dirty.is_empty() && !state.inflight)
    }

    fn bind(self: &Arc<Self>, rows: Vec<Row>, persist: Arc<dyn Persist>) {
        {
            let mut state = self.lock();
            let mut skipped = 0_usize;
            for row in rows {
                let Ok(value) = serde_json::from_str::<Value>(&row.value) else {
                    skipped += 1;
                    continue;
                };
                let size = row.value.len();
                let script = state.scripts.entry(row.script).or_default();
                script.bytes += entry_size(row.key.len(), size);
                if let Some((_, old)) = script
                    .entries
                    .insert(row.key.clone(), (Arc::new(value), size))
                {
                    script.bytes -= entry_size(row.key.len(), old);
                }
            }
            if skipped > 0 {
                tracing::warn!(
                    skipped,
                    "t.store: stored values that are not JSON were left out"
                );
            }
            state.persist = Some(persist);
        }
        let store = Arc::clone(self);
        match std::thread::Builder::new()
            .name("lua-store".to_owned())
            .spawn(move || store.flush_loop())
        {
            Ok(handle) => {
                *self.flusher.lock().unwrap_or_else(PoisonError::into_inner) = Some(handle);
            }
            Err(e) => {
                tracing::error!(error = %e, "t.store: the writer thread did not start; values stay in memory only");
            }
        }
    }

    /// Takes the dirty keys and writes them, until stop.
    fn flush_loop(&self) {
        let mut state = self.lock();
        loop {
            while (state.dirty.is_empty() || state.held) && !state.stopping {
                state = self
                    .wake
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            let stopping = state.stopping;
            let batch = std::mem::take(&mut state.dirty);
            let persist = state.persist.clone();
            state.inflight = !batch.is_empty();
            drop(state);
            let failed = match (&persist, batch.is_empty()) {
                (Some(persist), false) => {
                    let changes = batch
                        .iter()
                        .map(|((script, key), value)| Change {
                            script: script.clone(),
                            key: key.clone(),
                            value: value.as_ref().map(ToString::to_string),
                        })
                        .collect();
                    persist.write(changes).err()
                }
                _ => None,
            };
            state = self.lock();
            state.inflight = false;
            if let Some(why) = failed {
                state.failed += 1;
                state.held = true;
                let kept = batch.len();
                for (key, value) in batch {
                    // A newer change made while this batch was written wins.
                    state.dirty.entry(key).or_insert(value);
                }
                if stopping {
                    tracing::error!(error = %why, lost = kept, "t.store: values changed since the last write were not written at stop");
                    return;
                }
                tracing::warn!(error = %why, kept, "t.store: the write failed; it is tried again with the next change");
            } else if !batch.is_empty() {
                state.written += 1;
            }
            if stopping && state.dirty.is_empty() {
                return;
            }
        }
    }

    fn changed(&self, state: &mut KvState) {
        state.held = false;
        if state.persist.is_some() {
            self.wake.notify_one();
        }
    }

    fn stop(&self) {
        {
            let mut state = self.lock();
            state.stopping = true;
            state.held = false;
        }
        self.wake.notify_all();
        let handle = self
            .flusher
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(handle) = handle
            && handle.join().is_err()
        {
            tracing::error!("t.store: the writer thread panicked");
        }
    }
}

impl ScriptStore for KvStore {
    fn get(&self, script: &str, key: &str) -> Option<Value> {
        let value = self
            .lock()
            .scripts
            .get(script)?
            .entries
            .get(key)
            .map(|(v, _)| Arc::clone(v))?;
        Some((*value).clone())
    }

    fn set(&self, script: &str, key: &str, value: Value) -> Result<(), StoreError> {
        check_key(key)?;
        let size = serde_json::to_vec(&value).map_or(usize::MAX, |b| b.len());
        if size > VALUE_MAX {
            return Err(StoreError::ValueTooLarge {
                size,
                cap: VALUE_MAX,
            });
        }
        let value = Arc::new(value);
        let mut state = self.lock();
        let values = state.scripts.entry(script.to_owned()).or_default();
        let old = values
            .entries
            .get(key)
            .map_or(0, |(_, old)| entry_size(key.len(), *old));
        let after = values.bytes - old + entry_size(key.len(), size);
        if after > SCRIPT_MAX {
            return Err(StoreError::ScriptFull {
                size: after,
                cap: SCRIPT_MAX,
            });
        }
        values.bytes = after;
        values
            .entries
            .insert(key.to_owned(), (Arc::clone(&value), size));
        state
            .dirty
            .insert((script.to_owned(), key.to_owned()), Some(value));
        self.changed(&mut state);
        drop(state);
        Ok(())
    }

    fn delete(&self, script: &str, key: &str) -> bool {
        let mut state = self.lock();
        let Some(values) = state.scripts.get_mut(script) else {
            return false;
        };
        let Some((_, size)) = values.entries.remove(key) else {
            return false;
        };
        values.bytes -= entry_size(key.len(), size);
        state
            .dirty
            .insert((script.to_owned(), key.to_owned()), None);
        self.changed(&mut state);
        drop(state);
        true
    }

    fn keys(&self, script: &str) -> Vec<String> {
        self.lock()
            .scripts
            .get(script)
            .map_or_else(Vec::new, |s| s.entries.keys().cloned().collect())
    }
}

/// `t.scope`: the confirmed scope, read at each call.
#[derive(Debug, Default)]
pub struct ScopeAccess {
    snapshot: OnceLock<ScopeSnapshot>,
}

impl ScopeView for ScopeAccess {
    fn contains(&self, url_or_host: &str) -> bool {
        let Some(snapshot) = self.snapshot.get() else {
            return false;
        };
        let scope = snapshot.current();
        if url_or_host.contains("://") {
            let Ok(url) = crate::commands::requests::parse_url(url_or_host) else {
                return false;
            };
            // Judged as a GET to it: the time is not part of a scope check.
            let request = crate::commands::requests::base_request(
                "GET",
                &url,
                time::macros::datetime!(1970-01-01 0:00 UTC),
            );
            scope
                .check(
                    &request,
                    &ConnectionFacts::default(),
                    Some(&url.destination),
                )
                .is_ok()
        } else {
            canonicalize_authority(url_or_host.as_bytes())
                .is_ok_and(|host| scope.covers_host(&host))
        }
    }

    fn list(&self) -> Vec<String> {
        self.snapshot.get().map_or_else(Vec::new, |snapshot| {
            snapshot
                .current()
                .entries()
                .iter()
                .map(ToString::to_string)
                .collect()
        })
    }
}

/// One script's rate limit: a bucket of lines, in thousandths.
#[derive(Debug)]
struct Bucket {
    milli: u64,
    at: Duration,
    dropped: u64,
}

/// `t.log`: see the module doc.
#[derive(Debug, Default)]
pub struct LogAccess {
    clock: OnceLock<SharedClock>,
    /// Counts the lines and the dropped lines per script (bn-30oe).
    health: OnceLock<std::sync::Arc<super::health::Health>>,
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl LogAccess {
    /// Spends one line of `script`'s budget. `Some(dropped)` when the line
    /// may go out (with the lines dropped since the last one), `None` when it
    /// is dropped.
    fn admit(&self, script: &str) -> Option<u64> {
        let Some(clock) = self.clock.get() else {
            return Some(0);
        };
        let now = clock.monotonic();
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let bucket = buckets.entry(script.to_owned()).or_insert(Bucket {
            milli: LOG_BURST * 1000,
            at: now,
            dropped: 0,
        });
        let admitted = Self::spend(bucket, now);
        drop(buckets);
        admitted
    }

    /// Refills `bucket` up to `now` and spends one line (see [`Self::admit`]).
    fn spend(bucket: &mut Bucket, now: Duration) -> Option<u64> {
        let elapsed = u64::try_from(now.saturating_sub(bucket.at).as_millis()).unwrap_or(u64::MAX);
        bucket.milli = bucket
            .milli
            .saturating_add(elapsed.saturating_mul(LOG_PER_SECOND))
            .min(LOG_BURST * 1000);
        bucket.at = now;
        if bucket.milli < 1000 {
            bucket.dropped += 1;
            return None;
        }
        bucket.milli -= 1000;
        Some(std::mem::take(&mut bucket.dropped))
    }
}

impl ScriptLog for LogAccess {
    fn log(&self, script: &str, level: LogLevel, message: &[u8]) {
        let Some(dropped) = self.admit(script) else {
            if let Some(health) = self.health.get() {
                health.log_line(script, true);
            }
            return;
        };
        if let Some(health) = self.health.get() {
            health.log_line(script, false);
        }
        let name = mask::escaped(script.as_bytes());
        if dropped > 0 {
            tracing::warn!(target: LOG_TARGET, script = %name, dropped, "t.log: lines were dropped (more than {LOG_PER_SECOND} a second)");
        }
        let text = mask::escaped_up_to(message, LOG_SHOWN);
        match level {
            LogLevel::Debug => tracing::debug!(target: LOG_TARGET, script = %name, "{text}"),
            LogLevel::Info => tracing::info!(target: LOG_TARGET, script = %name, "{text}"),
            LogLevel::Warn => tracing::warn!(target: LOG_TARGET, script = %name, "{text}"),
            LogLevel::Error => tracing::error!(target: LOG_TARGET, script = %name, "{text}"),
        }
    }
}

#[cfg(test)]
mod tests;
