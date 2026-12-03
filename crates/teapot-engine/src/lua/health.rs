//! Per-script health (plan 8; bn-30oe).
//!
//! Every hook call that crosses to the hook thread ends in one
//! [`Health::record`] (called by `stage::HookSend::call`, the one place all
//! hook calls of the pipeline pass through; the hooks that are not flow
//! stages use the same method). It counts, per script and per hook event:
//! calls, errors, limit hits (instruction or memory), timeouts and calls
//! that found the queue full (busy), and keeps the round trips of the last
//! [`SAMPLES`] answered calls for the p95.
//!
//! # Disabling
//!
//! A script whose hook calls fail `disable_after` times in a row (default
//! 20, `[lua] disable-after-failures`) is disabled: the stage no longer
//! sends it calls ([`Health::is_disabled`]), so a script that fails or
//! stalls on every flow stops costing each matching flow a deadline on the
//! one hook thread. A failure is an error, a limit, a timeout or a full
//! queue (plan 8); any call that ran without error resets the run.
//!
//! # The calls already queued (bn-2eis)
//!
//! The stage's filter acts when a call is planned; the calls already in the
//! hook queue were planned before. So every disable also turns the script
//! off on its switch in the hook table (`HookTable::switch_off`, one atomic
//! per script), which the hook thread reads once per script per call and
//! skips the script on: a skipped script counts neither a call nor an error
//! (`FlowChange::skipped`), and the flow goes on without its edits while the
//! other scripts' hooks in the call still run. The three disablers set it:
//! this record (its failures, [`Health::disable_stuck`] for the
//! watchdog, [`Health::turn_off`]) and the trust watcher
//! (`Lua::disable_scripts`). Only a reload ([`Health::adopt`] after
//! [`Health::reset`]) or trusting again (which reloads) turns one on.
//!
//! The run that disables is counted on the hook thread too: it adds each
//! error and limit of a script and clears the run on a call that ran clean,
//! in the order the calls run, and turns the script off itself at the
//! threshold before it takes the next call; health adds the timeouts and
//! full queues it blames ([`HookTable::charge`]). Health's own run counts in
//! the order the replies arrive, after the hook thread may have run more
//! queued calls; with the switch the number of failures at a disable is the
//! threshold exactly, whatever the concurrency.
//!
//! # Who is blamed
//!
//! An error or an instruction limit is charged to the script that raised
//! it. A timeout or a full queue is charged to the script the hook thread
//! is RUNNING when it is seen (`HookTable::running_script`: the one holding
//! the thread, whatever call it belongs to), never to the other scripts in
//! the call that waited behind it, so one stalled script cannot disable its
//! healthy neighbours, nor a script be disabled for a queue another filled.
//! If no hook is running at that moment the timeout or busy is counted in
//! [`HealthReport::unattributed`] and advances no script's run. The scripts
//! in a timed-out call still count a call. The
//! disable logs one line and publishes one `EngineEvent::ScriptDisabled`.
//! It lasts until `scripts reload` (the load calls [`Health::reset`]), which
//! also zeroes the counters. Only the script's hooks are disabled: its
//! commands and jobs in the check state are not counted and keep running.
//! (`Lua::disable_scripts` of bn-2o5i swaps a new generation without the
//! script and marks it `untrusted`, which is the wrong state and fix for a
//! script that failed; this is a filter in the stage instead, and
//! `disable_scripts` calls [`Health::carry`] so the others keep their counts.)
//!
//! # One answer to "is it disabled, and why" (bn-240q)
//!
//! [`Health::disabled`] is the one question every reader asks: the stage
//! and the other hooks ([`Health::withhold`]), `scripts list`, `proxy
//! status` (the report) and, through `scripts list`, the TUI. A script is
//! disabled here by its failures (above) or by the watchdog
//! ([`Health::disable_stuck`]: it held a Lua thread past its limits and the
//! state was replaced without it); both read the same (state `disabled`,
//! the reason, `fix: teapot scripts reload`) and both count in
//! [`HealthReport::disabled`]. A replacement keeps every disabled script
//! out of the fresh state and keeps its record ([`Health::replace`]); only
//! a person's `scripts reload` ([`Health::reset`]) enables one again. Once
//! Lua is off ([`Health::turn_off`]) every script answers so, with the
//! engine restart as the fix.
//!
//! # Cost and bounds
//!
//! One mutex, held for a few field updates, per answered call (the hook
//! thread already serializes calls at 10 µs or more each); the stage's
//! check before a call is one relaxed atomic load while nothing is
//! disabled. Memory is fixed by the number of scripts ([`MAX_SCRIPTS`]) times
//! [`SAMPLES`] samples and one bounded failure message each, whatever a
//! script does. The failure message is Lua's text, which may quote captured
//! data: it is escaped and cut to [`MAX_MESSAGE`] bytes (before escaping) when it is stored,
//! so no printer has to remember to.
//!
//! Owner: bn-30oe.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use serde::Serialize;
use teapot_lua::api::on::HookTable;
use teapot_lua::error::{ErrorKind, ScriptError};
use teapot_lua::handoff::{HookEvent, HookOutcome, HookRef};
use teapot_lua::script::Generation;

use super::loader::{Loader, ScriptSet};
use crate::capture::bus::{EngineEvent, EventBus};
use crate::checks::passive::{CallOutcome, PassiveHealth};
use crate::obs::mask;

/// Round trips kept per script for the p95.
pub const SAMPLES: usize = 256;
/// The longest failure message kept, in bytes of the script's text; the
/// escaped form is at most four times as long, and ends in a marker when cut.
pub const MAX_MESSAGE: usize = 240;
/// The most scripts tracked; a set with more is a mistake and the rest are
/// not counted.
pub const MAX_SCRIPTS: usize = 256;

/// `scripts list` state of a disabled script.
pub const DISABLED: &str = "disabled";

/// The fix of a disabled script.
pub const FIX_RELOAD: &str = "teapot scripts reload";

/// The fix of every script once Lua is off.
pub const FIX_RESTART: &str = "teapot proxy stop, then teapot proxy start";

/// Why a script is disabled ([`Health::disabled`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disabled {
    /// One line: why.
    pub reason: String,
    /// The failure that disabled it, when there was one.
    pub failure: Option<Failure>,
    /// What fixes it: [`FIX_RELOAD`], or [`FIX_RESTART`] once Lua is off.
    pub fix: &'static str,
    /// Lua is off: no script runs.
    pub lua_off: bool,
}

/// What went wrong, as the last failure of a script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Failure {
    /// The hook event it failed in (`request`, `response`, ...).
    pub hook: String,
    /// `error`, `timeout`, `busy`, `instruction-limit`, `memory-limit` or
    /// `bad-result`.
    pub kind: String,
    /// The line in the script, when Lua gave one.
    pub line: Option<u32>,
    /// What went wrong: escaped, from at most [`MAX_MESSAGE`] bytes.
    pub message: String,
}

/// Calls and failures of one script in one hook event, or in all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    /// Hook calls that included the script.
    pub calls: u64,
    /// Calls that raised an error (or returned something unusable).
    pub errors: u64,
    /// Calls stopped by the instruction or memory limit.
    pub limits: u64,
    /// Calls that ran past the deadline.
    pub timeouts: u64,
    /// Calls that found the hook queue full.
    pub busy: u64,
}

impl Counts {
    const fn add(&mut self, other: Self) {
        self.calls += other.calls;
        self.errors += other.errors;
        self.limits += other.limits;
        self.timeouts += other.timeouts;
        self.busy += other.busy;
    }
}

/// One hook event's counts in a [`ScriptHealth`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HookHealth {
    /// The event.
    pub hook: String,
    /// Its counts.
    #[serde(flatten)]
    pub counts: Counts,
}

/// One script's health, as `proxy status` and `scripts list` show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScriptHealth {
    /// The script's name.
    pub name: String,
    /// `running` or `disabled`.
    pub state: String,
    /// All hooks together.
    #[serde(flatten)]
    pub total: Counts,
    /// Round trip p95 in microseconds over the last answered calls; `null`
    /// before any.
    pub p95_us: Option<u64>,
    /// Failed calls in a row now.
    pub consecutive_failures: u32,
    /// `t.log` lines the script wrote that went out.
    pub log_lines: u64,
    /// `t.log` lines dropped by the rate limit.
    pub log_dropped: u64,
    /// Counts per hook event, events with a call only.
    pub hooks: Vec<HookHealth>,
    /// The last failure since the load; for a disabled script, the one that
    /// disabled it.
    pub last_failure: Option<Failure>,
    /// Why it is disabled (bn-240q); absent while it runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// What `proxy status --json` carries under `health.scripts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthReport {
    /// Failures in a row that disable a script.
    pub disable_after: u32,
    /// The generation of the set the counters belong to.
    pub generation: u64,
    /// Scripts disabled now.
    pub disabled: u64,
    /// Timeouts and full queues that no script was holding the hook thread
    /// for (it was between hooks or idle): visible, charged to nobody.
    pub unattributed: Counts,
    /// Every script of the set that runs, in load order, then the scripts
    /// disabled and left out of the load (bn-240q).
    pub scripts: Vec<ScriptHealth>,
    /// Lua is off, and why (bn-240q: a state got stuck more often than it
    /// may be replaced); absent while Lua runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lua_off: Option<String>,
    /// What is wrong with the Lua host (a state was replaced, or Lua is
    /// off); set by the engine, absent while nothing happened.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

#[derive(Debug, Default)]
struct Entry {
    total: Counts,
    events: Vec<(HookEvent, Counts)>,
    samples: Vec<u32>,
    next_sample: usize,
    consecutive: u32,
    log_lines: u64,
    log_dropped: u64,
    last: Option<Failure>,
    disabled: bool,
    /// Why it is disabled (bn-240q).
    reason: Option<String>,
}

impl Entry {
    fn counts_for(&mut self, event: HookEvent) -> &mut Counts {
        let at = self
            .events
            .iter()
            .position(|(e, _)| *e == event)
            .unwrap_or_else(|| {
                self.events.push((event, Counts::default()));
                self.events.len() - 1
            });
        &mut self.events[at].1
    }

    /// One failure: counted, in the run, and remembered.
    fn fail(&mut self, event: HookEvent, which: Which, failure: Failure) {
        let mut counts = Counts::default();
        match which {
            Which::Error => counts.errors = 1,
            Which::Limit => counts.limits = 1,
            Which::Timeout => counts.timeouts = 1,
            Which::Busy => counts.busy = 1,
        }
        self.total.add(counts);
        self.counts_for(event).add(counts);
        self.consecutive = self.consecutive.saturating_add(1);
        self.last = Some(failure);
    }

    fn sample(&mut self, round_trip: Duration) {
        let micros = u32::try_from(round_trip.as_micros()).unwrap_or(u32::MAX);
        if self.samples.len() < SAMPLES {
            self.samples.push(micros);
        } else {
            self.samples[self.next_sample] = micros;
        }
        self.next_sample = (self.next_sample + 1) % SAMPLES;
    }

    fn p95(&self) -> Option<u64> {
        if self.samples.is_empty() {
            return None;
        }
        let mut sorted = self.samples.clone();
        sorted.sort_unstable();
        let rank = (sorted.len() * 95).div_ceil(100).max(1) - 1;
        Some(u64::from(sorted[rank]))
    }

    fn report(&self, name: &str, off: Option<&str>) -> ScriptHealth {
        let answer = answer(Some(self), off);
        ScriptHealth {
            name: name.to_owned(),
            state: if answer.is_some() {
                DISABLED
            } else {
                "running"
            }
            .to_owned(),
            total: self.total,
            p95_us: self.p95(),
            consecutive_failures: self.consecutive,
            log_lines: self.log_lines,
            log_dropped: self.log_dropped,
            hooks: self
                .events
                .iter()
                .map(|(event, counts)| HookHealth {
                    hook: event.as_str().to_owned(),
                    counts: *counts,
                })
                .collect(),
            last_failure: self.last.clone(),
            reason: answer.map(|d| d.reason),
        }
    }
}

#[derive(Debug)]
struct Inner {
    generation: Generation,
    /// In load order.
    entries: Vec<(String, Entry)>,
    /// Timeouts and full queues no script held the hook thread for.
    unattributed: Counts,
    /// bn-2eis: the hook table of the set loaded now ([`Health::adopt`]),
    /// whose switches the hook thread reads; `None` before the first load.
    table: Option<Arc<HookTable>>,
}

/// Which counter a failure goes in.
#[derive(Clone, Copy)]
enum Which {
    Error,
    Limit,
    Timeout,
    Busy,
}

/// The callback run for a script just disabled.
struct StopFn(Box<dyn Fn(&str) + Send + Sync>);

impl std::fmt::Debug for StopFn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StopFn")
    }
}

/// The engine's per-script health record (module docs).
#[derive(Debug)]
pub struct Health {
    disable_after: u32,
    any_disabled: AtomicBool,
    inner: Mutex<Inner>,
    bus: OnceLock<EventBus>,
    /// Called once with the name of each script just disabled (the engine
    /// runs its `stop` hook).
    on_disable: OnceLock<StopFn>,
    /// Why Lua is off, once it is (bn-240q).
    off: Mutex<Option<String>>,
}

impl Health {
    /// A record that disables a script after `disable_after` failures in a
    /// row; no scripts until [`Self::reset`].
    #[must_use]
    pub const fn new(disable_after: u32) -> Self {
        Self {
            disable_after,
            any_disabled: AtomicBool::new(false),
            inner: Mutex::new(Inner {
                generation: Generation(0),
                entries: Vec::new(),
                unattributed: Counts {
                    calls: 0,
                    errors: 0,
                    limits: 0,
                    timeouts: 0,
                    busy: 0,
                },
                table: None,
            }),
            bus: OnceLock::new(),
            on_disable: OnceLock::new(),
            off: Mutex::new(None),
        }
    }

    /// Publishes `ScriptDisabled` on `bus` from now on (the engine's, at
    /// `attach`).
    pub fn bind_bus(&self, bus: EventBus) {
        let _ = self.bus.set(bus);
    }

    /// Calls `f` with the name of each script from now on when it is
    /// disabled, once per disable, after the lock is released.
    pub fn on_disable(&self, f: impl Fn(&str) + Send + Sync + 'static) {
        let _ = self.on_disable.set(StopFn(Box::new(f)));
    }

    /// Takes the hooks of disabled scripts out of `hooks` (the one filter
    /// the stage and the non-stage hooks share): a disabled script is sent
    /// nothing. One atomic load while no script is disabled.
    pub fn withhold(&self, set: &ScriptSet, hooks: &mut Vec<HookRef>) {
        if !self.any_disabled.load(Ordering::Acquire) {
            return;
        }
        hooks.retain(|&at| {
            usize::try_from(at.script)
                .ok()
                .and_then(|i| set.running.get(i))
                .is_none_or(|id| !self.is_disabled(&id.name))
        });
    }

    /// [`Self::record`] for a call that was made against `loader`'s set:
    /// the blame for a timeout or a full queue is read here, as the call
    /// ends (the one place all hook calls, stage or not, are counted).
    pub fn observe(
        &self,
        loader: &Loader,
        call: (Generation, HookEvent, &[String]),
        round_trip: Option<Duration>,
        outcome: &HookOutcome,
    ) {
        let (generation, event, scripts) = call;
        let blame = matches!(outcome, HookOutcome::TimedOut | HookOutcome::Busy)
            .then(|| running_script(loader))
            .flatten();
        self.record(
            generation,
            event,
            scripts,
            round_trip,
            (outcome, blame.as_deref()),
        );
    }

    /// Failures in a row that disable a script.
    #[must_use]
    pub const fn disable_after(&self) -> u32 {
        self.disable_after
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts the counters of a new generation for `names` (the scripts that
    /// run, in load order): zero counts, nothing disabled. A reload calls
    /// it, which is what re-enables a disabled script.
    pub fn reset<'a>(&self, generation: Generation, names: impl IntoIterator<Item = &'a str>) {
        let mut inner = self.lock();
        inner.generation = generation;
        inner.unattributed = Counts::default();
        inner.entries = names
            .into_iter()
            .take(MAX_SCRIPTS)
            .map(|n| (n.to_owned(), Entry::default()))
            .collect();
        self.any_disabled
            .store(self.off_now().is_some(), Ordering::Release);
        drop(inner);
    }

    /// A new generation after a stuck state was replaced (bn-240q): the
    /// scripts in `names` run (in load order) and keep their counters; every
    /// disabled script keeps its record (state, reason, last failure) after
    /// them, as the load left it out ([`Self::disabled_names`]); the others
    /// are dropped. Only [`Self::reset`] enables a script again.
    pub fn replace<'a>(&self, generation: Generation, names: impl IntoIterator<Item = &'a str>) {
        let mut inner = self.lock();
        inner.generation = generation;
        let mut old = std::mem::take(&mut inner.entries);
        let mut entries: Vec<(String, Entry)> = Vec::new();
        for name in names.into_iter().take(MAX_SCRIPTS) {
            let entry = old
                .iter()
                .position(|(n, _)| n == name)
                .map_or_else(Entry::default, |at| old.swap_remove(at).1);
            entries.push((name.to_owned(), entry));
        }
        entries.extend(old.into_iter().filter(|(_, e)| e.disabled));
        entries.truncate(MAX_SCRIPTS);
        let any = entries.iter().any(|(_, e)| e.disabled) || self.off_now().is_some();
        inner.entries = entries;
        self.any_disabled.store(any, Ordering::Release);
        drop(inner);
    }

    /// The scripts disabled now, which a load after a replacement leaves
    /// out (bn-240q).
    #[must_use]
    pub fn disabled_names(&self) -> Vec<String> {
        self.lock()
            .entries
            .iter()
            .filter(|(_, e)| e.disabled)
            .map(|(n, _)| n.clone())
            .collect()
    }

    /// Disables `name` because it held a Lua thread past its limits and
    /// the state was replaced without it (bn-240q; the watchdog logs and
    /// publishes). Its record is made when it had none (a script with no
    /// hooks, stuck in a check job).
    pub fn disable_stuck(&self, name: &str, failure: Failure, reason: String) {
        let mut inner = self.lock();
        let at = inner.entries.iter().position(|(n, _)| n == name);
        let at = at.unwrap_or_else(|| {
            inner.entries.push((name.to_owned(), Entry::default()));
            inner.entries.len() - 1
        });
        let entry = &mut inner.entries[at].1;
        entry.disabled = true;
        entry.last = Some(failure);
        entry.reason = Some(reason);
        self.any_disabled.store(true, Ordering::Release);
        // bn-2eis: and the calls already queued skip it.
        if let Some(table) = &inner.table {
            table.switch_off(name);
        }
        drop(inner);
    }

    /// Lua is off for the rest of the engine run (bn-240q): every script
    /// answers [`Self::disabled`] with `why`, and the hook thread skips
    /// every script in the calls already queued (bn-2eis).
    pub fn turn_off(&self, why: String) {
        *self.off.lock().unwrap_or_else(PoisonError::into_inner) = Some(why);
        self.any_disabled.store(true, Ordering::Release);
        let table = self.lock().table.clone();
        if let Some(table) = table {
            table.switch_off_all();
        }
    }

    /// bn-2eis: hands the switches of the set just swapped in (`table`) to
    /// health, and sets them from the record: after a reload (`fresh`) every
    /// script is on with an empty run (a reload is what enables a script);
    /// after another swap (the trust watcher's, a replacement) each script
    /// keeps its run and a disabled one stays off. Once Lua is off every
    /// script is off. Arms the hook thread's disable at
    /// [`Self::disable_after`]. Called by the loader after
    /// [`Self::reset`], [`Self::replace`] or [`Self::carry`].
    pub fn adopt(&self, table: &Arc<HookTable>, fresh: bool) {
        let off = self.off_now().is_some();
        let mut inner = self.lock();
        if fresh {
            table.switch_all_on();
        }
        for (name, entry) in &inner.entries {
            table.seed(name, entry.consecutive);
            if entry.disabled {
                table.switch_off(name);
            }
        }
        table.arm(self.disable_after);
        if off {
            table.switch_off_all();
        }
        inner.table = Some(Arc::clone(table));
        drop(inner);
    }

    fn off_now(&self) -> Option<String> {
        self.off
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Whether `name` is disabled, and why: the one answer (module docs).
    /// One relaxed atomic load while no script is disabled and Lua runs.
    #[must_use]
    pub fn disabled(&self, name: &str) -> Option<Disabled> {
        if !self.any_disabled.load(Ordering::Acquire) {
            return None;
        }
        let off = self.off_now();
        let inner = self.lock();
        let entry = inner
            .entries
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, e)| e);
        let answer = answer(entry, off.as_deref());
        drop(inner);
        answer
    }

    /// A new generation with the scripts in `names` only (the trust
    /// watcher stopped some, `Lua::disable_scripts`): what is still running
    /// keeps its counters and its disabled state; the others are dropped.
    pub fn carry<'a>(&self, generation: Generation, names: impl IntoIterator<Item = &'a str>) {
        let mut inner = self.lock();
        inner.generation = generation;
        let keep: Vec<&str> = names.into_iter().collect();
        // bn-240q: a disabled script keeps its record (a replacement left
        // it out; only a reload enables it).
        inner
            .entries
            .retain(|(n, e)| keep.contains(&n.as_str()) || e.disabled);
        let any = inner.entries.iter().any(|(_, e)| e.disabled) || self.off_now().is_some();
        self.any_disabled.store(any, Ordering::Release);
        drop(inner);
    }

    /// True when `name` is disabled ([`Self::disabled`]). One relaxed
    /// atomic load while no script is.
    #[must_use]
    pub fn is_disabled(&self, name: &str) -> bool {
        self.disabled(name).is_some()
    }

    /// Counts one hook call of `event` that ran `scripts` (in order, each
    /// once) of set `generation`, and how it ended. `round_trip` is the
    /// time from sending to the reply. A call of another generation is not
    /// counted (a reload zeroed the counters it belongs to). A stopped hook
    /// thread is not the script's failure and is not counted.
    ///
    /// `blame` is the script the hook thread was running when a timeout or a
    /// full queue was seen (`HookTable::running_script`), `None` when it
    /// was between hooks or idle; it matters only for those two outcomes.
    pub fn record(
        &self,
        generation: Generation,
        event: HookEvent,
        scripts: &[String],
        round_trip: Option<Duration>,
        (outcome, blame): (&HookOutcome, Option<&str>),
    ) {
        for (name, last) in self.count(generation, event, scripts, round_trip, (outcome, blame)) {
            self.announce(&name, &last);
        }
    }

    /// The counting of [`Self::record`], under the lock; the scripts it
    /// disabled, to announce after the lock is released.
    fn count(
        &self,
        generation: Generation,
        event: HookEvent,
        scripts: &[String],
        round_trip: Option<Duration>,
        (outcome, blame): (&HookOutcome, Option<&str>),
    ) -> Vec<(String, Failure)> {
        let mut disabled: Vec<(String, Failure)> = Vec::new();
        let mut inner = self.lock();
        if inner.generation != generation || matches!(outcome, HookOutcome::Stopped) {
            return disabled;
        }
        let answered = matches!(outcome, HookOutcome::Done(_) | HookOutcome::Failed { .. });
        // Errors and limits are the failing script's; the scripts before it
        // ran fine and those after it did not run. A timeout or a full queue
        // is nobody's in the call: see the module docs.
        let failing = match outcome {
            HookOutcome::Failed { error, .. } => scripts.iter().position(|s| *s == error.script),
            _ => None,
        };
        let call_level = matches!(outcome, HookOutcome::TimedOut | HookOutcome::Busy);
        // bn-9lfc: scripts that raised an ordinary error in a call that went
        // on to the later scripts: each is charged, the others count a
        // success.
        let (soft, skipped): (&[ScriptError], &[String]) = match outcome {
            HookOutcome::Done(change) => (&change.failed, &change.skipped),
            HookOutcome::Failed { partial, .. } => (&partial.failed, &partial.skipped),
            _ => (&[], &[]),
        };
        // bn-2eis: the switches of this call's set, for the failures the
        // hook thread did not see (it counts errors and limits itself).
        let table = inner.table.clone().filter(|t| t.generation() == generation);
        let reached = failing.map_or(scripts.len(), |i| i + 1);
        for (at, name) in scripts.iter().take(reached).enumerate() {
            // bn-2eis: a script the hook thread skipped (disabled after the
            // call was planned) did not run: neither a call nor a failure.
            if skipped.contains(name) {
                continue;
            }
            let Some((_, entry)) = inner.entries.iter_mut().find(|(n, _)| n == name) else {
                continue;
            };
            let call = Counts {
                calls: 1,
                ..Counts::default()
            };
            entry.total.add(call);
            entry.counts_for(event).add(call);
            if let (true, Some(round_trip)) = (answered, round_trip) {
                entry.sample(round_trip);
            }
            if call_level {
                continue;
            }
            let failed = if let Some(error) = soft.iter().find(|e| e.script == *name) {
                entry.fail(event, Which::Error, failure_of_error(event, error));
                true
            } else if failing == Some(at) {
                entry.fail(event, which_of(outcome), failure_of(event, outcome));
                true
            } else if failing.is_none() && !is_ok(outcome) {
                // The host failed the call (not one of its scripts): the
                // hook thread did not count it against the script.
                entry.fail(event, which_of(outcome), failure_of(event, outcome));
                if let Some(table) = &table {
                    table.charge(name);
                }
                true
            } else {
                entry.consecutive = 0;
                false
            };
            self.note_disabled(
                entry,
                name,
                &mut disabled,
                table.as_deref().filter(|_| failed),
            );
        }
        if call_level {
            let which = which_of(outcome);
            let held = blame.and_then(|b| inner.entries.iter_mut().find(|(n, _)| n == b));
            if let Some((name, entry)) = held {
                entry.fail(event, which, failure_of(event, outcome));
                // bn-2eis: the hook thread cannot see a timeout or a full
                // queue: health adds it to the script's run on the switch.
                if let Some(table) = &table {
                    table.charge(name);
                }
                self.note_disabled(entry, name, &mut disabled, table.as_deref());
            } else {
                let mut counts = Counts::default();
                match which {
                    Which::Busy => counts.busy = 1,
                    _ => counts.timeouts = 1,
                }
                inner.unattributed.add(counts);
            }
        }
        drop(inner);
        disabled
    }

    /// Marks `entry` disabled when its run reached the threshold, and queues
    /// the announcement.
    ///
    /// bn-2eis: the run is the longer of health's (in the order the replies
    /// were counted) and the hook thread's (in the order the calls ran, which
    /// turned the script off itself at the threshold); `table` is the set's
    /// switches when this record failed the script, else `None`. A script
    /// health disables is turned off on the switch too, so the calls already
    /// queued skip it.
    fn note_disabled(
        &self,
        entry: &mut Entry,
        name: &str,
        out: &mut Vec<(String, Failure)>,
        table: Option<&HookTable>,
    ) {
        let run = table
            .and_then(|t| t.failures_in_a_row(name))
            .unwrap_or(0)
            .max(entry.consecutive);
        if !entry.disabled && run >= self.disable_after {
            entry.disabled = true;
            if let Some(table) = table {
                table.switch_off(name);
            }
            self.any_disabled.store(true, Ordering::Release);
            if let Some(last) = entry.last.clone() {
                entry.reason = Some(self.failures_reason(&last));
                out.push((name.to_owned(), last));
            }
        }
    }

    /// Why a script its failures disabled is disabled.
    fn failures_reason(&self, last: &Failure) -> String {
        format!(
            "{} failures in a row, the last in its {} hook{}: {}",
            self.disable_after,
            last.hook,
            last.line
                .map_or_else(String::new, |l| format!(" at line {l}")),
            last.message,
        )
    }

    /// One log line and one bus event for a script just disabled.
    fn announce(&self, raw: &str, last: &Failure) {
        let name = mask::escaped(raw.as_bytes());
        let reason = format!(
            "{}; `teapot scripts reload` enables it again",
            self.failures_reason(last)
        );
        tracing::warn!(script = %name, hook = %last.hook, kind = %last.kind, "script disabled: {reason}");
        if let Some(bus) = self.bus.get() {
            bus.publish_engine(EngineEvent::ScriptDisabled {
                script: name.to_string(),
                reason,
            });
        }
        // Its `stop` hook runs once (the engine's callback).
        if let Some(stop) = self.on_disable.get() {
            (stop.0)(raw);
        }
    }

    /// Counts a `t.log` line of `script` (`dropped`: the rate limit refused
    /// it).
    pub fn log_line(&self, script: &str, dropped: bool) {
        let mut inner = self.lock();
        if let Some((_, entry)) = inner.entries.iter_mut().find(|(n, _)| n == script) {
            if dropped {
                entry.log_dropped += 1;
            } else {
                entry.log_lines += 1;
            }
        }
    }

    /// The counters now: `proxy status` and `scripts list`.
    #[must_use]
    pub fn report(&self) -> HealthReport {
        let lua_off = self.off_now();
        let inner = self.lock();
        let scripts: Vec<ScriptHealth> = inner
            .entries
            .iter()
            .map(|(n, e)| e.report(n, lua_off.as_deref()))
            .collect();
        let generation = inner.generation.0;
        let unattributed = inner.unattributed;
        drop(inner);
        HealthReport {
            disable_after: self.disable_after,
            generation,
            unattributed,
            disabled: scripts.iter().filter(|s| s.state == DISABLED).count() as u64,
            scripts,
            lua_off,
            host: None,
        }
    }
}

/// Whether a script is disabled and why, from its record (`None`: no record)
/// and whether Lua is off: the one decision behind [`Health::disabled`] and
/// the report's `state` and `reason`.
fn answer(entry: Option<&Entry>, off: Option<&str>) -> Option<Disabled> {
    let failure = entry.filter(|e| e.disabled).and_then(|e| e.last.clone());
    if let Some(why) = off {
        return Some(Disabled {
            reason: why.to_owned(),
            failure,
            fix: FIX_RESTART,
            lua_off: true,
        });
    }
    let entry = entry.filter(|e| e.disabled)?;
    Some(Disabled {
        reason: entry
            .reason
            .clone()
            .unwrap_or_else(|| "disabled".to_owned()),
        failure,
        fix: FIX_RELOAD,
        lua_off: false,
    })
}

/// The script the hook thread is running now, in the set loaded now.
fn running_script(loader: &Loader) -> Option<String> {
    let set = loader.current();
    let at = usize::try_from(set.table.running_script()?).ok()?;
    set.running.get(at).map(|id| id.name.clone())
}

const fn is_ok(outcome: &HookOutcome) -> bool {
    matches!(outcome, HookOutcome::Done(_))
}

const fn which_of(outcome: &HookOutcome) -> Which {
    match outcome {
        HookOutcome::Failed { error, .. } => match error.kind {
            ErrorKind::InstructionLimit | ErrorKind::MemoryLimit => Which::Limit,
            ErrorKind::Timeout => Which::Timeout,
            ErrorKind::Busy => Which::Busy,
            _ => Which::Error,
        },
        HookOutcome::TimedOut => Which::Timeout,
        HookOutcome::Busy => Which::Busy,
        _ => Which::Error,
    }
}

fn failure_of_error(event: HookEvent, error: &ScriptError) -> Failure {
    Failure {
        hook: event.as_str().to_owned(),
        kind: error.kind.as_str().to_owned(),
        line: error.line,
        message: mask::escaped_up_to(error.message.as_bytes(), MAX_MESSAGE).to_string(),
    }
}

fn failure_of(event: HookEvent, outcome: &HookOutcome) -> Failure {
    let (kind, line, message) = match outcome {
        HookOutcome::Failed { error, .. } => return failure_of_error(event, error),
        HookOutcome::TimedOut => (
            "timeout",
            None,
            "no reply within the hook deadline".to_owned(),
        ),
        HookOutcome::Busy => ("busy", None, "the hook queue was full".to_owned()),
        _ => ("error", None, "the hook call failed".to_owned()),
    };
    Failure {
        hook: event.as_str().to_owned(),
        kind: kind.to_owned(),
        line,
        message,
    }
}

impl super::Lua {
    /// The per-script health record (bn-30oe).
    #[must_use]
    pub const fn health(&self) -> &std::sync::Arc<Health> {
        &self.health
    }

    /// The check and lead-rule health record (bn-gmw9). The passive runner
    /// is given it through `Passive::attach_health`, so it asks it before
    /// every passive call and tells it the outcome after.
    #[must_use]
    pub const fn check_health(&self) -> &std::sync::Arc<CheckHealth> {
        &self.check_health
    }
}

// ---- Check and lead-rule health (bn-gmw9) --------------------------------------------
//
// Hook calls are counted above; a passive check (and, through the same path,
// a lead rule, bn-1fcx) is a job of the check state the passive runner makes,
// one per in-scope flow. The runner (`crate::checks::passive`) asks
// [`CheckHealth::allow`] before every call and tells it the outcome through
// [`CheckHealth::observe`] after (the [`PassiveHealth`] seam it attaches). A
// check whose calls fail `quarantine_after` times IN A ROW is QUARANTINED:
// `allow` answers false for it, so the runner skips the calls it already had
// queued and the scan goes on without it, with no 21st call. The quarantine
// is recorded with the last reason word and a count, and lasts until a
// `scripts reload` (the loader calls [`CheckHealth::reset`], which lifts
// every quarantine and zeroes the counters).
//
// # The window
//
// The window is the run of consecutive calls: a budget limit (an instruction
// or time limit) counts as a failure exactly like a runtime error or a bad
// result, and any call that RETURNS (with or without reports) resets the run
// to zero. There is no wall-clock window (none is read here): a check that
// fails now and then but returns in between never crosses the threshold.
//
// # One check never blocks another, or the next flow
//
// Each id is counted on its own, so quarantining one check touches no other,
// and the runner records the outcome and moves to the next check and the next
// flow whatever happened (this record never fails a call).
//
// # The lead-rule seam (bn-1fcx)
//
// Nothing here is specific to a check: the id may be a check id or a lead-rule
// id (`<family>.<name>`, unique across both). bn-1fcx runs its lead rules as
// passive calls through the same runner, so each rule id passes through
// [`CheckHealth::allow`]/[`CheckHealth::observe`] and quarantines by the same
// threshold with no extra code; a lead runner on another path calls
// [`CheckHealth::allow_id`]/[`CheckHealth::record`] on the same record
// (`ctx.lua.check_health()`) directly.

/// `checks list`/`checks show` and `proxy status` word for a check or lead
/// rule the quarantine has stopped.
pub const QUARANTINED: &str = "quarantined";

/// One check or lead-rule id's health (bn-gmw9), as `proxy status` and the
/// checks command show it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CheckHealthRow {
    /// `<family>.<name>`.
    pub id: String,
    /// `running` or [`QUARANTINED`].
    pub state: String,
    /// Passive calls that ran for it.
    pub calls: u64,
    /// Calls that failed: a runtime error, a bad result, or a budget limit
    /// (instruction or time), all counted the same.
    pub failures: u64,
    /// Calls skipped because the Lua check thread did not start them in time.
    pub queue_skips: u64,
    /// Failures in a row up to the last call.
    pub consecutive_failures: u64,
    /// Calls that could not fully judge their flow, by reason word.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub coverage: std::collections::BTreeMap<String, u64>,
    /// Times it has been quarantined since the last reload.
    pub quarantines: u64,
    /// The reason word of the last failure (`error`, `timeout`,
    /// `instruction-limit`, `not-in-passive`, `bad-result`, ...): never a
    /// message.
    pub last_failure: Option<String>,
    /// Why it is quarantined; `None` while it runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Check and lead-rule health as `proxy status` shows it (bn-gmw9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckHealthReport {
    /// Failures in a row that quarantine a check (`[lua]
    /// disable-after-failures`, default 20).
    pub quarantine_after: u32,
    /// Checks (and lead rules) quarantined now.
    pub quarantined: u64,
    /// Each check or lead rule with a passive outcome, in id order.
    pub checks: Vec<CheckHealthRow>,
}

/// One id's running health.
#[derive(Debug, Clone, Default)]
struct CheckEntry {
    calls: u64,
    failures: u64,
    queue_skips: u64,
    consecutive: u64,
    coverage: std::collections::BTreeMap<String, u64>,
    quarantines: u64,
    last_failure: Option<String>,
    quarantined: bool,
    reason: Option<String>,
}

impl CheckEntry {
    fn row(&self, id: &str) -> CheckHealthRow {
        let state = if self.quarantined {
            QUARANTINED
        } else {
            "running"
        };
        CheckHealthRow {
            id: id.to_owned(),
            state: state.to_owned(),
            calls: self.calls,
            failures: self.failures,
            queue_skips: self.queue_skips,
            consecutive_failures: self.consecutive,
            coverage: self.coverage.clone(),
            quarantines: self.quarantines,
            last_failure: self.last_failure.clone(),
            reason: self.reason.clone(),
        }
    }
}

/// Health per check id and per lead-rule id (module docs above): one record
/// keyed by id, shared with the passive runner through [`PassiveHealth`].
#[derive(Debug)]
pub struct CheckHealth {
    quarantine_after: u32,
    any_quarantined: AtomicBool,
    entries: Mutex<std::collections::BTreeMap<String, CheckEntry>>,
}

impl CheckHealth {
    /// A record that quarantines a check (or lead rule) after
    /// `quarantine_after` failures in a row. Empty until the first call.
    #[must_use]
    pub const fn new(quarantine_after: u32) -> Self {
        Self {
            quarantine_after,
            any_quarantined: AtomicBool::new(false),
            entries: Mutex::new(std::collections::BTreeMap::new()),
        }
    }

    /// Failures in a row that quarantine a check.
    #[must_use]
    pub const fn quarantine_after(&self) -> u32 {
        self.quarantine_after
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<String, CheckEntry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `id` is quarantined now: the one answer the passive runner,
    /// `checks list`/`checks show` and `proxy status` ask. One relaxed
    /// atomic load while nothing is quarantined.
    #[must_use]
    pub fn quarantined(&self, id: &str) -> bool {
        if !self.any_quarantined.load(Ordering::Acquire) {
            return false;
        }
        self.lock().get(id).is_some_and(|e| e.quarantined)
    }

    /// True while `id` may run (the inherent form of
    /// [`PassiveHealth::allow`]; bn-1fcx's lead runner may call it).
    #[must_use]
    pub fn allow_id(&self, id: &str) -> bool {
        !self.quarantined(id)
    }

    /// `id`'s health row, or `None` before any passive outcome for it.
    #[must_use]
    pub fn row(&self, id: &str) -> Option<CheckHealthRow> {
        self.lock().get(id).map(|e| e.row(id))
    }

    /// Counts a call of `id` that could not fully judge its flow, by reason
    /// word. At most 16 distinct words per id; the rest count as `other`.
    pub fn record_coverage(&self, id: &str, reasons: &[String]) {
        let mut entries = self.lock();
        let entry = entries.entry(id.to_owned()).or_default();
        for reason in reasons {
            let key = if entry.coverage.contains_key(reason) || entry.coverage.len() < 16 {
                reason.as_str()
            } else {
                "other"
            };
            let n = entry.coverage.entry(key.to_owned()).or_insert(0);
            *n = n.saturating_add(1);
        }
        drop(entries);
    }

    /// Records one call's outcome for `id`.
    ///
    /// The inherent form of [`PassiveHealth::observe`] (bn-1fcx's lead runner
    /// may call it). A budget limit counts as a failure like a runtime error;
    /// a return resets the run. The call that reaches `quarantine_after`
    /// failures in a row quarantines the id, which [`Self::quarantined`] then
    /// answers.
    pub fn record(&self, id: &str, outcome: &CallOutcome) {
        let mut entries = self.lock();
        let entry = entries.entry(id.to_owned()).or_default();
        if *outcome == CallOutcome::QueueSkipped {
            entry.queue_skips += 1;
            return;
        }
        entry.calls += 1;
        let CallOutcome::Failed { reason } = outcome else {
            entry.consecutive = 0;
            return;
        };
        entry.failures += 1;
        entry.consecutive = entry.consecutive.saturating_add(1);
        entry.last_failure = Some(reason.clone());
        if entry.quarantined || entry.consecutive < u64::from(self.quarantine_after) {
            return;
        }
        entry.quarantined = true;
        entry.quarantines += 1;
        entry.reason = Some(quarantine_reason(self.quarantine_after, reason));
        let run = entry.consecutive;
        drop(entries);
        self.any_quarantined.store(true, Ordering::Release);
        tracing::warn!(
            check = %id,
            failures = run,
            last = %reason,
            "a passive check or lead rule was quarantined after {run} failures in a row; `teapot scripts reload` re-enables it and zeroes its counters"
        );
    }

    /// Zeroes every id's counters and lifts every quarantine: a `scripts
    /// reload` (the loader calls it; bn-gmw9).
    pub fn reset(&self) {
        self.lock().clear();
        self.any_quarantined.store(false, Ordering::Release);
    }

    /// Zeroes `id`'s counters and lifts its quarantine (a per-check reset).
    pub fn reset_id(&self, id: &str) {
        let mut entries = self.lock();
        entries.remove(id);
        let any = entries.values().any(|e| e.quarantined);
        drop(entries);
        self.any_quarantined.store(any, Ordering::Release);
    }

    /// Check and lead-rule health for `proxy status`; `None` before any
    /// passive outcome.
    #[must_use]
    pub fn report(&self) -> Option<CheckHealthReport> {
        let entries = self.lock();
        if entries.is_empty() {
            return None;
        }
        let checks: Vec<CheckHealthRow> = entries.iter().map(|(id, e)| e.row(id)).collect();
        drop(entries);
        let quarantined = checks.iter().filter(|c| c.state == QUARANTINED).count() as u64;
        Some(CheckHealthReport {
            quarantine_after: self.quarantine_after,
            quarantined,
            checks,
        })
    }
}

impl PassiveHealth for CheckHealth {
    fn allow(&self, check: &str) -> bool {
        self.allow_id(check)
    }
    fn observe(&self, check: &str, outcome: &CallOutcome) {
        self.record(check, outcome);
    }
    fn coverage(&self, check: &str, reasons: &[String]) {
        self.record_coverage(check, reasons);
    }
}

/// The one line a quarantined check or lead rule carries as its reason.
///
/// Its `checks list`/`checks show` state reason and `proxy status`: the run
/// length and the last reason word, then the fix. Holds only an id's reason
/// word, never a message.
fn quarantine_reason(after: u32, last: &str) -> String {
    format!(
        "quarantined after {after} failures in a row (last: {last}); \
         `teapot scripts reload` re-enables it and zeroes its counters"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use teapot_lua::error::ScriptError;
    use teapot_lua::handoff::FlowChange;

    const G: Generation = Generation(1);

    fn health(after: u32) -> Health {
        let h = Health::new(after);
        h.reset(G, ["a", "b"]);
        h
    }

    fn names(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| (*s).to_owned()).collect()
    }

    fn done() -> HookOutcome {
        HookOutcome::Done(FlowChange::default())
    }

    fn failed(script: &str) -> HookOutcome {
        HookOutcome::Failed {
            error: ScriptError::new(script, ErrorKind::Runtime, "boom\u{1b}[31m").at_line(7),
            partial: FlowChange::default(),
        }
    }

    fn rec(h: &Health, scripts: &[&str], outcome: &HookOutcome) {
        rec_held(h, scripts, outcome, scripts.first().copied());
    }

    fn rec_held(h: &Health, scripts: &[&str], outcome: &HookOutcome, held: Option<&str>) {
        h.record(
            G,
            HookEvent::Request,
            &names(scripts),
            Some(Duration::from_micros(10)),
            (outcome, held),
        );
    }

    #[test]
    fn a_soft_failure_charges_only_the_script_that_raised() {
        // bn-9lfc: the call ended `Done`; "a" raised, "b" and "c" ran.
        let h = health(2);
        let soft = |script: &str| {
            HookOutcome::Done(FlowChange {
                failed: vec![ScriptError::new(script, ErrorKind::Runtime, "x").at_line(2)],
                ..FlowChange::default()
            })
        };
        rec(&h, &["a", "b"], &soft("a"));
        rec(&h, &["a", "b"], &soft("a"));
        assert!(h.is_disabled("a"));
        assert!(!h.is_disabled("b"));
        let report = h.report();
        let find = |n: &str| report.scripts.iter().find(|s| s.name == n).expect("script");
        assert_eq!((find("a").total.calls, find("a").total.errors), (2, 2));
        assert_eq!((find("b").total.calls, find("b").total.errors), (2, 0));
        assert_eq!(find("b").consecutive_failures, 0);
        assert_eq!(
            find("a").last_failure.as_ref().map(|l| l.line),
            Some(Some(2))
        );
    }

    #[test]
    fn the_nth_failure_in_a_row_disables_and_a_success_resets() {
        let h = health(3);
        rec(&h, &["a"], &failed("a"));
        rec(&h, &["a"], &failed("a"));
        rec(&h, &["a"], &done());
        rec(&h, &["a"], &failed("a"));
        rec(&h, &["a"], &HookOutcome::TimedOut);
        assert!(!h.is_disabled("a"));
        rec(&h, &["a"], &HookOutcome::Busy);
        assert!(h.is_disabled("a"));
        assert!(!h.is_disabled("b"));
        let report = h.report();
        assert_eq!(report.disabled, 1);
        let a = &report.scripts[0];
        assert_eq!(a.state, DISABLED);
        assert_eq!(a.total.calls, 6);
        assert_eq!((a.total.errors, a.total.timeouts, a.total.busy), (3, 1, 1));
        assert_eq!(a.consecutive_failures, 3);
        assert_eq!(a.hooks.len(), 1);
        let last = a.last_failure.as_ref().expect("a failure");
        assert_eq!(
            (last.kind.as_str(), last.hook.as_str()),
            ("busy", "request")
        );
    }

    #[test]
    fn reset_re_enables_and_zeroes() {
        let h = health(1);
        rec(&h, &["a"], &failed("a"));
        assert!(h.is_disabled("a"));
        h.reset(Generation(2), ["a"]);
        assert!(!h.is_disabled("a"));
        assert_eq!(h.report().scripts[0].total, Counts::default());
        // A call of the old set is not counted in the new one.
        rec(&h, &["a"], &failed("a"));
        assert_eq!(h.report().scripts[0].total.calls, 0);
    }

    #[test]
    fn a_timeout_is_the_running_scripts_and_not_its_neighbours() {
        let h = health(2);
        // The call ran [a, b]; the thread is stuck in b.
        rec_held(&h, &["a", "b"], &HookOutcome::TimedOut, Some("b"));
        rec_held(&h, &["a", "b"], &HookOutcome::Busy, Some("b"));
        assert!(h.is_disabled("b"));
        assert!(!h.is_disabled("a"));
        let report = h.report();
        assert_eq!(report.scripts[0].consecutive_failures, 0);
        assert_eq!(report.scripts[0].total.calls, 2);
        assert_eq!(report.scripts[1].total.timeouts, 1);
        assert_eq!(report.scripts[1].total.busy, 1);
        // Nothing running: counted for visibility, charged to no one.
        let h = health(1);
        rec_held(&h, &["a"], &HookOutcome::TimedOut, None);
        rec_held(&h, &["a"], &HookOutcome::Busy, None);
        assert!(!h.is_disabled("a"));
        let report = h.report();
        assert_eq!(
            (report.unattributed.timeouts, report.unattributed.busy),
            (1, 1)
        );
        assert_eq!(report.scripts[0].consecutive_failures, 0);
    }

    #[test]
    fn carry_keeps_the_survivors_and_their_state() {
        let h = health(1);
        rec(&h, &["b"], &failed("b"));
        h.carry(Generation(2), ["b"]);
        assert!(h.is_disabled("b"));
        assert_eq!(h.report().scripts.len(), 1);
        // bn-240q: a disabled script keeps its record until a reload.
        h.carry(Generation(3), ["a"]);
        assert!(h.is_disabled("b"));
        h.reset(Generation(4), ["a"]);
        assert!(!h.is_disabled("b"));
    }

    #[test]
    fn a_failing_script_blames_itself_and_those_before_it_succeeded() {
        let h = health(2);
        rec(&h, &["a", "b"], &failed("b"));
        rec(&h, &["a", "b"], &failed("b"));
        let report = h.report();
        assert_eq!(report.scripts[0].consecutive_failures, 0);
        assert_eq!(report.scripts[0].total.calls, 2);
        assert_eq!(report.scripts[1].state, DISABLED);
        // A stopped thread is nobody's failure.
        rec(&h, &["a"], &HookOutcome::Stopped);
        assert_eq!(h.report().scripts[0].total.calls, 2);
    }

    #[test]
    fn a_failure_message_is_escaped_and_bounded() {
        let h = health(5);
        let long = HookOutcome::Failed {
            error: ScriptError::new("a", ErrorKind::Runtime, "x".repeat(10_000)),
            partial: FlowChange::default(),
        };
        rec(&h, &["a"], &long);
        let message = h.report().scripts[0]
            .last_failure
            .clone()
            .expect("f")
            .message;
        assert!(message.len() <= MAX_MESSAGE + 32, "{}", message.len());
        assert!(message.ends_with("bytes)"), "{message}");
        rec(&h, &["a"], &failed("a"));
        let message = h.report().scripts[0]
            .last_failure
            .as_ref()
            .expect("f")
            .message
            .clone();
        assert!(!message.contains('\u{1b}'), "{message}");
        assert!(message.contains("boom"));
    }

    #[test]
    fn samples_are_bounded_and_p95_is_a_rank() {
        let h = health(u32::MAX);
        for i in 1..=1000u64 {
            h.record(
                G,
                HookEvent::Request,
                &names(&["a"]),
                Some(Duration::from_micros(i)),
                (&done(), None),
            );
        }
        let inner = h.lock();
        assert_eq!(inner.entries[0].1.samples.len(), SAMPLES);
        drop(inner);
        // The last 256 are 745..=1000: the 95th percentile is the 244th of them.
        assert_eq!(h.report().scripts[0].p95_us, Some(745 + 243));
    }

    fn stuck(message: &str) -> Failure {
        Failure {
            hook: String::new(),
            kind: "stuck".to_owned(),
            line: None,
            message: message.to_owned(),
        }
    }

    #[test]
    fn a_replacement_keeps_every_disabled_script_and_only_reset_enables() {
        let h = Health::new(1);
        h.reset(G, ["a", "b", "c"]);
        rec(&h, &["a"], &failed("a"));
        rec(&h, &["c"], &done());
        assert!(h.is_disabled("a"));
        h.disable_stuck(
            "b",
            stuck("held"),
            "held the hook thread past its limits; state replaced (1 of 3)".to_owned(),
        );
        assert_eq!(h.disabled_names(), ["a", "b"]);
        // The fresh state loads c only.
        h.replace(Generation(2), ["c"]);
        let a = h.disabled("a").expect("a still disabled");
        assert!(a.reason.contains("1 failures in a row"), "{}", a.reason);
        assert_eq!(a.fix, FIX_RELOAD);
        assert!(a.failure.expect("why").message.contains("boom"));
        let b = h.disabled("b").expect("b disabled");
        assert_eq!(
            b.reason,
            "held the hook thread past its limits; state replaced (1 of 3)"
        );
        assert!(h.disabled("c").is_none());
        let report = h.report();
        assert_eq!(report.disabled, 2);
        let names: Vec<&str> = report.scripts.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["c", "a", "b"]);
        assert_eq!(report.scripts[0].total.calls, 1, "c keeps its counters");
        assert!(report.scripts[1].reason.is_some());
        // A person's reload enables them again.
        h.reset(Generation(3), ["a", "b", "c"]);
        assert!(h.disabled("a").is_none() && h.disabled("b").is_none());
    }

    #[test]
    fn once_lua_is_off_every_script_says_so_with_the_restart_fix() {
        let h = health(5);
        assert!(h.disabled("a").is_none());
        h.turn_off("Lua is off: stuck".to_owned());
        let a = h.disabled("a").expect("off");
        assert!(a.lua_off);
        assert_eq!(
            (a.reason.as_str(), a.fix),
            ("Lua is off: stuck", FIX_RESTART)
        );
        assert!(h.disabled("never-loaded").is_some());
        h.reset(Generation(2), ["a"]);
        assert!(h.disabled("a").is_some(), "a reload does not turn Lua on");
        assert_eq!(h.report().lua_off.as_deref(), Some("Lua is off: stuck"));
    }

    /// A real hook table of scripts `a` and `b` (generation `G`), from a
    /// started hook thread (kept alive by the returned host).
    fn table() -> (teapot_lua::hook::HookHost, Arc<HookTable>) {
        use teapot_lua::api::on::{ScriptText, setup};
        let quiet = "local t = require('teapot')\nt.on('request', function() end)";
        let (setup, rx) = setup(
            G,
            vec![ScriptText::new("a", quiet), ScriptText::new("b", quiet)],
        );
        let host =
            teapot_lua::hook::HookHost::start(&teapot_lua::Limits::default(), setup).expect("host");
        let table = rx.recv().expect("table");
        (host, table)
    }

    fn skipped(script: &str) -> HookOutcome {
        HookOutcome::Done(FlowChange {
            skipped: vec![script.to_owned()],
            ..FlowChange::default()
        })
    }

    #[test]
    fn a_skipped_script_counts_neither_a_call_nor_a_failure() {
        // bn-2eis: the hook thread skipped "a" (off after the call was
        // planned); "b" ran.
        let h = health(2);
        let soft = HookOutcome::Done(FlowChange {
            failed: vec![ScriptError::new("a", ErrorKind::Runtime, "x")],
            ..FlowChange::default()
        });
        rec(&h, &["a", "b"], &soft);
        rec(&h, &["a", "b"], &skipped("a"));
        rec(&h, &["a", "b"], &skipped("a"));
        let report = h.report();
        let a = &report.scripts[0];
        assert_eq!((a.total.calls, a.total.errors), (1, 1));
        assert_eq!(a.consecutive_failures, 1, "a skip is not a success");
        assert_eq!(report.scripts[1].total.calls, 3);
        assert!(!h.is_disabled("a"));
    }

    #[test]
    fn every_disable_turns_the_switch_off_and_only_a_reload_turns_it_on() {
        let (_host, table) = table();
        let h = health(2);
        h.adopt(&table, true);
        // Health's own disable.
        rec(&h, &["a"], &failed("a"));
        assert!(!table.is_switched_off("a"));
        rec(&h, &["a"], &failed("a"));
        assert!(h.is_disabled("a"));
        assert!(table.is_switched_off("a"));
        // The watchdog's.
        h.disable_stuck("b", stuck("held"), "held".to_owned());
        assert!(table.is_switched_off("b"));
        // A swap that is not a reload keeps them off; a reload turns them on.
        h.carry(G, ["a", "b"]);
        table.switch_all_on();
        h.adopt(&table, false);
        assert!(table.is_switched_off("a") && table.is_switched_off("b"));
        h.reset(G, ["a", "b"]);
        h.adopt(&table, true);
        assert!(!table.is_switched_off("a") && !table.is_switched_off("b"));
        // Lua off: every script, and a reload does not turn them on.
        h.turn_off("Lua is off".to_owned());
        assert!(table.is_switched_off("a") && table.is_switched_off("b"));
        h.reset(G, ["a", "b"]);
        h.adopt(&table, true);
        assert!(table.is_switched_off("a"));
    }

    #[test]
    fn a_blamed_timeout_counts_in_the_hook_threads_run_and_its_disable_is_healths() {
        let (_host, table) = table();
        let h = health(3);
        h.adopt(&table, true);
        rec_held(&h, &["a", "b"], &HookOutcome::TimedOut, Some("b"));
        assert_eq!(table.failures_in_a_row("b"), Some(1));
        assert_eq!(table.failures_in_a_row("a"), Some(0));
        // The hook thread counted two more failures of b (errors in calls
        // whose replies are not counted yet): b is off there, and health
        // disables it at the next failure it records, its own run at 2.
        assert!(!table.charge("b"));
        assert!(table.charge("b"));
        assert!(!h.is_disabled("b"));
        rec_held(&h, &["b"], &HookOutcome::Busy, Some("b"));
        assert_eq!(h.report().scripts[1].consecutive_failures, 2);
        assert!(h.is_disabled("b"));
        let report = h.report();
        assert_eq!(report.scripts[1].total.timeouts, 1);
        assert_eq!(report.scripts[1].total.busy, 1);
        assert!(report.scripts[1].reason.is_some());
    }

    #[test]
    fn unknown_scripts_are_not_tracked() {
        let h = health(1);
        rec(&h, &["zzz"], &failed("zzz"));
        h.log_line("zzz", false);
        assert_eq!(h.report().scripts.len(), 2);
    }

    // ---- Check and lead-rule health (bn-gmw9) ------------------------------------

    fn fail(reason: &str) -> CallOutcome {
        CallOutcome::Failed {
            reason: reason.to_owned(),
        }
    }

    fn okc() -> CallOutcome {
        CallOutcome::Ok { reports: 0 }
    }

    #[test]
    fn a_check_that_fails_every_flow_is_quarantined_after_exactly_n_and_the_others_run_on() {
        // The passive runner makes one call per flow and asks `allow` before
        // each: with 50 flows queued, a check that errors on every flow is
        // quarantined after exactly 20 calls and never called a 21st time;
        // a healthy check in the same file keeps running every flow.
        let h = CheckHealth::new(20);
        let mut err_calls = 0u64;
        let mut ok_calls = 0u64;
        for _ in 0..50 {
            // The healthy check: always allowed, always returns.
            assert!(h.allow_id("lab.ok"));
            h.record("lab.ok", &okc());
            ok_calls += 1;
            // The failing check: run only while allowed (what the runner does).
            if h.allow_id("lab.err") {
                h.record("lab.err", &fail("error"));
                err_calls += 1;
            }
        }
        assert_eq!(err_calls, 20, "no 21st call once quarantined");
        assert_eq!(ok_calls, 50, "the healthy check ran every flow");
        assert!(h.quarantined("lab.err"));
        assert!(!h.allow_id("lab.err"));
        // The healthy check is untouched: never quarantined, run resets clean.
        assert!(!h.quarantined("lab.ok"));
        assert!(h.allow_id("lab.ok"));
        let ok = h.row("lab.ok").expect("record");
        assert_eq!(
            (ok.calls, ok.failures, ok.consecutive_failures, ok.state),
            (50, 0, 0, "running".to_owned())
        );
        // The quarantine is recorded with the last reason word and a count.
        let err = h.row("lab.err").expect("record");
        assert_eq!(
            (
                err.calls,
                err.failures,
                err.consecutive_failures,
                err.quarantines
            ),
            (20, 20, 20, 1)
        );
        assert_eq!(err.state, QUARANTINED);
        assert_eq!(err.last_failure.as_deref(), Some("error"));
        assert!(
            err.reason.as_deref().is_some_and(
                |r| r.contains("20 failures in a row") && r.contains("teapot scripts reload")
            ),
            "{:?}",
            err.reason
        );
    }

    #[test]
    fn a_return_resets_the_run_so_now_and_then_failures_never_quarantine() {
        let h = CheckHealth::new(3);
        for _ in 0..100 {
            h.record("c", &fail("error"));
            h.record("c", &fail("timeout"));
            h.record("c", &okc());
        }
        assert!(!h.quarantined("c"), "a return in between resets the run");
        assert_eq!(h.row("c").expect("record").consecutive_failures, 0);
    }

    #[test]
    fn a_budget_limit_counts_toward_health_like_a_runtime_error() {
        // Three budget/limit failures in a row quarantine just like errors.
        for reason in [
            "instruction-limit",
            "timeout",
            "not-in-passive",
            "bad-result",
        ] {
            let h = CheckHealth::new(3);
            h.record("c", &fail(reason));
            h.record("c", &fail(reason));
            assert!(!h.quarantined("c"), "{reason}: not yet");
            h.record("c", &fail(reason));
            assert!(h.quarantined("c"), "{reason}: the third in a row");
            assert_eq!(
                h.row("c").expect("record").last_failure.as_deref(),
                Some(reason)
            );
        }
    }

    #[test]
    fn reload_lifts_the_quarantine_and_zeroes_the_counters() {
        let h = CheckHealth::new(2);
        h.record("c", &fail("error"));
        h.record("c", &fail("error"));
        assert!(h.quarantined("c"));
        assert_eq!(h.report().expect("report").quarantined, 1);
        // `scripts reload` calls reset: re-enabled, counters gone.
        h.reset();
        assert!(!h.quarantined("c"));
        assert!(h.allow_id("c"));
        assert!(h.row("c").is_none(), "the counters are zeroed");
        assert!(h.report().is_none(), "nothing to show after a reload");
    }

    #[test]
    fn a_per_check_reset_lifts_only_that_quarantine() {
        let h = CheckHealth::new(1);
        h.record("a", &fail("error"));
        h.record("b", &fail("error"));
        assert!(h.quarantined("a") && h.quarantined("b"));
        h.reset_id("a");
        assert!(!h.quarantined("a"), "a is re-enabled");
        assert!(h.quarantined("b"), "b is still quarantined");
        assert!(h.row("a").is_none());
    }

    #[test]
    fn the_report_lists_every_id_with_a_record_in_id_order() {
        let h = CheckHealth::new(2);
        h.record("z.late", &okc());
        h.record("a.early", &fail("error"));
        h.record("a.early", &fail("error"));
        let report = h.report().expect("report");
        assert_eq!(report.quarantine_after, 2);
        assert_eq!(report.quarantined, 1);
        let ids: Vec<&str> = report.checks.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["a.early", "z.late"], "id order");
        assert_eq!(report.checks[0].state, QUARANTINED);
        assert_eq!(report.checks[1].state, "running");
    }
}
