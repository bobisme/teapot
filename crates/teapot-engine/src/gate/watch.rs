//! Re-reading the pass while the engine runs, and judging the edit (plan 9.5,
//! "The window and revocation", decided 2026-11-19, D3 and D4).
//!
//! [`run`] calls [`Gate::recheck`] every [`RECHECK_PERIOD`] of the engine's
//! runtime time (virtual in the lab). One recheck is `hallpass::load` again
//! and a digest comparison:
//!
//! - **same digest**: nothing, except that revocation or the end of the
//!   window by the clock latches a stop (D4);
//! - **the file cannot be read** (deleted, mode changed, replaced by a link)
//!   or **does not validate**: a latched stop, `pass-unreadable` or
//!   `pass-invalid`. The gate fails closed; it does not keep serving the old
//!   pass. Plan: "a pass that permits nothing (revoked, expired, not yet
//!   valid, unreadable, invalid) stops every job and all originated traffic";
//! - **another `id` or owner**: a latched stop, `pass-replaced` ("treated as
//!   an invalid pass for this engine");
//! - **revoked or past its end**: a latched stop with hallpass's refusal;
//! - **otherwise** the edit is applied as the gate's current pass. Since every
//!   question goes to the start pass and the current pass, narrowing applies
//!   at the next request and widening is ignored; when the edit widens
//!   anything, [`super::status::GateStatus::newer_pass_waiting`] says what
//!   would change at the next start. [`Recheck::Applied`] carries the diff;
//!   the caller then drops pooled connections the gate no longer admits with
//!   [`Gate::flush_disallowed`] (also after a stop). Live tunnels and
//!   relays the change no longer allows are ended by the recheck itself
//!   ([`Gate::sweep`], `super::lease`, bn-2iq).
//!
//! A stop latches until the pass is valid again (rechecks while stopped
//! apply nothing) and the operator runs
//! `teapot resume` ([`Gate::resume`]); a stop at the end of the window cannot
//! be resumed, since a later `valid_until` is ignored until restart.
//! Relayed traffic is not stopped: it follows `pass.relay`, so under `allow`
//! unlisted addresses still go off-pass while listed ones are refused.
//!
//! The file is small (at most 1 MiB, normally a few hundred bytes) and read
//! on the task that runs [`run`]. bn-5kc (M2) owns the long-term watch (its
//! own thread, playpen's judgement once hallpass has it); it replaces [`run`]
//! and keeps [`Gate::recheck`].
//!
//! Owner: bn-3e1.

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::text::stamp;
use asupersync::Cx;
use asupersync::time::sleep;
use hallpass::time::{Duration as PassDuration, OffsetDateTime};
use teapot_store::project::StoreWatch;

use super::decide::{Bound, Gate, State, Waiting, window_stop};
use super::diff::{PassDiff, compare};
use super::load::{HeldPass, NotAttached, PassPlace, PassSnapshot, load_refusal};
use super::refusal::{Refusal, RefusalCode};
use crate::upstream::pool::Pool;

/// How often the pass is re-read: one second, against playpen's two (plan
/// 9.5).
pub const RECHECK_PERIOD: Duration = Duration::from_secs(1);

/// What the watch has done, as `proxy status --json` shows it (bn-5kc).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct WatchStatus {
    /// The re-read period in milliseconds.
    pub period_ms: u64,
    /// Times the pass file was read and judged.
    pub checks: u64,
    /// When the last read happened (RFC 3339, the engine's clock).
    pub last_check_at: Option<String>,
    /// The last edit judged, reported once per digest.
    pub last_edit: Option<EditReport>,
}

/// One edit of the pass file, judged once.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EditReport {
    /// When the watch saw it.
    pub at: String,
    /// The new digest, when the file could be read.
    pub digest: Option<String>,
    /// `comment-only` (nothing that matters changed), `applied` (narrowing
    /// in force, widening waiting for restart) or `stopped`.
    pub outcome: &'static str,
    /// What changed (the diff), or why it stopped.
    pub changes: Vec<String>,
}

/// The watch's counters, kept in the gate's bound state.
#[derive(Debug, Clone, Default)]
pub(super) struct WatchLog {
    checks: u64,
    last_check_at: Option<String>,
    last_edit: Option<EditReport>,
}

impl WatchLog {
    pub(super) fn status(&self) -> WatchStatus {
        WatchStatus {
            period_ms: u64::try_from(RECHECK_PERIOD.as_millis()).unwrap_or(u64::MAX),
            checks: self.checks,
            last_check_at: self.last_check_at.clone(),
            last_edit: self.last_edit.clone(),
        }
    }

    fn edit(
        &mut self,
        now: OffsetDateTime,
        digest: Option<String>,
        outcome: &'static str,
        changes: Vec<String>,
    ) {
        self.last_edit = Some(EditReport {
            at: stamp(now),
            digest,
            outcome,
            changes,
        });
    }
}

/// What one recheck did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recheck {
    /// Nothing changed.
    Unchanged,
    /// An edit was applied: narrowing in force, widening waiting.
    Applied {
        /// The new digest.
        digest: String,
        /// What changed against the start pass.
        diff: PassDiff,
    },
    /// A stop latched now.
    Stopped(super::decide::Stop),
}

impl Gate {
    /// Re-reads the pass file once and judges the edit (see the module docs).
    /// The file is read before the gate's lock is taken, so requests never
    /// wait on the file system.
    #[must_use]
    pub fn recheck(&self) -> Recheck {
        let Some(loaded) = self.read_pass() else {
            return Recheck::Unchanged;
        };
        let now = self.now();
        let recheck = match &mut *self.lock() {
            State::Bound(bound) => bound.judge(loaded, now),
            _ => Recheck::Unchanged,
        };
        if recheck != Recheck::Unchanged {
            // bn-2iq: long-lived connections the change no longer allows end
            // now (`super::lease`).
            self.sweep();
        }
        recheck
    }

    /// `teapot resume`: lifts a latched pass stop once the pass on disk is
    /// valid again for this engine. Widens nothing: the start pass still
    /// bounds every answer.
    ///
    /// # Errors
    ///
    /// The refusal that still holds: the stop itself when it cannot be
    /// resumed (the window ended), or what is wrong with the pass now.
    pub fn resume(&self) -> Result<(), Refusal> {
        let loaded = self.read_pass();
        let now = self.now();
        match (&mut *self.lock(), loaded) {
            (State::Unbound, _) | (State::Bound(_), None) => Ok(()),
            (State::Failed { refusal, .. }, _) => Err(refusal.clone()),
            (State::Bound(bound), Some(loaded)) => bound.resume(loaded, now),
        }
    }

    /// Closes every idle connection in `pool` the gate would no longer admit
    /// for its own target; returns how many.
    pub fn flush_disallowed<S, M>(&self, pool: &Pool<S, M>) -> usize {
        pool.flush_where(|key| !self.pool_key_allowed(key))
    }

    /// From now on, reads a pass inside `project` through the directory
    /// `store` holds, so a move of the project does not change which file is
    /// read (bn-1922t). A pass outside it, or a broker's, stays as it is.
    ///
    /// # Errors
    ///
    /// The project moved since the start took it, or whether the pass is
    /// inside it cannot be told: the start ends here (bn-v362f).
    pub(crate) fn read_through(
        &self,
        project: &Path,
        store: &StoreWatch,
    ) -> Result<(), NotAttached> {
        self.read_through_looking(project, store, &mut || {})
    }

    /// [`Self::read_through`], calling `look` before each look at the file
    /// system ([`HeldPass::attach`]).
    pub(crate) fn read_through_looking(
        &self,
        project: &Path,
        store: &StoreWatch,
        look: &mut dyn FnMut(),
    ) -> Result<(), NotAttached> {
        if self.inner.broker.is_none()
            && let Some(path) = self.pass_path()
            && let Some(held) = HeldPass::attach(&path, project, store, look)?
        {
            let _ = self.inner.held.set(held);
        }
        Ok(())
    }

    /// Reads the pass again; `None` when the gate is bound to none.
    fn read_pass(&self) -> Option<Result<PassSnapshot, Refusal>> {
        let path = self.pass_path()?;
        Some(self.inner.held.get().map_or_else(
            || super::load::read(&path, self.inner.broker.as_ref()).map_err(|e| load_refusal(&e)),
            |held| held.read(&path),
        ))
    }

    /// Where the pass is now, for a charge (bn-v362f).
    pub(crate) fn pass_place(&self) -> Result<PassPlace, Refusal> {
        let path = self
            .pass_path()
            .ok_or_else(|| Refusal::new(RefusalCode::PassUnreadable, "the engine has no pass"))?;
        match self.inner.held.get() {
            Some(held) => held.place(&path),
            None => Ok(PassPlace::by_path(path)),
        }
    }

    fn pass_path(&self) -> Option<PathBuf> {
        match &*self.lock() {
            State::Bound(bound) => Some(bound.start.path.clone()),
            _ => None,
        }
    }
}

impl Bound {
    fn judge(&mut self, loaded: Result<PassSnapshot, Refusal>, now: OffsetDateTime) -> Recheck {
        let mut outcome = Recheck::Unchanged;
        self.watch.checks += 1;
        self.watch.last_check_at = Some(stamp(now));
        match loaded {
            Err(refusal) => {
                if let Some(stop) = self.latch(refusal, true, now) {
                    self.report_stop(now, None, &stop);
                    return Recheck::Stopped(stop);
                }
            }
            Ok(newer) if self.stop.is_some() => {
                // Latched: nothing is applied until `teapot resume` re-reads.
                self.seen = newer.digest;
            }
            Ok(newer) if newer.digest != self.seen => {
                self.seen = newer.digest;
                let digest = newer.digest.to_string();
                let start = &self.start.pass;
                if newer.pass.id != start.id || newer.pass.approval.owner != start.approval.owner {
                    let refusal = replaced(start, &newer.pass);
                    if let Some(stop) = self.latch(refusal, true, now) {
                        self.report_stop(now, Some(digest), &stop);
                        return Recheck::Stopped(stop);
                    }
                } else if let Some((refusal, resumable)) = window_stop(&newer.pass, now) {
                    if let Some(stop) = self.latch(refusal, resumable, now) {
                        self.report_stop(now, Some(digest), &stop);
                        return Recheck::Stopped(stop);
                    }
                } else {
                    let diff = compare(start, &newer.pass);
                    if diff.is_empty() {
                        let said = digest.clone();
                        self.say(move || {
                            tracing::info!(digest = %said, "pass edited; nothing that matters changed");
                        });
                        self.watch
                            .edit(now, Some(digest.clone()), "comment-only", Vec::new());
                    } else {
                        if !diff.narrows.is_empty() {
                            let (said, narrows) = (digest.clone(), diff.narrows.join("; "));
                            self.say(
                                move || tracing::info!(digest = %said, "pass narrowed: {narrows}"),
                            );
                        }
                        if !diff.widens.is_empty() {
                            let (said, widens) = (digest.clone(), diff.widens.join("; "));
                            self.say(move || {
                                tracing::info!(
                                    digest = %said,
                                    "pass widened; ignored until restart: {widens}"
                                );
                            });
                        }
                        let changes = diff.narrows.iter().chain(&diff.widens).cloned().collect();
                        self.watch
                            .edit(now, Some(digest.clone()), "applied", changes);
                    }
                    self.apply(newer, &diff);
                    outcome = Recheck::Applied { digest, diff };
                }
            }
            Ok(_) => {}
        }
        if let Some(stop) = self.observe_window(now) {
            self.report_stop(now, None, &stop);
            return Recheck::Stopped(stop);
        }
        outcome
    }

    fn report_stop(
        &mut self,
        now: OffsetDateTime,
        digest: Option<String>,
        stop: &super::decide::Stop,
    ) {
        self.watch
            .edit(now, digest, "stopped", vec![stop.refusal.line()]);
    }

    /// Makes `newer` the current pass; a widening diff is reported as waiting.
    fn apply(&mut self, newer: PassSnapshot, diff: &PassDiff) {
        self.waiting = (!diff.widens.is_empty()).then(|| Waiting {
            digest: newer.digest.to_string(),
            changes: diff.widens.clone(),
        });
        self.seen = newer.digest;
        self.current = if newer.digest == self.start.digest {
            Arc::clone(&self.start)
        } else {
            Arc::new(newer)
        };
    }

    fn resume(
        &mut self,
        loaded: Result<PassSnapshot, Refusal>,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        let Some(stop) = &self.stop else {
            return Ok(());
        };
        if !stop.resumable {
            return Err(stop.refusal.clone());
        }
        let newer = loaded?;
        let start = &self.start.pass;
        if newer.pass.id != start.id || newer.pass.approval.owner != start.approval.owner {
            return Err(replaced(start, &newer.pass));
        }
        for pass in [start, &newer.pass] {
            pass.check_window(now, PassDuration::ZERO)
                .map_err(|r| Refusal::from_hallpass(&r, None, None))?;
        }
        let diff = compare(start, &newer.pass);
        self.apply(newer, &diff);
        self.stop = None;
        self.say(|| tracing::info!("pass stop lifted by resume"));
        Ok(())
    }
}

fn replaced(start: &hallpass::Pass, newer: &hallpass::Pass) -> Refusal {
    Refusal::new(
        RefusalCode::PassReplaced,
        format!(
            "the pass file now holds another approval (id {} owner {}, was id {} owner {}); this engine runs only under the approval it started with",
            newer.id, newer.approval.owner, start.id, start.approval.owner
        ),
    )
}

/// Rechecks `gate` every `period` until `on_change` breaks or the task is
/// cancelled. `on_change` sees every recheck that was not
/// [`Recheck::Unchanged`]; it is where the engine flushes the pool and
/// stops jobs.
pub async fn run<F>(cx: &Cx, gate: &Gate, period: Duration, mut on_change: F)
where
    F: FnMut(&Recheck) -> ControlFlow<()>,
{
    loop {
        sleep(cx.now(), period).await;
        if cx.is_cancel_requested() {
            return;
        }
        if judge_now(gate, &mut on_change).1.is_break() {
            return;
        }
    }
}

/// The one "judge now" entry: rechecks `gate` once and runs `on_change` on a
/// change.
///
/// `on_change` is the flush of pooled connections the gate no
/// longer admits, and the rest of what [`run`] does after a change. [`run`]
/// calls it on every tick; the request allocator calls it when a block spend
/// meets `pass-changed`, so an edit first seen there is flushed at once, not
/// at the next tick (bn-1pcz). Returns the recheck and what `on_change` said
/// (`Continue` when it did not run).
pub fn judge_now<F>(gate: &Gate, on_change: &mut F) -> (Recheck, ControlFlow<()>)
where
    F: FnMut(&Recheck) -> ControlFlow<()>,
{
    let recheck = gate.recheck();
    let flow = if recheck == Recheck::Unchanged {
        ControlFlow::Continue(())
    } else {
        on_change(&recheck)
    };
    (recheck, flow)
}
