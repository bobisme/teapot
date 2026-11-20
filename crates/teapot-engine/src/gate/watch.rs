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
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::time::sleep;
use hallpass::LoadedPass;
use hallpass::time::{Duration as PassDuration, OffsetDateTime};

use super::decide::{Bound, Gate, State, Waiting, window_stop};
use super::diff::{PassDiff, compare};
use super::load::load_refusal;
use super::refusal::{Refusal, RefusalCode};
use crate::upstream::pool::Pool;

/// How often the pass is re-read: one second, against playpen's two (plan
/// 9.5).
pub const RECHECK_PERIOD: Duration = Duration::from_secs(1);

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
        let Some(path) = self.pass_path() else {
            return Recheck::Unchanged;
        };
        let loaded = hallpass::load(&path);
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
        let loaded = self.pass_path().map(|path| hallpass::load(&path));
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

    fn pass_path(&self) -> Option<std::path::PathBuf> {
        match &*self.lock() {
            State::Bound(bound) => Some(bound.start.path.clone()),
            _ => None,
        }
    }
}

impl Bound {
    fn judge(
        &mut self,
        loaded: Result<LoadedPass, hallpass::Error>,
        now: OffsetDateTime,
    ) -> Recheck {
        let mut outcome = Recheck::Unchanged;
        match loaded {
            Err(error) => {
                if let Some(stop) = self.latch(load_refusal(&error), true, now) {
                    return Recheck::Stopped(stop);
                }
            }
            Ok(newer) if self.stop.is_some() => {
                // Latched: nothing is applied until `teapot resume` re-reads.
                self.seen = newer.digest;
            }
            Ok(newer) if newer.digest != self.seen => {
                self.seen = newer.digest;
                let start = &self.start.pass;
                if newer.pass.id != start.id || newer.pass.approval.owner != start.approval.owner {
                    let refusal = replaced(start, &newer.pass);
                    if let Some(stop) = self.latch(refusal, true, now) {
                        return Recheck::Stopped(stop);
                    }
                } else if let Some((refusal, resumable)) = window_stop(&newer.pass, now) {
                    if let Some(stop) = self.latch(refusal, resumable, now) {
                        return Recheck::Stopped(stop);
                    }
                } else {
                    let diff = compare(start, &newer.pass);
                    let digest = newer.digest.to_string();
                    if !diff.narrows.is_empty() {
                        tracing::info!(%digest, "pass narrowed: {}", diff.narrows.join("; "));
                    }
                    self.apply(newer, &diff);
                    outcome = Recheck::Applied { digest, diff };
                }
            }
            Ok(_) => {}
        }
        if let Some(stop) = self.observe_window(now) {
            return Recheck::Stopped(stop);
        }
        outcome
    }

    /// Makes `newer` the current pass; a widening diff is reported as waiting.
    fn apply(&mut self, newer: LoadedPass, diff: &PassDiff) {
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
        loaded: Result<LoadedPass, hallpass::Error>,
        now: OffsetDateTime,
    ) -> Result<(), Refusal> {
        let Some(stop) = &self.stop else {
            return Ok(());
        };
        if !stop.resumable {
            return Err(stop.refusal.clone());
        }
        let newer = loaded.map_err(|e| load_refusal(&e))?;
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
        tracing::info!("pass stop lifted by resume");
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
        let recheck = gate.recheck();
        if recheck != Recheck::Unchanged && on_change(&recheck).is_break() {
            return;
        }
    }
}
