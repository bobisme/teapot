//! What the gate reports for `teapot pass show` and `teapot proxy status`
//! (bn-2sh, bn-6vy): the pass, its digest and window, the state, a newer pass
//! waiting, and refusal counts by code.
//!
//! Owner: bn-3e1.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};

use super::load::PassSnapshot;
use crate::text::stamp;
use serde::Serialize;

use super::decide::{Gate, GateSettings, State, Stop, Waiting};
use super::refusal::Refusal;
use super::window::WindowStatus;
use crate::stop::StopReason;

/// The gate's state, as one word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GateState {
    /// No pass attached.
    Unbound,
    /// A pass is attached and in force.
    Bound,
    /// A pass stop is latched.
    Stopped,
    /// The pass named at start could not be loaded: nothing is permitted.
    Invalid,
}

impl GateState {
    /// The stable spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unbound => "unbound",
            Self::Bound => "bound",
            Self::Stopped => "stopped",
            Self::Invalid => "invalid",
        }
    }
}

/// The pass the engine started under.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PassInfo {
    /// The pass file.
    pub path: String,
    /// The pass `id`.
    pub id: String,
    /// The pass `name`.
    pub name: String,
    /// Who approved it.
    pub owner: String,
    /// The owner's reference.
    pub reference: String,
    /// Who runs the test.
    pub operator: String,
    /// Window start.
    pub valid_from: String,
    /// Window end.
    pub valid_until: String,
    /// `valid`, `not-yet-valid`, `expired` or `revoked`, now, by the start
    /// pass.
    pub window: &'static str,
    /// Digest of the pass loaded at start.
    pub digest: String,
    /// Digest of the latest valid pass applied (equal to `digest` until an
    /// edit narrows).
    pub current_digest: String,
    /// Number of destinations.
    pub destinations: usize,
}

/// The whole report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GateStatus {
    /// The state.
    pub state: GateState,
    /// The settings in force.
    pub settings: GateSettings,
    /// The pass, when one was loaded.
    pub pass: Option<PassInfo>,
    /// The path that could not be loaded, for [`GateState::Invalid`].
    pub failed_path: Option<String>,
    /// The latched stop, or the load failure.
    pub stop: Option<Stop>,
    /// A newer pass on disk that would widen: ignored until restart.
    pub newer_pass_waiting: Option<Waiting>,
    /// The window end in force and the engine's self-stop before it
    /// (bn-33l, `super::window`); `None` with no pass loaded.
    pub window: Option<WindowStatus>,
    /// Refusals by code.
    pub refusals: BTreeMap<String, u64>,
    /// All refusals.
    pub refusals_total: u64,
    /// Relayed connections admitted off-pass.
    pub off_pass: u64,
    /// hallpass questions asked (one per distinct name per address).
    pub questions: u64,
    /// Long-lived connections the gate closed, by reason tag
    /// (`pass-window-ended`, `pass-stopped`, `pass-narrowed`; bn-2iq).
    pub closed: BTreeMap<String, u64>,
    /// The latched stop as a stop reason (`pass-revoked`, `pass-expired`,
    /// `pass-changed`, `pass-unreadable`, `pass-invalid`; bn-1ih,
    /// `crate::stop::StopReason`), or `None` when nothing is latched.
    pub stop_reason: Option<&'static str>,
    // bn-5kc:
    /// The pass watch: how often it read the file and the last edit it
    /// judged. `None` with no pass bound.
    pub watch: Option<super::watch::WatchStatus>,
}

impl Gate {
    /// The pass loaded at start, which bounds every answer for the engine's
    /// life (bn-2sh: `pass show` compares it with the file on disk, `pass
    /// check` asks the live gate). `None` when no pass is
    /// attached or the named pass could not be loaded.
    #[must_use]
    pub fn start_pass(&self) -> Option<Arc<PassSnapshot>> {
        match &*self.lock() {
            State::Bound(bound) => Some(Arc::clone(&bound.start)),
            _ => None,
        }
    }

    /// The latest valid pass the watch applied (the start pass until a
    /// narrowing edit is applied). `None` as for [`Gate::start_pass`].
    #[must_use]
    pub fn current_pass(&self) -> Option<Arc<PassSnapshot>> {
        match &*self.lock() {
            State::Bound(bound) => Some(Arc::clone(&bound.current)),
            _ => None,
        }
    }

    /// The report.
    #[must_use]
    pub fn status(&self) -> GateStatus {
        let now = self.now();
        let refusals: BTreeMap<String, u64> = self
            .inner
            .refusals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(k, v)| ((*k).to_owned(), *v))
            .collect();
        let mut status = GateStatus {
            state: GateState::Unbound,
            settings: self.settings(),
            pass: None,
            failed_path: None,
            stop: None,
            newer_pass_waiting: None,
            window: None,
            refusals_total: refusals.values().sum(),
            refusals,
            off_pass: self.inner.off_pass.load(Ordering::Relaxed),
            questions: self.inner.questions.load(Ordering::Relaxed),
            closed: self.inner.leases.closed(),
            stop_reason: None,
            // bn-5kc:
            watch: None,
        };
        match &*self.lock() {
            State::Unbound => {}
            State::Failed { path, refusal } => {
                status.state = GateState::Invalid;
                status.failed_path = Some(path.display().to_string());
                status.stop = Some(failed_stop(refusal));
            }
            State::Bound(bound) => {
                let pass = &bound.start.pass;
                let a = &pass.approval;
                status.state = if bound.stop.is_some() {
                    GateState::Stopped
                } else {
                    GateState::Bound
                };
                status.pass = Some(PassInfo {
                    path: bound.start.path.display().to_string(),
                    id: pass.id.clone(),
                    name: pass.name.clone(),
                    owner: a.owner.clone(),
                    reference: a.reference.clone(),
                    operator: a.operator.clone(),
                    valid_from: stamp(a.valid_from),
                    valid_until: stamp(a.valid_until),
                    window: pass.window_at(now).as_str(),
                    digest: bound.start.digest.to_string(),
                    current_digest: bound.current.digest.to_string(),
                    destinations: pass.destinations.len(),
                });
                status.stop.clone_from(&bound.stop);
                status.newer_pass_waiting.clone_from(&bound.waiting);
                // bn-5kc:
                status.watch = Some(bound.watch.status());
            }
        }
        status.window = self.window_end().map(|until| WindowStatus::at(until, now));
        status.stop_reason = status
            .stop
            .as_ref()
            .map(|stop| StopReason::of_gate_stop(stop).as_str());
        status
    }

    /// The latched stop now, after latching the end of the window or a
    /// revocation the clock has reached (bn-1ih: the stop controller reads
    /// the one stop state here). A pass that could not be loaded at start is
    /// a stop that cannot be resumed. `None`: nothing latched, or no pass.
    #[must_use]
    pub fn latched_stop(&self) -> Option<Stop> {
        let now = self.now();
        match &mut *self.lock() {
            State::Unbound => None,
            State::Failed { refusal, .. } => Some(failed_stop(refusal)),
            State::Bound(bound) => {
                bound.observe_window(now);
                bound.stop.clone()
            }
        }
    }

    /// The earliest `valid_until` of the start and the current pass: when
    /// the window ends by the clock (bn-1ih arms its timer here). `None`
    /// with no pass loaded.
    #[must_use]
    pub fn window_end(&self) -> Option<hallpass::time::OffsetDateTime> {
        match &*self.lock() {
            State::Bound(bound) => Some(
                bound
                    .start
                    .pass
                    .approval
                    .valid_until
                    .min(bound.current.pass.approval.valid_until),
            ),
            State::Unbound | State::Failed { .. } => None,
        }
    }
}

fn failed_stop(refusal: &Refusal) -> Stop {
    Stop {
        refusal: refusal.clone(),
        at: String::new(),
        resumable: false,
    }
}
