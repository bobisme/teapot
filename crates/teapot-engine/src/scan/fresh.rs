//! `scan start --macro NAME --step N` (bn-3w0b): the scan's one endpoint is
//! step N of a recorded macro, and every request it sends carries the
//! current values the steps before it bound.
//!
//! # The one function
//!
//! [`MacroLink::target`] is called by every send seam of the scan just
//! before a message is written: the probe stage (`super::probe`, the
//! baseline samples and the probes), the check context (`ctx:send`,
//! `ctx:baseline` when the scan gave none, and once before `ctx:timing`
//! takes its lane, `crate::lua::ops::check`), and the reproductions
//! (`super::repro`, for each sample and candidate). It answers the endpoint's request
//! built with the current values, as an [`ActiveTarget`]:
//!
//! - when the values are unbound or expired (`--macro-each once`), or for
//!   every request (`--macro-each request`), the steps before step N run
//!   first, through the macro runner in the scan's own job (one admission
//!   and one unit each, the scan's session; `crate::macros::step`);
//! - step N is then built again from the macro file with those values (the
//!   runner's own render and substitutions; nothing sent), and its points
//!   read with the scan's options. A point's id is its class and name, so
//!   it does not move when a value changes: the caller finds the point it
//!   tests by id in the fresh target and writes its payload there, after
//!   the values, so the payload wins where the two meet. The names the step
//!   sets itself go with every send as `set_by_caller` (the session's CSRF
//!   tracking leaves them alone).
//!
//! This is the fallback the lead's design named: values are not written into
//! the planned target's points, because a value can sit where no insertion
//! point is (a header that `[scan] headers` does not list, a path segment):
//! the testbed checkout's `X-CSRF-Token` is one.
//!
//! # Expiry (`--macro-each once`)
//!
//! The recorded class is the first baseline sample's ([`class_word`]). A
//! request whose answer class differs is followed by a **control**: step N
//! unmodified with the same values, through the same seam (admitted, one
//! unit, counted). A control that differs too means the values expired: the
//! earlier steps run again and the request is sent once more, its answer
//! taken whatever it is. A control that matches means the difference was the
//! payload's: the key (the stage or check, and the point) is marked, and a
//! later difference at that key is not controlled again; it is counted in
//! `macro.unconfirmed`. [`Turn`] is that protocol for one request.
//!
//! An earlier step that does not complete (no whole answer, refused,
//! challenged, an extraction that found nothing) stops the scan: the job
//! ends `failed`, reason `earlier-step-failed`, and nothing is retried. When
//! the job itself ended (its budget, a stop), its own end stands.
//!
//! Owner: bn-3w0b (M5).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use asupersync::Cx;
use teapot_api::commands::scan::ScanMacro;
use teapot_api::registry::CommandError;
use teapot_core::flow::{
    ConnectionFacts, Destination, Flow, FlowId, FlowState, Origin, Provenance, Request,
};
use teapot_core::macros::Macro;
use teapot_core::points;
use teapot_core::session::SessionRef;
use teapot_lua::handoff::{BodyState, FlowSnapshot};

use crate::engine::EngineCtx;
use crate::jobs::{JobEnded, JobRef};
use crate::lua::ops::check::ActiveTarget;
use crate::macros::run::{Built, Checked, MacroEnv, StoreSecrets, Variables};
use crate::macros::step::{MacroEach, class_word, fresh_step};

/// Why a seam cannot send to the macro's endpoint.
#[derive(Debug, Clone)]
pub enum LinkStop {
    /// A caller's local request budget was exhausted.
    Budget,
    /// The job is over (its budget, a stop, the pass).
    Ended(JobEnded),
    /// An earlier step did not complete: the scan stops (never retried).
    Failed(CommandError),
}

impl LinkStop {
    /// The stable word (the job's end reason, or `earlier-step-failed`).
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            Self::Budget => "stage-budget".to_owned(),
            Self::Ended(e) => e.reason.clone(),
            Self::Failed(_) => teapot_api::commands::scan::reasons::EARLIER_STEP_FAILED.to_owned(),
        }
    }
}

/// What a request is in its [`Turn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// The request itself (first, or once more after an expiry).
    Send,
    /// Step N unmodified, with the same values.
    Control,
}

/// What a seam does after an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Take this answer.
    Done,
    /// Keep this answer, send the control.
    Control,
    /// The values expired: send the request again (the earlier steps run
    /// first, in [`MacroLink::target`]).
    Retry,
    /// The control matched: take the answer kept before it.
    KeepFirst,
}

/// The expiry protocol of one request (module docs).
#[derive(Debug)]
pub struct Turn<'a> {
    link: &'a MacroLink,
    key: String,
    phase: Phase,
    retried: bool,
}

impl Turn<'_> {
    /// What to send now.
    #[must_use]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// The answer of the request sent in [`Self::phase`]: its class, or
    /// `None` when it was not answered (nothing to judge; take it).
    pub fn answered(&mut self, class: Option<&'static str>) -> Next {
        let Some(class) = class else {
            return Next::Done;
        };
        let link = self.link;
        match self.phase {
            Phase::Send => {
                if self.retried || link.each == MacroEach::Request {
                    return Next::Done;
                }
                let mut st = link.state();
                let recorded = *st.recorded.get_or_insert(class);
                if class == recorded {
                    return Next::Done;
                }
                if st.matched.contains(&self.key) {
                    st.counts.unconfirmed += 1;
                    return Next::Done;
                }
                st.counts.controls += 1;
                drop(st);
                self.phase = Phase::Control;
                Next::Control
            }
            Phase::Control => {
                let mut st = link.state();
                let recorded = *st.recorded.get_or_insert(class);
                if class == recorded {
                    st.counts.matched += 1;
                    st.matched.insert(self.key.clone());
                    return Next::KeepFirst;
                }
                st.counts.expired += 1;
                // The next target() runs the earlier steps again.
                st.vars = None;
                st.current = None;
                drop(st);
                self.retried = true;
                self.phase = Phase::Send;
                Next::Retry
            }
        }
    }
}

/// The class of an answer as [`Turn::answered`] takes it.
#[must_use]
pub const fn class_of(status: Option<u16>, blocked: bool) -> &'static str {
    class_word(status, blocked)
}

#[derive(Default)]
struct State {
    /// What the earlier steps bound; `None`: they run before the next build.
    vars: Option<Variables>,
    /// Step N built with `vars`.
    current: Option<Arc<ActiveTarget>>,
    /// The first baseline sample's flow (`ctx.flow`, each send's parent).
    base: Option<Arc<FlowSnapshot>>,
    /// The first baseline sample's class.
    recorded: Option<&'static str>,
    /// Keys whose control matched.
    matched: BTreeSet<String>,
    counts: ScanMacro,
    /// The earlier step that stopped the scan.
    failure: Option<CommandError>,
}

/// The macro behind a `--macro` scan's endpoint (module docs).
pub struct MacroLink {
    mac: Macro,
    step: usize,
    checked: Checked,
    each: MacroEach,
    options: points::Options,
    state: Mutex<State>,
}

impl std::fmt::Debug for MacroLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacroLink")
            .field("macro", &self.mac.name)
            .field("step", &self.step)
            .field("each", &self.each)
            .finish_non_exhaustive()
    }
}

impl MacroLink {
    /// The link for step `step` (from 1) of `mac`; `options` are the scan's
    /// point options.
    #[must_use]
    pub fn new(
        mac: Macro,
        step: usize,
        checked: Checked,
        each: MacroEach,
        options: points::Options,
    ) -> Self {
        let counts = ScanMacro {
            name: mac.name.clone(),
            step: u32::try_from(step).unwrap_or(u32::MAX),
            each: each.as_str().to_owned(),
            earlier_steps: step.saturating_sub(1) as u64,
            ..ScanMacro::default()
        };
        Self {
            mac,
            step,
            checked,
            each,
            options,
            state: Mutex::new(State {
                counts,
                ..State::default()
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `once` or `request`.
    #[must_use]
    pub const fn each(&self) -> MacroEach {
        self.each
    }

    /// The protocol of one request at `key` (a stage or check, and a point).
    #[must_use]
    pub fn turn(&self, key: impl Into<String>) -> Turn<'_> {
        Turn {
            link: self,
            key: key.into(),
            phase: Phase::Send,
            retried: false,
        }
    }

    /// The counts so far.
    #[must_use]
    pub fn counts(&self) -> ScanMacro {
        self.state().counts.clone()
    }

    /// The earlier step that stopped the scan, if one did.
    #[must_use]
    pub fn failure(&self) -> Option<CommandError> {
        self.state().failure.clone()
    }

    /// The first baseline sample's flow, once the probe stage read it.
    #[must_use]
    pub fn base_flow(&self) -> Option<FlowId> {
        self.state().base.as_ref().map(|b| b.flow.id)
    }

    /// The step N built last, if any: a check's run starts from it (its
    /// `ctx.flow` is the base flow once there is one).
    #[must_use]
    pub fn current(&self) -> Option<Arc<ActiveTarget>> {
        self.state().current.clone()
    }

    /// Takes flow `id` (the first baseline sample, read whole) as the base
    /// flow: `ctx.flow` of the checks and the parent of every later send.
    pub async fn set_base(&self, engine: &EngineCtx, id: FlowId) {
        if self.state().base.is_some() {
            return;
        }
        // The flow is readable once the replay's writes are committed.
        engine.replay.committed().await;
        let Ok(teapot_lua::ops::OpValue::Flow(snapshot)) = crate::lua::ops::flows::get(engine, id)
        else {
            return;
        };
        let base = Arc::new(*snapshot);
        let mut st = self.state();
        if let Some(current) = st.current.take() {
            let mut t = (*current).clone();
            t.flow = Arc::clone(&base);
            t.parent = Some(id);
            st.current = Some(Arc::new(t));
        }
        st.base = Some(base);
    }

    /// Steps before step N.
    #[must_use]
    pub const fn earlier_steps(&self) -> u64 {
        self.step.saturating_sub(1) as u64
    }

    /// Whether the next target build will run the preceding steps.
    #[must_use]
    pub fn needs_refresh(&self) -> bool {
        let st = self.state();
        self.each == MacroEach::Request || st.vars.is_none() || st.current.is_none()
    }

    /// The endpoint's request with values bound now: the earlier steps run
    /// again first (a reproduction at scan end; `--macro-each once`).
    ///
    /// # Errors
    ///
    /// As [`Self::target`].
    pub async fn refreshed(
        &self,
        cx: &Cx,
        engine: &EngineCtx,
        job: &JobRef,
        session: Option<&SessionRef>,
    ) -> Result<Arc<ActiveTarget>, LinkStop> {
        {
            let mut st = self.state();
            st.vars = None;
            st.current = None;
        }
        self.target(cx, engine, job, session).await
    }

    /// The endpoint's request with the current values (module docs): the
    /// earlier steps run first when they must.
    ///
    /// # Errors
    ///
    /// [`LinkStop`]: the job ended, or an earlier step (or step N's build)
    /// failed, which stops the scan.
    pub async fn target(
        &self,
        cx: &Cx,
        engine: &EngineCtx,
        job: &JobRef,
        session: Option<&SessionRef>,
    ) -> Result<Arc<ActiveTarget>, LinkStop> {
        let mut vars = {
            let st = self.state();
            if let Some(e) = &st.failure {
                return Err(LinkStop::Failed(e.clone()));
            }
            if self.each == MacroEach::Once
                && st.vars.is_some()
                && let Some(current) = &st.current
            {
                return Ok(Arc::clone(current));
            }
            if self.each == MacroEach::Request {
                None
            } else {
                st.vars.clone()
            }
        };
        let ran = vars.is_none();
        let secrets = StoreSecrets(engine.project.clone());
        let env = MacroEnv {
            sender: &engine.sessions,
            clock: &engine.clock,
            secrets: &secrets,
            lua: Some(&engine.lua),
        };
        let mut sent = 0;
        let built = Box::pin(fresh_step(
            cx,
            &env,
            job,
            &self.mac,
            self.step,
            &self.checked,
            session,
            &mut vars,
            &mut sent,
        ))
        .await;
        let mut st = self.state();
        if ran && self.step > 1 {
            st.counts.runs += 1;
        }
        st.counts.earlier_sent += sent;
        let built = match built {
            Ok(built) => built,
            Err(error) => {
                drop(st);
                return Err(self.stopped(job, &error));
            }
        };
        let base = st.base.clone();
        match self.build(built, base) {
            Ok(target) => {
                let target = Arc::new(target);
                st.vars = vars;
                st.current = Some(Arc::clone(&target));
                Ok(target)
            }
            Err(error) => {
                drop(st);
                Err(self.stopped(job, &error))
            }
        }
    }

    /// The stop an error of the earlier steps makes: the job's own end when
    /// it is over, else `earlier-step-failed` (kept: the scan stops).
    fn stopped(&self, job: &JobRef, error: &CommandError) -> LinkStop {
        if job.scope_denied() {
            return LinkStop::Budget;
        }
        if let Some(state) = job.ending() {
            return LinkStop::Ended(JobEnded {
                id: job.id().0,
                state,
                reason: error.reason().to_owned(),
                message: error.message().to_owned(),
            });
        }
        let failed = CommandError::system(
            teapot_api::commands::scan::reasons::EARLIER_STEP_FAILED,
            format!(
                "macro {}: before step {}: {} ({}); the scan stopped and nothing was retried",
                self.mac.name,
                self.step,
                error.message(),
                error.reason()
            ),
        );
        self.state().failure = Some(failed.clone());
        LinkStop::Failed(failed)
    }

    fn build(
        &self,
        built: Built,
        base: Option<Arc<FlowSnapshot>>,
    ) -> Result<ActiveTarget, CommandError> {
        let destination = built.url.destination.clone();
        let parent = base.as_ref().map(|b| b.flow.id);
        let flow = base.unwrap_or_else(|| Arc::new(synthetic(&built, &destination)));
        let mut target = ActiveTarget::of_macro_step(
            built.request,
            built.body,
            destination,
            flow,
            &self.options,
        )
        .map_err(|e| {
            CommandError::system(
                "step-unsendable",
                format!("macro {} step {}: {e}", self.mac.name, self.step),
            )
        })?;
        target.parent = parent;
        target.set_by_caller = built.caller_set;
        Ok(target)
    }

    /// The planned target: step N built with placeholders (`built`, from
    /// `crate::commands::macro_step::load`), points read with the scan's
    /// options. Its flow is a stand-in with no id (nothing was sent).
    ///
    /// # Errors
    ///
    /// Why step N cannot be a scan's endpoint.
    pub(crate) fn planned(&self, built: Built) -> Result<ActiveTarget, CommandError> {
        self.build(built, None)
    }
}

/// A stand-in flow of step N before anything was sent: id 0 (never a stored
/// flow's id), no response. Its request is step N's.
fn synthetic(built: &Built, destination: &Destination) -> FlowSnapshot {
    let request: Request = built.request.clone();
    FlowSnapshot {
        flow: Flow {
            http_version: None,
            h2_stream: None,
            id: FlowId(0),
            state: FlowState::Complete,
            origin: Origin::Scan,
            parent: None,
            provenance: Provenance::Originated,
            destination: Some(destination.clone()),
            connection: ConnectionFacts::default(),
            request,
            request_sent: None,
            response: None,
            response_sent: None,
            tunnel: None,
            websocket: None,
            error: None,
            annotations: teapot_core::flow::Annotations::default(),
        },
        request_body: built
            .body
            .as_ref()
            .map_or(BodyState::None, |b| BodyState::Buffered {
                decoded: b.clone(),
                raw: None,
            }),
        response_body: BodyState::None,
        in_scope: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(each: MacroEach) -> MacroLink {
        // The protocol needs no step: none is built here.
        let mac = Macro::new("m", Vec::new());
        MacroLink::new(mac, 2, Checked::default(), each, points::Options::default())
    }

    #[test]
    fn a_difference_the_control_matches_is_controlled_once_per_key() {
        let l = link(MacroEach::Once);
        assert_eq!(l.turn("baseline").answered(Some("2xx")), Next::Done);
        let mut t = l.turn("check:a:p1");
        assert_eq!(t.answered(Some("4xx")), Next::Control);
        assert_eq!(t.phase(), Phase::Control);
        assert_eq!(t.answered(Some("2xx")), Next::KeepFirst);
        // The same key: no control again, counted unconfirmed.
        assert_eq!(l.turn("check:a:p1").answered(Some("4xx")), Next::Done);
        // Another key is controlled.
        assert_eq!(l.turn("check:a:p2").answered(Some("4xx")), Next::Control);
        let c = l.counts();
        assert_eq!(
            (c.controls, c.matched, c.expired, c.unconfirmed),
            (2, 1, 0, 1)
        );
    }

    #[test]
    fn a_control_that_differs_too_is_an_expiry_and_one_retry() {
        let l = link(MacroEach::Once);
        assert_eq!(l.turn("baseline").answered(Some("2xx")), Next::Done);
        let mut t = l.turn("probe:p1");
        assert_eq!(t.answered(Some("4xx")), Next::Control);
        assert_eq!(t.answered(Some("4xx")), Next::Retry);
        assert_eq!(t.phase(), Phase::Send);
        // The retry's answer is taken whatever it is.
        assert_eq!(t.answered(Some("4xx")), Next::Done);
        let c = l.counts();
        assert_eq!((c.controls, c.matched, c.expired), (1, 0, 1));
    }

    #[test]
    fn request_mode_and_unanswered_sends_take_the_answer() {
        let l = link(MacroEach::Request);
        assert_eq!(l.turn("baseline").answered(Some("2xx")), Next::Done);
        assert_eq!(l.turn("x").answered(Some("4xx")), Next::Done);
        let once = link(MacroEach::Once);
        assert_eq!(once.turn("x").answered(None), Next::Done);
        assert_eq!(l.counts().controls, 0);
    }
}
