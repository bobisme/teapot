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
//! # The same point (bn-1899)
//!
//! A point id does not prove that a point of the fresh build is the field
//! the scan planned or the check read: names are read lossily and cut, and
//! a path point is only a segment number. Every place that carries a point
//! from one request to another (the probe stage, a check's run point, its
//! sends and timing, the reproductions) asks [`same_point`] (through
//! [`MacroLink::same_point`]), which takes the point only when:
//!
//! - the fresh request goes to the same endpoint: the same destination and
//!   method, and the same whole raw path, split at every `/` with no
//!   segment or byte cap and no normalisation (`provenance::route`): the
//!   same number of segments, the same bytes in every segment that no
//!   macro value is bound to (the [`Route`]; the point's own segment is the
//!   one written, so it is not compared), and in a bound segment nothing
//!   that moves the rest of the path: no `.` or `..`, no `/` or `\`, no
//!   `%` once decoded, not empty (`provenance::safe_bound`). The
//!   extraction's caps (32 segments, 8 KiB) only decide which points
//!   exist, never what is compared (review th-3p9coo);
//! - the fresh request has a point of that id, and its provenance
//!   (`teapot_core::points::provenance`: the raw name bytes and which
//!   value of that raw name it is, the location, an XML leaf's structured
//!   raw path, a path point's segment number and its place in the whole
//!   raw path, a nested point's outer chain)
//!   is the planned point's.
//!
//! Anything else refuses the edit with a reason ([`ENDPOINT_CHANGED`],
//! [`POINT_MISSING`], [`POINT_CHANGED`]) and nothing is sent.
//!
//! # The same endpoint (bn-wgw2)
//!
//! A send that has no point to carry (a baseline sample, a control, a
//! reproduction of the whole endpoint) must go to the planned endpoint too.
//! The endpoint half of [`same_point`] is [`same_route`], and
//! [`MacroLink::target`] runs it on every fresh build before it hands the
//! build out or keeps it: a build that goes to another destination, method
//! or wire authority (its one `Host`, which HTTP/2 sends as `:authority`: a
//! virtual host on the same origin), or to another route in the segments no
//! macro value is bound to, is [`LinkStop::Drifted`]. No send seam can skip it, because none can get
//! a build without `target`. The seam skips what it was to send, with
//! [`ENDPOINT_CHANGED`], and the scan goes on.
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
use std::sync::OnceLock;
use teapot_api::commands::scan::ScanMacro;
use teapot_api::registry::CommandError;
use teapot_core::flow::{
    ConnectionFacts, Destination, Flow, FlowId, FlowState, Origin, Provenance, Request,
};
use teapot_core::http2_translate;
use teapot_core::macros::Macro;
use teapot_core::points::{self, Parts, Point, provenance};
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
    /// bn-wgw2: step N's fresh build goes to another endpoint than the
    /// planned one ([`same_route`]). Nothing is sent, and only what would
    /// have gone to it is skipped (`endpoint-changed`): the scan goes on.
    Drifted(Rebind),
}

impl LinkStop {
    /// The stable word (the job's end reason, or `earlier-step-failed`).
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            Self::Budget => "stage-budget".to_owned(),
            Self::Ended(e) => e.reason.clone(),
            Self::Failed(_) => teapot_api::commands::scan::reasons::EARLIER_STEP_FAILED.to_owned(),
            Self::Drifted(r) => r.reason.to_owned(),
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

impl State {
    /// The values expired: the next build runs the earlier steps again.
    fn expire(&mut self) {
        self.vars = None;
        self.current = None;
        self.drift = None;
    }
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
                st.expire();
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
    /// bn-wgw2: why the build with `vars` is not the planned endpoint: it
    /// is not kept in `current`, and every [`MacroLink::target`] until the
    /// values expire answers with it.
    drift: Option<Rebind>,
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

/// bn-1899: the reason of an edit whose fresh request goes to another
/// endpoint than the planned one ([`same_point`]).
pub const ENDPOINT_CHANGED: &str = "endpoint-changed";

/// bn-10kc: the reason of an edit when the fresh request has no point with
/// the planned point's id ([`same_point`]).
pub const POINT_MISSING: &str = "point-missing";

/// bn-1899: the reason of an edit when the fresh request's point of that id
/// is another field: its provenance differs, or cannot be proved
/// ([`same_point`]).
pub const POINT_CHANGED: &str = "point-changed";

/// Why [`same_point`] refused: a reason word and words for people (names,
/// numbers and ids; never a value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rebind {
    /// [`ENDPOINT_CHANGED`], [`POINT_MISSING`] or [`POINT_CHANGED`].
    pub reason: &'static str,
    /// In words; ends `nothing was written or sent`.
    pub message: String,
}

impl Rebind {
    fn new(reason: &'static str, what: &str) -> Self {
        Self {
            reason,
            message: format!("{what}: nothing was written or sent"),
        }
    }
}

/// One request as [`same_point`] reads it.
#[derive(Debug, Clone, Copy)]
pub struct Side<'a> {
    /// Where it goes.
    pub destination: &'a Destination,
    /// The request.
    pub request: &'a Request,
    /// Its body, content-decoded (what the points were read from).
    pub body: &'a [u8],
    /// Its points.
    pub points: &'a [Point],
}

impl<'a> Side<'a> {
    fn parts(&self) -> Parts<'a> {
        Parts::of(self.request, self.body)
    }
}

impl ActiveTarget {
    /// This target as [`same_point`] reads it.
    #[must_use]
    pub fn side(&self) -> Side<'_> {
        Side {
            destination: &self.destination,
            request: &self.request,
            body: &self.body,
            points: &self.points,
        }
    }
}

/// bn-1899: which path segments of a macro step a macro value is bound to:
/// the segments that differ between two placeholder builds of the step
/// ([`MacroLink::planned`]). Without it every segment is compared.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Route {
    bound: Option<Vec<bool>>,
}

impl Route {
    /// The route of a step built twice with different placeholders.
    #[must_use]
    pub fn of(one: &Parts<'_>, two: &Parts<'_>) -> Self {
        let (a, b) = (provenance::route(one), provenance::route(two));
        if a.len() != b.len() {
            // A placeholder never holds `/`; compare everything.
            return Self::default();
        }
        Self {
            bound: Some(a.iter().zip(&b).map(|(x, y)| x != y).collect()),
        }
    }

    fn bound(&self, index: usize) -> bool {
        self.bound
            .as_ref()
            .and_then(|b| b.get(index).copied())
            .unwrap_or(false)
    }
}

/// No route known: every path segment is compared.
static STRICT: Route = Route { bound: None };

/// bn-wgw2: the one endpoint check (module docs, "The same endpoint").
///
/// Whether the request `fresh` goes to the endpoint `planned` is. A send
/// with no point (a baseline sample, a control) and a point's edit
/// ([`same_point`]) both pass through it.
///
/// `own` is the point being written, if there is one: a path point's own
/// segment is the one written, so it is not compared. `what` names what was
/// planned in the reason (`point p1:path:2`, `the endpoint`).
///
/// # Errors
///
/// [`Rebind`] with [`ENDPOINT_CHANGED`]: another destination or method,
/// another number of path segments, or another route in a segment no macro
/// value is bound to (or a bound one that moves the rest of the path).
pub fn same_route(
    route: &Route,
    planned: Side<'_>,
    fresh: Side<'_>,
    own: Option<&Point>,
    what: &str,
) -> Result<(), Rebind> {
    let method = |s: &Side<'_>| s.request.line.as_ref().map(|l| l.method.0.clone());
    if planned.destination != fresh.destination || method(&planned) != method(&fresh) {
        return Err(Rebind::new(
            ENDPOINT_CHANGED,
            &format!(
                "the request the macro built goes to another destination or method than the one {what} was planned on"
            ),
        ));
    }
    // bn-wgw2: the authority the request carries on the wire (its `Host`,
    // which HTTP/2 sends as `:authority`) names the virtual host that
    // answers; a macro can render it from a value. The same function
    // HTTP/2's translation takes it from; case and the default port do not
    // matter. A build with no readable authority (two `Host` headers, one
    // that disagrees with an absolute-form target) is not the endpoint.
    let authority = |s: &Side<'_>| {
        let line = s.request.line.as_ref().ok_or("no request line")?;
        http2_translate::wire_authority(line, &s.request.headers)
    };
    let same = match (authority(&planned), authority(&fresh)) {
        (Ok(was), Ok(now)) => http2_translate::same_authority(
            was.as_bytes(),
            now.as_bytes(),
            planned.destination.scheme,
        ),
        _ => false,
    };
    if !same {
        return Err(Rebind::new(
            ENDPOINT_CHANGED,
            &format!(
                "the request the macro built carries another Host (:authority) than the one {what} was planned on, or none that can be read"
            ),
        ));
    }
    let (was, now) = (
        provenance::route(&planned.parts()),
        provenance::route(&fresh.parts()),
    );
    // The point's own segment is the one written: its place in the whole
    // raw path, not its number in the extraction's capped one.
    let own = match own.map(|p| (&p.address, p.span)) {
        Some((points::Address::Segment { .. }, Some(span))) => {
            was.iter().position(|s| s.start == span.start)
        }
        _ => None,
    };
    let fits = route.bound.as_ref().is_none_or(|b| b.len() == now.len());
    if was.len() != now.len() || !fits {
        return Err(Rebind::new(
            ENDPOINT_CHANGED,
            &format!(
                "the request the macro built has {} path segments where {what} was planned on {}",
                now.len(),
                was.len()
            ),
        ));
    }
    // Review th-3p9coo: every segment of the whole raw path, no cap. A
    // segment no macro value is bound to is the same bytes; one a value is
    // bound to must not move the rest of the path (a dot segment, a
    // separator, a double encoding).
    if let Some(n) = (0..now.len()).find(|&n| {
        if route.bound(n) {
            !provenance::safe_bound(&now[n].bytes)
        } else {
            Some(n) != own && was[n].bytes != now[n].bytes
        }
    }) {
        return Err(Rebind::new(
            ENDPOINT_CHANGED,
            &format!(
                "path segment {} of the request the macro built is not the route {what} was planned on",
                n + 1
            ),
        ));
    }
    Ok(())
}

/// bn-1899: the one check (module docs, "The same point"): the point of
/// `fresh` that is `point` of `planned`, or why there is none.
///
/// # Errors
///
/// [`Rebind`]: the endpoint changed, the point is missing, or it is
/// another field.
pub fn same_point<'f>(
    route: &Route,
    planned: Side<'_>,
    point: &Point,
    fresh: Side<'f>,
) -> Result<&'f Point, Rebind> {
    let id = point.id.as_str();
    same_route(route, planned, fresh, Some(point), &format!("point {id}"))?;
    let at = fresh
        .points
        .iter()
        .find(|p| p.id == point.id)
        .ok_or_else(|| {
            Rebind::new(
                POINT_MISSING,
                &format!("the request the macro built has no point {id}"),
            )
        })?;
    let unproven = |e: provenance::Unproven| {
        Rebind::new(
            POINT_CHANGED,
            &format!(
                "point {id} cannot be proved the planned field: {}",
                e.as_str()
            ),
        )
    };
    let was = provenance::provenance(&planned.parts(), planned.points, point).map_err(unproven)?;
    let now = provenance::provenance(&fresh.parts(), fresh.points, at).map_err(unproven)?;
    if was != now {
        return Err(Rebind::new(
            POINT_CHANGED,
            &format!(
                "point {id} of the request the macro built is another field than the planned one (its raw name, occurrence or position differs)"
            ),
        ));
    }
    Ok(at)
}

/// The macro behind a `--macro` scan's endpoint (module docs).
pub struct MacroLink {
    mac: Macro,
    step: usize,
    checked: Checked,
    each: MacroEach,
    options: points::Options,
    /// bn-1899: set by [`Self::planned`].
    route: OnceLock<Route>,
    /// bn-wgw2: the planned target, set by [`Self::planned`]: what every
    /// fresh build is compared with ([`same_route`]).
    planned: OnceLock<ActiveTarget>,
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
            route: OnceLock::new(),
            planned: OnceLock::new(),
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
        self.state().expire();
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
            if self.each == MacroEach::Once && st.vars.is_some() {
                if let Some(drift) = &st.drift {
                    return Err(LinkStop::Drifted(drift.clone()));
                }
                if let Some(current) = &st.current {
                    return Ok(Arc::clone(current));
                }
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
                // bn-wgw2: the one place every send's build passes: a build
                // that is not the planned endpoint is never handed out.
                if let Err(drift) = self.on_route(&target) {
                    st.vars = vars;
                    st.current = None;
                    st.drift = Some(drift.clone());
                    return Err(LinkStop::Drifted(drift));
                }
                let target = Arc::new(target);
                st.vars = vars;
                st.drift = None;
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
                "macro {} failed before step {}: {} ({}); the scan stopped and nothing was retried",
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
    /// bn-1899: `alt` is the same step built with other placeholders; the
    /// path segments where the two differ are the ones a value is bound to
    /// ([`Route`]).
    ///
    /// # Errors
    ///
    /// Why step N cannot be a scan's endpoint.
    pub(crate) fn planned(&self, built: Built, alt: &Built) -> Result<ActiveTarget, CommandError> {
        let empty = Vec::new();
        let route = Route::of(
            &Parts::of(&built.request, built.body.as_ref().unwrap_or(&empty)),
            &Parts::of(&alt.request, alt.body.as_ref().unwrap_or(&empty)),
        );
        let _ = self.route.set(route);
        let target = self.build(built, None)?;
        let _ = self.planned.set(target.clone());
        Ok(target)
    }

    /// bn-wgw2: `fresh` is the planned endpoint ([`same_route`], the
    /// planned target's destination, method and unbound path segments).
    /// A link that was never planned has nothing to compare with: it
    /// refuses (fails closed) rather than send.
    fn on_route(&self, fresh: &ActiveTarget) -> Result<(), Rebind> {
        let Some(planned) = self.planned.get() else {
            return Err(Rebind::new(
                ENDPOINT_CHANGED,
                "the macro link has no planned endpoint to compare the request with",
            ));
        };
        let route = self.route.get().unwrap_or(&STRICT);
        same_route(route, planned.side(), fresh.side(), None, "the endpoint")
    }

    /// bn-1899: [`same_point`] with this step's [`Route`].
    ///
    /// # Errors
    ///
    /// As [`same_point`].
    pub fn same_point<'f>(
        &self,
        planned: Side<'_>,
        point: &Point,
        fresh: Side<'f>,
    ) -> Result<&'f Point, Rebind> {
        same_point(self.route.get().unwrap_or(&STRICT), planned, point, fresh)
    }
}

/// A stand-in flow of step N before anything was sent: id 0 (never a stored
/// flow's id), no response. Its request is step N's, built by the runner:
/// no finalizer has run on it, so it is `originated` (bn-gg6g: it still goes
/// through `script_snapshot`, as every snapshot for a script does).
fn synthetic(built: &Built, destination: &Destination) -> FlowSnapshot {
    let request: Request = built.request.clone();
    let flow = Flow {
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
    };
    let request_body = built
        .body
        .as_ref()
        .map_or(BodyState::None, |b| BodyState::Buffered {
            decoded: b.clone(),
            raw: None,
        });
    crate::replay::script_snapshot(flow, request_body, BodyState::None, true)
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
