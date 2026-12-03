//! One login at a time per session (plan 9.3; bn-k64x).
//!
//! When a send as session S gets a logged-out answer, the retry rules
//! (`sender.rs`) ask here what to do. The answer depends on the session's
//! **login generation**: a counter per session, one more for every login
//! the engine finished (`Session::login_generation`, kept in `project.db`).
//! Each send notes the generation when it was prepared (the jar it went
//! with), and on a logged-out answer:
//!
//! 1. The generation moved since (another send's login finished): the jar
//!    is new already, nothing is run (`login-shared`).
//! 2. The session is paused already: nothing is run (`paused`).
//! 3. The generation is the one a login just made and no answer since said
//!    it worked (**fresh**): the session is logged out again straight after
//!    a login, so it is paused with the evidence, instead of looping.
//! 4. Otherwise the send waits for the session's **turn** and, holding it,
//!    looks again: a login that finished meanwhile is shared (1), one that
//!    ended without logging in is reported as it ended, with nothing run
//!    again; else it runs the session's login macro ONCE through the macro
//!    runner (`crate::macros::run::run_in_job`). Concurrent senders that
//!    see logged-out therefore cause one login, not one each.
//!
//! The first answer of a generation that is complete, not blocked and not
//! logged-out ends its freshness. A probe (`sessions check`) and a login's
//! own steps are never judged here.
//!
//! # Where the login runs
//!
//! In the caller's job when the send has one (`SendOptions::in_job`), with
//! [`JobRef::nested_for_host`] of the send's own host: each step admitted
//! in the job (budgets, stop, window, one unit each); a step to that host
//! takes no turn of the per-host limiter, which the caller's own admission
//! holds, and a step to any other host (a sign-in host) takes its ordinary
//! turn there (its rate, its slots, its timing holds) and waits for it at
//! most `NESTED_WAIT` (bn-30ze). A send outside a job (`flows replay`,
//! `requests send`, `t.http.send`) runs it in a small job of its own,
//! kind [`JOB_KIND`] (`relogin`), with the session on its row: its units,
//! its stop region and its job row exist like any other job's. The new
//! cookies are learned on the way, by the session sender's normal learning
//! of every answer. The login's own steps go through a copy of the sender
//! that never acts on their answers (no login inside a login). For a
//! standalone `requests send --ref --run`, only the sender that wins the
//! session turn makes this relogin job a deterministic referenced member of
//! the same run; waiters share the resulting jar, not its cost. Without
//! `--run`, the existing unreferenced/shared behavior is unchanged.
//!
//! # How a login ends
//!
//! | Ends | Action | Paused |
//! |---|---|---|
//! | every step complete | `re-logged-in`, the generation moves | no |
//! | a step's outcome unknown (nothing is sent twice), or its extraction failed | `login-failed` | yes |
//! | a stop, a refusal (scope, the pass, the budgets), or a challenge | `login-stopped` | no: the session was not shown dead |
//! | the macro cannot run (none declared, unreadable, a load check refused it) | `paused` in a job, `reported` outside one | in a job |
//!
//! A session with no login macro is treated as the last row: a job (a
//! crawl) must not keep sending as a dead session, and a single command's
//! send only reports it.
//!
//! # Locks and stops
//!
//! The turn is an async mutex per session; the only lock held across an
//! await besides the limiter slot a sender in a job holds on its own host.
//! The wait for it runs inside a stop ticket (`Ticket::cut`), so
//! `teapot stop` releases every waiter at once, and everything the holder
//! awaits (each step's admission and send) is cut by a stop too. The
//! generation state is behind a plain mutex held for a few field updates,
//! never across an await. A stop during a login cuts it: the original
//! request is not sent again and the session is not paused.
//!
//! **The login turn and the limiter (bn-30ze).** A sender in a job holds its
//! slot on its own host while it waits for the turn, and the login, which
//! holds the turn, may wait for a turn of the limiter on another host (a
//! sign-in host the scan also sends to). When every slot of that host is
//! held by senders waiting for this login, neither can go. The order is:
//! the limiter's slots first, the login turn after; so a waiter that holds a
//! slot on host H stops waiting for the turn once the login (its waits are
//! tagged with the session's [`WaitTag`]) has waited [`YIELD_AFTER`] for a
//! turn on H. It is not sent again (`login-stopped`, reason
//! [`LOGIN_NEEDS_HOST`]), its caller settles its admission, and the slot
//! goes to the login. The login's own wait is bounded too (`NESTED_WAIT`),
//! for a slot held by anything else.
//!
//! Owner: bn-k64x (M4, notes/m4-layout.md).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;
use teapot_api::registry::{ArgClass, CommandLine};

use asupersync::Cx;
use asupersync::sync::OwnedMutexGuard;
use hallpass::Digest;
use serde_json::json;
use teapot_api::registry::{CommandError, ErrorClass, Failure as _};
use teapot_core::flow::FlowId;
use teapot_core::html::Url;
use teapot_core::macros::Macro;
use teapot_core::session::{
    MAX_EVIDENCE, MAX_SESSIONS, MacroName, SessionName, SessionRef, SessionState,
};
use teapot_store::export::redact::Redactor;
use teapot_store::macros::MacroDir;
use teapot_store::project::ProjectDir;

use super::{SessionSend, Sessions};
use crate::allocator::UnitSource;
use crate::clock::SharedClock;
use crate::jobs::{HostKey, JobRef, JobSpec, Jobs, WaitTag};
use crate::macros::run::{
    MacroEnv, MacroOutcome, SecretSource, StepOutcome, StoreSecrets, Variables,
    run_in_job_with_units,
};
use crate::replay::RunAttribution;
use crate::stop::{JobId, Work};
use crate::upstream::dial::{Dial, TcpDialer};
use crate::upstream::resolve::Resolve;
use crate::upstream::system_resolver::ProductionResolver;

/// The job kind of a login run for a send made outside a job.
pub const JOB_KIND: &str = "relogin";

/// Stable job reference of the one login-turn winner for a run member.
/// The caller's reference is hashed so the internal key remains short and
/// uses the public reference grammar.
fn run_reference(
    attribution: &RunAttribution,
    session: &SessionName,
    generation: u64,
    attempt: u64,
) -> String {
    // A job reference is unique for the life of a project. Include the run,
    // outer member, session, login generation and serialized attempt so a
    // later attempt is a distinct cost while every waiter for this turn names
    // the same job.
    let identity = format!(
        "{}\0{}\0{}\0{generation}\0{attempt}",
        attribution.run,
        attribution.reference,
        session.as_str(),
    );
    let digest = Digest::of(identity.as_bytes()).to_string();
    format!("relogin:{}", digest.trim_start_matches("sha256:"))
}

/// `re-logged-in`: this send ran the login and it finished.
pub const RELOGGED_IN: &str = "re-logged-in";
/// `login-shared`: another login gave the new cookies.
pub const LOGIN_SHARED: &str = "login-shared";
/// `login-failed`: the login ran and did not finish (module docs).
pub const LOGIN_FAILED: &str = "login-failed";
/// `login-stopped`: a stop or a refusal cut the login.
pub const LOGIN_STOPPED: &str = "login-stopped";
/// `paused`: the session is paused.
pub const PAUSED: &str = "paused";
/// `reported`: nothing was done (no login can run, outside a job).
pub const REPORTED: &str = "reported";

/// bn-30ze: why a send stopped waiting for the login.
///
/// The login waited for a turn on the host whose slot the send held (module
/// docs, "Locks and stops"). Its action is `login-stopped`.
pub const LOGIN_NEEDS_HOST: &str = "login-needs-this-host";

/// bn-30ze: how long the login waits for a turn on a host before a sender
/// holding a slot there stops waiting for it.
pub const YIELD_AFTER: Duration = Duration::from_secs(1);

/// bn-30ze: how often a sender holding a slot looks whether the login waits
/// for it.
const LOOK_EVERY: Duration = Duration::from_secs(1);

/// The pause reason of a session logged out again straight after a login.
pub const AGAIN_AFTER_LOGIN: &str =
    "logged out again straight after a login: the login does not log it in";

/// A login run, boxed.
pub type LoginRun<'a> = Pin<Box<dyn Future<Output = MacroOutcome> + Send + 'a>>;

/// What runs a session's login macro (module docs). The engine's is
/// [`EngineLogin`]; [`MacroLogin`] serves macros held in memory (lab
/// tests, and any caller without a project).
pub trait Login<R, D: Dial>: Send + Sync {
    /// The login macro `name`.
    ///
    /// # Errors
    ///
    /// Why it cannot be read (the reason word names it; no value in it).
    fn load(&self, name: &MacroName) -> Result<Macro, CommandError>;

    /// The jobs, for the [`JOB_KIND`] job of a send made outside a job.
    fn jobs(&self) -> &Jobs;

    /// Runs `mac` as `session` in `job` with the macro runner, through
    /// `sender` (the copy whose answers are not acted on).
    fn run<'a>(
        &'a self,
        cx: &'a Cx,
        sender: &'a SessionSend<R, D>,
        job: &'a JobRef,
        units: UnitSource,
        mac: &'a Macro,
        session: &'a SessionRef,
    ) -> LoginRun<'a>;
}

/// [`Login`] over macros held in memory, secret values from `secrets`, and
/// no Lua host (a step with `compute` fails, `compute-unavailable`).
pub struct MacroLogin<S> {
    macros: BTreeMap<String, Macro>,
    secrets: S,
    jobs: Jobs,
    clock: SharedClock,
}

impl<S> MacroLogin<S> {
    /// Logins from `macros` (by name).
    pub fn new(
        macros: impl IntoIterator<Item = Macro>,
        secrets: S,
        jobs: Jobs,
        clock: SharedClock,
    ) -> Self {
        Self {
            macros: macros.into_iter().map(|m| (m.name.clone(), m)).collect(),
            secrets,
            jobs,
            clock,
        }
    }
}

impl<S> std::fmt::Debug for MacroLogin<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacroLogin")
            .field("macros", &self.macros.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

fn unknown_macro(name: &MacroName) -> CommandError {
    CommandError::usage(
        "login-macro-missing",
        format!("the login macro {name} does not exist"),
    )
    .with_fix("teapot macros list")
}

impl<R, D, S> Login<R, D> for MacroLogin<S>
where
    R: Resolve + 'static,
    D: Dial,
    S: SecretSource + 'static,
{
    fn load(&self, name: &MacroName) -> Result<Macro, CommandError> {
        self.macros
            .get(name.as_str())
            .cloned()
            .ok_or_else(|| unknown_macro(name))
    }

    fn jobs(&self) -> &Jobs {
        &self.jobs
    }

    fn run<'a>(
        &'a self,
        cx: &'a Cx,
        sender: &'a SessionSend<R, D>,
        job: &'a JobRef,
        units: UnitSource,
        mac: &'a Macro,
        session: &'a SessionRef,
    ) -> LoginRun<'a> {
        Box::pin(async move {
            let env = MacroEnv {
                sender,
                clock: &self.clock,
                secrets: &self.secrets,
                lua: None,
            };
            Box::pin(run_in_job_with_units(
                cx,
                &env,
                job,
                mac,
                Some(session),
                Variables::new(),
                None,
                units,
            ))
            .await
        })
    }
}

/// The engine's [`Login`]: the project's macro files and secrets, the
/// engine's jobs, and its Lua host for `compute`.
pub struct EngineLogin {
    project: ProjectDir,
    jobs: Jobs,
    clock: SharedClock,
    ctx: Weak<crate::engine::EngineCtx>,
}

impl EngineLogin {
    /// The login of `ctx` (held weakly: the context holds the sender).
    #[must_use]
    pub fn new(ctx: &Arc<crate::engine::EngineCtx>) -> Self {
        Self {
            project: ctx.project.clone(),
            jobs: ctx.jobs.clone(),
            clock: ctx.clock.clone(),
            ctx: Arc::downgrade(ctx),
        }
    }
}

impl std::fmt::Debug for EngineLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineLogin").finish_non_exhaustive()
    }
}

impl Login<ProductionResolver, TcpDialer> for EngineLogin {
    fn load(&self, name: &MacroName) -> Result<Macro, CommandError> {
        MacroDir::of(&self.project)
            .load(name.as_str(), &Redactor::standard())
            .map(|loaded| loaded.mac)
            .map_err(|e| {
                CommandError::usage(
                    "login-macro-unreadable",
                    format!("the login macro {name} cannot be used: {e}"),
                )
                .with_fix(CommandLine::with_classed(
                    "teapot macros show {}",
                    &[(ArgClass::Filter, &name)],
                ))
            })
    }

    fn jobs(&self) -> &Jobs {
        &self.jobs
    }

    fn run<'a>(
        &'a self,
        cx: &'a Cx,
        sender: &'a SessionSend<ProductionResolver, TcpDialer>,
        job: &'a JobRef,
        units: UnitSource,
        mac: &'a Macro,
        session: &'a SessionRef,
    ) -> LoginRun<'a> {
        Box::pin(async move {
            let ctx = self.ctx.upgrade();
            let secrets = StoreSecrets(self.project.clone());
            let env = MacroEnv {
                sender,
                clock: &self.clock,
                secrets: &secrets,
                lua: ctx.as_deref().map(|c| &c.lua),
            };
            Box::pin(run_in_job_with_units(
                cx,
                &env,
                job,
                mac,
                Some(session),
                Variables::new(),
                None,
                units,
            ))
            .await
        })
    }
}

// ---- the generations ------------------------------------------------------------------

/// What the retry rules decided about one logged-out answer (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Handled {
    /// [`RELOGGED_IN`], [`LOGIN_SHARED`], [`LOGIN_FAILED`],
    /// [`LOGIN_STOPPED`], [`PAUSED`] or [`REPORTED`].
    pub(super) action: &'static str,
    /// This send ran the login.
    pub(super) ran: bool,
    /// The session's login generation after it.
    pub(super) generation: u64,
    /// The login's flows (when this send ran it).
    pub(super) flows: Vec<FlowId>,
    /// The job the login ran in.
    pub(super) job: Option<JobId>,
    /// The reason word of a login that did not finish, or why none ran.
    pub(super) reason: Option<String>,
    /// The session is paused now.
    pub(super) paused: bool,
}

impl Handled {
    const fn new(action: &'static str, generation: u64) -> Self {
        Self {
            action,
            ran: false,
            generation,
            flows: Vec::new(),
            job: None,
            reason: None,
            paused: false,
        }
    }

    /// The jar is new: a safe request may be sent again.
    pub(super) fn allows_retry(&self) -> bool {
        self.action == RELOGGED_IN || self.action == LOGIN_SHARED
    }

    /// Why the request is not sent again, when [`Self::allows_retry`] is
    /// false.
    pub(super) fn not_retried(&self) -> &'static str {
        match self.action {
            LOGIN_FAILED => LOGIN_FAILED,
            LOGIN_STOPPED => LOGIN_STOPPED,
            PAUSED if self.reason.as_deref() != Some(NO_LOGIN) => PAUSED,
            _ => NO_LOGIN,
        }
    }
}

/// The reason word of a session with no login macro that can run.
pub(super) const NO_LOGIN: &str = "no-login";

#[derive(Debug, Clone, Default)]
struct GenState {
    /// The stored generation was read.
    loaded: bool,
    generation: u64,
    /// A login made this generation and no answer since said it worked.
    fresh: bool,
    /// Logins started so far.
    attempts: u64,
    /// How the last one ended: its number and what it gave.
    last: Option<(u64, Handled)>,
}

#[derive(Default)]
struct PerSession {
    turn: Arc<asupersync::sync::Mutex<()>>,
    state: Mutex<GenState>,
    /// bn-30ze: the mark on the limiter waits of this session's login.
    tag: WaitTag,
}

impl PerSession {
    fn state(&self) -> MutexGuard<'_, GenState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The login hook and the login generations of every session, shared by
/// the clones of one [`SessionSend`] (module docs). At most
/// [`MAX_SESSIONS`] sessions plus those whose turn is held.
pub struct Logins<R, D: Dial> {
    hook: OnceLock<Arc<dyn Login<R, D>>>,
    table: Mutex<BTreeMap<SessionName, Arc<PerSession>>>,
}

impl<R, D: Dial> Default for Logins<R, D> {
    fn default() -> Self {
        Self {
            hook: OnceLock::new(),
            table: Mutex::new(BTreeMap::new()),
        }
    }
}

impl<R, D: Dial> std::fmt::Debug for Logins<R, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Logins")
            .field("attached", &self.hook.get().is_some())
            .finish_non_exhaustive()
    }
}

/// The stored generation of `name` (0 when it is gone).
fn stored_generation(sessions: &Sessions, name: &SessionName) -> u64 {
    sessions.with(name, |s| s.login_generation).unwrap_or(0)
}

fn is_paused(sessions: &Sessions, name: &SessionName) -> bool {
    sessions
        .with(name, teapot_core::session::Session::is_paused)
        .unwrap_or(false)
}

impl<R, D: Dial> Logins<R, D> {
    /// bn-1898: whether `page` is a sign-in form page of the session's login
    /// macro: a `GET` step before the macro's first state-changing step, with
    /// a URL that has no macro variable, at the same origin and path as
    /// `page` (a query is not compared: `?next=` varies). `false` when the
    /// session has no login macro, none is attached, or it cannot be read.
    pub(super) fn is_sign_in_page(
        &self,
        sessions: &Sessions,
        name: &SessionName,
        page: &Url,
    ) -> bool {
        let Some(login) = sessions.with(name, |s| s.login.clone()).flatten() else {
            return false;
        };
        let Some(hook) = self.hook.get() else {
            return false;
        };
        let Ok(mac) = hook.load(&login) else {
            return false;
        };
        mac.steps
            .iter()
            .take_while(|s| !s.state_changing)
            .filter(|s| s.request.method.eq_ignore_ascii_case("GET"))
            .filter(|s| !s.request.url.has_references())
            .filter_map(|s| Url::parse(s.request.url.as_str()).ok())
            .any(|form| {
                form.scheme() == page.scheme()
                    && form.host_str() == page.host_str()
                    && form.port_or_known_default() == page.port_or_known_default()
                    && form.path() == page.path()
            })
    }

    pub(super) fn attach(&self, login: Arc<dyn Login<R, D>>) {
        if self.hook.set(login).is_err() {
            tracing::warn!("sessions: a login hook was attached twice; the first is kept");
        }
    }

    fn per(&self, sessions: &Sessions, name: &SessionName) -> Arc<PerSession> {
        let known = {
            let table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(per) = table.get(name) {
                return Arc::clone(per);
            }
            table.len() >= MAX_SESSIONS
        };
        // Full: drop what belongs to no session and is not in use.
        let names = if known { sessions.names() } else { Vec::new() };
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        if known {
            table.retain(|n, per| Arc::strong_count(per) > 1 || names.contains(n));
        }
        Arc::clone(table.entry(name.clone()).or_default())
    }

    /// The generation of `name` now: what a send prepared now goes with.
    pub(super) fn generation(&self, sessions: &Sessions, name: &SessionName) -> u64 {
        let per = self.per(sessions, name);
        let mut state = per.state();
        Self::load(&mut state, sessions, name);
        state.generation
    }

    fn load(state: &mut GenState, sessions: &Sessions, name: &SessionName) {
        let stored = stored_generation(sessions, name);
        if !state.loaded || stored > state.generation {
            state.generation = state.generation.max(stored);
            state.loaded = true;
        }
    }

    /// `name` was resumed (`sessions resume`): its next logged-out answer is
    /// a first one. The generation is not fresh, and a login that ended
    /// before the resume is not reported again to a send that waited.
    pub(super) fn resumed(&self, sessions: &Sessions, name: &SessionName) {
        let per = self.per(sessions, name);
        let mut state = per.state();
        state.fresh = false;
        state.last = None;
    }

    /// A send made with generation `sent` got an answer that worked: the
    /// generation is no longer fresh.
    pub(super) fn good(&self, sessions: &Sessions, name: &SessionName, sent: u64) {
        let per = self.per(sessions, name);
        let mut state = per.state();
        if state.loaded && state.generation == sent {
            state.fresh = false;
        }
    }
}

/// One logged-out answer, as [`SessionSend::on_logged_out`] is told it.
pub(super) struct Seen<'a> {
    /// The session.
    pub(super) name: &'a SessionName,
    /// The generation the send went with.
    pub(super) sent: u64,
    /// The caller's job (`SendOptions::in_job`), if any.
    pub(super) job: Option<&'a JobRef>,
    /// bn-30ze: the host the send went to: in a job the caller holds its
    /// limiter slot there for the whole send.
    pub(super) host: HostKey,
    /// A standalone referenced send's run identity. The login-turn winner
    /// becomes a separate job member of this run; waiters do not.
    pub(super) run: Option<&'a RunAttribution>,
    /// The work a wait for the turn is, on the stop path.
    pub(super) work: Work,
    /// The flows that show it (the logged-out answer, and a retry's).
    pub(super) evidence: Vec<FlowId>,
}

/// Pauses `name` with `reason` and `evidence` (bounded); false when it was
/// paused already or is gone.
fn pause(sessions: &Sessions, name: &SessionName, reason: &str, mut evidence: Vec<FlowId>) -> bool {
    evidence.dedup();
    evidence.truncate(MAX_EVIDENCE);
    let reason: String = reason
        .chars()
        .take(teapot_core::session::MAX_REASON_LEN / 4)
        .collect();
    let Ok(state) = SessionState::paused(&reason, evidence) else {
        return false;
    };
    let paused = sessions
        .update(name, |s| {
            if s.is_paused() {
                false
            } else {
                s.state = state;
                true
            }
        })
        .unwrap_or(false);
    if paused {
        tracing::warn!(session = %name, %reason, "sessions: the session is paused; its sends are refused until a new login is captured");
    }
    paused
}

/// How a login run ended (module docs, "How a login ends").
enum Ended {
    LoggedIn,
    Failed(String),
    Cut(String),
    CannotRun(String),
}

fn ended(outcome: &MacroOutcome) -> Ended {
    let Some(failure) = &outcome.failure else {
        return Ended::LoggedIn;
    };
    let reason = failure.reason().to_owned();
    let Some(step) = failure
        .step
        .and_then(|s| outcome.steps.get(s.saturating_sub(1)))
    else {
        return Ended::CannotRun(reason);
    };
    match step.outcome {
        StepOutcome::Failed if step.class == Some("blocked") => Ended::Cut(reason),
        StepOutcome::Stopped | StepOutcome::Refused => Ended::Cut(reason),
        StepOutcome::Unknown | StepOutcome::Failed => Ended::Failed(reason),
        _ if failure.error.class() == ErrorClass::Refused => Ended::Cut(reason),
        _ => Ended::CannotRun(reason),
    }
}

impl<R: Resolve + 'static, D: Dial> SessionSend<R, D> {
    /// `name` was made active again (`sessions resume`, after its state was
    /// written and the registry reread it): the login rules forget what
    /// they remembered, so its next logged-out answer gets one login and
    /// one retry again (module docs).
    pub fn resumed(&self, name: &SessionName) {
        self.logins.resumed(&self.sessions, name);
    }

    /// The copy a login's steps go through (module docs).
    fn for_login(&self) -> Self {
        let mut sender = self.clone();
        sender.in_login = true;
        sender
    }

    /// What to do about one logged-out answer (module docs): share a login,
    /// pause, or run the login once. Never sends the original again.
    pub(super) async fn on_logged_out(&self, cx: &Cx, seen: Seen<'_>) -> Handled {
        let sessions = &self.sessions;
        let name = seen.name;
        let per = self.logins.per(sessions, name);
        let (generation, attempts) = {
            let mut state = per.state();
            Logins::<R, D>::load(&mut state, sessions, name);
            (state.generation, state.attempts)
        };
        if let Some(early) = self.decided(&per, &seen, generation) {
            return early;
        }
        let login = sessions.with(name, |s| s.login.clone()).flatten();
        let (Some(login), Some(hook)) = (login, self.logins.hook.get().cloned()) else {
            return self.no_login(&seen, generation, NO_LOGIN.to_owned());
        };
        // The session's turn, the wait cut by any stop.
        let ticket = match self
            .replay
            .window()
            .admit(seen.work.clone(), Duration::ZERO)
        {
            Ok(ticket) => ticket,
            Err(refused) => return stopped(generation, refused.reason()),
        };
        // bn-30ze: in a job the caller holds its slot on `seen.host` all the
        // while. Lock order: the limiter's slots come before the login turn,
        // so this waiter must not keep its slot from the login: it looks every
        // `LOOK_EVERY` whether the login has waited `YIELD_AFTER` for a turn
        // on that host, and if so stops waiting (the caller then settles its
        // admission and the slot frees). Outside a job it holds no slot and
        // waits for the turn as before.
        let holds = seen.job.map(|_| &seen.host);
        let lanes = hook.jobs().lanes().clone();
        let mut lock = pin!(OwnedMutexGuard::lock(Arc::clone(&per.turn), cx));
        let guard = loop {
            let step = if holds.is_some() {
                ticket
                    .cut(
                        cx,
                        asupersync::time::timeout(cx.now(), LOOK_EVERY, lock.as_mut()),
                    )
                    .await
                    .map(Result::ok)
            } else {
                ticket.cut(cx, lock.as_mut()).await.map(Some)
            };
            match step {
                Ok(Some(Ok(guard))) => break guard,
                Ok(Some(Err(_))) => return stopped(generation, "cancelled"),
                Ok(None) => {
                    if let Some(host) = holds
                        && lanes.waits_tagged(per.tag, host, YIELD_AFTER)
                    {
                        tracing::info!(session = %name, %host, "sessions: the login waits for a turn on the host this send holds a slot on; the send stops waiting for the login and is not sent again");
                        return stopped(generation, LOGIN_NEEDS_HOST);
                    }
                }
                Err(interruption) => return stopped(generation, interruption.reason.as_str()),
            }
        };
        drop(ticket);
        // Again, holding the turn: a login may have ended while this waited.
        let (generation, attempt) = {
            let mut state = per.state();
            Logins::<R, D>::load(&mut state, sessions, name);
            let generation = state.generation;
            if let Some(early) = self.decided_locked(&state, &seen, attempts) {
                drop(state);
                drop(guard);
                return early;
            }
            state.attempts += 1;
            (generation, state.attempts)
        };
        let handled =
            Box::pin(self.run_login(cx, hook, &login, &seen, generation, attempt, per.tag)).await;
        let generation = {
            let mut state = per.state();
            if handled.action == RELOGGED_IN {
                state.generation += 1;
                state.fresh = true;
                // bn-20g8: the stored generation moves and every token is
                // spent in one registry operation: an answer of an older
                // generation read after it teaches nothing
                // (`Sessions::learn_csrf_if_generation`).
                // (`false`: the session is gone; nothing is left to spend.)
                let _ = sessions.login_completed(name, state.generation);
            } else if handled.paused {
                state.fresh = false;
            }
            state.last = Some((attempt, handled.clone()));
            state.generation
        };
        drop(guard);
        Handled {
            generation,
            ..handled
        }
    }

    /// The answers that need no login: a newer jar, a paused session, a
    /// fresh generation (paused now).
    fn decided(&self, per: &PerSession, seen: &Seen<'_>, generation: u64) -> Option<Handled> {
        let state = per.state();
        if seen.sent < generation {
            return Some(Handled::new(LOGIN_SHARED, generation));
        }
        let fresh = state.fresh;
        drop(state);
        if is_paused(&self.sessions, seen.name) {
            return Some(Handled {
                paused: true,
                ..Handled::new(PAUSED, generation)
            });
        }
        if fresh {
            let paused = pause(
                &self.sessions,
                seen.name,
                AGAIN_AFTER_LOGIN,
                seen.evidence.clone(),
            );
            per.state().fresh = false;
            return Some(Handled {
                paused: paused || is_paused(&self.sessions, seen.name),
                reason: Some("logged-out-again".to_owned()),
                ..Handled::new(PAUSED, generation)
            });
        }
        None
    }

    /// [`Self::decided`] under the turn, with the generation state held:
    /// also a login that ended while this send waited.
    fn decided_locked(&self, state: &GenState, seen: &Seen<'_>, attempts: u64) -> Option<Handled> {
        if seen.sent < state.generation {
            return Some(Handled::new(LOGIN_SHARED, state.generation));
        }
        if state.attempts > attempts
            && let Some((_, last)) = &state.last
        {
            // It ran while this send waited and did not log in: as it ended,
            // and nothing is run again.
            return Some(Handled {
                ran: false,
                flows: Vec::new(),
                ..last.clone()
            });
        }
        if is_paused(&self.sessions, seen.name) {
            return Some(Handled {
                paused: true,
                ..Handled::new(PAUSED, state.generation)
            });
        }
        None
    }

    /// No login can run: a job pauses the session, a single send reports.
    fn no_login(&self, seen: &Seen<'_>, generation: u64, reason: String) -> Handled {
        if seen.job.is_some() {
            let why = format!("logged out in a job and no login can run ({reason})");
            let paused = pause(&self.sessions, seen.name, &why, seen.evidence.clone());
            Handled {
                paused: paused || is_paused(&self.sessions, seen.name),
                reason: Some(reason),
                ..Handled::new(PAUSED, generation)
            }
        } else {
            Handled {
                reason: Some(reason),
                ..Handled::new(REPORTED, generation)
            }
        }
    }

    /// Runs the login once (module docs, "Where the login runs"), its
    /// limiter waits tagged `tag` (bn-30ze).
    #[allow(
        clippy::too_many_arguments,
        reason = "one login run's inputs; each is read once"
    )]
    async fn run_login(
        &self,
        cx: &Cx,
        hook: Arc<dyn Login<R, D>>,
        login: &MacroName,
        seen: &Seen<'_>,
        generation: u64,
        attempt: u64,
        tag: WaitTag,
    ) -> Handled {
        let mac = match hook.load(login) {
            Ok(mac) => mac,
            Err(e) => return self.no_login(seen, generation, e.reason().to_owned()),
        };
        let session = SessionRef::Named(seen.name.clone());
        let sender = self.for_login();
        let (outcome, job) = if let Some(job) = seen.job {
            // bn-30ze: the caller holds its slot on its own host, so a step
            // there borrows it; a step to any other host (a sign-in host)
            // takes its ordinary turn there, never a bypass of that host's
            // limits, and waits for it at most `NESTED_WAIT`. The waits are
            // tagged so a waiter for the turn holding a slot there lets it go
            // (module docs, "Locks and stops").
            let nested = job.nested_for_host(&seen.host).tagged(tag);
            let outcome = hook
                .run(cx, &sender, &nested, UnitSource::Shared, &mac, &session)
                .await;
            (outcome, job.id())
        } else {
            let mut spec = JobSpec::new(
                JOB_KIND,
                json!({"session": seen.name.as_str(), "macro": login.as_str()}),
            )
            .session(seen.name.as_str());
            if let Some(run) = seen.run {
                spec = spec
                    .reference(
                        &run.project,
                        run_reference(run, seen.name, generation, attempt),
                    )
                    .run(&run.run);
            }
            let handle = match hook.jobs().start(cx, spec).await {
                Ok(handle) => handle,
                Err(e) => return stopped(generation, e.reason()),
            };
            let units = seen
                .run
                .map_or(UnitSource::Shared, |_| handle.job_ref().units());
            // Its own job: every step takes its turn; tagged (bn-30ze) so a
            // waiter in a job that holds a slot the login waits for lets it
            // go.
            let login_job = handle.job_ref().tagged(tag);
            let outcome = hook
                .run(cx, &sender, &login_job, units, &mac, &session)
                .await;
            let id = handle.id();
            let flows: Vec<u64> = outcome
                .steps
                .iter()
                .filter_map(|s| s.flow.map(|f| f.0))
                .collect();
            let result = json!({
                "session": seen.name.as_str(),
                "macro": login.as_str(),
                "sent": outcome.sent,
                "flows": flows,
            });
            let _ended = match &outcome.failure {
                Some(failure) => handle.fail(failure.reason(), failure.error.message(), result),
                None => handle.finish(result),
            };
            (outcome, id)
        };
        let flows: Vec<FlowId> = outcome.steps.iter().filter_map(|s| s.flow).collect();
        let base = |action: &'static str| Handled {
            ran: true,
            flows: flows.clone(),
            job: Some(job),
            ..Handled::new(action, generation)
        };
        match ended(&outcome) {
            Ended::LoggedIn => base(RELOGGED_IN),
            Ended::Failed(reason) => {
                let mut evidence = seen.evidence.clone();
                evidence.extend(flows.iter().copied());
                let why = format!("the login macro {login} did not log it in ({reason})");
                let paused = pause(&self.sessions, seen.name, &why, evidence);
                Handled {
                    paused: paused || is_paused(&self.sessions, seen.name),
                    reason: Some(reason),
                    ..base(LOGIN_FAILED)
                }
            }
            Ended::Cut(reason) => Handled {
                reason: Some(reason),
                ..base(LOGIN_STOPPED)
            },
            Ended::CannotRun(reason) => {
                let mut handled = self.no_login(seen, generation, reason);
                handled.ran = true;
                handled.flows = flows;
                handled.job = Some(job);
                handled
            }
        }
    }
}

fn stopped(generation: u64, reason: &str) -> Handled {
    Handled {
        reason: Some(reason.to_owned()),
        ..Handled::new(LOGIN_STOPPED, generation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_new_jar_allows_a_retry() {
        for action in [RELOGGED_IN, LOGIN_SHARED] {
            assert!(Handled::new(action, 1).allows_retry(), "{action}");
        }
        for action in [LOGIN_FAILED, LOGIN_STOPPED, PAUSED, REPORTED] {
            assert!(!Handled::new(action, 1).allows_retry(), "{action}");
        }
    }

    #[test]
    fn why_not_retried_names_the_end() {
        assert_eq!(Handled::new(LOGIN_FAILED, 0).not_retried(), LOGIN_FAILED);
        assert_eq!(Handled::new(LOGIN_STOPPED, 0).not_retried(), LOGIN_STOPPED);
        assert_eq!(Handled::new(PAUSED, 0).not_retried(), PAUSED);
        let no_login = Handled {
            reason: Some(NO_LOGIN.to_owned()),
            ..Handled::new(PAUSED, 0)
        };
        assert_eq!(no_login.not_retried(), NO_LOGIN);
        assert_eq!(Handled::new(REPORTED, 0).not_retried(), NO_LOGIN);
    }

    fn attribution(run: &str) -> RunAttribution {
        RunAttribution {
            project: "0123456789abcdef0123456789abcdef".to_owned(),
            run: run.to_owned(),
            reference: "outer-send".to_owned(),
        }
    }

    #[test]
    fn run_login_reference_separates_runs_and_later_generations() {
        let alice = SessionName::new("alice").expect("session");
        let first = run_reference(&attribution("run-a"), &alice, 4, 1);
        assert_eq!(first, run_reference(&attribution("run-a"), &alice, 4, 1));
        assert_ne!(first, run_reference(&attribution("run-b"), &alice, 4, 1));
        assert_ne!(first, run_reference(&attribution("run-a"), &alice, 5, 1));
        assert_ne!(
            first,
            run_reference(&attribution("run-a"), &alice, 4, 2),
            "a stopped login may be tried again in the same generation"
        );
        assert!(teapot_store::send_refs::is_valid(&first));
    }
}
