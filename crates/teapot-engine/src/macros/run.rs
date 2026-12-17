//! The macro runner (plan 9.3, 9.8, 16.1).
//!
//! One implementation, two entry points:
//!
//! - `macros run` (`crate::commands::macros_run`) starts a job of kind
//!   `macro-run` whose settings name the macro, and runs the steps in it.
//! - Other jobs run a macro **inside their own job** with [`run_in_job`]:
//!   the session's login (bn-k64x), `flows replay --macro` (bn-wyh7), a
//!   crawl's login, M5's `scan`/`fuzz --macro` (`flows replay --macro`
//!   also sends its last step through [`run_edited_step`], the same step
//!   with an edit hook, and not extracting). It takes the caller's
//!   [`JobRef`] (its budgets are charged and its stop ends the run), the
//!   macro, the session and the initial variables, and returns the
//!   variables bound at the end and one [`StepReport`] per step. It starts
//!   no job of its own.
//!
//! # A step
//!
//! In order, for step `i` (the model's run-time contract, `core::macros`):
//!
//! 1. `compute` (if any) runs its Lua command ([`compute`]) and sets its
//!    variables.
//! 2. **The origin rule.** Every `{{secret:...}}` and `{{session.header...}}`
//!    reference of the step is checked against the session's origins for
//!    the step's destination (its scheme and authority are literal in the
//!    file, `Macro::validate` guarantees it): a step whose destination is
//!    not one of them stops the run with `session-origin`, naming the step
//!    and the reference, before anything of it is sent. `{{session.cookie.
//!    <name>}}` resolves only to a cookie of the jar that matches the step's
//!    URL by cookie rules.
//! 3. The URL, the header values and the body are rendered
//!    (`StepRequest::render`: a resolved value cannot add a control byte),
//!    the request is built as `requests send` builds one (`Host` and
//!    `User-Agent` first, the step's own replace them), and each
//!    substitution is applied as an edit (`Sub::to_edit`).
//! 4. One admission of the job ([`JobRef::admit`]), then one send through
//!    the session sender (`ctx.sessions`): the session's cookies and headers
//!    are applied there, per hop, and the gate judges the request as
//!    written. One unit per step sent; a refused step costs none.
//!    Redirects are **not followed** (`follow = 0`): a 3xx is the step's
//!    answer and its `Set-Cookie`s are learned. The replay client would
//!    carry the step's own headers and (for 307 and 308) its body to the
//!    next hop, which may be another origin, so a rendered secret would go
//!    where the origin rule did not look; a recorded macro has the
//!    redirect's target as its own step anyway.
//! 5. Each extract rule reads the response with
//!    `teapot_core::correlate::extract_value` (the one reader, bounded to
//!    its 4 MiB of decoded body) and sets its variable.
//!
//! # When a run stops
//!
//! At the first step that does not complete, with one reason, and the steps
//! after it are `not-run`:
//!
//! | Reason | When |
//! |---|---|
//! | `extract-missing` | an extract rule found nothing (names the step and the rule) |
//! | `outcome-unknown` | the request was written or may have been emitted, and no complete answer came: it is never sent again, and the server's action is counted once |
//! | `blocked` | the answer was a challenge (`crate::challenge`) |
//! | `session-origin` | the origin rule (above) |
//! | the refusal's own | scope, the pass, the window, the units or the job's budget refused the step, or the job stopped work on its host (`host-blocked`) |
//! | the command's own | the compute command failed |
//! | `render-failed`, `substitute-failed`, `step-unsendable` | the request could not be built |
//!
//! `until` stops after that step (from 1).
//!
//! # Values
//!
//! Variables are [`Secret`]s in memory ([`Variables`]); a report holds
//! names and lengths, reasons and messages hold steps, rule names and
//! references by name, never a value. The one place a value leaves is the
//! request it is put into (and so the captured flow, as for every send), and
//! the compute command it is handed to.
//!
//! # Load checks
//!
//! [`check`] runs before anything is sent (and for `--dry-run`): a macro may
//! name only the session it runs as (`{{secret:bob.x}}` in a run as alice
//! is refused, `macro-foreign-secret`, with the fix: this closes "a shared
//! macro file exfiltrates another session's secret"); session references
//! need a named session (`macro-needs-session`); every secret it names must
//! exist (`secret-missing`). The secrets are read once there.
//!
//! # Compute
//!
//! `compute = { command = "orders.sign", sets = ["sig"] }` runs the script
//! command (a `t.command`) as a job in the check state, as the registry's
//! dynamic layer runs it (`crate::lua::commands`), with the instruction,
//! memory and stuck-state limits of every Lua job. The model has no list of
//! inputs, so the command gets **every** variable bound so far as its
//! arguments table (`args.csrf`, `args["x-y"]`). It must return a table
//! with a string (or number or boolean, taken as its JSON text) for each
//! name in `sets`; each becomes a variable like an extracted one. It runs
//! without the registry's middleware: no confirmation of its declared level
//! (the run itself is level 2, and level 3 cannot be declared) and no audit
//! row of its own (the arguments are the variables' values; the run's row
//! names the macro). A compute command **sends nothing**: its job is
//! marked ([`is_compute_job`]) and `t.http.send`, `t.http.send_all` and
//! `t.cmd` refuse in it with `compute-cannot-send` (`crate::lua::ops`), so
//! no request of the run leaves its job. Reads (`t.flows`, `t.store`) work.
//!
//! # CSRF tokens (bn-1143)
//!
//! Every send carries `SendOptions::set_by_caller`: the names this step set
//! from its own variables (a header line whose value has a reference, a
//! query or form field `name={{x}}`, a JSON key `"name": "{{x}}"`, and the
//! name each substitution sets: `form:csrf_token` is `csrf_token`,
//! `json:a.b` is `b`). The session's CSRF tracking neither replaces nor
//! fetches for those, so a token the macro extracted is not replaced by the
//! tracker's. The send is also `in_job`: a source page the tracker fetches
//! for a step is admitted and counted in the run's job. Names only.
//!
//! Owner: bn-3v8u (M4, notes/m4-layout.md).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, PoisonError};
use teapot_api::registry::{ArgClass, CommandLine};

use asupersync::Cx;
use asupersync::channel::oneshot;
use serde_json::Value;
use teapot_api::registry::{Advice, CommandError, ErrorClass};
use teapot_core::cookie::CookieRequest;
use teapot_core::correlate::{Reply as ExtractReply, extract_value};
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::edit::{ApplyErrorKind, ApplyOptions, EditList};
use teapot_core::flow::{Body, Destination, FlowId, Origin, Request};
use teapot_core::macros::{
    Body as MacroBody, Compute, Macro, Piece, Reference, Resolve, Step, SubAt,
};
use teapot_core::session::{ORIGIN_REFUSAL, Secret, SecretName, SessionName, SessionRef};
use teapot_lua::ops::{Caller, Job, JobError, JobKind, JobResult};

use crate::allocator::UnitSource;
use crate::clock::SharedClock;
use crate::commands::requests::{Url, base_request, parse_url};
use crate::jobs::{AdmitError, JobRef, RequestTarget};
use crate::replay::{Message, Outcome, Send, SendError};
use crate::sessions::csrf::CsrfReport;
use crate::sessions::{SendOptions, SessionRequest, SessionSend, Sessions, Withheld};
use crate::stop::WorkKind;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve as NameResolve;

/// The job kind of `macros run` (`jobs.kind`).
pub const JOB_KIND: &str = teapot_api::commands::macros_run::JOB_KIND;

/// The tag on every flow a macro step records: `macro:<name>`.
pub const TAG_PREFIX: &str = "macro:";

/// The reason of a send refused inside a compute command.
pub const COMPUTE_CANNOT_SEND: &str = "compute-cannot-send";

/// A macro's variables: names to values. `Debug` prints names and lengths.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Variables(BTreeMap<String, Secret>);

impl Variables {
    /// None.
    #[must_use]
    pub const fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// The value of `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Secret> {
        self.0.get(name)
    }

    /// Binds `name` (replacing an earlier value).
    pub fn insert(&mut self, name: impl Into<String>, value: Secret) {
        self.0.insert(name.into(), value);
    }

    /// Names and lengths, in name order.
    #[must_use]
    pub fn lengths(&self) -> Vec<(String, usize)> {
        self.0.iter().map(|(k, v)| (k.clone(), v.len())).collect()
    }

    /// How many are bound.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when none is bound.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Every name and value, in name order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Secret)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v))
    }
}

impl fmt::Debug for Variables {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.0.iter().map(|(k, v)| (k, v.len())))
            .finish()
    }
}

/// Where the values of `{{secret:...}}` come from (`project.db`).
pub trait SecretSource: std::marker::Send + Sync {
    /// The secret `session`.`name`, `None` when there is none.
    ///
    /// # Errors
    ///
    /// Why it could not be read (no value in it).
    fn secret(&self, session: &SessionName, name: &SecretName) -> Result<Option<Secret>, String>;
}

/// [`SecretSource`] over the project's `session_secrets`, one read
/// connection per call.
#[derive(Debug, Clone)]
pub struct StoreSecrets(pub teapot_store::project::ProjectDir);

impl SecretSource for StoreSecrets {
    fn secret(&self, session: &SessionName, name: &SecretName) -> Result<Option<Secret>, String> {
        let conn = teapot_store::open::open_read(&self.0).map_err(|e| e.to_string())?;
        teapot_store::sessions::secret(&conn, session, name).map_err(|e| e.to_string())
    }
}

/// What a run needs from the engine.
pub struct MacroEnv<'a, R, D: Dial> {
    /// The session sender (`ctx.sessions`).
    pub sender: &'a SessionSend<R, D>,
    /// The engine clock (cookie expiry, request timing).
    pub clock: &'a SharedClock,
    /// Where secret values come from.
    pub secrets: &'a dyn SecretSource,
    /// The Lua host for `compute`; `None`: a step with `compute` fails
    /// (`compute-unavailable`).
    pub lua: Option<&'a crate::lua::Lua>,
}

impl<R, D: Dial> fmt::Debug for MacroEnv<'_, R, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacroEnv")
            .field("lua", &self.lua.is_some())
            .finish_non_exhaustive()
    }
}

/// How a step ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepOutcome {
    /// Sent and answered completely, and its rules found their values.
    Complete,
    /// Written, and no complete answer came. Never sent again.
    Unknown,
    /// A stop cut it.
    Stopped,
    /// Not sent: refused, or it could not be built.
    Refused,
    /// Sent and answered, then its extraction failed or the answer was a
    /// challenge.
    Failed,
    /// `--dry-run`: it would be sent.
    Planned,
    /// Not reached.
    NotRun,
}

impl StepOutcome {
    /// The word in results.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Unknown => "unknown",
            Self::Stopped => "stopped",
            Self::Refused => "refused",
            Self::Failed => "failed",
            Self::Planned => "planned",
            Self::NotRun => "not-run",
        }
    }
}

/// How a variable was set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetBy {
    /// An extract rule of the step.
    Extract,
    /// The step's compute command.
    Compute,
}

impl SetBy {
    /// The word in results.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Extract => "extract",
            Self::Compute => "compute",
        }
    }
}

/// One step of a run: never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepReport {
    /// The step, from 1.
    pub step: usize,
    /// How it ended.
    pub outcome: StepOutcome,
    /// The response status.
    pub status: Option<u16>,
    /// The response class (`2xx`, ..., `blocked`).
    pub class: Option<&'static str>,
    /// The flow recorded.
    pub flow: Option<FlowId>,
    /// The variables it set: name, length, how.
    pub set: Vec<(String, usize, SetBy)>,
    /// The references it uses, by name, each once, in file order.
    pub references: Vec<String>,
    /// Why it did not complete.
    pub reason: Option<String>,
    /// The header names the session's origin rule kept off the step's
    /// request (names only); `None` when nothing was held back or nothing
    /// was sent.
    pub withheld: Option<Withheld>,
    /// What CSRF tracking did in the step's send; `None` when nothing was
    /// sent.
    pub csrf: Option<CsrfReport>,
    /// bn-k64x: what the session sender did about a logged-out answer to
    /// it (`crate::sessions::sender`).
    pub relogin: Option<teapot_api::commands::sessions::ReloginUsed>,
}

impl StepReport {
    fn new(index: usize, step: &Step) -> Self {
        Self {
            step: index + 1,
            outcome: StepOutcome::NotRun,
            status: None,
            class: None,
            flow: None,
            set: Vec::new(),
            references: references(index, step),
            reason: None,
            withheld: None,
            csrf: None,
            relogin: None,
        }
    }
}

/// Why a run stopped before its end: the step (from 1; `None` at load) and
/// the error, whose message names steps, rules and references and never a
/// value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunFailure {
    /// The step, from 1; `None` for a check before the first step.
    pub step: Option<usize>,
    /// The error, for a command to return.
    pub error: CommandError,
}

impl RunFailure {
    const fn at(step: usize, error: CommandError) -> Self {
        Self {
            step: Some(step),
            error,
        }
    }

    const fn load(error: CommandError) -> Self {
        Self { step: None, error }
    }

    /// The reason word.
    #[must_use]
    pub fn reason(&self) -> &str {
        self.error.reason()
    }
}

/// What a run did.
#[derive(Debug, Clone)]
pub struct MacroOutcome {
    /// One per step of the macro, in order (those not reached `not-run`).
    pub steps: Vec<StepReport>,
    /// The variables bound at the end (the initial ones too).
    pub variables: Variables,
    /// Requests sent (each spent the job's unit when metered).
    pub sent: u64,
    /// Why it stopped early; `None` when every step up to the end (or
    /// `until`) completed.
    pub failure: Option<RunFailure>,
}

/// What [`check`] read for a run: the secrets the macro names.
#[derive(Clone, Default)]
pub struct Checked {
    secrets: BTreeMap<(String, String), Secret>,
}

impl fmt::Debug for Checked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Checked")
            .field("secrets", &self.secrets.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// The references of step `index`, by name, each once, in file order.
#[must_use]
pub fn references(index: usize, step: &Step) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (_, template) in step.templates(index) {
        for r in template.references() {
            let text = r.to_string();
            if !out.contains(&text) {
                out.push(text);
            }
        }
    }
    out
}

/// `macro-foreign-secret`: the macro names the secrets of `others`.
fn foreign_secret(mac: &Macro, others: &BTreeSet<&str>, runs_as: &str) -> CommandError {
    let list: Vec<&str> = others.iter().copied().collect();
    let error = CommandError::refused(
        "macro-foreign-secret",
        format!(
            "macro {} names the secrets of session{} {}, and it runs as {runs_as}; a macro may use only the secrets of the session it runs as, and nothing was sent",
            mac.name,
            if list.len() == 1 { "" } else { "s" },
            list.join(", ")
        ),
    );
    // bn-slr6: a Next line is a command only (it was prose before it), so
    // it runs as printed; the steps that name them are in `macros show`.
    let show = CommandLine::with_classed("teapot macros show {}", &[(ArgClass::Filter, &mac.name)]);
    if let [only] = list.as_slice() {
        error
            .with_fix(CommandLine::with_classed(
                "teapot macros run {} --session {}",
                &[(ArgClass::Filter, &mac.name), (ArgClass::Filter, &only)],
            ))
            .with_advice(Advice::next(show))
    } else {
        error.with_fix(show)
    }
}

/// bn-2vhz: the one session `--session` must name for `mac` to run.
///
/// Its steps name the secrets of exactly one session and the run is not as
/// that session; `None` when no single name fixes it. Reads the file's
/// references only.
#[must_use]
pub fn required_session(mac: &Macro, session: Option<&SessionRef>) -> Option<String> {
    let named = match session {
        Some(SessionRef::Named(name)) => Some(name.as_str()),
        _ => None,
    };
    let mut foreign: BTreeSet<&str> = BTreeSet::new();
    for (_, reference) in mac.references() {
        if let Reference::Secret { session: s, .. } = reference
            && named != Some(s.as_str())
        {
            foreign.insert(s.as_str());
        }
    }
    let mut it = foreign.into_iter();
    match (it.next(), it.next()) {
        (Some(only), None) => Some(only.to_owned()),
        _ => None,
    }
}

/// The load checks (module docs): the session the macro may name, the
/// session references, and every secret, read once. Nothing is sent.
///
/// # Errors
///
/// [`RunFailure`] with no step: `macro-foreign-secret`,
/// `macro-needs-session`, `no-such-session`, `secret-missing`,
/// `secret-unreadable`.
pub fn check(
    mac: &Macro,
    session: Option<&SessionRef>,
    sessions: &Sessions,
    secrets: &dyn SecretSource,
) -> Result<Checked, RunFailure> {
    let named = match session {
        Some(SessionRef::Named(name)) => Some(name),
        _ => None,
    };
    let as_words = session.map_or("no session", SessionRef::as_str);
    let mut foreign: BTreeSet<&str> = BTreeSet::new();
    let mut needs: Option<String> = None;
    for (_, reference) in mac.references() {
        match reference {
            Reference::Secret { session: s, .. } => {
                if named.is_none_or(|n| n.as_str() != s) {
                    foreign.insert(s.as_str());
                }
            }
            Reference::SessionCookie(_) | Reference::SessionHeader(_) if named.is_none() => {
                needs.get_or_insert_with(|| reference.to_string());
            }
            _ => {}
        }
    }
    if !foreign.is_empty() {
        return Err(RunFailure::load(foreign_secret(mac, &foreign, as_words)));
    }
    if let Some(reference) = needs {
        return Err(RunFailure::load(
            CommandError::usage(
                "macro-needs-session",
                format!(
                    "macro {} uses {reference}, which needs a named session, and it runs as {as_words}; pass --session with a session's name, and nothing was sent",
                    mac.name
                ),
            )
            // bn-slr6: a fix runs as printed; the list gives the names.
            .with_fix("teapot sessions list"),
        ));
    }
    let Some(name) = named else {
        return Ok(Checked::default());
    };
    if sessions.with(name, |_| ()).is_none() {
        return Err(RunFailure::load(
            // bn-slr6: the same reason and fix as every sender's `--session`
            // (`commands::session_flag`).
            CommandError::usage(
                "no-such-session",
                format!("there is no session named {name}; nothing was sent"),
            )
            .with_fix("teapot sessions list"),
        ));
    }
    let mut checked = Checked::default();
    for (s, secret) in mac.secret_references() {
        let key = (s.to_owned(), secret.to_owned());
        if checked.secrets.contains_key(&key) {
            continue;
        }
        let reference = format!("{{{{secret:{s}.{secret}}}}}");
        let secret_name = SecretName::new(secret).map_err(|e| {
            RunFailure::load(CommandError::usage(
                "secret-missing",
                format!("{reference}: {e}"),
            ))
        })?;
        match secrets.secret(name, &secret_name) {
            Ok(Some(value)) => {
                checked.secrets.insert(key, value);
            }
            Ok(None) => {
                return Err(RunFailure::load(
                    CommandError::usage(
                        "secret-missing",
                        format!(
                            "macro {} uses {reference}, and session {name} has no secret {secret}; nothing was sent",
                            mac.name
                        ),
                    )
                    .with_fix(CommandLine::with_classed("teapot sessions set {} --secret {}=-", &[(ArgClass::Filter, &name), (ArgClass::Filter, &secret)])),
                ));
            }
            Err(why) => {
                return Err(RunFailure::load(CommandError::system(
                    "secret-unreadable",
                    format!("{reference} could not be read: {}", clip(&why)),
                )));
            }
        }
    }
    Ok(checked)
}

/// The step's destination from the literal start of its URL (scheme and
/// authority are literal: `Macro::validate`).
pub(crate) fn literal_destination(step: &Step) -> Option<Url> {
    let Some(Piece::Literal(first)) = step.request.url.pieces().first() else {
        return None;
    };
    let scheme_end = first.find("://")? + 3;
    let rest = &first[scheme_end..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    parse_url(&first[..scheme_end + end]).ok()
}

/// Text from a macro file fit for a message: at most 200 characters,
/// escaped for one line.
fn clip(text: &str) -> String {
    // bn-13yf: recorded before it is cut, so a cut never hides a credential
    // from the rules (user information past the cut, half an AWS key).
    let recorded = teapot_api::registry::message_for_record(text);
    let text = recorded.as_str();
    let clipped: String = text.chars().take(200).collect();
    let mut out = clipped.escape_debug().to_string();
    if clipped.len() < text.len() {
        out.push_str("...");
    }
    out
}

/// The status class of a response.
const fn class_of(status: u16) -> &'static str {
    match status / 100 {
        1 => "1xx",
        2 => "2xx",
        3 => "3xx",
        4 => "4xx",
        _ => "5xx",
    }
}

/// `METHOD <url as written>` for messages: the file's text, references by
/// name, clipped and escaped.
fn step_words(index: usize, step: &Step) -> String {
    format!(
        "step {} ({} {})",
        index + 1,
        clip(&step.request.method),
        clip(step.request.url.as_str())
    )
}

/// Answers a step's references from what the run may give it.
struct StepResolver<'a> {
    vars: &'a Variables,
    secrets: &'a BTreeMap<(String, String), Secret>,
    /// The session's extra headers (lower-case name), only when the origin
    /// rule allows this step.
    headers: Vec<(String, Secret)>,
    /// The jar's cookies that match the step's URL.
    cookies: Vec<(String, Secret)>,
}

impl Resolve for StepResolver<'_> {
    fn resolve(&self, reference: &Reference) -> Option<Vec<u8>> {
        let value = match reference {
            Reference::Var(name) => self.vars.get(name)?,
            Reference::Secret { session, name } => {
                self.secrets.get(&(session.clone(), name.clone()))?
            }
            Reference::SessionHeader(name) => {
                let name = name.to_ascii_lowercase();
                &self.headers.iter().find(|(n, _)| *n == name)?.1
            }
            Reference::SessionCookie(name) => &self.cookies.iter().find(|(n, _)| n == name)?.1,
        };
        Some(value.expose_secret().as_bytes().to_vec())
    }
}

const fn session_name(session: Option<&SessionRef>) -> Option<&SessionName> {
    match session {
        Some(SessionRef::Named(name)) => Some(name),
        _ => None,
    }
}

/// The session a step goes as, and when.
struct Who<'a> {
    session: Option<&'a SessionRef>,
    sessions: &'a Sessions,
    now: time::OffsetDateTime,
}

/// The origin rule and the session's values for step `index`.
fn resolver_for<'a>(
    index: usize,
    step: &Step,
    url: &Url,
    who: &Who<'_>,
    vars: &'a Variables,
    checked: &'a Checked,
) -> Result<StepResolver<'a>, CommandError> {
    let Who {
        session,
        sessions,
        now,
    } = *who;
    let mut resolver = StepResolver {
        vars,
        secrets: &checked.secrets,
        headers: Vec::new(),
        cookies: Vec::new(),
    };
    let mut credentials: Vec<String> = Vec::new();
    let mut header_names: BTreeSet<String> = BTreeSet::new();
    let mut cookie_names: BTreeSet<&str> = BTreeSet::new();
    let templates = step.templates(index);
    for (_, template) in &templates {
        for reference in template.references() {
            match reference {
                Reference::Secret { .. } => credentials.push(reference.to_string()),
                Reference::SessionHeader(name) => {
                    credentials.push(reference.to_string());
                    header_names.insert(name.to_ascii_lowercase());
                }
                Reference::SessionCookie(name) => {
                    cookie_names.insert(name.as_str());
                }
                Reference::Var(_) => {}
            }
        }
    }
    let Some(name) = session_name(session) else {
        return Ok(resolver);
    };
    if credentials.is_empty() && cookie_names.is_empty() {
        return Ok(resolver);
    }
    let destination = &url.destination;
    let host = destination.host.clone();
    let cookie_request = CookieRequest::new(
        destination.scheme.as_str(),
        format!("{}:{}", authority_host(&host), destination.port).as_bytes(),
        url.target.as_bytes(),
    )
    .ok();
    let found = sessions.with(name, |s| {
        let allowed = s.sends_credentials_to(destination.scheme.as_str(), &host, destination.port);
        let headers: Vec<(String, Secret)> = if allowed {
            s.headers()
                .iter()
                .filter(|h| header_names.contains(&h.name().to_ascii_lowercase()))
                .map(|h| (h.name().to_ascii_lowercase(), h.value().clone()))
                .collect()
        } else {
            Vec::new()
        };
        let cookies: Vec<(String, Secret)> = cookie_request.as_ref().map_or_default(|r| {
            s.jar
                .matching(r, now)
                .into_iter()
                .filter(|c| cookie_names.contains(c.name.as_str()))
                .map(|c| (c.name.clone(), c.value.clone()))
                .collect()
        });
        (allowed, headers, cookies)
    });
    let Some((allowed, headers, cookies)) = found else {
        return Err(CommandError::usage(
            "no-such-session",
            format!(
                "session {name} was removed while the run went on; {} was not sent",
                step_words(index, step)
            ),
        )
        .with_fix("teapot sessions list"));
    };
    if !allowed && let Some(first) = credentials.first() {
        return Err(CommandError::refused(
            ORIGIN_REFUSAL,
            format!(
                "{} uses {first}, and {} is not one of session {name}'s origins: a session's secrets and headers go only to its origins; nothing of this step was sent",
                step_words(index, step),
                show(destination)
            ),
        )
        .with_fix(CommandLine::with_classed("teapot sessions show {}", &[(ArgClass::Filter, &name)])));
    }
    resolver.headers = headers;
    resolver.cookies = cookies;
    Ok(resolver)
}

fn authority_host(host: &str) -> Cow<'_, str> {
    if host.contains(':') {
        Cow::Owned(format!("[{host}]"))
    } else {
        Cow::Borrowed(host)
    }
}

/// `scheme://host:port`.
fn show(destination: &Destination) -> String {
    format!(
        "{}://{}:{}",
        destination.scheme.as_str(),
        authority_host(&destination.host),
        destination.port
    )
}

const fn apply_kind(kind: &ApplyErrorKind) -> &'static str {
    match kind {
        ApplyErrorKind::Invalid(_) => "the value cannot be written there",
        ApplyErrorKind::NoRequestLine => "the request has no request line",
        ApplyErrorKind::EmptyBody => "the request has no body",
        ApplyErrorKind::Json(_) => "the JSON path is not in the body",
        ApplyErrorKind::NotAForm { .. } => "the body is not a form (Content-Type)",
        ApplyErrorKind::NoSuchField { .. } => "the field is not there",
        ApplyErrorKind::TooLarge { .. } => "the body would be too large",
        ApplyErrorKind::TargetForm { .. } => "the target has no path or query to edit",
        _ => "the body cannot be edited",
    }
}

/// The name a substitution sets: `form:csrf_token` is `csrf_token`,
/// `json:a.b` is `b`, `header:X-CSRF-Token` is `X-CSRF-Token`.
fn substituted_name(at: &str) -> String {
    let path = at.split_once(':').map_or(at, |(_, rest)| rest);
    path.rsplit('.').next().unwrap_or(path).to_owned()
}

/// The names a step's URL and text body give a value with a reference.
fn referenced_names(step: &Step) -> teapot_core::session::csrf::CallerSet {
    let mut referenced = BTreeSet::new();
    names_with_references(step.request.url.as_str(), &mut referenced);
    if let Some(MacroBody::Text(text)) = &step.request.body {
        names_with_references(text.as_str(), &mut referenced);
    }
    referenced.iter().collect()
}

/// Adds the names in `text` (a URL or a text body, as written in the file)
/// whose value has a reference: `name={{x}}` in a query or form, and
/// `"name": "{{x}}"` in JSON.
fn names_with_references(text: &str, out: &mut BTreeSet<String>) {
    for part in text.split(['?', '&']) {
        if let Some((name, value)) = part.split_once('=')
            && value.contains("{{")
            && !name.is_empty()
            && !name.contains(['{', '"', ' '])
        {
            out.insert(name.to_owned());
        }
    }
    let mut rest = text;
    while let Some(colon) = rest.find(':') {
        let (before, after) = rest.split_at(colon);
        let after = &after[1..];
        let value_end = after.find([',', '}']).unwrap_or(after.len());
        if after[..value_end].contains("{{")
            && let Some(key) = before
                .trim_end()
                .strip_suffix('"')
                .and_then(|b| b.rsplit_once('"'))
                .map(|(_, k)| k)
            && !key.is_empty()
            && !key.contains('{')
        {
            out.insert(key.to_owned());
        }
        rest = after;
    }
}

/// A step's request, built and ready to send: what an edit of
/// [`run_edited_step`] may change before it goes.
pub(crate) struct Built {
    /// The destination (scheme, host, port) the step goes to: the file's,
    /// checked against the session's origins before the request was built.
    pub(crate) url: Url,
    /// Whether this recorded step should offer HTTP/2.
    pub(crate) http2: bool,
    /// The request, rendered and with the step's substitutions applied.
    pub(crate) request: Request,
    /// The body, when the step sends one.
    pub(crate) body: Option<Vec<u8>>,
    /// The names the step set itself (`SendOptions::set_by_caller`).
    pub(crate) caller_set: teapot_core::session::csrf::CallerSet,
    /// The step's substitutions, by location, which the request has applied.
    pub(crate) substitutions: Vec<SubAt>,
}

/// What [`run_edited_step`] calls once the step's request is built (the origin
/// rule has been applied) and before it is admitted and sent.
pub(crate) type EditStep<'a> =
    &'a mut (dyn FnMut(Built) -> Result<Built, CommandError> + std::marker::Send);

/// bn-3nsj: the history CSRF refresh of the step [`run_edited_step`] sends
/// (`flows replay --macro` without a named session,
/// `crate::sessions::history_refresh`): `find` looks for the page its fields
/// came from once the step is built and edited; the refresh it returns runs
/// between the step's admission and its send, in the job and from the step's
/// own units, and is left in `done` for the result. A page that cannot be
/// fetched again refuses the step: it is not sent with a stale token.
pub(crate) struct StepRefresh<'a> {
    /// Looks for the page of the built (and edited) request.
    pub(crate) find: &'a mut (
                dyn FnMut(&Built) -> Option<crate::sessions::history_refresh::Refresh>
                    + std::marker::Send
            ),
    /// The refresh, after the step, whatever it did.
    pub(crate) done: &'a mut Option<crate::sessions::history_refresh::Refresh>,
}

/// Builds step `index`'s request with a placeholder for every reference, so
/// its structure (the insertion points of its body and query) can be read
/// before the steps that bind its real values have run: `scan`/`fuzz --macro`
/// (bn-2ouu) plan the positions and the budget from it, then build it again,
/// for real, inside the job. Nothing here is sent and no value is read.
pub(crate) fn build_placeholder(
    index: usize,
    step: &Step,
    now: time::OffsetDateTime,
) -> Result<Built, CommandError> {
    build_placeholder_as(index, step, now, b"x")
}

/// [`build_placeholder`] with `fill` for every reference (bn-1899: two
/// builds with different fills differ exactly where a value is bound).
pub(crate) fn build_placeholder_as(
    index: usize,
    step: &Step,
    now: time::OffsetDateTime,
    fill: &'static [u8],
) -> Result<Built, CommandError> {
    struct Placeholder(&'static [u8]);
    impl Resolve for Placeholder {
        fn resolve(&self, _reference: &Reference) -> Option<Vec<u8>> {
            Some(self.0.to_vec())
        }
    }
    build(index, step, &Placeholder(fill), now)
}

/// Renders step `index` and builds its request (module docs, step 3).
pub(crate) fn build(
    index: usize,
    step: &Step,
    resolver: &dyn Resolve,
    now: time::OffsetDateTime,
) -> Result<Built, CommandError> {
    let words = || step_words(index, step);
    let rendered = step
        .request
        .render_rewritten(index, resolver, &step.rewritten_references())
        .map_err(|e| CommandError::system("render-failed", format!("{}: {e}", words())))?;
    let unsendable = |why: &str| {
        CommandError::system(
            "step-unsendable",
            format!("{}: {why}; it was not sent", words()),
        )
    };
    let url_text =
        String::from_utf8(rendered.url).map_err(|_| unsendable("the rendered URL is not UTF-8"))?;
    let url = parse_url(&url_text).map_err(|_| unsendable("the rendered URL cannot be sent"))?;
    let mut request = base_request(&rendered.method, &url, now);
    for name in [&b"host"[..], b"user-agent"] {
        if rendered
            .headers
            .iter()
            .any(|(n, _)| n.as_bytes().eq_ignore_ascii_case(name))
        {
            request.headers.remove_all(name);
        }
    }
    let mut caller_set = referenced_names(step);
    for (line, (name, value)) in step.request.headers.iter().zip(rendered.headers) {
        if line.1.has_references() {
            caller_set.insert_name(name.as_str());
        }
        request.headers.push(name.as_str(), value);
    }
    let mut body = rendered.body;
    if !body.is_empty() {
        request.body = Some(Body::complete_bytes(body.clone()));
    }
    if !step.substitute.is_empty() {
        let mut edits = EditList::new();
        for sub in &step.substitute {
            let site = || format!("{}, substitute {}", words(), clip(sub.at.as_str()));
            let value = sub
                .value
                .render(resolver)
                .map_err(|e| CommandError::system("render-failed", format!("{}: {e}", site())))?;
            let current = (!body.is_empty()).then_some(body.as_slice());
            let edit = sub.to_edit(&value, current).map_err(|e| {
                CommandError::system("substitute-failed", format!("{}: {e}", words()))
            })?;
            // bn-2maao: a numbered substitution (`form#2:csrf`) is the
            // caller's for that one field only.
            if !caller_set.insert_edit(&edit) {
                caller_set.insert_name(&substituted_name(sub.at.as_str()));
            }
            edits.push(edit).map_err(|_| {
                CommandError::system("substitute-failed", format!("{}: too many edits", site()))
            })?;
        }
        let edited = edits
            .apply(&request, None, &ApplyOptions::default())
            .map_err(|e| {
                let at = step
                    .substitute
                    .get(e.index)
                    .map_or_else(String::new, |s| clip(s.at.as_str()));
                CommandError::system(
                    "substitute-failed",
                    format!(
                        "{}, substitute {at}: {}; it was not sent",
                        words(),
                        apply_kind(&e.kind)
                    ),
                )
            })?;
        body = edited.body().map_or_default(<[u8]>::to_vec);
        request = edited.request;
    }
    let method = rendered.method.to_ascii_uppercase();
    let body = if body.is_empty() && matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") {
        None
    } else {
        Some(body)
    };
    if matches!(
        step.request.http_version,
        Some(teapot_core::flow::FlowHttpVersion::Http1_0)
    ) && let Some(line) = request.line.as_mut()
    {
        line.version = teapot_core::flow::HttpVersion::Http10;
    }
    Ok(Built {
        url,
        http2: matches!(
            step.request.http_version,
            Some(teapot_core::flow::FlowHttpVersion::Http2)
        ),
        request,
        body,
        caller_set,
        substitutions: step.substitute.iter().map(|s| s.at.clone()).collect(),
    })
}

/// The decoded body of an answer, as extraction reads it.
fn decoded_body(response: &teapot_core::flow::Response, wire: &[u8]) -> Vec<u8> {
    match decode_body(&response.headers, wire, &DecodeLimits::default()) {
        Ok(decoded) if !decoded.codings.is_empty() => decoded.data,
        _ => wire.to_vec(),
    }
}

/// Runs `mac` as `session` inside `job` (module docs): the steps up to
/// `until` (from 1; `None`: all), starting from `initial`. Nothing is
/// started or ended here: the caller's job is charged and its stop ends the
/// run.
pub async fn run_in_job<R: NameResolve + 'static, D: Dial>(
    cx: &Cx,
    env: &MacroEnv<'_, R, D>,
    job: &JobRef,
    mac: &Macro,
    session: Option<&SessionRef>,
    initial: Variables,
    until: Option<usize>,
) -> MacroOutcome {
    Box::pin(run_in_job_with_units(
        cx,
        env,
        job,
        mac,
        session,
        initial,
        until,
        UnitSource::Shared,
    ))
    .await
}

/// [`run_in_job`] with every actual send drawing from `units`.
///
/// The source is cloned onto each step, so retries and CSRF source fetches
/// that clone that send keep the same command-owned reservation.
#[allow(
    clippy::too_many_arguments,
    reason = "run_in_job's context plus its caller-owned unit source"
)]
pub(crate) async fn run_in_job_with_units<R: NameResolve + 'static, D: Dial>(
    cx: &Cx,
    env: &MacroEnv<'_, R, D>,
    job: &JobRef,
    mac: &Macro,
    session: Option<&SessionRef>,
    initial: Variables,
    until: Option<usize>,
    units: UnitSource,
) -> MacroOutcome {
    let mut steps: Vec<StepReport> = mac
        .steps
        .iter()
        .enumerate()
        .map(|(i, s)| StepReport::new(i, s))
        .collect();
    let mut outcome = MacroOutcome {
        steps: Vec::new(),
        variables: initial,
        sent: 0,
        failure: None,
    };
    let checked = match check(mac, session, env.sender.sessions(), env.secrets) {
        Ok(checked) => checked,
        Err(failure) => {
            outcome.failure = Some(failure);
            outcome.steps = steps;
            return outcome;
        }
    };
    let last = until.unwrap_or(mac.steps.len()).min(mac.steps.len());
    for (index, step) in mac.steps.iter().enumerate().take(last) {
        let report = &mut steps[index];
        // Erase this large future at the step boundary. Besides keeping the
        // scan/crawl futures tractable for rustc's Send proof, this is one
        // allocation per network step and negligible beside the request.
        let running: Pin<
            Box<dyn Future<Output = Result<(), CommandError>> + std::marker::Send + '_>,
        > = Box::pin(run_step(
            cx,
            env,
            job,
            mac,
            index,
            step,
            session,
            &checked,
            &mut outcome,
            report,
            None,
            &units,
        ));
        if let Err(error) = running.await {
            outcome.failure = Some(RunFailure::at(index + 1, error));
            break;
        }
    }
    outcome.steps = steps;
    outcome
}

/// Runs step `index` (from 0) of `mac` alone inside `job`, with `initial` as
/// the variables (what the steps before it bound), and calls `edit` with the
/// built request before it is admitted: `flows replay --macro NAME --step N`
/// (bn-wyh7) applies its edits there. It is the one step of [`run_in_job`],
/// not a second sender: the compute command, the origin rule, the rendering
/// (`StepRequest::render`), the substitutions, one admission, the session
/// sender and the answer's reading are the same code. One difference: the
/// step's extract rules do not run (the step is the end of the replay, and an
/// edited request may well not answer the page they read).
///
/// The result has one report, for the step. `checked` is what [`check`]
/// returned for this macro and session; the caller runs it before it starts
/// its job.
#[allow(
    clippy::too_many_arguments,
    reason = "run_in_job's context for one step, and the edit"
)]
pub(crate) async fn run_edited_step<R: NameResolve + 'static, D: Dial>(
    cx: &Cx,
    env: &MacroEnv<'_, R, D>,
    job: &JobRef,
    mac: &Macro,
    index: usize,
    session: Option<&SessionRef>,
    checked: &Checked,
    initial: Variables,
    edit: EditStep<'_>,
    refresh: Option<StepRefresh<'_>>,
) -> MacroOutcome {
    let mut outcome = MacroOutcome {
        steps: Vec::new(),
        variables: initial,
        sent: 0,
        failure: None,
    };
    let Some(step) = mac.steps.get(index) else {
        return outcome;
    };
    let mut report = StepReport::new(index, step);
    let running: Pin<Box<dyn Future<Output = Result<(), CommandError>> + std::marker::Send + '_>> =
        Box::pin(run_step(
            cx,
            env,
            job,
            mac,
            index,
            step,
            session,
            checked,
            &mut outcome,
            &mut report,
            Some((edit, refresh)),
            &UnitSource::Shared,
        ));
    if let Err(error) = running.await {
        outcome.failure = Some(RunFailure::at(index + 1, error));
    }
    outcome.steps = vec![report];
    outcome
}

#[allow(
    clippy::too_many_arguments,
    reason = "one step's whole context; a struct would only rename them"
)]
#[allow(
    clippy::too_many_lines,
    reason = "the five parts of a step in their order (module docs)"
)]
async fn run_step<R: NameResolve + 'static, D: Dial>(
    cx: &Cx,
    env: &MacroEnv<'_, R, D>,
    job: &JobRef,
    mac: &Macro,
    index: usize,
    step: &Step,
    session: Option<&SessionRef>,
    checked: &Checked,
    outcome: &mut MacroOutcome,
    report: &mut StepReport,
    edit: Option<(EditStep<'_>, Option<StepRefresh<'_>>)>,
    units: &UnitSource,
) -> Result<(), CommandError> {
    report.outcome = StepOutcome::Refused;
    let fail = |report: &mut StepReport, reason: &str| {
        report.reason = Some(reason.to_owned());
    };
    // 1. compute.
    if let Some(c) = &step.compute {
        let values = match env.lua {
            Some(lua) => compute(cx, lua, job, index, step, c, &outcome.variables).await,
            None => Err(CommandError::system(
                "compute-unavailable",
                format!(
                    "{} needs the Lua command {} and no Lua host runs here",
                    step_words(index, step),
                    c.command
                ),
            )),
        };
        let values = values.inspect_err(|e| fail(report, e.reason()))?;
        for (name, value) in values {
            report.set.push((name.clone(), value.len(), SetBy::Compute));
            outcome.variables.insert(name, value);
        }
    }
    // 2. the origin rule, and 3. the request.
    let url = literal_destination(step).ok_or_else(|| {
        let e = CommandError::system(
            "step-unsendable",
            format!(
                "{}: the URL's scheme and host cannot be read",
                step_words(index, step)
            ),
        );
        fail(report, e.reason());
        e
    })?;
    let now = env.clock.now_utc();
    let who = Who {
        session,
        sessions: env.sender.sessions(),
        now,
    };
    let resolver = resolver_for(index, step, &url, &who, &outcome.variables, checked)
        .inspect_err(|e| fail(report, e.reason()))?;
    let built = build(index, step, &resolver, now).inspect_err(|e| fail(report, e.reason()))?;
    drop(resolver);
    // `flows replay --macro`: the caller's edits, after the substitutions,
    // so an edit wins for the location it names.
    let extract = edit.is_none();
    let (built, refresh) = match edit {
        Some((edit, refresh)) => (
            edit(built).inspect_err(|e| fail(report, e.reason()))?,
            refresh,
        ),
        None => (built, None),
    };
    // bn-3nsj: the page the edited request's fields came from, if any.
    let mut history = refresh.map(|r| ((r.find)(&built), r.done));
    if built.url.destination != url.destination {
        let e = CommandError::system(
            "step-unsendable",
            format!(
                "{}: the rendered URL names another origin than the file",
                step_words(index, step)
            ),
        );
        fail(report, e.reason());
        return Err(e);
    }
    // 4. one admission, one send.
    let destination = built.url.destination.clone();
    let target = RequestTarget::new(
        destination.scheme.as_str(),
        destination.host.clone(),
        destination.port,
    );
    let label = format!("macro {} step {}", mac.name, index + 1);
    let listed = format!(
        "{} {}",
        clip(&step.request.method),
        clip(step.request.url.as_str())
    );
    let admission = match job.admit(cx, label.clone(), &target).await {
        Ok(admission) => admission,
        Err(AdmitError::Ended(ended)) => {
            let e = CommandError::with_reason(
                ErrorClass::Refused,
                ended.reason.clone(),
                "job-ended",
                format!("{} was not sent: {ended}", step_words(index, step)),
            );
            fail(report, e.reason());
            return Err(e);
        }
        // The job stopped work on this host (repeated challenges or blocked
        // egress, `JobRef::record_block`): nothing spent, and a macro cannot
        // go on without the step.
        Err(AdmitError::Skipped(skipped)) => {
            let e = CommandError::refused(
                skipped.reason,
                format!(
                    "{} was not sent: {}",
                    step_words(index, step),
                    skipped.message
                ),
            );
            fail(report, e.reason());
            return Err(e);
        }
    };
    let mut request = Send::replay(
        Message::Request {
            request: Box::new(built.request),
            body: built.body,
        },
        destination,
        None,
    );
    request.origin = Origin::Replay;
    request.kind = WorkKind::Job;
    request.label = label;
    request.follow = 0;
    request.http2 = built.http2;
    request.keep_answer = true;
    request.tags = vec![format!("{TAG_PREFIX}{}", mac.name)];
    request.job = Some(job.id());
    request.units.clone_from(units);
    // bn-3nsj: the history refresh, admitted in this job and charged as the
    // step is; a page that cannot be fetched again refuses the step.
    if let Some((found, done)) = history.as_mut()
        && let Some(refresh) = found.as_mut().filter(|r| r.fetches())
    {
        let tags = request.tags.clone();
        let charge = crate::sessions::history_refresh::Charge {
            units,
            job: Some(job),
            tags: &tags,
            label: &request.label,
        };
        let destination = request.destination.clone();
        let refreshed = Box::pin(refresh.before_copy(
            env.sender,
            cx,
            &mut request.message,
            &destination,
            &charge,
        ))
        .await;
        **done = found.take();
        match refreshed {
            Ok(fresh) => request.tags.extend(fresh),
            Err(e) => {
                admission.refused(e.reason(), &listed);
                fail(report, e.reason());
                let mut error = CommandError::with_reason(
                    e.class(),
                    e.reason().to_owned(),
                    crate::sessions::history_refresh::SKIPPED,
                    format!(
                        "{} was not sent, as its token would be stale: {}",
                        step_words(index, step),
                        e.message()
                    ),
                );
                if let Some(fix) = e.fix_line() {
                    error = error.with_fix(fix);
                }
                return Err(error);
            }
        }
    }
    if let Some((found, done)) = history
        && found.is_some()
    {
        *done = found;
    }
    // The names the step set itself are its own (CSRF tracking leaves them),
    // and a source page the tracker fetches for this step is admitted in
    // this job.
    let mut options = SendOptions::default()
        .caller_set(built.caller_set)
        .in_job(job.clone());
    if matches!(units, UnitSource::Reserved(_)) {
        // The race command's planned units are exactly one per prep step
        // plus the final copies. No source fetch or retry may make that
        // count an underestimate after an earlier step has already sent.
        options = options.single_request();
    }
    let mut request = SessionRequest::new(request, session.cloned()).with_options(options);
    // `in_job` supplies the admission/job context, but a compound caller's
    // up-front reservation remains the unit source for this exact send.
    request.send.units.clone_from(units);
    let answered = match env.sender.send(cx, request).await {
        Ok(answered) => answered,
        Err(error) => {
            let e = CommandError::from(&error);
            admission.refused(e.reason(), &listed);
            if let Some(blocked) = error.blocked() {
                job.record_block(&target.host, Some(&blocked));
            }
            fail(report, e.reason());
            return Err(CommandError::with_reason(
                e.class(),
                e.reason().to_owned(),
                "refused",
                format!("{} was not sent: {}", step_words(index, step), e.message()),
            )
            .with_fix(
                e.fix_line()
                    .unwrap_or_else(|| CommandLine::fixed("teapot scope list")),
            ));
        }
    };
    admission.sent();
    outcome.sent += 1;
    report.withheld.clone_from(&answered.withheld);
    report.csrf = Some(answered.csrf.clone());
    // Every answer is reported, so the job's per-host count of challenges
    // sees this one too (`JobRef::record_block`).
    let blocked = answered.blocked().cloned();
    if !answered.job_block_accounted() {
        job.record_block(&target.host, blocked.as_ref());
    }
    let blocked = blocked.is_some();
    // bn-k64x: a logged-out answer was handled by the sender (a login, the
    // one retry of a GET or HEAD step, or a pause); the step's answer is
    // the last one.
    report.relogin.clone_from(&answered.relogin);
    let still_logged_out = answered.logged_out.is_some();
    let Some(hop) = answered.replayed.hops.into_iter().next() else {
        let e = CommandError::system(
            "outcome-unknown",
            format!("{}: the send recorded no hop", step_words(index, step)),
        );
        report.outcome = StepOutcome::Unknown;
        fail(report, e.reason());
        return Err(e);
    };
    report.flow = hop.flow;
    report.status = hop.status;
    report.class = if blocked {
        Some("blocked")
    } else {
        hop.status.map(class_of)
    };
    let flow_words = hop.flow.map_or_else(
        || "no flow was recorded".to_owned(),
        |id| format!("flow {}", id.0),
    );
    let with_flow = |e: CommandError| match hop.flow {
        Some(id) => e.with_advice(Advice::next(CommandLine::with_ids(
            "teapot flows show {}",
            &[&id.0],
        ))),
        None => e,
    };
    match &hop.outcome {
        Outcome::Complete => {}
        Outcome::Unknown { .. } => {
            job.error();
            report.outcome = StepOutcome::Unknown;
            let e = CommandError::system(
                "outcome-unknown",
                format!(
                    "{} and no complete answer came ({flow_words}); the server may have acted, so it is not sent again; the run stopped",
                    crate::replay::physical_emission_description(
                        &step_words(index, step),
                        hop.sent_bytes,
                        hop.sent_bytes_known,
                    )
                ),
            );
            fail(report, e.reason());
            return Err(with_flow(e));
        }
        Outcome::Stopped { interruption } => {
            report.outcome = StepOutcome::Stopped;
            let e = CommandError::from(&SendError::Stopped(Box::new(interruption.clone())));
            fail(report, e.reason());
            return Err(with_flow(e));
        }
    }
    if blocked {
        report.outcome = StepOutcome::Failed;
        let e = CommandError::refused(
            "blocked",
            format!(
                "{} was answered with a challenge ({flow_words}), not the page; the run stopped",
                step_words(index, step)
            ),
        );
        fail(report, e.reason());
        return Err(with_flow(e));
    }
    // bn-k64x: still logged out (a state-changing step is not sent again
    // after a login, or the session is paused): the run cannot go on.
    if still_logged_out {
        report.outcome = StepOutcome::Failed;
        let what = report
            .relogin
            .as_ref()
            .and_then(|r| r.not_retried.clone())
            .map_or_else(String::new, |why| {
                format!(" and was not sent again ({why})")
            });
        let e = CommandError::refused(
            "logged-out",
            format!(
                "{} was answered logged-out ({flow_words}){what}; the run stopped",
                step_words(index, step)
            ),
        )
        .with_fix(CommandLine::with_classed(
            "teapot macros run {}",
            &[(ArgClass::Filter, &mac.name)],
        ));
        fail(report, e.reason());
        return Err(with_flow(e));
    }
    // 5. extraction.
    if extract && !step.extract.is_empty() {
        let answered = hop.answer.as_deref();
        let response = answered.and_then(|a| a.response.as_ref());
        let empty = teapot_core::flow::Headers::default();
        let body = match (response, answered.and_then(|a| a.response_body.as_deref())) {
            (Some(r), Some(wire)) => decoded_body(r, wire),
            _ => Vec::new(),
        };
        let reply = ExtractReply {
            headers: response.map_or(&empty, |r| &r.headers),
            body: &body,
        };
        for rule in &step.extract {
            let Some(value) = extract_value(rule, &reply) else {
                report.outcome = StepOutcome::Failed;
                let e = CommandError::system(
                    "extract-missing",
                    format!(
                        "{}: extract rule {} ({} {}) found nothing in the answer (status {}, {flow_words}); the run stopped after step {} of {}",
                        step_words(index, step),
                        clip(&rule.name),
                        rule.from.name(),
                        clip(&rule.expr),
                        hop.status.map_or_else(|| "none".to_owned(), |s| s.to_string()),
                        index + 1,
                        mac.steps.len()
                    ),
                )
                .with_fix(CommandLine::with_classed("teapot macros show {}", &[(ArgClass::Filter, &mac.name)]));
                fail(report, e.reason());
                return Err(with_flow(e));
            };
            report
                .set
                .push((rule.name.clone(), value.len(), SetBy::Extract));
            outcome
                .variables
                .insert(rule.name.clone(), Secret::new(value));
        }
    }
    report.outcome = StepOutcome::Complete;
    Ok(())
}

// ---- compute ----------------------------------------------------------------

/// The Lua jobs running as a step's compute command: their sends are refused
/// (`crate::lua::ops`). Ids are unique in the process (`lua::next_job_id`).
static COMPUTE_JOBS: Mutex<BTreeSet<u64>> = Mutex::new(BTreeSet::new());

/// True when `job` (a check-state job) runs a macro step's compute
/// command: it may not send (module docs).
#[must_use]
pub fn is_compute_job(job: teapot_lua::ops::JobId) -> bool {
    COMPUTE_JOBS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(&job.0)
}

/// The refusal of `api` inside a compute command.
#[must_use]
pub fn compute_send_refused(api: &str) -> teapot_lua::ops::OpError {
    teapot_lua::ops::OpError {
        code: 4,
        reason: COMPUTE_CANNOT_SEND.to_owned(),
        message: format!(
            "{api} is refused in a macro's compute command: a compute command reads the variables and returns values, and sends nothing (every request of a run goes through its job)"
        ),
        fix: None,
    }
}

/// Unmarks and, when the result never came, cancels a compute job.
struct ComputeGuard {
    job: teapot_lua::ops::JobId,
    child: Option<crate::lua::ParentedJob>,
}

impl Drop for ComputeGuard {
    fn drop(&mut self) {
        COMPUTE_JOBS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.job.0);
    }
}

/// Runs step `index`'s compute command with every variable bound so far
/// and returns a value for each name in `sets` (module docs).
async fn compute(
    cx: &Cx,
    lua: &crate::lua::Lua,
    parent: &JobRef,
    index: usize,
    step: &Step,
    c: &Compute,
    vars: &Variables,
) -> Result<Vec<(String, Secret)>, CommandError> {
    let words = || step_words(index, step);
    let name = c.command.as_str();
    let script = lua
        .script_commands()
        .iter()
        .find(|e| e.command.name == name)
        .map(|e| e.command.script.clone())
        .ok_or_else(|| {
            CommandError::usage(
                teapot_api::registry::reason::UNKNOWN_COMMAND,
                format!(
                    "{}: no loaded script registers the command {name} (compute)",
                    words()
                ),
            )
            .with_fix("teapot commands list")
        })?;
    let depth = crate::lua::ops::cmd::job_depth(name)?;
    let args: serde_json::Map<String, Value> = vars
        .iter()
        .map(|(k, v)| (k.to_owned(), Value::String(v.expose_secret().to_owned())))
        .collect();
    let (tx, mut rx) = oneshot::channel::<JobResult>();
    let id = crate::lua::next_job_id();
    COMPUTE_JOBS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(id.0);
    let mut guard = ComputeGuard {
        job: id,
        child: None,
    };
    let submitted = lua.submit_in_job(
        parent.id(),
        Job {
            id,
            kind: JobKind::Command {
                name: name.to_owned(),
                args: Value::Object(args),
            },
            caller: Caller {
                script: Some(script),
                depth,
            },
            done: Box::new(move |result| {
                let _ = tx.send_blocking(result);
            }),
        },
    );
    let result = match submitted {
        Ok(child) => {
            guard.child = Some(child);
            rx.recv(cx).await.unwrap_or_else(|_| {
                Err(JobError::Unavailable(
                    "the check state ended before the compute command finished".to_owned(),
                ))
            })
        }
        Err(e) => Err(e),
    };
    drop(guard);
    let value = result.map_err(|e| {
        let error = crate::lua::commands::job_error(name, e);
        CommandError::with_reason(
            error.class(),
            error.reason().to_owned(),
            "compute-failed",
            format!("{} (compute): {}", words(), error.message()),
        )
    })?;
    let bad = |what: String| {
        CommandError::usage(
            "compute-bad-result",
            format!("{} (compute {name}); {what}", words()),
        )
    };
    let Value::Object(map) = value else {
        return Err(bad(format!(
            "the command must return a table with {}",
            c.sets.join(", ")
        )));
    };
    let mut out = Vec::with_capacity(c.sets.len());
    for set in &c.sets {
        let text = match map.get(set) {
            Some(Value::String(s)) => s.clone(),
            Some(v @ (Value::Number(_) | Value::Bool(_))) => v.to_string(),
            Some(_) => return Err(bad(format!("`{set}` is not a string, number or boolean"))),
            None => return Err(bad(format!("it returned no `{set}`"))),
        };
        if text.len() > teapot_core::macros::template::MAX_RENDERED_BYTES {
            return Err(bad(format!("`{set}` is longer than the bound of a value")));
        }
        out.push((set.clone(), Secret::new(text)));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protocol_step(version: Option<teapot_core::flow::FlowHttpVersion>) -> Step {
        Step {
            state_changing: false,
            compute: None,
            request: teapot_core::macros::StepRequest {
                http_version: version,
                method: "GET".to_owned(),
                url: teapot_core::macros::Template::parse("https://example.test/")
                    .expect("template"),
                headers: Vec::new(),
                body: None,
            },
            extract: Vec::new(),
            substitute: Vec::new(),
        }
    }

    #[test]
    fn macro_build_uses_each_steps_recorded_protocol() {
        struct Empty;
        impl Resolve for Empty {
            fn resolve(&self, _reference: &Reference) -> Option<Vec<u8>> {
                None
            }
        }
        let now = time::macros::datetime!(2026-11-25 00:00 UTC);
        let h2 = build(
            0,
            &protocol_step(Some(teapot_core::flow::FlowHttpVersion::Http2)),
            &Empty,
            now,
        )
        .expect("H2 step");
        assert!(h2.http2);

        let legacy = build(0, &protocol_step(None), &Empty, now).expect("legacy step");
        assert!(!legacy.http2, "an older macro remains HTTP/1");

        let h10 = build(
            0,
            &protocol_step(Some(teapot_core::flow::FlowHttpVersion::Http1_0)),
            &Empty,
            now,
        )
        .expect("HTTP/1.0 step");
        assert!(!h10.http2);
        assert_eq!(
            h10.request.line.expect("line").version,
            teapot_core::flow::HttpVersion::Http10
        );
    }

    #[test]
    fn variables_debug_prints_names_and_lengths_only() {
        let mut vars = Variables::new();
        vars.insert("csrf", Secret::new("marker-7f3a-value"));
        let shown = format!("{vars:?}");
        assert!(shown.contains("csrf"), "{shown}");
        assert!(shown.contains("17"), "{shown}");
        assert!(!shown.contains("marker"), "{shown}");
    }

    #[test]
    fn the_names_a_step_sets_itself() {
        let mut names = BTreeSet::new();
        names_with_references("https://shop.test/a?x=1&token={{t}}", &mut names);
        names_with_references("username=alice&csrf_token={{csrf}}&next=/app", &mut names);
        names_with_references(
            r#"{"item":"teapot","qty":1,"checkout_token": "{{token}}"}"#,
            &mut names,
        );
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        assert_eq!(names, ["checkout_token", "csrf_token", "token"]);
        assert_eq!(substituted_name("form:csrf_token"), "csrf_token");
        assert_eq!(substituted_name("json:basket.token"), "token");
        assert_eq!(substituted_name("header:X-CSRF-Token"), "X-CSRF-Token");
    }

    #[test]
    fn classes() {
        assert_eq!(class_of(200), "2xx");
        assert_eq!(class_of(302), "3xx");
        assert_eq!(class_of(404), "4xx");
        assert_eq!(class_of(503), "5xx");
        assert_eq!(class_of(101), "1xx");
    }
}
