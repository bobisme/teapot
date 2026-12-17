//! Handlers of `sessions create|list|show|set|use|remove`.
//!
//! Owner: bn-4rt6 (M4, notes/m4-layout.md). Types:
//! `teapot_api::commands::sessions`.
//!
//! # Where the parts of a session live
//!
//! The live part (cookies, header values, secrets, origins) is in
//! `project.db` through `teapot_store::sessions`. The declared part (the
//! login macro, the logged-out rule, the header NAMES and `[sessions]
//! default`) is in `config.toml` through `teapot_store::config::sessions`.
//! No value ever reaches the file: a test in the CLI suite writes a marker
//! through every path and finds it in neither `config.toml`, output, error
//! nor audit row.
//!
//! # With or without an engine
//!
//! Reading (`list`, `show`, the checks before a write) opens `project.db`
//! read-only in both contexts. Writing the database follows the rule every
//! command that writes it follows (`flows delete`, `flows tag`):
//!
//! - with an engine running, the command runs in the engine and the write
//!   is a job for the store writer thread (`CaptureHandle::run_on_writer`),
//!   so there is one writer;
//! - with no engine, the process takes the engine lock, opens a write
//!   connection, writes and lets go.
//!
//! `config.toml` is written by the same handler in both contexts, with the
//! atomic rewrite every config command uses.
//!
//! A running engine keeps sessions in memory (bn-wef0). After each write
//! the handler calls [`SessionHost::changed`]: `// bn-wef0: session
//! changed` is the one seam where the engine drops or reloads its copy of
//! the session (and rereads `[sessions] default`). Until bn-wef0 fills it,
//! an engine reads the store when it needs a session.
//!
//! # `show --values`
//!
//! It prints credentials on purpose, so it leaves a trace: with `--values`
//! the command is destructive level 2 (the registry confirms it, and the
//! audit middleware therefore records it in both paths, the same way as a
//! mutating command: command, session name and `values: true`, never a
//! value). A plain `show` is not recorded. It stays a read for the policy
//! lock: it is not in the lock table, so a locked project can still be
//! inspected.
//!
//! # Credentials never print
//!
//! A value enters as a `Secret` argument and goes straight into the store.
//! Errors say what is wrong (a name, a bound, a reason word) and never
//! quote the text the person gave for a cookie, header or secret: a line
//! without its separator may be the value itself.

use std::collections::BTreeMap;
use std::future::{Future, ready};
use teapot_api::registry::{ArgClass, CommandLine};

use teapot_api::commands::sessions::{
    CookieInfo, CookieValue, DefaultChange, NamedValue, SessionInfo, SessionRemoved,
    SessionResumed, SessionRow, SessionValues, SessionWritten, SessionsCreate, SessionsCreateArgs,
    SessionsList, SessionsRemove, SessionsRemoveArgs, SessionsResume, SessionsResumeArgs,
    SessionsSet, SessionsSetArgs, SessionsShow, SessionsShowArgs, SessionsUse, SessionsUseArgs,
};
use teapot_api::registry::{CommandError, Handler, NoArgs, Reply};
use teapot_core::cookie::CookieRequest;
use teapot_core::session::{
    ExtraHeader, LoggedOutRule, MAX_SECRETS, MacroName, OriginPattern, Secret as Credential,
    SecretName, Session, SessionError, SessionName, SessionRef, SessionState,
};
use teapot_store::annotate::Connection;
use teapot_store::budget::GcError;
use teapot_store::config::sessions::{DeclareError, DeclareKeys, Declared, Sessions, declare_keys};
use teapot_store::config::{Config, ConfigError, ConfigLock, SECTIONS};
use teapot_store::lock::{EngineLock, LockError};
use teapot_store::open::{self, OpenError};
use teapot_store::sessions::{self as store, SessionStoreError};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::Offline;
use super::projects::{ProjectCtx, existing};
use crate::clock::{SharedClock, SystemClock};
use crate::engine::EngineCtx;
use crate::macros::record::{NewCookie, NewSecret};

/// What `cookies-only` and the origin-bound sending are called in results.
const COOKIES_ONLY: &str = "cookies-only";
const TO_ORIGINS: &str = "headers-to-origins";

/// The word a `--login` or `--logged-out` of `set` takes to clear the field.
const NONE_WORD: &str = "none";

// ---- Context --------------------------------------------------------------------

/// A context that can write sessions: through the engine's store writer, or
/// directly under the engine lock.
///
/// `macros stop|create` (bn-1752) write the sessions they fill (cookies,
/// origins, secrets) through this same path, and call
/// [`SessionHost::changed`] after.
pub(crate) trait SessionHost: ProjectCtx {
    /// "Now", for the times a session carries.
    fn clock(&self) -> SharedClock {
        SystemClock::shared()
    }

    /// Runs the mutation through publication once its synchronous work starts.
    fn mutate<R: Send + 'static>(
        &self,
        mutation: impl FnOnce(&Self) -> Result<R, CommandError> + Send + 'static,
    ) -> impl Future<Output = Result<R, CommandError>> + Send {
        ready(mutation(self))
    }

    /// Runs `job` where writes to `project.db` happen in this context.
    /// Engine commands call this inside the synchronous mutation leaf.
    fn write<R: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Connection) -> R + Send + 'static,
    ) -> Result<R, CommandError>;

    /// A session was created, changed or removed (`None`: the default
    /// session changed). A running engine learns of it here.
    fn changed(&self, _session: Option<&SessionName>) {
        // Offline there is no engine holding a copy: nothing to tell.
    }

    /// bn-k64x: the state of `session` as the sends see it now, when it
    /// differs from what `project.db` may hold yet (a running engine pauses
    /// in memory and writes the row behind). `None`: read the row.
    fn live_state(&self, _session: &SessionName) -> Option<SessionState> {
        None
    }

    /// bn-k64x: makes `session` active (`sessions resume`) and, in a
    /// running engine, makes its login rules forget what they remembered,
    /// so the next logged-out answer is handled as a first one. Offline:
    /// the row is written, there is nothing else to tell.
    ///
    /// # Errors
    ///
    /// The write's, or no such session.
    fn make_active(&self, session: &SessionName) -> Result<(), CommandError> {
        let name = session.clone();
        self.write(move |conn| {
            let mut stored = store::load(conn, &name)?
                .ok_or_else(|| SessionStoreError::NotFound(name.to_string()))?;
            stored.state = SessionState::Active;
            store::save(conn, &stored)
        })?
        .map_err(|e| store_error(&e))?;
        self.changed(Some(session));
        Ok(())
    }

    /// Puts what a recorded macro needs into session `fill.name` (bn-1752):
    /// its origins when it has none, cookies into its jar, new secrets. One
    /// [`SessionHost::write`], then [`SessionHost::changed`] for it; nothing
    /// when there is nothing to put.
    ///
    /// # Errors
    ///
    /// The write's, or no such session, or a cookie the jar refuses.
    fn fill(&self, fill: SessionFill) -> Result<(), CommandError> {
        if fill.origins.is_empty() && fill.cookies.is_empty() && fill.secrets.is_empty() {
            return Ok(());
        }
        let name = fill.name.clone();
        self.write(move |conn| fill_session(conn, &fill))??;
        self.changed(Some(&name));
        Ok(())
    }
}

/// What `macros stop|create` put into a session ([`SessionHost::fill`]).
pub(crate) struct SessionFill {
    /// The session.
    pub name: SessionName,
    /// Set when the session has no origin.
    pub origins: Vec<OriginPattern>,
    /// Put into the jar.
    pub cookies: Vec<NewCookie>,
    /// Stored as secrets.
    pub secrets: Vec<NewSecret>,
    /// "Now" (engine clock).
    pub now: OffsetDateTime,
}

fn fill_session(conn: &mut Connection, fill: &SessionFill) -> Result<(), CommandError> {
    if !fill.origins.is_empty() || !fill.cookies.is_empty() {
        let mut session = store::load(conn, &fill.name)
            .map_err(|e| store_error(&e))?
            .ok_or_else(|| no_such_session(fill.name.as_str()))?;
        if !fill.origins.is_empty() && session.origins().is_empty() {
            session
                .set_origins(fill.origins.clone())
                .map_err(|e| session_error(&e))?;
        }
        for cookie in &fill.cookies {
            cookie.store_in(&mut session.jar, fill.now).map_err(|why| {
                bad_cookie(&format!(
                    "the session's jar does not take the cookie {} ({why})",
                    cookie.name.escape_default()
                ))
            })?;
        }
        session.updated_at = fill.now;
        // bn-20g8: credentials written from outside the engine are a new
        // life of the session, whatever their bytes.
        store::save_new_life(conn, &session).map_err(|e| store_error(&e))?;
    }
    for secret in &fill.secrets {
        let name = SecretName::new(&secret.name).map_err(|e| session_error(&e))?;
        store::set_secret(conn, &fill.name, &name, &secret.value, fill.now)
            .map_err(|e| store_error(&e))?;
    }
    Ok(())
}

impl SessionHost for Offline {
    fn write<R: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Connection) -> R + Send + 'static,
    ) -> Result<R, CommandError> {
        let dir = existing(self)?;
        let lock = EngineLock::acquire(
            &dir.lock_path(),
            &format!("sessions-{}", std::process::id()),
        )
        .map_err(|e| lock_error(&e))?;
        let mut conn = open::open_write(&dir, &lock).map_err(|e| open_error(&e))?;
        Ok(job(&mut conn))
    }
}

impl SessionHost for EngineCtx {
    fn clock(&self) -> SharedClock {
        self.clock.clone()
    }

    async fn mutate<R: Send + 'static>(
        &self,
        mutation: impl FnOnce(&Self) -> Result<R, CommandError> + Send + 'static,
    ) -> Result<R, CommandError> {
        self.run_mutation(mutation).await
    }

    /// bn-1vwh: the running engine rereads the session the command wrote
    /// (`Sessions::invalidate`), so the next send, `t.sessions.get` and
    /// hook see it (bn-2ife: and `[sessions] default`). The engine drops its in-memory copy of the session (or rereads
    /// `[sessions] default`). This runs in the command mutation worker:
    /// the next send already sees the change. bn-2pcb: the declared
    /// logged-out rule comes with it, so the next send judges by what was
    /// written.
    fn changed(&self, session: Option<&SessionName>) {
        self.sessions.sessions().invalidate(session);
    }

    fn live_state(&self, session: &SessionName) -> Option<SessionState> {
        self.sessions.sessions().with(session, |s| s.state.clone())
    }

    /// In memory, so the pause the engine has not written yet cannot come
    /// back after it; the registry writes the row behind, in order.
    fn make_active(&self, session: &SessionName) -> Result<(), CommandError> {
        let changed = self
            .sessions
            .sessions()
            .update(session, |s| s.state = SessionState::Active);
        if changed.is_none() {
            // Not in memory: the row, and the engine rereads it.
            let name = session.clone();
            self.write(move |conn| {
                let mut stored = store::load(conn, &name)?
                    .ok_or_else(|| SessionStoreError::NotFound(name.to_string()))?;
                stored.state = SessionState::Active;
                store::save(conn, &stored)
            })?
            .map_err(|e| store_error(&e))?;
            self.changed(Some(session));
        }
        self.sessions.resumed(session);
        Ok(())
    }

    fn write<R: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Connection) -> R + Send + 'static,
    ) -> Result<R, CommandError> {
        self.capture
            .run_on_writer_to_completion(move |conn, _blobs, _gate, _rows| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(job(conn))
            })
            .map_err(|e| match e {
                GcError::WriterGone => CommandError::system(
                    "capture-not-running",
                    "the store writer is not running, so the engine cannot change sessions",
                )
                .with_fix("teapot proxy capture resume"),
                GcError::Busy | GcError::Timeout => CommandError::system(
                    "writer-busy",
                    "the store writer did not take the change in time; try again",
                ),
                GcError::Blob(e) => CommandError::system("store-error", e.to_string()),
            })
    }
}

// ---- Errors ---------------------------------------------------------------------

fn lock_error(error: &LockError) -> CommandError {
    match error {
        LockError::Held { .. } => {
            CommandError::system("engine-running", error.to_string()).with_fix("teapot proxy stop")
        }
        other => CommandError::system("engine-lock", other.to_string()),
    }
}

fn open_error(error: &OpenError) -> CommandError {
    CommandError::system("project-unreadable", error.to_string()).with_fix("teapot projects verify")
}

fn config_error(error: &ConfigError) -> CommandError {
    match error {
        ConfigError::Io { .. } => CommandError::system("config-unreadable", error.to_string()),
        _ => {
            CommandError::usage("config-invalid", error.to_string()).with_fix("teapot config path")
        }
    }
}

pub(super) fn session_error(error: &SessionError) -> CommandError {
    CommandError::usage("invalid-session", error.to_string())
}

/// bn-2pcb: a logged-out rule is refused unless it compiles and every term
/// is about the response (`teapot_core::session::logged_out`).
fn checked_rule(text: &str) -> Result<LoggedOutRule, CommandError> {
    let rule = LoggedOutRule::new(text).map_err(|e| session_error(&e))?;
    teapot_core::session::logged_out::CompiledRule::compile_session(&rule)
        .map_err(|e| CommandError::usage("invalid-rule", e.to_string()))?;
    Ok(rule)
}

pub(super) fn store_error(error: &SessionStoreError) -> CommandError {
    match error {
        SessionStoreError::Exists(name) => {
            CommandError::usage("session-exists", format!("session {name} exists already"))
                .with_fix(CommandLine::with_classed(
                    "teapot sessions show {}",
                    &[(ArgClass::Filter, &name)],
                ))
        }
        SessionStoreError::NotFound(name) => no_such_session(name),
        SessionStoreError::TooManySessions | SessionStoreError::TooManySecrets => {
            CommandError::usage("session-bound", error.to_string()).with_fix("teapot sessions list")
        }
        SessionStoreError::SecretTooLong | SessionStoreError::Session(_) => {
            CommandError::usage("invalid-session", error.to_string())
        }
        _ => CommandError::system("session-store", error.to_string())
            .with_fix("teapot projects verify"),
    }
}

pub(super) fn no_such_session(name: &str) -> CommandError {
    CommandError::usage(
        "no-such-session",
        format!("there is no session named {name}"),
    )
    .with_fix("teapot sessions list")
}

pub(super) fn origins_changed(name: &SessionName) -> CommandError {
    CommandError::system(
        "session-changed",
        format!("the origins of {name} changed while the command was waiting; try again"),
    )
}

/// The refusal of the origin rule (exit 1): `what` values with no origin to
/// send them to. The fix is the one flag to add; the caller says to which
/// command.
fn no_origin_for_values(name: &str, what: &str, fix: CommandLine) -> CommandError {
    CommandError::usage(
        "session-no-origin",
        format!(
            "session {name} would hold {what} and no origin: its headers and secrets go only to \
             the origins it names, so they could never be sent. Name where they may go, such as \
             `--origin https://app.example.test`, or leave them out for a session that sends \
             cookies only"
        ),
    )
    .with_fix(fix)
}

// ---- Reading and writing the project ------------------------------------------------

pub(super) fn load_config(ctx: &impl ProjectCtx) -> Result<Config, CommandError> {
    let path = existing(ctx)?.config_path();
    Config::load_with(&path, SECTIONS).map_err(|e| config_error(&e))
}

pub(super) fn declared(config: &Config) -> Result<Sessions, CommandError> {
    config.section::<Sessions>().map_err(|e| config_error(&e))
}

fn save_config(config: &mut Config, sessions: &Sessions) -> Result<(), CommandError> {
    config.set_section(sessions).map_err(|e| config_error(&e))?;
    config.validate().map_err(|e| config_error(&e))?;
    config.save().map_err(|e| config_error(&e))
}

/// A refusal of [`declare_keys`] as the command's answer.
pub(super) fn declare_refusal(error: &DeclareError) -> CommandError {
    match error {
        DeclareError::NotATable { .. } => {
            CommandError::usage("config-invalid", error.to_string()).with_fix("teapot config path")
        }
        DeclareError::HeadersWouldBeLost { .. } => {
            CommandError::usage("session-declaration-conflict", error.to_string())
                .with_fix("teapot sessions create --help")
        }
    }
}

/// Sets `keys` of `[sessions.<name>]` in place (bn-34z43,
/// [`declare_keys`]), under the project's [`ConfigLock`] from the read to
/// the write.
pub(super) fn declare_session_keys(
    ctx: &impl ProjectCtx,
    name: &SessionName,
    keys: &DeclareKeys,
) -> Result<(), CommandError> {
    let _held = config_lock(ctx)?;
    let mut config = load_config(ctx)?;
    declare_keys(&mut config, name, keys).map_err(|e| declare_refusal(&e))?;
    config.validate().map_err(|e| config_error(&e))?;
    config.save().map_err(|e| config_error(&e))
}

/// What a capture of a session with no row yet may not do (bn-34z43): drop
/// header names an existing `[sessions.<name>]` table lists. The capture
/// writes the session's own header list, so those names would vanish and
/// `anon` would stop stripping them. A session with a row keeps the table
/// and the row in step, and is not asked.
pub(super) fn refuse_dropping_declared_headers(
    config: &Config,
    session: &Session,
) -> Result<(), CommandError> {
    let keys = DeclareKeys {
        headers: Some(
            session
                .headers()
                .iter()
                .map(|h| h.name().to_owned())
                .collect(),
        ),
        ..DeclareKeys::default()
    };
    declare_keys(&mut config.clone(), &session.name, &keys).map_err(|e| declare_refusal(&e))
}

/// The project's [`ConfigLock`], waited for (bn-1yqm review th-30yu3f):
/// every path that changes `config.toml` holds it from its read to its
/// write, offline and in the engine alike.
pub(crate) fn config_lock(ctx: &impl ProjectCtx) -> Result<ConfigLock, CommandError> {
    let path = existing(ctx)?.config_path();
    ConfigLock::acquire(&path).map_err(|e| config_error(&e))
}

/// Reads the current declarations after the command takes its mutation
/// turn, under the project's [`ConfigLock`] from the read to the write.
pub(super) fn edit_declarations<R>(
    ctx: &impl ProjectCtx,
    edit: impl FnOnce(&mut Sessions) -> (R, bool),
) -> Result<R, CommandError> {
    let held = config_lock(ctx)?;
    edit_declarations_held(ctx, &held, edit)
}

/// [`edit_declarations`] for a caller that already holds the project's
/// [`ConfigLock`] (`held`), and keeps it past the edit.
pub(super) fn edit_declarations_held<R>(
    ctx: &impl ProjectCtx,
    _held: &ConfigLock,
    edit: impl FnOnce(&mut Sessions) -> (R, bool),
) -> Result<R, CommandError> {
    let mut config = load_config(ctx)?;
    let mut sessions = declared(&config)?;
    let (out, changed) = edit(&mut sessions);
    if changed {
        save_config(&mut config, &sessions)?;
    }
    Ok(out)
}

/// [`edit_declarations_held`], with `check` given the exact bytes the save
/// is about to write to `config.toml` (bn-1yqm review th-29ge74): an `Err`
/// from it writes nothing.
pub(super) fn edit_declarations_checked<R>(
    ctx: &impl ProjectCtx,
    _held: &ConfigLock,
    edit: impl FnOnce(&mut Sessions) -> (R, bool),
    check: impl FnOnce(&[u8]) -> Result<(), CommandError>,
) -> Result<R, CommandError> {
    let mut config = load_config(ctx)?;
    let mut sessions = declared(&config)?;
    let (out, changed) = edit(&mut sessions);
    if changed {
        config
            .set_section(&sessions)
            .map_err(|e| config_error(&e))?;
        config.validate().map_err(|e| config_error(&e))?;
        check(config.to_text().as_bytes())?;
        config.save().map_err(|e| config_error(&e))?;
    }
    Ok(out)
}

/// The exact text `config.toml` would hold were `config`'s sessions
/// section `sessions` ([`Config::save`] writes these bytes).
pub(super) fn config_text_with(
    config: &Config,
    sessions: &Sessions,
) -> Result<String, CommandError> {
    let mut config = config.clone();
    config.set_section(sessions).map_err(|e| config_error(&e))?;
    Ok(config.to_text())
}

pub(super) fn reader(ctx: &impl ProjectCtx) -> Result<Connection, CommandError> {
    let dir = existing(ctx)?;
    open::open_read(&dir).map_err(|e| open_error(&e))
}

pub(super) fn session_name(raw: &str) -> Result<SessionName, CommandError> {
    SessionName::new(raw).map_err(|e| {
        CommandError::usage("bad-session-name", e.to_string()).with_fix("teapot sessions list")
    })
}

fn time_text(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).unwrap_or_default()
}

/// The sessions whose login macro is `macro_name`, by name: what
/// `macros remove` refuses to leave without a login (bn-2mm2, reason
/// `macro-in-use`).
///
/// # Errors
///
/// A [`CommandError`] when the project or its `config.toml` cannot be read.
pub(crate) fn using_macro(
    ctx: &impl ProjectCtx,
    macro_name: &str,
) -> Result<Vec<String>, CommandError> {
    // It reads the `[sessions.<name>] login` keys only: no database, and a
    // missing config.toml is an empty one.
    let path = super::projects::located(ctx)?.dir.config_path();
    let config = Config::load_with(&path, SECTIONS).map_err(|e| config_error(&e))?;
    let sessions = declared(&config)?;
    Ok(sessions
        .named
        .iter()
        .filter(|(_, d)| d.login.as_deref() == Some(macro_name))
        .map(|(name, _)| name.clone())
        .collect())
}

/// A session with its declared fields filled in from `config.toml`.
pub(super) fn with_declared(
    mut session: Session,
    sessions: &Sessions,
) -> Result<Session, CommandError> {
    sessions
        .apply_to(&mut session)
        .map_err(|e| session_error(&e))?;
    Ok(session)
}

pub(super) fn load_session(
    conn: &Connection,
    name: &SessionName,
    sessions: &Sessions,
) -> Result<Session, CommandError> {
    let session = store::load(conn, name)
        .map_err(|e| store_error(&e))?
        .ok_or_else(|| no_such_session(name.as_str()))?;
    with_declared(session, sessions)
}

pub(super) fn sends(session: &Session) -> &'static str {
    if session.origins().is_empty() {
        COOKIES_ONLY
    } else {
        TO_ORIGINS
    }
}

pub(super) fn origin_texts(session: &Session) -> Vec<String> {
    session.origins().iter().map(ToString::to_string).collect()
}

fn written(session: &Session, secrets: &[SecretName], saved: bool) -> SessionWritten {
    SessionWritten {
        name: session.name.to_string(),
        saved,
        sends: sends(session).to_owned(),
        origins: origin_texts(session),
        cookies: session.jar.len() as u64,
        headers: session
            .headers()
            .iter()
            .map(|h| h.name().to_owned())
            .collect(),
        secrets: secrets.iter().map(ToString::to_string).collect(),
        login: session.login.as_ref().map(ToString::to_string),
        logged_out: session.logged_out.as_ref().map(|r| r.as_str().to_owned()),
    }
}

// ---- Arguments ------------------------------------------------------------------------

fn parse_origins(texts: &[String]) -> Result<Vec<OriginPattern>, CommandError> {
    texts
        .iter()
        .map(|t| {
            OriginPattern::parse(t).map_err(|e| {
                CommandError::usage("bad-origin", e.to_string())
                    .with_fix("teapot sessions create --help")
            })
        })
        .collect()
}

/// Splits `NAME<sep>VALUE`. The error names the flag and the form, never the
/// text: a line without its separator may be the value itself.
fn split<'a>(
    text: &'a str,
    sep: char,
    flag: &str,
    form: &str,
) -> Result<(&'a str, &'a str), CommandError> {
    text.split_once(sep).ok_or_else(|| {
        CommandError::usage(
            "bad-value-argument",
            format!("--{flag} takes {form}; the value is `@FILE` or `-`, not the text itself"),
        )
        .with_fix("teapot sessions create --help")
    })
}

fn bad_cookie(why: &str) -> CommandError {
    CommandError::usage("bad-cookie", format!("a cookie is refused: {why}"))
}

/// The cookies of `--cookie` as the jar of a session: each one host-only,
/// path `/`, for every `--domain`.
fn fill_jar(
    session: &mut Session,
    cookies: &[String],
    domains: &[String],
    now: OffsetDateTime,
) -> Result<(), CommandError> {
    if cookies.is_empty() {
        return Ok(());
    }
    if domains.is_empty() {
        return Err(CommandError::usage(
            "cookie-needs-domain",
            "a cookie belongs to a host: name it with --domain (repeatable)",
        )
        .with_fix("teapot sessions create --help"));
    }
    let requests: Vec<CookieRequest> = domains
        .iter()
        .map(|d| {
            CookieRequest::new("https", d.as_bytes(), b"/").map_err(|_| {
                CommandError::usage("bad-domain", format!("--domain {d:?} is not a host name"))
            })
        })
        .collect::<Result<_, _>>()?;
    for text in cookies {
        let (name, value) = split(text, '=', "cookie", "NAME=VALUE")?;
        let token = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?={}".contains(&b));
        if !token {
            return Err(bad_cookie("its name is empty or not a cookie name"));
        }
        if value.bytes().any(|b| b == b';' || b.is_ascii_control()) {
            return Err(bad_cookie("its value has a `;` or a control character"));
        }
        let line = format!("{name}={value}; Path=/");
        for request in &requests {
            session
                .jar
                .set_cookie(line.as_bytes(), request, now)
                .map_err(|why| bad_cookie(why.as_str()))?;
        }
    }
    Ok(())
}

// ---- create ---------------------------------------------------------------------------

/// bn-2t84m: the declaration of `name` once a create's `keys` are written
/// (`None`: it has none), from `config.toml` loaded and checked whole.
///
/// It is loaded on every create, so no session is made in a project whose
/// configuration is invalid. With keys, the same edit the write makes is
/// applied to a copy first: a refusal or a bad declaration is the answer of
/// a dry run too.
fn planned_declaration(
    ctx: &impl SessionHost,
    name: &SessionName,
    keys: Option<&DeclareKeys>,
) -> Result<Option<teapot_store::config::sessions::Resolved>, CommandError> {
    let mut planned = load_config(ctx)?;
    if let Some(keys) = keys {
        declare_keys(&mut planned, name, keys).map_err(|e| declare_refusal(&e))?;
    }
    Ok(declared(&planned)?
        .resolve()
        .map_err(|e| session_error(&e))?
        .remove(name))
}

async fn create(
    ctx: &impl SessionHost,
    args: &SessionsCreateArgs,
) -> Result<Reply<SessionWritten>, CommandError> {
    let name = session_name(&args.name)?;
    let now = ctx.clock().now_utc();
    let mut session = Session::new(name.clone(), now);
    session
        .set_origins(parse_origins(&args.origin)?)
        .map_err(|e| session_error(&e))?;

    for entry in &args.header {
        let (header, value) = split(entry.expose(), ':', "header", "'NAME: VALUE'")?;
        let header = ExtraHeader::new(header.trim(), Credential::new(value.trim_start()))
            .map_err(|e| session_error(&e))?;
        session.set_header(header).map_err(|e| session_error(&e))?;
    }
    let cookies: Vec<String> = args.cookie.iter().map(|c| c.expose().clone()).collect();
    fill_jar(&mut session, &cookies, &args.domain, now)?;

    let mut secrets: BTreeMap<SecretName, Credential> = BTreeMap::new();
    for entry in &args.secret {
        let (secret, value) = split(entry.expose(), '=', "secret", "NAME=VALUE")?;
        let secret = SecretName::new(secret).map_err(|e| session_error(&e))?;
        secrets.insert(secret, Credential::new(value));
    }
    if secrets.len() > MAX_SECRETS {
        return Err(session_error(&SessionError::TooMany {
            what: "secrets per session",
            bound: MAX_SECRETS,
        }));
    }

    if let Some(login) = &args.login {
        session.login = Some(MacroName::new(login).map_err(|e| session_error(&e))?);
    }
    if let Some(rule) = &args.logged_out {
        session.logged_out = Some(checked_rule(rule)?);
    }

    // The origin rule: values that could never be sent are refused now.
    let holds = match (session.headers().is_empty(), secrets.is_empty()) {
        (false, false) => "headers and secrets",
        (false, true) => "headers",
        (true, false) => "secrets",
        (true, true) => "",
    };
    if !holds.is_empty() && session.origins().is_empty() {
        return Err(no_origin_for_values(
            name.as_str(),
            holds,
            // bn-slr6: no made-up origin in a fix (the message has the example).
            CommandLine::fixed("teapot sessions create --help"),
        ));
    }

    // bn-34z43: create sets only the keys it was given; every other key of
    // an existing `[sessions.<name>]` table (probe, principal, identity, a
    // key a newer teapot wrote) and its comments stay.
    let keys = DeclareKeys {
        login: session.login.as_ref().map(|m| m.as_str().to_owned()),
        logged_out: session.logged_out.as_ref().map(|r| r.as_str().to_owned()),
        headers: (!session.headers().is_empty()).then(|| {
            session
                .headers()
                .iter()
                .map(|h| h.name().to_owned())
                .collect()
        }),
    };
    let has_declaration = keys != DeclareKeys::default();
    let effective = planned_declaration(ctx, &name, has_declaration.then_some(&keys))?;
    // The reply says what the session is once written: the declaration's
    // login and logged-out rule, including the keys an existing table
    // keeps that this command did not give.
    let mut shown = session.clone();
    if let Some(effective) = effective {
        shown.login = effective.login;
        shown.logged_out = effective.logged_out;
    }
    let secret_names: Vec<SecretName> = secrets.keys().cloned().collect();

    if !args.dry_run {
        let stored = session.clone();
        let changed = name.clone();
        let declaration = has_declaration.then_some(keys);
        ctx.mutate(move |ctx| {
            ctx.write(move |conn| {
                store::create(conn, &stored)?;
                for (secret, value) in &secrets {
                    if let Err(e) = store::set_secret(conn, &stored.name, secret, value, now) {
                        // Whole or not at all: no session with half its secrets.
                        let _ = store::remove(conn, &stored.name);
                        return Err(e);
                    }
                }
                Ok(())
            })?
            .map_err(|e| store_error(&e))?;
            let saved =
                declaration.map_or(Ok(()), |keys| declare_session_keys(ctx, &changed, &keys));
            if saved.is_err() {
                // The row is rolled back so a retry starts clean.
                let gone = changed.clone();
                let _ = ctx.write(move |conn| store::remove(conn, &gone));
            }
            ctx.changed(Some(&changed));
            saved
        })
        .await?;
    }
    Ok(
        Reply::new(written(&shown, &secret_names, !args.dry_run)).next(CommandLine::with_classed(
            "teapot sessions show {}",
            &[(ArgClass::Filter, &name)],
        )),
    )
}

// ---- list and show ----------------------------------------------------------------

fn list(ctx: &impl SessionHost) -> Result<Reply<Vec<SessionRow>>, CommandError> {
    let sessions = declared(&load_config(ctx)?)?;
    let conn = reader(ctx)?;
    let rows = store::list(&conn)
        .map_err(|e| store_error(&e))?
        .into_iter()
        .map(|s| {
            let declared = sessions.get(&s.name);
            // bn-2ted: a running engine pauses in memory first.
            let state = ctx.live_state(&s.name).unwrap_or(s.state);
            let (paused_reason, evidence) = match &state {
                SessionState::Active => (None, Vec::new()),
                SessionState::Paused { reason, evidence } => (
                    Some(reason.clone()),
                    evidence.iter().map(|f| f.0).collect::<Vec<_>>(),
                ),
            };
            let logged_out_at = match &state {
                SessionState::Paused { evidence, .. } => evidence
                    .first()
                    .map(|flow| store::flow_sent_at(&conn, *flow))
                    .transpose()
                    .map_err(|e| store_error(&e))?
                    .flatten()
                    .map(time_text),
                SessionState::Active => None,
            };
            Ok(SessionRow {
                default: sessions.default.as_deref() == Some(s.name.as_str()),
                name: s.name.to_string(),
                state: state.as_str().to_owned(),
                cookies: s.cookies as u64,
                sends: if s.origins.is_empty() {
                    COOKIES_ONLY
                } else {
                    TO_ORIGINS
                }
                .to_owned(),
                origins: s.origins.iter().map(ToString::to_string).collect(),
                headers: s.headers.len() as u64,
                secrets: s.secrets.len() as u64,
                login: declared.and_then(|d| d.login.clone()),
                rule: declared.and_then(|d| d.logged_out.clone()),
                last_used: s.last_used_at.map(time_text),
                logged_out_at,
                evidence,
                paused_reason,
            })
        })
        .collect::<Result<Vec<_>, CommandError>>()?;
    // A runnable next step: the first session, or how to make one.
    let next = rows.first().map_or_else(
        || CommandLine::fixed("teapot sessions create --help"),
        |row| {
            CommandLine::with_classed("teapot sessions show {}", &[(ArgClass::Filter, &row.name)])
        },
    );
    let advice = logged_out_advice(&rows);
    let mut reply = Reply::new(rows);
    for note in advice {
        reply = reply.advise(note);
    }
    // bn-slr6: a `default = "anon"` from before `sessions use` refused it.
    if sessions
        .default
        .as_deref()
        .is_some_and(teapot_store::config::sessions::is_anon_default)
    {
        reply = reply.advise(
            teapot_api::registry::Advice::new(
                teapot_api::registry::AdviceLevel::Warn,
                "default-anon",
                "config.toml has `[sessions] default = \"anon\"`: anon is not a session, so it is treated as no default and a send names its session with --session; `teapot sessions use --none` removes the line",
            )
            .with_command("teapot sessions use --none"),
        );
    }
    Ok(reply.next(next))
}

/// bn-2ted: the warning for a logged-out (paused) session: since when, the
/// flows that showed it, and the command that logs it in again.
fn logged_out_notice(
    name: &str,
    at: Option<&str>,
    evidence: &[u64],
) -> teapot_api::registry::Advice {
    let when = at.map_or_else(String::new, |at| format!(" since {at}"));
    let flows = if evidence.is_empty() {
        String::new()
    } else {
        let ids: Vec<String> = evidence.iter().map(ToString::to_string).collect();
        format!(" (flow {})", ids.join(", "))
    };
    let capture = CommandLine::with_classed(
        "teapot sessions capture {} --wait --replace",
        &[(ArgClass::Filter, &name)],
    );
    teapot_api::registry::Advice::new(
        teapot_api::registry::AdviceLevel::Warn,
        "session-logged-out",
        format!(
            "session {name} is logged out{when}{flows} and its sends are refused; log in again \
             with `{capture}`"
        ),
    )
    .with_command(capture)
}

/// bn-2ted: when the session a job sent as (`name`) is logged out now
/// (paused), the warning `sessions list` gives for it; `None` when it is
/// active, gone, or cannot be read (the job's own result stands).
pub(crate) fn logged_out_now(
    ctx: &impl SessionHost,
    name: &str,
) -> Option<teapot_api::registry::Advice> {
    let name = SessionName::new(name).ok()?;
    let conn = reader(ctx).ok()?;
    let state = match ctx.live_state(&name) {
        Some(state) => state,
        None => store::load(&conn, &name).ok()??.state,
    };
    let SessionState::Paused { evidence, .. } = state else {
        return None;
    };
    let at = evidence
        .first()
        .and_then(|flow| store::flow_sent_at(&conn, *flow).ok().flatten())
        .map(time_text);
    let ids: Vec<u64> = evidence.iter().map(|f| f.0).collect();
    Some(logged_out_notice(name.as_str(), at.as_deref(), &ids))
}

/// bn-2ted: what `sessions list` says about logins: each logged-out
/// (paused) session with the command that logs it in again, and the
/// sessions no logged-out rule watches.
fn logged_out_advice(rows: &[SessionRow]) -> Vec<teapot_api::registry::Advice> {
    use teapot_api::registry::{Advice, AdviceLevel};
    let mut out = Vec::new();
    for row in rows.iter().filter(|r| r.state == "paused") {
        out.push(logged_out_notice(
            &row.name,
            row.logged_out_at.as_deref(),
            &row.evidence,
        ));
    }
    let unwatched: Vec<&str> = rows
        .iter()
        .filter(|r| r.rule.is_none())
        .map(|r| r.name.as_str())
        .collect();
    if let Some(first) = unwatched.first() {
        let check = CommandLine::with_classed(
            "teapot sessions check {} --save",
            &[(ArgClass::Filter, first)],
        );
        out.push(
            Advice::new(
                AdviceLevel::Info,
                "logged-out-not-detected",
                format!(
                    "no logged-out rule for {}: teapot cannot tell when their login stops \
                     holding, so they are never marked logged out; while a session is logged \
                     in, `{check}` proposes a rule and saves it",
                    unwatched.join(", ")
                ),
            )
            .with_command(check),
        );
    }
    out
}

/// bn-k64x: the way back from a pause, after the person has dealt with the
/// reason: resume it, or log in again.
fn paused_advice<T>(reply: Reply<T>, name: &SessionName) -> Reply<T> {
    reply
        .advise(
            teapot_api::registry::Advice::new(
                teapot_api::registry::AdviceLevel::Warn,
                "session-paused",
                format!(
                    "session {name} is paused: its sends are refused; resume it once the reason is dealt with, or log in again"
                ),
            )
            .with_command(CommandLine::with_classed("teapot sessions resume {}", &[(ArgClass::Filter, &name)])),
        )
        .next(CommandLine::with_classed("teapot sessions resume {}", &[(ArgClass::Filter, &name)]))
        .next(CommandLine::with_classed("teapot sessions capture {} --wait --replace", &[(ArgClass::Filter, &name)]))
}

fn clearance_hosts(ctx: &impl SessionHost, conn: &Connection) -> Result<Vec<String>, CommandError> {
    teapot_store::clearances::hosts(conn, ctx.clock().now_utc())
        .map_err(|error| CommandError::system("clearance-store", error.to_string()))
}

fn show(
    ctx: &impl SessionHost,
    args: &SessionsShowArgs,
) -> Result<Reply<SessionInfo>, CommandError> {
    let name = session_name(&args.name)?;
    let sessions = declared(&load_config(ctx)?)?;
    let conn = reader(ctx)?;
    let session = load_session(&conn, &name, &sessions)?;
    let secret_names = store::secret_names(&conn, &name).map_err(|e| store_error(&e))?;
    let values = if args.values {
        let mut secrets = Vec::new();
        for secret in &secret_names {
            if let Some(value) = store::secret(&conn, &name, secret).map_err(|e| store_error(&e))? {
                secrets.push(NamedValue {
                    name: secret.to_string(),
                    value: value.expose_secret().to_owned(),
                });
            }
        }
        Some(SessionValues {
            sensitive: true,
            cookies: session
                .jar
                .iter()
                .map(|c| CookieValue {
                    name: c.name.clone(),
                    domain: c.domain.clone(),
                    value: c.value.expose_secret().to_owned(),
                })
                .collect(),
            headers: session
                .headers()
                .iter()
                .map(|h| NamedValue {
                    name: h.name().to_owned(),
                    value: h.value().expose_secret().to_owned(),
                })
                .collect(),
            secrets,
        })
    } else {
        None
    };
    let (state, paused_reason, paused_evidence) = match &session.state {
        SessionState::Active => ("active", None, Vec::new()),
        // bn-1upj: the evidence flow IDs too, for the TUI's Sessions view.
        SessionState::Paused { reason, evidence } => (
            "paused",
            Some(reason.clone()),
            evidence.iter().map(|f| f.0).collect(),
        ),
    };
    let info = SessionInfo {
        name: name.to_string(),
        default: sessions.default.as_deref() == Some(name.as_str()),
        state: state.to_owned(),
        paused_reason,
        paused_evidence,
        sends: sends(&session).to_owned(),
        origins: origin_texts(&session),
        cookies: session
            .jar
            .iter()
            .map(|c| CookieInfo {
                name: c.name.clone(),
                domain: c.domain.clone(),
                host_only: c.host_only,
                path: c.path.clone(),
                expires: c.expires.map(time_text),
                secure: c.secure,
                http_only: c.http_only,
            })
            .collect(),
        headers: session
            .headers()
            .iter()
            .map(|h| h.name().to_owned())
            .collect(),
        secrets: secret_names.iter().map(ToString::to_string).collect(),
        clearances: Some(clearance_hosts(ctx, &conn)?),
        csrf_tokens: session.csrf.len() as u64,
        login: session.login.as_ref().map(ToString::to_string),
        logged_out: session.logged_out.as_ref().map(|r| r.as_str().to_owned()),
        logins: session.login_generation,
        created_at: time_text(session.created_at),
        last_used_at: session.last_used_at.map(time_text),
        values,
    };
    let paused = matches!(session.state, SessionState::Paused { .. });
    let mut reply = Reply::new(info);
    if paused {
        reply = paused_advice(reply, &name);
    }
    if args.values {
        reply = reply.advise(teapot_api::registry::Advice::new(
            teapot_api::registry::AdviceLevel::Warn,
            "sensitive-output",
            "this output holds credential values: keep it out of reports, tickets and chats",
        ));
    }
    if !paused {
        reply = reply.next("teapot sessions list");
    }
    Ok(reply)
}

// ---- set ------------------------------------------------------------------------------

fn change_origins(
    session: &mut Session,
    replace: Vec<OriginPattern>,
    add: Vec<OriginPattern>,
    remove: &[OriginPattern],
) -> Result<(), CommandError> {
    let name = &session.name;
    let mut origins: Vec<OriginPattern> = if replace.is_empty() {
        session.origins().to_vec()
    } else {
        replace
    };
    origins.extend(add);
    for gone in remove {
        let before = origins.len();
        origins.retain(|o| o != gone);
        if origins.len() == before {
            return Err(CommandError::usage(
                "no-such-origin",
                format!("session {name} has no origin {gone}"),
            )
            .with_fix(CommandLine::with_classed(
                "teapot sessions show {}",
                &[(ArgClass::Filter, &name)],
            )));
        }
    }
    session.set_origins(origins).map_err(|e| session_error(&e))
}

/// `sessions set` with no change named is refused.
fn something_to_change(args: &SessionsSetArgs, edits_origins: bool) -> Result<(), CommandError> {
    if edits_origins || args.login.is_some() || args.logged_out.is_some() || args.identity.is_some()
    {
        return Ok(());
    }
    Err(CommandError::usage(
        "nothing-to-change",
        "name what to change: --origin, --add-origin, --remove-origin, --login, --logged-out or --identity",
    )
    .with_fix("teapot sessions set --help"))
}

/// `--identity a,b,c` (or `none`): the values, trimmed, each checked
/// (`teapot_store::config::sessions::check_identity`). An error names a
/// position, never a value.
fn identity_list(text: &str) -> Result<Vec<String>, CommandError> {
    if text.trim() == NONE_WORD {
        return Ok(Vec::new());
    }
    let values: Vec<String> = text
        .split(',')
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .collect();
    if values.is_empty() {
        return Err(CommandError::usage(
            "invalid-session",
            "--identity takes values separated by commas, or `none`",
        ));
    }
    teapot_store::config::sessions::check_identity(&values).map_err(|e| session_error(&e))?;
    Ok(values)
}

// bn-3o32: the command lines are typed `CommandLine`s, which takes lines.
#[allow(clippy::too_many_lines)]
async fn set(
    ctx: &impl SessionHost,
    args: &SessionsSetArgs,
) -> Result<Reply<SessionWritten>, CommandError> {
    let name = session_name(&args.name)?;
    let replace = parse_origins(&args.origin)?;
    let add = parse_origins(&args.add_origin)?;
    let remove = parse_origins(&args.remove_origin)?;
    let edits_origins = !(replace.is_empty() && add.is_empty() && remove.is_empty());
    something_to_change(args, edits_origins)?;
    let config = load_config(ctx)?;
    let sessions = declared(&config)?;
    let conn = reader(ctx)?;
    let mut session = load_session(&conn, &name, &sessions)?;
    let secret_names = store::secret_names(&conn, &name).map_err(|e| store_error(&e))?;
    drop(conn);

    let previous_origins = session.origins().to_vec();
    change_origins(&mut session, replace, add, &remove)?;
    let holds_values = !session.headers().is_empty() || !secret_names.is_empty();
    if edits_origins && holds_values && session.origins().is_empty() {
        return Err(no_origin_for_values(
            name.as_str(),
            if session.headers().is_empty() {
                "secrets"
            } else {
                "headers"
            },
            CommandLine::fixed("teapot sessions set --help"),
        ));
    }
    if let Some(login) = &args.login {
        session.login = (login != NONE_WORD)
            .then(|| MacroName::new(login))
            .transpose()
            .map_err(|e| session_error(&e))?;
    }
    if let Some(rule) = &args.logged_out {
        session.logged_out = (rule != NONE_WORD)
            .then(|| checked_rule(rule))
            .transpose()?;
    }
    // bn-28z2: who the session is, checked; never echoed.
    let identity = args.identity.as_deref().map(identity_list).transpose()?;

    if !args.dry_run {
        let login = args
            .login
            .is_some()
            .then(|| session.login.as_ref().map(ToString::to_string));
        let logged_out = args.logged_out.is_some().then(|| {
            session
                .logged_out
                .as_ref()
                .map(|rule| rule.as_str().to_owned())
        });
        let changed = name.clone();
        let to = session.origins().to_vec();
        ctx.mutate(move |ctx| {
            if edits_origins {
                let gone = changed.clone();
                ctx.write(move |conn| {
                    let mut stored = store::load(conn, &gone)
                        .map_err(|e| store_error(&e))?
                        .ok_or_else(|| no_such_session(gone.as_str()))?;
                    if stored.origins() != previous_origins {
                        return Err(origins_changed(&gone));
                    }
                    stored.set_origins(to).map_err(|e| session_error(&e))?;
                    store::save(conn, &stored).map_err(|e| store_error(&e))
                })??;
            }
            let saved = if login.is_some() || logged_out.is_some() || identity.is_some() {
                edit_declarations(ctx, |sessions| {
                    let mut table: Declared = sessions.get(&changed).cloned().unwrap_or_default();
                    if let Some(login) = login {
                        table.login = login;
                    }
                    if let Some(logged_out) = logged_out {
                        table.logged_out = logged_out;
                    }
                    if let Some(identity) = identity {
                        table.identity = identity;
                    }
                    if table == Declared::default() {
                        sessions.remove(&changed);
                    } else {
                        sessions.named.insert(changed.to_string(), table);
                    }
                    ((), true)
                })
            } else {
                Ok(())
            };
            if edits_origins || saved.is_ok() {
                ctx.changed(Some(&changed));
            }
            saved
        })
        .await?;
    }
    Ok(
        Reply::new(written(&session, &secret_names, !args.dry_run)).next(
            CommandLine::with_classed("teapot sessions show {}", &[(ArgClass::Filter, &name)]),
        ),
    )
}

// ---- use ------------------------------------------------------------------------------

async fn use_session(
    ctx: &impl SessionHost,
    args: &SessionsUseArgs,
) -> Result<Reply<DefaultChange>, CommandError> {
    let chosen = match (&args.name, args.none) {
        (Some(_), true) => {
            return Err(CommandError::usage(
                "conflicting-arguments",
                "name a session or pass --none, not both",
            )
            .with_fix("teapot sessions use --help"));
        }
        (None, false) => {
            return Err(CommandError::usage(
                "session-needed",
                "name the session to use, or pass --none (or `none`) for no default",
            )
            .with_fix("teapot sessions list"));
        }
        (None, true) => None,
        (Some(text), false) if text.eq_ignore_ascii_case("none") => None,
        (Some(text), false) => match SessionRef::parse(text).map_err(|e| {
            CommandError::usage("bad-session-name", e.to_string()).with_fix("teapot sessions list")
        })? {
            SessionRef::Anon => {
                return Err(CommandError::usage(
                    "default-anon",
                    "`anon` cannot be the default: a default that strips credentials from every send is a trap; pass `--session anon` on the command instead",
                )
                .with_fix("teapot sessions use --none"));
            }
            SessionRef::Named(name) => Some(name),
        },
    };
    if let Some(name) = &chosen {
        let conn = reader(ctx)?;
        if !store::exists(&conn, name).map_err(|e| store_error(&e))? {
            return Err(no_such_session(name.as_str()));
        }
    }
    let config = load_config(ctx)?;
    let previous = declared(&config)?.default;
    let now_default = chosen.as_ref().map(ToString::to_string);
    let changed = previous != now_default;
    let config_path = config.path().display().to_string();
    let previous = if changed && !args.dry_run {
        let requested = now_default.clone();
        ctx.mutate(move |ctx| {
            let previous = edit_declarations(ctx, |sessions| {
                let changed = sessions.default != requested;
                (std::mem::replace(&mut sessions.default, requested), changed)
            })?;
            ctx.changed(None);
            Ok(previous)
        })
        .await?
    } else {
        previous
    };
    let saved = previous != now_default && !args.dry_run;
    let reply = Reply::new(DefaultChange {
        default: now_default,
        previous,
        saved,
        config: config_path,
    });
    Ok(reply.next("teapot sessions list"))
}

// ---- remove ---------------------------------------------------------------------------

async fn remove(
    ctx: &impl SessionHost,
    args: &SessionsRemoveArgs,
) -> Result<Reply<SessionRemoved>, CommandError> {
    let name = session_name(&args.name)?;
    let config = load_config(ctx)?;
    let sessions = declared(&config)?;
    let conn = reader(ctx)?;
    let session = load_session(&conn, &name, &sessions)?;
    let secrets = store::secret_names(&conn, &name).map_err(|e| store_error(&e))?;
    drop(conn);

    let declaration = sessions.get(&name).is_some();
    let default_cleared = sessions.default.as_deref() == Some(name.as_str());
    let mut result = SessionRemoved {
        name: name.to_string(),
        dry_run: args.dry_run,
        cookies: session.jar.len() as u64,
        headers: session.headers().len() as u64,
        secrets: secrets.len() as u64,
        declaration_removed: declaration,
        default_cleared,
    };
    if args.dry_run {
        return Ok(Reply::new(result).next(CommandLine::with_classed(
            "teapot sessions remove {} --yes",
            &[(ArgClass::Filter, &name)],
        )));
    }
    let changed = name.clone();
    let (declaration, default_cleared) = ctx
        .mutate(move |ctx| {
            let gone = changed.clone();
            ctx.write(move |conn| store::remove(conn, &gone))?
                .map_err(|e| store_error(&e))?;
            let mut default_cleared = false;
            let saved = edit_declarations(ctx, |sessions| {
                let declaration = sessions.get(&changed).is_some();
                default_cleared = sessions.default.as_deref() == Some(changed.as_str());
                sessions.remove(&changed);
                if default_cleared {
                    sessions.default = None;
                }
                (
                    (declaration, default_cleared),
                    declaration || default_cleared,
                )
            });
            ctx.changed(Some(&changed));
            if default_cleared {
                ctx.changed(None);
            }
            saved
        })
        .await?;
    result.declaration_removed = declaration;
    result.default_cleared = default_cleared;
    Ok(Reply::new(result).next("teapot sessions list"))
}

// ---- resume (bn-k64x) -----------------------------------------------------------------

async fn resume(
    ctx: &impl SessionHost,
    args: &SessionsResumeArgs,
) -> Result<Reply<SessionResumed>, CommandError> {
    let name = session_name(&args.name)?;
    let sessions = declared(&load_config(ctx)?)?;
    let conn = reader(ctx)?;
    let session = load_session(&conn, &name, &sessions)?;
    drop(conn);
    let state = ctx.live_state(&name).unwrap_or(session.state);
    let (was_paused, reason, evidence) = match &state {
        SessionState::Active => (false, None, Vec::new()),
        SessionState::Paused { reason, evidence } => (
            true,
            Some(reason.clone()),
            evidence.iter().map(|f| f.0).collect(),
        ),
    };
    let mut result = SessionResumed {
        name: name.to_string(),
        dry_run: args.dry_run,
        was_paused,
        resumed: false,
        reason,
        evidence,
    };
    if was_paused && !args.dry_run {
        let changed = name.clone();
        ctx.mutate(move |ctx| ctx.make_active(&changed)).await?;
        result.resumed = true;
    }
    let text = result.text();
    let mut reply = Reply::new(result).advise(teapot_api::registry::Advice::new(
        teapot_api::registry::AdviceLevel::Info,
        if was_paused { "resumed" } else { "not-paused" },
        text,
    ));
    reply = if was_paused && args.dry_run {
        reply.next(CommandLine::with_classed(
            "teapot sessions resume {}",
            &[(ArgClass::Filter, &name)],
        ))
    } else {
        reply.next(CommandLine::with_classed(
            "teapot sessions check {}",
            &[(ArgClass::Filter, &name)],
        ))
    };
    Ok(reply)
}

// ---- Handlers ---------------------------------------------------------------------------

macro_rules! session_handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for SessionsCreate {
            async fn run(
                ctx: &$ctx,
                args: SessionsCreateArgs,
            ) -> Result<Reply<SessionWritten>, CommandError> {
                create(ctx, &args).await
            }
        }
        impl Handler<$ctx> for SessionsList {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<Vec<SessionRow>>, CommandError>> + Send {
                ready(list(ctx))
            }
        }
        impl Handler<$ctx> for SessionsShow {
            fn run(
                ctx: &$ctx,
                args: SessionsShowArgs,
            ) -> impl Future<Output = Result<Reply<SessionInfo>, CommandError>> + Send {
                ready(show(ctx, &args))
            }
        }
        impl Handler<$ctx> for SessionsSet {
            async fn run(
                ctx: &$ctx,
                args: SessionsSetArgs,
            ) -> Result<Reply<SessionWritten>, CommandError> {
                set(ctx, &args).await
            }
        }
        impl Handler<$ctx> for SessionsUse {
            async fn run(
                ctx: &$ctx,
                args: SessionsUseArgs,
            ) -> Result<Reply<DefaultChange>, CommandError> {
                use_session(ctx, &args).await
            }
        }
        impl Handler<$ctx> for SessionsRemove {
            async fn run(
                ctx: &$ctx,
                args: SessionsRemoveArgs,
            ) -> Result<Reply<SessionRemoved>, CommandError> {
                remove(ctx, &args).await
            }
        }
        // bn-k64x: sessions resume.
        impl Handler<$ctx> for SessionsResume {
            async fn run(
                ctx: &$ctx,
                args: SessionsResumeArgs,
            ) -> Result<Reply<SessionResumed>, CommandError> {
                resume(ctx, &args).await
            }
        }
    };
}

session_handlers!(Offline);
session_handlers!(EngineCtx);

#[cfg(test)]
mod tests {
    use teapot_store::project::ProjectDir;

    use super::*;

    #[test]
    fn the_sessions_that_log_in_with_a_macro_are_named_in_order() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("p");
        drop(ProjectDir::new(&root).acquire("test").expect("project"));
        std::fs::write(
            root.join(".teapot/config.toml"),
            "[sessions.bob]\nlogin = \"login\"\n\n[sessions.alice]\nlogin = \"login\"\n\n\
             [sessions.carol]\nlogin = \"other\"\n\n[sessions.dave]\n",
        )
        .expect("config");
        let ctx = Offline::new(Some(root));
        assert_eq!(using_macro(&ctx, "login").expect("read"), ["alice", "bob"]);
        assert_eq!(using_macro(&ctx, "other").expect("read"), ["carol"]);
        assert_eq!(
            using_macro(&ctx, "none").expect("read"),
            Vec::<String>::new()
        );
    }
}
