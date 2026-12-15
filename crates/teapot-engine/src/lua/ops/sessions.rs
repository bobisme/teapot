//! `t.sessions` in the engine (plan 8.2; bn-1vwh).
//!
//! Two parts:
//!
//! - [`SessionsAccess`]: what a HOOK reads, [`teapot_lua::access::SessionView`]
//!   over the engine's [`Sessions`]: names, states, origins, cookie and
//!   header names, from memory, no waiting, never a value, no secret names
//!   (they live in the project database and a hook may not wait).
//! - [`run`]: the check state's `list`, `get` and `check`, on the job's
//!   task.
//!
//! # Values
//!
//! The one place a credential value is handed to a script. A value is read
//! only for `Get { values: true }`, which only the check state can ask for
//! (a hook's `get` raises before anything is sent here), and so only from
//! a script the trust rules let run (an untrusted project script is not
//! loaded, so it has no command and no job). Before any value leaves this
//! module the read is counted ([`Lua::session_value_reads`]) and written to
//! the audit log as [`VALUES_COMMAND`], with the script, the session and
//! the NAMES read, never a value. If the audit row cannot be written the
//! values are not given (`audit-unavailable`): a read nobody can see is not
//! made. Every value is a `Secret` until `teapot_lua::api::sessions` puts it
//! into Lua as a plain string; nothing here prints, logs or serializes one.
//!
//! **Gap (said in the report):** the engine has no redactor that masks
//! known secret values in `t.log` lines or command results (the log text
//! is only escaped, `obs::mask`); once a script holds a value, what it logs
//! or returns is the author's responsibility, and the REFERENCE text says so.
//!
//! # `check`
//!
//! `t.sessions.check(name)` calls the engine's logged-out probe,
//! `crate::sessions::logged_out::check` (bn-2pcb), through [`probe`]: the
//! session's last good page as the session and as `anon` (2 units), the
//! verdict `logged-in`, `logged-out` or `unknown`. An unknown session is
//! `session-unknown`, as for a send; a refusal before sending (no probe URL
//! yet, scope, the pass, a stop) is raised with the command's reason.
//!
//! Owner: bn-1vwh.

use std::fmt::Write as _;
use std::sync::OnceLock;

use serde_json::json;
use teapot_api::registry::{
    AuditRecord, AuditSink as _, Client, ClientKind, Confirmation, Destructive, Exit,
};
use teapot_core::session::{Session, SessionName};
use teapot_lua::access::{CookieInfo, NamedInfo, SessionInfo, SessionView};
use teapot_lua::ops::{JobId, OpError, OpResult, OpValue, SessionCheck, SessionsOp};
use teapot_store::sessions as stored;
use time::OffsetDateTime;

use crate::clock::SharedClock;
use crate::commands::flows::Settle as _;
use crate::engine::EngineCtx;
use crate::sessions::{SessionSendError, Sessions};
use teapot_api::registry::CommandError;

/// The audit row of a read of session values: script, session and names.
pub const VALUES_COMMAND: &str = "lua.sessions.values";

/// The audit reason of that row.
pub const VALUES_REASON: &str = "values-read";

/// The script name a read without one is recorded under (`lua eval`).
pub const UNNAMED: &str = "eval";

/// What a hook reads of the sessions (module docs). Bound once, in
/// `Lua::attach`; before that the list is empty.
#[derive(Debug, Default)]
pub struct SessionsAccess {
    bound: OnceLock<(Sessions, SharedClock)>,
}

impl SessionsAccess {
    /// Reads `sessions` from now on (once; later calls are ignored).
    pub fn bind(&self, sessions: Sessions, clock: SharedClock) {
        let _ = self.bound.set((sessions, clock));
    }
}

impl SessionView for SessionsAccess {
    fn list(&self) -> Vec<SessionInfo> {
        let Some((sessions, clock)) = self.bound.get() else {
            return Vec::new();
        };
        let now = clock.now_utc();
        sessions
            .names()
            .iter()
            .filter_map(|name| sessions.with(name, |s| describe(s, now, false)))
            .collect()
    }

    fn get(&self, name: &str) -> Option<SessionInfo> {
        let (sessions, clock) = self.bound.get()?;
        let name = SessionName::new(name).ok()?;
        let now = clock.now_utc();
        sessions.with(&name, |s| describe(s, now, false))
    }
}

/// `session` as a script sees it. `values` puts the cookie and header
/// values in; secrets are filled in by the caller (they are in the store).
#[must_use]
pub fn describe(session: &Session, now: OffsetDateTime, values: bool) -> SessionInfo {
    let (state, reason, evidence) = match &session.state {
        teapot_core::session::SessionState::Active => ("active".to_owned(), None, Vec::new()),
        teapot_core::session::SessionState::Paused { reason, evidence } => (
            "paused".to_owned(),
            Some(reason.clone()),
            evidence.iter().map(|f| f.0).collect(),
        ),
    };
    SessionInfo {
        name: session.name.as_str().to_owned(),
        state,
        reason,
        evidence,
        origins: session.origins().iter().map(ToString::to_string).collect(),
        cookies: session
            .jar
            .iter()
            .filter(|c| !c.is_expired(now))
            .map(|c| CookieInfo {
                name: c.name.clone(),
                domain: c.domain.clone(),
                path: c.path.clone(),
                host_only: c.host_only,
                secure: c.secure,
                http_only: c.http_only,
                expires: c.expires.map(OffsetDateTime::unix_timestamp),
                value: values.then(|| c.value.clone()),
            })
            .collect(),
        headers: session
            .headers()
            .iter()
            .map(|h| NamedInfo {
                name: h.name().to_owned(),
                value: values.then(|| h.value().clone()),
            })
            .collect(),
        secrets: None,
    }
}

fn error(code: i32, reason: &str, message: impl Into<String>) -> OpError {
    OpError {
        code,
        reason: reason.to_owned(),
        message: message.into(),
        fix: None,
    }
}

fn op_error(error: &CommandError) -> OpError {
    OpError {
        code: i32::from(error.exit().code()),
        reason: error.reason().to_owned(),
        message: error.message().to_owned(),
        fix: super::fix_text(error),
    }
}

/// Runs one `t.sessions` operation of the check state.
///
/// # Errors
///
/// `session-unknown` for `check` of a session that does not exist, an
/// unreadable store, `audit-unavailable` when the row of a values read
/// cannot be written (no value is given then), or not-available without an
/// engine.
pub async fn run(engine: Option<&EngineCtx>, job: JobId, op: SessionsOp) -> OpResult {
    let Some(engine) = engine else {
        return Err(error(
            1,
            "not-available",
            "t.sessions needs a running engine",
        ));
    };
    match op {
        SessionsOp::List => list(engine).await,
        SessionsOp::Get {
            name,
            values,
            script,
        } => get(engine, &name, values, script.as_deref()).await,
        SessionsOp::Check { name, script } => {
            check(engine, &name, job, script.as_deref().unwrap_or(UNNAMED)).await
        }
        _ => Err(error(1, "not-available", "not a sessions operation")),
    }
}

/// The secret names of `session` (and, with `values`, their values), read
/// from the project the way `sessions show` does.
fn secrets(
    engine: &EngineCtx,
    name: &SessionName,
    values: bool,
) -> Result<Vec<NamedInfo>, OpError> {
    let unreadable = |e: &dyn std::fmt::Display| {
        error(
            2,
            "store-unreadable",
            format!("the sessions' secrets could not be read: {e}"),
        )
    };
    let conn = teapot_store::open::open_read(&engine.project).map_err(|e| unreadable(&e))?;
    let names = stored::secret_names(&conn, name).map_err(|e| unreadable(&e))?;
    names
        .into_iter()
        .map(|secret_name| {
            let value = if values {
                stored::secret(&conn, name, &secret_name).map_err(|e| unreadable(&e))?
            } else {
                None
            };
            Ok(NamedInfo {
                name: secret_name.as_str().to_owned(),
                value,
            })
        })
        .collect()
}

async fn list(engine: &EngineCtx) -> OpResult {
    engine.settled().await;
    let sessions = engine.sessions.sessions();
    let now = engine.clock.now_utc();
    let mut out = Vec::new();
    for name in sessions.names() {
        let Some(mut info) = sessions.with(&name, |s| describe(s, now, false)) else {
            continue;
        };
        info.secrets = Some(secrets(engine, &name, false)?);
        out.push(info);
    }
    Ok(OpValue::SessionList(out))
}

async fn get(engine: &EngineCtx, name: &str, values: bool, script: Option<&str>) -> OpResult {
    engine.settled().await;
    let Ok(session_name) = SessionName::new(name) else {
        return Ok(OpValue::Session(None));
    };
    let now = engine.clock.now_utc();
    let Some(mut info) = engine
        .sessions
        .sessions()
        .with(&session_name, |s| describe(s, now, values))
    else {
        return Ok(OpValue::Session(None));
    };
    info.secrets = Some(secrets(engine, &session_name, values)?);
    if values {
        // Counted and audited before the values leave (module docs).
        record_values_read(engine, script.unwrap_or(UNNAMED), &info)?;
    } else {
        debug_assert!(info.cookies.iter().all(|c| c.value.is_none()));
    }
    Ok(OpValue::Session(Some(Box::new(info))))
}

/// Counts a values read and writes its audit row: names only.
fn record_values_read(engine: &EngineCtx, script: &str, info: &SessionInfo) -> Result<(), OpError> {
    let names = |list: &[NamedInfo]| list.iter().map(|n| n.name.clone()).collect::<Vec<_>>();
    let record = AuditRecord {
        at: engine.clock.now_utc(),
        command: VALUES_COMMAND.to_owned(),
        client: Client {
            kind: ClientKind::Lua,
            id: Some(format!("script:{script}")),
        },
        args: json!({
            "script": script,
            "session": info.name,
            "cookies": info.cookies.iter().map(|c| c.name.clone()).collect::<Vec<_>>(),
            "headers": names(&info.headers),
            "secrets": info.secrets.as_deref().map_or_else(Vec::new, names),
        }),
        destructive: Destructive::Reversible,
        confirmation: Confirmation::None,
        pass: crate::policy_lock::pass_in_force(&engine.gate),
        exit: Exit::Success,
        reason: Some(VALUES_REASON.to_owned()),
    };
    crate::commands::projects::EngineAudit::new(engine.capture.clone())
        .write(&record)
        .map_err(|e| {
            tracing::warn!(error = %e, "t.sessions: the audit row of a values read was not written; no values were given");
            error(
                2,
                "audit-unavailable",
                "the audit log did not take the row of this read of session values, so no values were given",
            )
        })?;
    engine.lua.count_session_value_read();
    tracing::info!(
        script,
        session = %info.name,
        "t.sessions: a script read session values (names are in the audit log)"
    );
    Ok(())
}

async fn check(engine: &EngineCtx, name: &str, job: JobId, script: &str) -> OpResult {
    let known = SessionName::new(name)
        .ok()
        .filter(|n| engine.sessions.sessions().with(n, |_| ()).is_some());
    let Some(session) = known else {
        return Err(op_error(&CommandError::from(&SessionSendError::Unknown(
            teapot_core::redact::cut_for_message(name, 64),
        ))));
    };
    probe(engine, &session, job, script)
        .await
        .map(OpValue::SessionCheck)
}

/// The engine's logged-out probe (`crate::sessions::logged_out::check`,
/// bn-2pcb), as `teapot sessions check NAME` runs it with no `--url`: the
/// session's last good page, 2 units, origin `script`. A refusal before
/// sending (no probe URL yet, scope, the pass, a stop) is raised with the
/// command's reason and fix; nothing is spent then. bn-k64x: both probes
/// are the job's work (its stop path, `flows.job`) and tagged
/// `script:<name>`, as `t.http.send` flows are.
async fn probe(
    engine: &EngineCtx,
    session: &SessionName,
    job: JobId,
    script: &str,
) -> Result<SessionCheck, OpError> {
    let cx = asupersync::Cx::current().ok_or_else(|| {
        error(
            1,
            "not-available",
            "t.sessions.check has no runtime context",
        )
    })?;
    let mut probe = crate::sessions::logged_out::Probe::new(session.as_str(), None);
    probe.origin = teapot_core::flow::Origin::Script;
    probe.job = Some(crate::lua::runner::stop_job(job));
    probe.tags = vec![format!("{}{script}", super::http::SCRIPT_TAG_PREFIX)];
    let checked = crate::sessions::logged_out::check(&cx, &engine.sessions, &probe)
        .await
        .map_err(|e| op_error(&e))?;
    let verdict = checked
        .state
        .clone()
        .unwrap_or_else(|| "unknown".to_owned());
    let message = match (verdict.as_str(), checked.reason.as_deref()) {
        ("logged-out", _) => format!(
            "session {session} is logged out: the answer to {} matched `{}`",
            checked.url,
            checked.matched.as_deref().unwrap_or_default()
        ),
        ("logged-in", _) => format!(
            "session {session} is logged in: the answer to {} did not match `{}`",
            checked.url,
            checked.rule.as_deref().unwrap_or_default()
        ),
        (_, reason) => {
            let mut text = format!(
                "the state of session {session} is unknown ({}) at {}",
                reason.unwrap_or("probe-failed"),
                checked.url
            );
            if let Some(rule) = &checked.proposed {
                let _ = write!(
                    text,
                    "; proposed rule `{rule}` (`teapot sessions check {} --save` writes it)",
                    teapot_api::shell::word(session.as_str())
                );
            } else if let Some(why) = &checked.why {
                let _ = write!(text, "; {why}");
            }
            text
        }
    };
    Ok(SessionCheck {
        verdict,
        message,
        flow: checked.session_flow.map(teapot_core::flow::FlowId),
    })
}
