//! What the Sessions view's workers ask the engine, and what they leave in
//! the inbox. Every read and every action is one registry command through
//! the command client; nothing here reads the store, and no call asks for a
//! value (`sessions show` is always sent without `--values`).

use serde_json::{Value, json};
use teapot_api::commands::authz_compare::{AuthzCompareArgs, Methods};
use teapot_api::commands::authz_matrix::{AuthzMatrix, AuthzMatrixArgs};
use teapot_api::commands::macros::{MacroRow, MacroShown, StepView};
use teapot_api::commands::sessions::{SessionInfo, SessionRow};
use teapot_api::registry::{CommandError, Envelope};

use super::{MATRIX_PAGE, MAX_MACROS, MAX_SESSIONS, MAX_SHOWN_PAUSED, MAX_STEPS};
use crate::app::client::{Call, SharedClient};

/// One session as the view holds it: its `sessions list` row and, for a
/// paused one, what `sessions show` said of the pause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SessionItem {
    pub row: SessionRow,
    /// Why it is paused (`sessions show`).
    pub reason: Option<String>,
    /// The flows that showed it (`sessions show`).
    pub evidence: Vec<u64>,
    /// Why `sessions show` could not be read for it.
    pub detail_problem: Option<String>,
}

/// A page of the matrix as a worker read it.
#[derive(Debug)]
pub(super) struct MatrixPage {
    /// The read it answers (a newer read makes it stale).
    pub generation: u64,
    /// A later page, appended to what is held.
    pub append: bool,
    pub result: Result<(AuthzMatrix, Vec<String>), String>,
}

/// What a command a key started was about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DoneKind {
    Check(String),
    Use(String),
    Resume(String),
    CompareDry {
        sessions: Vec<String>,
        filter: Option<String>,
        reference: Option<String>,
    },
    CompareRun,
    MacroAsk {
        name: String,
        session: Option<String>,
    },
    MacroRun(String),
}

/// A command a key started, and the registry's answer.
#[derive(Debug)]
pub(super) struct Done {
    pub kind: DoneKind,
    pub command: &'static str,
    /// The call, kept so a scope refusal can send it again (bn-e3up).
    pub call: Call,
    pub result: Result<Envelope, CommandError>,
}

/// What the workers left for `ARRIVED`.
#[derive(Debug, Default)]
pub(super) struct Inbox {
    pub sessions: Option<Result<Vec<SessionItem>, String>>,
    pub matrix: Option<MatrixPage>,
    pub macros: Option<Result<Vec<MacroRow>, String>>,
    pub steps: Option<(String, Result<Vec<StepView>, String>)>,
    pub done: Vec<Done>,
    /// The sessions the compare dialog chose, and the reference session it
    /// chose (`None`: each flow's own session).
    pub chosen: Option<(Vec<String>, Option<String>)>,
    /// bn-29ty: the session the macro dialog chose (`anon`, `none` or a name).
    pub macro_as: Option<String>,
    /// The ids of the running `authz compare` jobs.
    pub jobs: Option<Result<Vec<u64>, String>>,
}

/// A refusal in words: what was asked, the message, the reason code and
/// the fix (as the CLI prints them).
pub(super) fn refusal(command: &str, error: &CommandError) -> String {
    let words = command.replace('.', " ");
    let mut text = format!("{words}: {} ({})", error.message(), error.reason());
    if let Some(fix) = error.fix() {
        text.push_str(" - fix: ");
        text.push_str(fix);
    }
    text
}

/// The rows of a list command: the array itself, or the array under `key`.
fn rows_value(value: Value, key: &str) -> Value {
    match value {
        Value::Object(mut map) if map.contains_key(key) => map.remove(key).unwrap_or(Value::Null),
        other => other,
    }
}

fn ask(client: &SharedClient, command: &'static str, args: Value) -> Result<Envelope, String> {
    client
        .call(&Call::new(command, args))
        .map_err(|e| refusal(command, &e))
}

fn odd(command: &str, e: &serde_json::Error) -> String {
    format!("{} answered something else: {e}", command.replace('.', " "))
}

/// `sessions list`, then `sessions show NAME` (no values) for each paused
/// session, at most [`MAX_SHOWN_PAUSED`] of them.
pub(super) fn read_sessions(client: &SharedClient) -> Result<Vec<SessionItem>, String> {
    let envelope = ask(client, "sessions.list", json!({}))?;
    let rows: Vec<SessionRow> =
        teapot_api::registry::from_wire(rows_value(envelope.value, "sessions"))
            .map_err(|e| odd("sessions.list", &e))?;
    let mut shown = 0;
    let mut items = Vec::new();
    for row in rows.into_iter().take(MAX_SESSIONS) {
        let mut item = SessionItem {
            row,
            reason: None,
            evidence: Vec::new(),
            detail_problem: None,
        };
        if item.row.state == "paused" && shown < MAX_SHOWN_PAUSED {
            shown += 1;
            // Never `--values`: the view has no way to ask for them.
            match ask(client, "sessions.show", json!({ "name": item.row.name })) {
                Ok(envelope) => {
                    match teapot_api::registry::from_wire::<SessionInfo>(envelope.value) {
                        Ok(info) => {
                            item.reason = info.paused_reason;
                            item.evidence = info.paused_evidence;
                        }
                        Err(e) => item.detail_problem = Some(odd("sessions.show", &e)),
                    }
                }
                Err(why) => item.detail_problem = Some(why),
            }
        }
        items.push(item);
    }
    Ok(items)
}

/// One page of `authz matrix` (`--limit` [`MATRIX_PAGE`]), with the
/// envelope's advice (the empty matrix's `authz compare ...`).
pub(super) fn read_matrix(
    client: &SharedClient,
    surprising: bool,
    after: Option<String>,
) -> Result<(AuthzMatrix, Vec<String>), String> {
    let args = AuthzMatrixArgs {
        surprising,
        limit: MATRIX_PAGE,
        after,
        ..AuthzMatrixArgs::default()
    };
    let value = serde_json::to_value(&args).map_err(|e| e.to_string())?;
    let envelope = ask(client, "authz.matrix", value)?;
    let advice = envelope.advice.iter().map(|a| a.message.clone()).collect();
    let matrix: AuthzMatrix =
        teapot_api::registry::from_wire(envelope.value).map_err(|e| odd("authz.matrix", &e))?;
    Ok((matrix, advice))
}

/// `macros list`, at most [`MAX_MACROS`] rows.
pub(super) fn read_macros(client: &SharedClient) -> Result<Vec<MacroRow>, String> {
    let envelope = ask(client, "macros.list", json!({}))?;
    let mut rows: Vec<MacroRow> =
        teapot_api::registry::from_wire(rows_value(envelope.value, "macros"))
            .map_err(|e| odd("macros.list", &e))?;
    rows.truncate(MAX_MACROS);
    Ok(rows)
}

/// `macros show NAME`'s steps, at most [`MAX_STEPS`].
pub(super) fn read_steps(client: &SharedClient, name: &str) -> Result<Vec<StepView>, String> {
    let envelope = ask(client, "macros.show", json!({ "name": name }))?;
    let mut shown: MacroShown =
        teapot_api::registry::from_wire(envelope.value).map_err(|e| odd("macros.show", &e))?;
    shown.steps.truncate(MAX_STEPS);
    Ok(shown.steps)
}

/// The ids of the running `authz compare` jobs (`jobs list`).
pub(super) fn read_jobs(client: &SharedClient) -> Result<Vec<u64>, String> {
    let envelope = ask(
        client,
        "jobs.list",
        json!({"state": "running", "kind": teapot_api::commands::authz_compare::JOB_KIND}),
    )?;
    let rows = rows_value(envelope.value, "jobs");
    let ids = rows.as_array().map_or_default(|rows| {
        rows.iter()
            .filter_map(|r| r.get("id").and_then(Value::as_u64))
            .collect()
    });
    Ok(ids)
}

/// The arguments of `authz compare` from the view: the Flows filter, the
/// chosen sessions and reference (bn-2g1x), GET and HEAD only (the TUI never
/// offers `--methods all`), without `--wait`.
pub(super) fn compare_args(
    filter: Option<&str>,
    sessions: &[String],
    reference: Option<&str>,
    dry_run: bool,
) -> Value {
    let args = AuthzCompareArgs {
        filter: filter.map(str::to_owned).into_iter().collect(),
        sessions: sessions.join(","),
        reference: reference.map(str::to_owned),
        methods: Methods::Get,
        dry_run,
        ..AuthzCompareArgs::default()
    };
    serde_json::to_value(&args).unwrap_or_else(|_| json!({}))
}

/// Runs `call` as `kind`.
pub(super) fn run(
    client: &SharedClient,
    kind: DoneKind,
    command: &'static str,
    call: &Call,
) -> Done {
    Done {
        kind,
        command,
        call: call.clone(),
        result: client.call(call),
    }
}
