//! What the Findings view's workers ask the engine, and what they leave in
//! the inbox. Every read and every action is one registry command through
//! the command client: `findings list`, `findings show`, `findings dismiss`
//! and `findings repro --verify`. Nothing here reads the store, and no call
//! asks for a value: `findings show` is always sent without `--values`, so
//! what the view draws is what the engine masked.

use serde_json::{Value, json};
use teapot_api::commands::findings::{FindingDetail, FindingsListArgs, FindingsListed};
use teapot_api::registry::{CommandError, Envelope};

use super::{PAGE, StateFilter};
use crate::app::client::{Call, SharedClient};

/// A page of one severity's rows as a worker read it.
#[derive(Debug)]
pub(super) struct SectionPage {
    /// The read it answers (a newer read makes it stale).
    pub generation: u64,
    /// The severity's index in [`super::SEVERITIES`].
    pub severity: usize,
    /// A later page, appended to what is held.
    pub append: bool,
    pub result: Result<FindingsListed, String>,
}

/// One finding's detail as a worker read it.
#[derive(Debug)]
pub(super) struct DetailRead {
    pub id: i64,
    pub result: Result<FindingDetail, String>,
}

/// What a command a key started was about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DoneKind {
    Dismiss(i64),
    /// `findings fix` (bn-1n20).
    Fix(i64),
    /// `findings reopen` (bn-1n20).
    Reopen(i64),
    /// `--verify` sent without the person's yes: the registry may ask.
    VerifyAsk(i64),
    Verify(i64),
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
    pub pages: Vec<SectionPage>,
    pub details: Vec<DetailRead>,
    pub done: Vec<Done>,
    /// The finding and the reason the dismiss prompt took.
    pub reason: Option<(i64, String)>,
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

fn odd(command: &str, e: &serde_json::Error) -> String {
    format!("{} answered something else: {e}", command.replace('.', " "))
}

/// One page of `findings list` for one severity.
pub(super) fn read_page(
    client: &SharedClient,
    severity: &str,
    state: StateFilter,
    ungrouped: bool,
    after: Option<i64>,
) -> Result<FindingsListed, String> {
    let args = FindingsListArgs {
        severity: vec![severity.to_owned()],
        state: vec![state.as_str().to_owned()],
        ungrouped,
        limit: PAGE,
        after: after.and_then(|a| u64::try_from(a).ok()),
        ..FindingsListArgs::default()
    };
    let value = serde_json::to_value(&args).map_err(|e| e.to_string())?;
    let envelope = client
        .call(&Call::new("findings.list", value))
        .map_err(|e| refusal("findings.list", &e))?;
    teapot_api::registry::from_wire(envelope.value).map_err(|e| odd("findings.list", &e))
}

/// `findings show ID`, never with `--values`.
pub(super) fn read_detail(client: &SharedClient, id: i64) -> Result<FindingDetail, String> {
    let envelope = client
        .call(&Call::new(
            "findings.show",
            json!({ "target": id.to_string() }),
        ))
        .map_err(|e| refusal("findings.show", &e))?;
    teapot_api::registry::from_wire(envelope.value).map_err(|e| odd("findings.show", &e))
}

/// The arguments of `findings dismiss`, `findings fix` and `findings reopen`.
pub(super) fn dismiss_args(id: i64, reason: &str) -> Value {
    json!({ "target": id.to_string(), "reason": reason })
}

/// The arguments of `findings repro --verify`.
pub(super) fn verify_args(id: i64) -> Value {
    json!({ "target": id.to_string(), "verify": true })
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
