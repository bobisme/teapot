//! What the Leads view's workers ask the engine, and what they leave in the
//! inbox. Every read and every action is one registry command through the
//! command client: `leads list`, `leads show` and `leads dismiss`. Nothing
//! here reads the store, and no call asks for a value: `leads show` is always
//! sent without `--values`, so what the view draws is what the engine masked.

use serde_json::{Value, json};
use teapot_api::commands::leads::{LeadDetail, LeadDismissed, LeadsListArgs, LeadsListed};
use teapot_api::registry::{CommandError, Envelope};

use super::{PAGE, StateFilter, TestedFilter};
use crate::app::client::{Call, SharedClient};

/// A page of the list as a worker read it.
#[derive(Debug)]
pub(super) struct Page {
    /// The read it answers (a newer read makes it stale).
    pub generation: u64,
    /// A later page, appended to what is held.
    pub append: bool,
    pub result: Result<(LeadsListed, Option<Rules>), String>,
}

/// What the engine said about the lead rules in the `leads list` answer
/// (the advice of bn-3li3): the rules are behind the flows, or nothing runs
/// them. The message and the command are the advice's own words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Rules {
    pub kind: RulesKind,
    pub message: String,
    pub command: Option<teapot_api::registry::CommandLine>,
}

/// Which advice about the lead rules the answer carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulesKind {
    /// `lead-rules-running`: the rules are catching up.
    Running,
    /// `lead-rules-behind`: a `--wait` bound was reached (the view never
    /// waits, so it is worded like `Running` and not refreshed faster).
    Behind,
    /// `lead-rules-not-running`: nothing can advance them.
    NotRunning,
}

/// The lead-rules advice of an answer, if it has one. The types are the
/// engine's `leads::progress` constants (a test compares them).
pub(super) fn rules_of(advice: &[teapot_api::registry::Advice]) -> Option<Rules> {
    advice.iter().find_map(|a| {
        let kind = match &*a.kind {
            "lead-rules-running" => RulesKind::Running,
            "lead-rules-behind" => RulesKind::Behind,
            "lead-rules-not-running" => RulesKind::NotRunning,
            _ => return None,
        };
        Some(Rules {
            kind,
            message: a.message.clone(),
            command: a.command.clone(),
        })
    })
}

/// One lead's detail as a worker read it.
#[derive(Debug)]
pub(super) struct DetailRead {
    pub id: i64,
    pub result: Result<LeadDetail, String>,
}

/// What a command a key started was about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DoneKind {
    Dismiss(i64),
}

/// A command a key started, and the registry's answer.
#[derive(Debug)]
pub(super) struct Done {
    pub kind: DoneKind,
    pub command: &'static str,
    pub result: Result<Envelope, CommandError>,
}

/// What `leads dismiss` hides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// This lead.
    Lead,
    /// The lead's rule on its endpoint.
    Endpoint,
    /// The lead's rule everywhere.
    Rule,
}

impl Scope {
    /// Every scope, narrowest first.
    pub const ALL: [Self; 3] = [Self::Lead, Self::Endpoint, Self::Rule];

    /// The `--scope` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lead => "lead",
            Self::Endpoint => "endpoint",
            Self::Rule => "rule",
        }
    }
}

/// The person's choice in the dismiss prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Dismissal {
    pub id: i64,
    pub scope: Scope,
    pub reason: String,
}

/// What the workers left for `ARRIVED`.
#[derive(Debug, Default)]
pub(super) struct Inbox {
    pub pages: Vec<Page>,
    pub details: Vec<DetailRead>,
    pub done: Vec<Done>,
    /// What the dismiss prompt took.
    pub dismissal: Option<Dismissal>,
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

/// One page of `leads list` (the ranked order the command gives).
pub(super) fn read_page(
    client: &SharedClient,
    state: StateFilter,
    tested: TestedFilter,
    after: Option<i64>,
) -> Result<(LeadsListed, Option<Rules>), String> {
    let args = LeadsListArgs {
        state: vec![state.as_str().to_owned()],
        untested: tested == TestedFilter::Untested,
        tested: tested == TestedFilter::Tested,
        limit: PAGE,
        after: after.and_then(|a| u64::try_from(a).ok()),
        ..LeadsListArgs::default()
    };
    let value = serde_json::to_value(&args).map_err(|e| e.to_string())?;
    let envelope = client
        .call(&Call::new("leads.list", value))
        .map_err(|e| refusal("leads.list", &e))?;
    let rules = rules_of(&envelope.advice);
    let listed =
        teapot_api::registry::from_wire(envelope.value).map_err(|e| odd("leads.list", &e))?;
    Ok((listed, rules))
}

/// `leads show ID`, never with `--values`.
pub(super) fn read_detail(client: &SharedClient, id: i64) -> Result<LeadDetail, String> {
    let envelope = client
        .call(&Call::new(
            "leads.show",
            json!({ "target": id.to_string() }),
        ))
        .map_err(|e| refusal("leads.show", &e))?;
    teapot_api::registry::from_wire(envelope.value).map_err(|e| odd("leads.show", &e))
}

/// The arguments of `leads dismiss`; an empty reason is left out.
pub(super) fn dismiss_args(d: &Dismissal) -> Value {
    let mut args = json!({ "target": d.id.to_string(), "scope": d.scope.as_str() });
    if !d.reason.is_empty() {
        args["reason"] = json!(d.reason);
    }
    args
}

/// What `leads dismiss` answered, in a line.
pub(super) fn dismissed_line(id: i64, value: Value) -> String {
    teapot_api::registry::from_wire::<LeadDismissed>(value).map_or_else(
        |_| format!("leads dismiss {id}: done"),
        |d| {
            format!(
                "lead #{}: {} (scope {}, {} hidden)",
                d.id, d.result, d.scope, d.hidden
            )
        },
    )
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
        result: client.call(call),
    }
}
