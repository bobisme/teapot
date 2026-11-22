//! What the Leads view's workers ask the engine, and what they leave in the
//! inbox. Every read and every action is one registry command through the
//! command client: `leads list`, `leads show` and `leads dismiss`. Nothing
//! here reads the store, and no call asks for a value: `leads show` is always
//! sent without `--values`, so what the view draws is what the engine masked.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use teapot_api::commands::leads::{
    LeadDetail, LeadDismissed, LeadsListArgs, LeadsListed, MAX_FLOWS,
};
use teapot_api::registry::{CommandError, Envelope};

use super::{MARK_LEADS, MARK_SHOWS, PAGE, StateFilter, TestedFilter};
use crate::app::client::{Call, SharedClient};

/// A page of the list as a worker read it.
#[derive(Debug)]
pub(super) struct Page {
    /// The read it answers (a newer read makes it stale).
    pub generation: u64,
    /// A later page, appended to what is held.
    pub append: bool,
    pub result: Result<LeadsListed, String>,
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

/// What `leads show` told the marker about one lead: when it was last
/// raised (so a lead raised again is read again) and its flows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Known {
    pub seen: u64,
    pub last_seen: String,
    pub flows: Vec<u64>,
}

/// The marker's memory: one entry per open lead.
pub(super) type Cache = BTreeMap<i64, Known>;

/// What the marker read found.
#[derive(Debug)]
pub(super) struct Marks {
    /// The flows an open lead was raised on.
    pub flows: BTreeSet<u64>,
    pub cache: Cache,
}

/// What the workers left for `ARRIVED`.
#[derive(Debug, Default)]
pub(super) struct Inbox {
    pub pages: Vec<Page>,
    pub details: Vec<DetailRead>,
    pub done: Vec<Done>,
    /// The marker's reads; `None` is one that failed.
    pub marks: Vec<Option<Marks>>,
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
) -> Result<LeadsListed, String> {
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
    serde_json::from_value(envelope.value).map_err(|e| odd("leads.list", &e))
}

/// `leads show ID`, never with `--values`.
pub(super) fn read_detail(client: &SharedClient, id: i64) -> Result<LeadDetail, String> {
    let envelope = client
        .call(&Call::new(
            "leads.show",
            json!({ "target": id.to_string() }),
        ))
        .map_err(|e| refusal("leads.show", &e))?;
    serde_json::from_value(envelope.value).map_err(|e| odd("leads.show", &e))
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
    serde_json::from_value::<LeadDismissed>(value).map_or_else(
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

/// The marker's read: the open leads (one page, best first), and for each
/// the flows it was raised on. A lead whose `seen` and `last_seen` are what
/// `cache` holds is not asked again, and at most [`MARK_SHOWS`] leads are
/// asked per read, so a first read of many leads settles over a few reads
/// and a steady state costs one `leads list`. `None` when the list could
/// not be read (the marks stay as they were).
pub(super) fn read_marks(client: &SharedClient, mut cache: Cache) -> Option<Marks> {
    let args = LeadsListArgs {
        state: vec!["open".to_owned()],
        limit: MARK_LEADS,
        ..LeadsListArgs::default()
    };
    let envelope = client
        .call(&Call::new("leads.list", serde_json::to_value(&args).ok()?))
        .ok()?;
    let listed: LeadsListed = serde_json::from_value(envelope.value).ok()?;
    let mut next = Cache::new();
    let mut flows = BTreeSet::new();
    let mut shows = 0;
    for row in listed.rows {
        let known = match cache.remove(&row.id) {
            Some(k) if k.seen == row.seen && k.last_seen == row.last_seen => Some(k),
            _ => None,
        };
        let known = known.or_else(|| {
            if shows >= MARK_SHOWS {
                return None;
            }
            shows += 1;
            let detail = read_detail(client, row.id).ok()?;
            Some(Known {
                seen: row.seen,
                last_seen: row.last_seen.clone(),
                flows: detail.flows.into_iter().take(MAX_FLOWS).collect(),
            })
        });
        if let Some(k) = known {
            flows.extend(k.flows.iter().copied());
            next.insert(row.id, k);
        }
    }
    Some(Marks { flows, cache: next })
}
