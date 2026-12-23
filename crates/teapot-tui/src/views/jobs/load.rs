//! What the Jobs view's workers ask the engine, and what they leave in the
//! inbox. Every read and the one action is a registry command through the
//! command client: `jobs list`, `crawl status`, `scan status`, `fuzz status`,
//! `fuzz results` and `jobs stop`. Nothing here reads the store, and no call
//! asks for a value: `fuzz results` has none to give (payloads and extracted
//! values come back as the engine cut and masked them).

use serde_json::{Value, json};
use teapot_api::commands::crawl::CrawlReport;
use teapot_api::commands::fuzz::{FuzzReport, FuzzResults, FuzzResultsArgs, FuzzRow, FuzzSort};
use teapot_api::commands::jobs::{
    JobListed, JobShown, JobsListArgs, JobsStopArgs, JobsStopped, StateFilter,
};
use teapot_api::commands::scan::ScanReport;
use teapot_api::registry::{CommandError, Envelope};

use super::{MAX_CELL_CHARS, MAX_EXTRACTED, PAGE};
use crate::app::client::{Call, SharedClient};

/// A page of the list as a worker read it.
#[derive(Debug)]
pub(super) struct Page {
    /// The read it answers (a newer read makes it stale).
    pub generation: u64,
    /// A later page, appended to what is held.
    pub append: bool,
    pub result: Result<Listed, String>,
}

/// One page of `jobs list`.
#[derive(Debug)]
pub(super) struct Listed {
    pub rows: Vec<JobListed>,
    /// More jobs lie below the last one.
    pub more: bool,
}

/// What a job's own status command told.
#[derive(Debug)]
pub(super) enum Detail {
    Crawl(Box<CrawlReport>),
    Scan(Box<ScanReport>),
    Fuzz(Box<FuzzReport>),
    /// A race job's stored result (`jobs show`), read for a race this
    /// session did not run.
    Race(Box<JobShown>),
    /// A kind with no status command of its own (race, authz-compare,
    /// macro-run, ...): the row's numbers are all there is.
    Plain,
}

/// One job's status as a worker read it.
#[derive(Debug)]
pub(super) struct DetailRead {
    pub id: u64,
    /// The state the list had for the job when this was asked, so a job
    /// that has ended since is read once more.
    pub state: String,
    pub result: Result<Detail, String>,
}

/// How the fuzz grid is ordered and filtered: what a page of rows belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Query {
    pub job: u64,
    pub sort: FuzzSort,
    pub desc: bool,
    pub matched: bool,
}

/// A page of fuzz rows as a worker read it.
#[derive(Debug)]
pub(super) struct ResultsRead {
    /// The read it answers (a change of job, sort or filter makes it stale).
    pub generation: u64,
    pub query: Query,
    pub result: Result<FuzzResults, String>,
}

/// What a command a key started was about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DoneKind {
    Stop(u64),
}

/// A command a key started, and the registry's answer.
#[derive(Debug)]
pub(super) struct Done {
    pub kind: DoneKind,
    pub command: &'static str,
    pub result: Result<Envelope, CommandError>,
}

/// What the workers left for `ARRIVED`.
#[derive(Debug, Default)]
pub(super) struct Inbox {
    pub pages: Vec<Page>,
    pub details: Vec<DetailRead>,
    pub results: Vec<ResultsRead>,
    pub done: Vec<Done>,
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

/// The rows of a collection reply: the array itself, or the object holding
/// it under `key`.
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

/// One page of `jobs list` (newest first, as the command gives it).
pub(super) fn read_page(
    client: &SharedClient,
    running_only: bool,
    before: Option<u64>,
) -> Result<Listed, String> {
    let args = JobsListArgs {
        state: running_only.then_some(StateFilter::Running),
        limit: PAGE,
        before,
        ..JobsListArgs::default()
    };
    let value = serde_json::to_value(&args).map_err(|e| e.to_string())?;
    let envelope = ask(client, "jobs.list", value)?;
    let more_advised = envelope.advice.iter().any(|a| a.kind == "more");
    let rows: Vec<JobListed> = teapot_api::registry::from_wire(rows_value(envelope.value, "jobs"))
        .map_err(|e| odd("jobs.list", &e))?;
    let more = more_advised || rows.len() >= usize::try_from(PAGE).unwrap_or(usize::MAX);
    Ok(Listed { rows, more })
}

/// The status command of a job's kind, when it has one.
pub(super) fn status_command(kind: &str) -> Option<&'static str> {
    match kind {
        "crawl" => Some("crawl.status"),
        "scan" => Some("scan.status"),
        "fuzz" => Some("fuzz.status"),
        "race" => Some("jobs.show"),
        _ => None,
    }
}

/// The job's own status: `crawl status`, `scan status` or `fuzz status` of
/// this job id. A kind with no such command is [`Detail::Plain`], with no
/// call.
pub(super) fn read_detail(client: &SharedClient, id: u64, kind: &str) -> Result<Detail, String> {
    let Some(command) = status_command(kind) else {
        return Ok(Detail::Plain);
    };
    let args = if kind == "race" {
        json!({ "id": id })
    } else {
        json!({ "job": id })
    };
    let envelope = ask(client, command, args)?;
    let bad = |e: &serde_json::Error| odd(command, e);
    match kind {
        // bn-1nc4: a report's evidence is kept only with its provenance.
        "crawl" => teapot_api::registry::reading_wire(|| CrawlReport::read(envelope.value))
            .map(|r| Detail::Crawl(Box::new(r)))
            .map_err(|e| bad(&e)),
        "scan" => teapot_api::registry::from_wire(envelope.value)
            .map(|r| Detail::Scan(Box::new(r)))
            .map_err(|e| bad(&e)),
        "race" => teapot_api::registry::from_wire(envelope.value)
            .map(|r| Detail::Race(Box::new(r)))
            .map_err(|e| bad(&e)),
        _ => teapot_api::registry::from_wire(envelope.value)
            .map(|r| Detail::Fuzz(Box::new(r)))
            .map_err(|e| bad(&e)),
    }
}

fn cut(text: &mut String) {
    if let Some((at, _)) = text.char_indices().nth(MAX_CELL_CHARS) {
        text.truncate(at);
    }
}

/// A row held in memory is bounded: a payload or an extracted value is cut
/// to [`MAX_CELL_CHARS`] characters, and at most [`MAX_EXTRACTED`] extracted
/// values are kept.
fn bound(row: &mut FuzzRow) {
    row.payloads.iter_mut().for_each(cut);
    let mut kept = std::collections::BTreeMap::new();
    for (mut name, mut value) in std::mem::take(&mut row.extracted)
        .into_iter()
        .take(MAX_EXTRACTED)
    {
        cut(&mut name);
        cut(&mut value);
        kept.insert(name, value);
    }
    row.extracted = kept;
    cut(&mut row.outcome);
    if let Some(d) = row.diff.as_mut() {
        cut(d);
    }
    if let Some(r) = row.reason.as_mut() {
        cut(r);
    }
}

/// `limit` rows of `fuzz results` from `offset`, in the order the command
/// sorts them: the view never sorts a page itself.
pub(super) fn read_results(
    client: &SharedClient,
    q: Query,
    offset: usize,
    limit: usize,
) -> Result<FuzzResults, String> {
    let args = FuzzResultsArgs {
        job: Some(q.job),
        sort: q.sort,
        desc: q.desc,
        matched: q.matched,
        limit: u64::try_from(limit).ok(),
        offset: u64::try_from(offset).ok(),
    };
    let value = serde_json::to_value(&args).map_err(|e| e.to_string())?;
    let envelope = ask(client, "fuzz.results", value)?;
    let mut results: FuzzResults =
        teapot_api::registry::from_wire(envelope.value).map_err(|e| odd("fuzz.results", &e))?;
    results.rows.truncate(limit);
    results.rows.iter_mut().for_each(bound);
    Ok(results)
}

/// The arguments of `jobs stop` for one job.
pub(super) fn stop_args(id: u64) -> Value {
    serde_json::to_value(JobsStopArgs {
        id: Some(id),
        all: false,
    })
    .unwrap_or_else(|_| json!({ "id": id }))
}

/// What `jobs stop` answered, in a line.
pub(super) fn stopped_line(id: u64, value: Value) -> String {
    let Ok(stopped) = teapot_api::registry::from_wire::<JobsStopped>(value) else {
        return format!("jobs stop {id}: done");
    };
    let mut parts = Vec::new();
    for job in &stopped.jobs {
        let mut part = format!("job #{}: {}", job.id, job.state);
        if !job.ended {
            part.push_str(" (still ending)");
        } else if !job.stopped_now {
            part.push_str(" (had ended already)");
        } else if job.state != "stopped" {
            // bn-2yj11: a soft end is kept, and the stop cut what was left.
            part.push_str(" (what was left was cut)");
        }
        parts.push(part);
    }
    if parts.is_empty() {
        format!("jobs stop {id}: no job was running")
    } else {
        parts.join("; ")
    }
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
