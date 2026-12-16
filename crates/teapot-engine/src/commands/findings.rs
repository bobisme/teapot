//! Handlers of `findings list|show|dismiss`.
//!
//! Owner: bn-2abw (M5, notes/m5-layout.md). Types:
//! `teapot_api::commands::findings`; rows: `teapot_store::findings`.
//!
//! # Reading
//!
//! `list` and `show` open `project.db` read-only in both contexts (an
//! engine and no engine), as `sessions list` does. Everything printed comes
//! from the store, which holds text the recorder redacted
//! (`crate::findings`); it is masked again here with the export redaction
//! rules ([`Mask`]) unless `show --values` says otherwise, so a value that
//! reached the store another way is still not printed. Text pages escape
//! everything that is not printable ASCII (titles and details come from
//! scripts and responses).
//!
//! # Writing
//!
//! `dismiss` follows `flows tag` and `sessions remove` (one rule for every
//! command that writes `project.db`): with an engine it is a job for the
//! store writer thread (`CaptureHandle::run_on_writer`); with no engine the
//! process takes the engine lock, opens a write connection, writes and lets
//! go (`engine-running` when an engine holds it). The read that decides
//! `already dismissed` runs inside the same job as the write, so two
//! dismissals cannot both claim to have changed it.
//!
//! # Grouping
//!
//! The store pages findings by id. A grouped list reads every match once
//! (at most [`MAX_SCANNED`] rows), builds the groups in the order of their
//! first finding and cuts the page from that: a page boundary never splits
//! a group, and the cursor is the id of the page's last group's first
//! finding.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::future::{Future, ready};
use teapot_api::registry::{ArgClass, CommandLine};

use serde_json::{Map, Value};
use teapot_api::commands::findings::{
    EvidenceFlow, FindingDetail, FindingDismissed, FindingDoubt, FindingDoubtIdentity,
    FindingEndpoint, FindingListRow, FindingPoint, FindingRepro, FindingStateChanged,
    FindingsActivity, FindingsDismiss, FindingsDismissArgs, FindingsFix, FindingsList,
    FindingsListArgs, FindingsListed, FindingsReopen, FindingsShow, FindingsShowArgs,
    FindingsStateArgs, MAX_EVIDENCE, MAX_LIMIT, MAX_REASON, MAX_STATE_REASON, RaceFindingEvidence,
    SeverityCounts, release_span_text,
};
use teapot_api::commands::flows_race::{
    CHECK_ID as RACE_CHECK_ID, JOB_KIND as RACE_JOB_KIND, REPRO_STATE,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply};
use teapot_core::filter::error::nearest;
use teapot_core::findings::{FindingSource, FindingState, Fingerprint, Severity, UnknownName};
use teapot_store::annotate::Connection;
use teapot_store::budget::GcError;
use teapot_store::export::redact::{MASK, Redactor};
use teapot_store::findings::{self as store, EvidenceRow, FindingError, FindingQuery, FindingRow};
use teapot_store::lock::{EngineLock, LockError};
use teapot_store::open::{self, OpenError};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::Offline;
use super::projects::{ProjectCtx, existing};
use super::snapshot;
use crate::clock::{SharedClock, SystemClock};
use crate::engine::EngineCtx;

/// Rows a grouped list reads at most to build its groups.
pub const MAX_SCANNED: usize = 100_000;

/// Ids a group row names at most.
const GROUP_IDS: usize = 20;

/// The width of a text page.
pub(crate) const WIDTH: usize = 80;

/// The deepest JSON the print-time mask walks; below it a value is masked.
const MASK_DEPTH: usize = 16;

// ---- Context --------------------------------------------------------------------

/// A context that reads the store and can write findings: through the
/// engine's store writer, or directly under the engine lock.
pub(crate) trait FindingsHost: ProjectCtx {
    /// "Now", for the time a dismissal is written.
    fn clock(&self) -> SharedClock {
        SystemClock::shared()
    }

    /// Writes to `project.db`. The flag says whether the open counts changed.
    fn write<R: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Connection) -> Result<(R, bool), CommandError> + Send + 'static,
    ) -> impl Future<Output = Result<R, CommandError>> + Send;
}

impl FindingsHost for Offline {
    fn write<R: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Connection) -> Result<(R, bool), CommandError> + Send + 'static,
    ) -> impl Future<Output = Result<R, CommandError>> + Send {
        ready(existing(self).and_then(|dir| {
            let lock = EngineLock::acquire(
                &dir.lock_path(),
                &format!("findings-{}", std::process::id()),
            )
            .map_err(|e| lock_error(&e))?;
            let mut conn = open::open_write(&dir, &lock).map_err(|e| open_error(&e))?;
            job(&mut conn).map(|(out, _)| out)
        }))
    }
}

impl FindingsHost for EngineCtx {
    fn clock(&self) -> SharedClock {
        self.clock.clone()
    }

    async fn write<R: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Connection) -> Result<(R, bool), CommandError> + Send + 'static,
    ) -> Result<R, CommandError> {
        let cx = super::writer::current_cx()?;
        let findings = self.findings.clone();
        crate::capture::writer_wait(&cx, self.capture.run_on_writer_async(move |conn, _, _, _| {
            let result = job(conn).map(|(out, changed)| {
                if changed && let Err(e) = findings.refresh_counts_from(conn) {
                    tracing::warn!(error = %e, "findings: the open counts were not refreshed after a change");
                }
                out
            });
            teapot_store::writer::WriterJobOutcome::no_flow_change(result)
        }))
            .await
            .map_err(|e| match e {
                GcError::WriterGone => CommandError::system(
                    "capture-not-running",
                    "the store writer is not running, so the engine cannot change findings",
                )
                .with_fix("teapot proxy capture resume"),
                GcError::Busy | GcError::Timeout => CommandError::system(
                    "writer-busy",
                    "the store writer did not take the change in time; try again",
                ),
                GcError::Blob(e) => CommandError::system("store-error", e.to_string()),
            })?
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

pub(crate) fn open_error(error: &OpenError) -> CommandError {
    CommandError::system("project-unreadable", error.to_string()).with_fix("teapot projects verify")
}

pub(crate) fn sql_error(error: &impl std::fmt::Display) -> CommandError {
    CommandError::system("store-error", error.to_string()).with_fix("teapot projects verify")
}

fn finding_error(error: &FindingError) -> CommandError {
    match error {
        FindingError::Invalid(message) => CommandError::usage("invalid-finding-text", message),
        other => CommandError::system("store-error", other.to_string())
            .with_fix("teapot projects verify"),
    }
}

pub(crate) fn reader(ctx: &impl ProjectCtx) -> Result<Connection, CommandError> {
    let dir = existing(ctx)?;
    open::open_read(&dir).map_err(|e| open_error(&e))
}

pub(super) fn no_such_finding(what: &str) -> CommandError {
    CommandError::usage(
        "no-such-finding",
        format!("there is no finding {what}; `findings list --state all` lists every finding"),
    )
    .with_fix("teapot findings list")
}

// ---- Arguments ------------------------------------------------------------------

/// The comma-separated words of repeated flag values.
fn words(values: &[String]) -> Vec<&str> {
    values
        .iter()
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|w| !w.is_empty())
        .collect()
}

/// A bad flag value: what is allowed, and the nearest allowed word.
fn bad_value(flag: &str, error: &UnknownName, allowed: &[&str]) -> CommandError {
    let hint = nearest(&error.name, allowed.iter().copied())
        .map_or_else(String::new, |n| format!("; did you mean `{n}`?"));
    let reason = match flag {
        "severity" => "bad-severity",
        "min-severity" => "bad-min-severity",
        "fail-on" => "bad-fail-on",
        _ => "bad-state",
    };
    CommandError::usage(
        reason,
        format!(
            "--{flag}: `{}` is not a {}; allowed: {}{hint}",
            error.name.escape_debug(),
            error.what,
            error.expected
        ),
    )
}

fn severity(flag: &str, word: &str) -> Result<Severity, CommandError> {
    word.parse::<Severity>().map_err(|e| {
        let allowed: Vec<&str> = Severity::ALL.iter().map(|s| s.as_str()).collect();
        bad_value(flag, &e, &allowed)
    })
}

/// The states `--state` names; empty means open, `all` means every state.
fn states(values: &[String]) -> Result<Vec<FindingState>, CommandError> {
    let words = words(values);
    if words.is_empty() {
        return Ok(vec![FindingState::Open]);
    }
    let mut out = Vec::new();
    for word in words {
        if word == "all" {
            return Ok(Vec::new());
        }
        let state = word.parse::<FindingState>().map_err(|e| {
            let mut allowed: Vec<&str> = FindingState::ALL.iter().map(|s| s.as_str()).collect();
            allowed.push("all");
            let mut error = e;
            error.expected = "open, dismissed, fixed, all";
            bad_value("state", &error, &allowed)
        })?;
        if !out.contains(&state) {
            out.push(state);
        }
    }
    Ok(out)
}

/// What `--severity`, `--check` and the rest select, parsed.
struct Filters {
    severities: Vec<Severity>,
    min: Option<Severity>,
    checks: Vec<String>,
    states: Vec<FindingState>,
    fail_on: Option<Severity>,
}

fn filters(args: &FindingsListArgs) -> Result<Filters, CommandError> {
    if args.limit == 0 || args.limit > MAX_LIMIT {
        return Err(CommandError::usage(
            "bad-limit",
            format!("--limit is 1 to {MAX_LIMIT}, not {}", args.limit),
        ));
    }
    let mut severities = Vec::new();
    for word in words(&args.severity) {
        let s = severity("severity", word)?;
        if !severities.contains(&s) {
            severities.push(s);
        }
    }
    Ok(Filters {
        severities,
        min: args
            .min_severity
            .as_deref()
            .map(|w| severity("min-severity", w.trim()))
            .transpose()?,
        checks: words(&args.check).into_iter().map(str::to_owned).collect(),
        states: states(&args.state)?,
        fail_on: args
            .fail_on
            .as_deref()
            .map(|w| severity("fail-on", w.trim()))
            .transpose()?,
    })
}

/// A finding named by id or by fingerprint.
pub(super) enum Target {
    Id(i64),
    Fingerprint(Fingerprint),
}

pub(super) fn target(text: &str) -> Result<Target, CommandError> {
    let text = text.trim();
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        return text
            .parse::<i64>()
            .map(Target::Id)
            .map_err(|_| no_such_finding(text));
    }
    text.parse::<Fingerprint>().map(Target::Fingerprint).map_err(|_| {
        CommandError::usage(
            "bad-finding",
            format!(
                "`{}` is neither a finding id (a number from `findings list`) nor a fingerprint (f1- and 32 hex digits)",
                teapot_api::registry::clipped_for_record(text, 48).escape_debug()
            ),
        )
        .with_fix("teapot findings list")
    })
}

pub(super) fn find(conn: &Connection, target: &Target) -> Result<Option<FindingRow>, CommandError> {
    match target {
        Target::Id(id) => store::get(conn, *id),
        Target::Fingerprint(f) => store::get_by_fingerprint(conn, f),
    }
    .map_err(|e| sql_error(&e))
}

// ---- Masking and text -------------------------------------------------------------

/// The print-time mask: the export redaction rules over free text and JSON.
pub(crate) struct Mask {
    on: bool,
    redactor: Redactor,
}

impl Mask {
    pub(crate) fn new(on: bool) -> Self {
        Self {
            on,
            redactor: Redactor::standard(),
        }
    }

    pub(crate) fn text(&self, text: &str) -> String {
        if self.on {
            self.redactor.text(text)
        } else {
            text.to_owned()
        }
    }

    pub(crate) fn json(&self, value: &Value) -> Value {
        if self.on {
            self.walk(value, 0)
        } else {
            value.clone()
        }
    }

    fn walk(&self, value: &Value, depth: usize) -> Value {
        if depth > MASK_DEPTH {
            return Value::String(String::from_utf8_lossy(MASK).into_owned());
        }
        match value {
            Value::String(s) => Value::String(self.redactor.text(s)),
            Value::Array(items) => {
                Value::Array(items.iter().map(|v| self.walk(v, depth + 1)).collect())
            }
            Value::Object(map) => {
                let mut out = Map::new();
                for (k, v) in map {
                    let hidden = self.redactor.is_sensitive_name(k.as_bytes())
                        && !matches!(v, Value::Null | Value::Bool(_));
                    out.insert(
                        self.redactor.text(k),
                        if hidden {
                            Value::String(String::from_utf8_lossy(MASK).into_owned())
                        } else {
                            self.walk(v, depth + 1)
                        },
                    );
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }
}

/// `text` as printable ASCII on one line: whitespace runs are one space,
/// everything else that is not printable ASCII is `\u{..}`.
pub(crate) fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut space = false;
    for c in text.chars() {
        if c.is_whitespace() && (c == ' ' || c.is_control() || !c.is_ascii()) {
            if !space && !out.is_empty() {
                out.push(' ');
            }
            space = true;
            continue;
        }
        space = false;
        if c.is_ascii_graphic() || c == ' ' {
            out.push(c);
        } else {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// `text` (plain) broken at spaces into lines of at most `width`; a word
/// longer than that is cut.
pub(crate) fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for mut word in text.split(' ').filter(|w| !w.is_empty()) {
        loop {
            let used = line.len();
            if used == 0 && word.len() <= width {
                line.push_str(word);
                break;
            }
            if used > 0 && used + 1 + word.len() <= width {
                line.push(' ');
                line.push_str(word);
                break;
            }
            if used > 0 {
                lines.push(std::mem::take(&mut line));
                continue;
            }
            // All ASCII here, so a byte cut is a character cut.
            let (head, tail) = word.split_at(width);
            lines.push(head.to_owned());
            word = tail;
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// A JSON value on one line: scalars as they are, containers as
/// `key=value, ...` and `(a; b)`.
pub(crate) fn compact(value: &Value) -> String {
    match value {
        Value::Null => "-".to_owned(),
        Value::String(s) => plain(s),
        Value::Array(items) => items
            .iter()
            .map(|v| match v {
                Value::Array(_) | Value::Object(_) => format!("({})", compact(v)),
                other => compact(other),
            })
            .collect::<Vec<_>>()
            .join("; "),
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| {
                let inner = match v {
                    Value::Array(_) | Value::Object(_) => format!("({})", compact(v)),
                    other => compact(other),
                };
                format!("{}={inner}", plain(k))
            })
            .collect::<Vec<_>>()
            .join(", "),
        other => other.to_string(),
    }
}

// ---- Rows -----------------------------------------------------------------------

pub(crate) fn time_text(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).unwrap_or_default()
}

fn point_text(row: &FindingRow, key: &str) -> Option<String> {
    row.point
        .as_ref()
        .and_then(|p| p.point.get(key))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

fn list_row(row: &FindingRow) -> FindingListRow {
    FindingListRow {
        id: row.id,
        fingerprint: row.fingerprint.to_string(),
        check: row.check_id.clone(),
        severity: row.severity.as_str().to_owned(),
        confidence: row.confidence.as_str().to_owned(),
        state: row.state.as_str().to_owned(),
        title: row.title.clone(),
        host: row.endpoint.host.clone(),
        method: row.endpoint.method.clone(),
        path: row.endpoint.template.clone(),
        point: point_text(row, "name"),
        seen: row.seen_count,
        group: row.group_key.clone(),
        findings: 1,
        endpoints: 1,
        ids: vec![row.id],
        last_seen: time_text(row.last_seen_at),
    }
}

// ---- list -----------------------------------------------------------------------

/// A group being built: its first finding's row and what the others add.
struct Group {
    row: FindingListRow,
    worst: Severity,
    shapes: BTreeSet<String>,
}

fn query<'a>(f: &'a Filters, args: &'a FindingsListArgs) -> FindingQuery<'a> {
    FindingQuery {
        severities: &f.severities,
        min_severity: f.min,
        checks: &f.checks,
        states: &f.states,
        host: args.host.as_deref(),
        job: args.job,
        group: args.group.as_deref(),
        after: None,
        limit: 0,
    }
}

/// The matches by severity: the filters with each severity in turn.
fn counts(conn: &Connection, base: &FindingQuery<'_>) -> Result<SeverityCounts, CommandError> {
    let mut out = SeverityCounts::default();
    for s in Severity::ALL {
        let one = [*s];
        let n = if (base.severities.is_empty() || base.severities.contains(s))
            && base.min_severity.is_none_or(|min| *s >= min)
        {
            store::count(
                conn,
                &FindingQuery {
                    severities: &one,
                    min_severity: None,
                    ..*base
                },
            )
            .map_err(|e| sql_error(&e))?
        } else {
            0
        };
        match s {
            Severity::Critical => out.critical = n,
            Severity::High => out.high = n,
            Severity::Medium => out.medium = n,
            Severity::Low => out.low = n,
            Severity::Info => out.info = n,
        }
    }
    Ok(out)
}

/// The command for the page after `after`, with the filters of `args`.
fn page_command(args: &FindingsListArgs, after: i64) -> CommandLine {
    teapot_api::registry::call_command::<FindingsList>(&FindingsListArgs {
        after: u64::try_from(after).ok(),
        ..args.clone()
    })
    .unwrap_or_else(|| CommandLine::fixed("teapot findings list --help"))
}

/// `--fail-on`: the open findings at or above the threshold under the
/// filters; `None` without the flag.
fn failing_count(
    conn: &Connection,
    f: &Filters,
    base: &FindingQuery<'_>,
) -> Result<Option<u64>, CommandError> {
    let Some(threshold) = f.fail_on else {
        return Ok(None);
    };
    let open = [FindingState::Open];
    // Only an open finding fails a run, whatever `--state` lists.
    if !(f.states.is_empty() || f.states.contains(&FindingState::Open)) {
        return Ok(Some(0));
    }
    store::count(
        conn,
        &FindingQuery {
            states: &open,
            min_severity: Some(f.min.map_or(threshold, |m| m.max(threshold))),
            ..*base
        },
    )
    .map(Some)
    .map_err(|e| sql_error(&e))
}

/// The page of `args` over `conn`.
///
/// # Errors
///
/// A usage error for a bad filter value or limit; a system error when the
/// store cannot be read.
pub fn list_reply(
    conn: &Connection,
    args: &FindingsListArgs,
) -> Result<Reply<FindingsListed>, CommandError> {
    // bn-2ydc8: the total, the counts, the rows and the activity are one
    // moment of the store, whatever a scan or a check records meanwhile.
    snapshot::read(conn, |conn| list_in(conn, args))
}

/// [`list_reply`], every read of it on `conn`'s one snapshot.
fn list_in(
    conn: &Connection,
    args: &FindingsListArgs,
) -> Result<Reply<FindingsListed>, CommandError> {
    let f = filters(args)?;
    let base = query(&f, args);
    let total = store::count(conn, &base).map_err(|e| sql_error(&e))?;
    snapshot::between_reads();
    let counts = counts(conn, &base)?;
    let limit = args.limit as usize;
    let after = args
        .after
        .map_or(0, |a| i64::try_from(a).unwrap_or(i64::MAX));

    let failing = failing_count(conn, &f, &base)?;

    let mut notes: Vec<Advice> = Vec::new();
    let (mut rows, more, groups) = if args.ungrouped {
        let mut page = store::list(
            conn,
            &FindingQuery {
                after: Some(after),
                limit: limit + 1,
                ..base
            },
        )
        .map_err(|e| sql_error(&e))?;
        let more = page.len() > limit;
        page.truncate(limit);
        (page.iter().map(list_row).collect::<Vec<_>>(), more, None)
    } else {
        grouped(conn, &base, after, limit, &mut notes)?
    };
    // The store's text is masked again at print time.
    let mask = Mask::new(true);
    for row in &mut rows {
        row.title = mask.text(&row.title);
    }

    let cursor = rows.last().map(|r| r.id);
    let first = rows.first().cloned();
    let activity = FindingsActivity {
        shown: teapot_store::audit::succeeded(conn, "findings.show").map_err(|e| sql_error(&e))?,
        exported: teapot_store::audit::succeeded(conn, "findings.export")
            .map_err(|e| sql_error(&e))?,
    };
    let mut reply = Reply::new(FindingsListed {
        grouped: !args.ungrouped,
        total,
        groups,
        counts,
        failing,
        more,
        activity,
        rows,
    });
    for note in notes {
        reply = reply.advise(note);
    }
    if more && let Some(cursor) = cursor {
        reply = reply.advise(
            Advice::new(AdviceLevel::Info, "next-page", format!("after {cursor}"))
                .with_command(page_command(args, cursor)),
        );
    }
    if let Some(first) = &first {
        reply = reply.next(CommandLine::with_classed(
            "teapot findings show {}",
            &[(ArgClass::Filter, &first.id)],
        ));
        if first.findings > 1
            && let Some(group) = &first.group
        {
            reply = reply.advise(
                Advice::new(
                    AdviceLevel::Info,
                    "group",
                    format!("{} findings share this group", first.findings),
                )
                .with_command(CommandLine::with_classed(
                    "teapot findings list --group {} --ungrouped",
                    &[(ArgClass::Filter, &group)],
                )),
            );
        }
    } else {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "no-findings",
            if total == 0 && args.after.is_none() {
                "no finding matches; `--state all` includes dismissed and fixed ones"
            } else {
                "no more findings"
            },
        ));
    }
    if let (Some(threshold), Some(n)) = (f.fail_on, failing)
        && n > 0
    {
        reply = reply.fail_gate(
            "findings",
            format!(
                "{n} open finding(s) of severity {} or worse",
                threshold.as_str()
            ),
        );
    }
    Ok(reply)
}

/// The groups after `after`, at most `limit`, and whether more follow.
fn grouped(
    conn: &Connection,
    base: &FindingQuery<'_>,
    after: i64,
    limit: usize,
    notes: &mut Vec<Advice>,
) -> Result<(Vec<FindingListRow>, bool, Option<u64>), CommandError> {
    let mut order: Vec<Group> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut scanned = 0usize;
    let mut cursor: Option<i64> = None;
    let mut cut = false;
    loop {
        let page = store::list(
            conn,
            &FindingQuery {
                after: cursor,
                limit: store::MAX_PAGE,
                ..*base
            },
        )
        .map_err(|e| sql_error(&e))?;
        let Some(last) = page.last().map(|r| r.id) else {
            break;
        };
        let full = page.len() >= store::MAX_PAGE;
        for row in &page {
            // A finding with no group key is a group of its own.
            let key = row
                .group_key
                .clone()
                .unwrap_or_else(|| format!("#{}", row.id));
            if let Some(&at) = index.get(&key) {
                let g = &mut order[at];
                g.row.findings += 1;
                if g.row.ids.len() < GROUP_IDS {
                    g.row.ids.push(row.id);
                }
                g.worst = g.worst.max(row.severity);
                g.shapes.insert(row.endpoint.shape_key.clone());
            } else {
                index.insert(key, order.len());
                order.push(Group {
                    row: list_row(row),
                    worst: row.severity,
                    shapes: BTreeSet::from([row.endpoint.shape_key.clone()]),
                });
            }
        }
        scanned += page.len();
        cursor = Some(last);
        if !full {
            break;
        }
        if scanned >= MAX_SCANNED {
            cut = true;
            break;
        }
    }
    if cut {
        notes.push(Advice::new(
            AdviceLevel::Warn,
            "scan-stopped",
            format!(
                "grouping stopped after {MAX_SCANNED} findings; narrow the filters or use --ungrouped"
            ),
        ));
    }
    let groups = order.len() as u64;
    let mut rows: Vec<FindingListRow> = order
        .into_iter()
        .filter(|g| g.row.id > after)
        .map(|g| {
            let mut row = g.row;
            g.worst.as_str().clone_into(&mut row.severity);
            row.endpoints = g.shapes.len() as u64;
            row
        })
        .collect();
    let more = rows.len() > limit;
    rows.truncate(limit);
    Ok((rows, more, Some(groups)))
}

// ---- show -----------------------------------------------------------------------

fn evidence_flow(row: &EvidenceRow, mask: &Mask) -> EvidenceFlow {
    EvidenceFlow {
        flow: row.flow.map(|f| f.0),
        role: row.role.as_str().to_owned(),
        job: row.job,
        note: mask.json(&row.note),
        at: time_text(row.at),
        raw_payload: row.raw_payload,
    }
}

pub(crate) fn section(page: &mut String, title: &str, body: &str) {
    if body.is_empty() {
        return;
    }
    let _ = writeln!(page, "\n{title}");
    for line in wrap(&plain(body), WIDTH - 2) {
        let _ = writeln!(page, "  {line}");
    }
}

/// One `label  value` line of the page's header, the value wrapped under
/// itself.
pub(crate) fn fact(page: &mut String, label: &str, value: &str) {
    const LABEL: usize = 13;
    let mut lines = wrap(&plain(value), WIDTH - 2 - LABEL).into_iter();
    let _ = writeln!(
        page,
        "  {label:<LABEL$}{}",
        lines.next().unwrap_or_default()
    );
    for line in lines {
        let _ = writeln!(page, "  {:<LABEL$}{line}", "");
    }
}

/// bn-9ys7f: a doubt in words, for the `findings show` page. bn-3gsw1: an
/// identity doubt names the session, the send, the probe and why (never a
/// principal).
fn doubt_text(doubt: &FindingDoubt) -> String {
    if let Some(identity) = &doubt.identity {
        let what = match (identity.probe.as_deref(), identity.why.as_deref()) {
            (Some(probe), Some(why)) => format!("the {probe} identity probe: {why}"),
            (Some(probe), None) => format!("the {probe} identity probe"),
            (None, _) => {
                "the identity probes before and after it read different principals".to_owned()
            }
        };
        let send = identity
            .send
            .map_or_else(String::new, |f| format!("send flow {f}, "));
        return format!(
            "{}: session {}, {send}{what} (at {}); it still counts{}",
            doubt.reason,
            identity.session,
            doubt.at,
            identity
                .flow
                .map_or_else(String::new, |f| format!(" (teapot flows show {f})"))
        );
    }
    format!(
        "{}: control {} called at {} from {}{}, after this finding was recorded; it still counts (teapot oob show {})",
        doubt.reason,
        doubt.label,
        doubt.at,
        doubt.source,
        match doubt.source_verified {
            Some(true) => "",
            Some(false) => " (a claim)",
            None => " (not reported)",
        },
        doubt.interaction
    )
}

/// The page `findings show` prints in text.
fn page(d: &FindingDetail) -> String {
    let mut page = String::new();
    let title = wrap(&plain(&d.title), WIDTH - 2);
    let _ = writeln!(page, "Finding {}", d.id);
    for line in &title {
        let _ = writeln!(page, "  {line}");
    }
    page.push('\n');
    fact(
        &mut page,
        "severity",
        &format!("{} ({})", d.severity, d.confidence),
    );
    fact(&mut page, "check", &d.check);
    fact(&mut page, "state", &d.state);
    if let Some(reason) = &d.dismissed_reason {
        fact(&mut page, "reason", reason);
    }
    if let Some(doubt) = &d.doubt {
        fact(&mut page, "doubt", &doubt_text(doubt));
    }
    let e = &d.endpoint;
    fact(
        &mut page,
        "endpoint",
        &format!(
            "{} {}://{}:{}{}",
            e.method, e.scheme, e.host, e.port, e.path
        ),
    );
    if let Some(p) = &d.point {
        fact(
            &mut page,
            "point",
            &format!(
                "{} ({})",
                p.name.as_deref().unwrap_or("-"),
                p.location.as_deref().unwrap_or("-")
            ),
        );
        fact(&mut page, "point id", &p.id);
    }
    if let Some(group) = &d.group {
        fact(&mut page, "group", group);
    }
    fact(
        &mut page,
        "seen",
        &format!("{} time(s), last {}", d.seen, d.last_seen),
    );
    if !d.jobs.is_empty() {
        fact(
            &mut page,
            "jobs",
            &d.jobs
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    if let Some(session) = &d.session {
        fact(&mut page, "session", session);
    }
    fact(&mut page, "fingerprint", &d.fingerprint);
    section(&mut page, "Description", &d.description);
    section(&mut page, "Remediation", &d.remediation);
    // What `findings fix` and `findings reopen` kept (bn-1nu2).
    if let Some(note) = &d.note {
        section(&mut page, "Note", note);
    }
    if let Some(race) = &d.race_evidence {
        race_section(&mut page, race);
        if let Some(mut details) = d.detail.as_object().cloned() {
            for field in ["released", "successes", "release_spread_ns", "groups"] {
                details.remove(field);
            }
            if !details.is_empty() {
                section(&mut page, "Detail", &compact(&Value::Object(details)));
            }
        }
    } else if d.detail.as_object().is_some_and(|m| !m.is_empty()) {
        section(&mut page, "Detail", &compact(&d.detail));
    }
    callbacks_section(&mut page, &d.detail);
    reproduction_section(&mut page, d);
    evidence_section(&mut page, d);
    page
}

/// bn-bpe4: a blind finding's callbacks: every one counted, the first few
/// kept (as the detail holds them, scrubbed).
fn callbacks_section(page: &mut String, detail: &serde_json::Value) {
    if let Some(callbacks) = teapot_store::export::findings::Callbacks::of(detail) {
        let _ = writeln!(page, "\nCallbacks");
        let head = format!(
            "{} in all, the first {} kept:",
            callbacks.count,
            callbacks.kept.len()
        );
        let kept = callbacks
            .kept
            .iter()
            .map(|k| format!("- {}", teapot_store::export::findings::Callbacks::line(k)));
        for line in std::iter::once(head).chain(kept) {
            for part in wrap(&plain(&line), WIDTH - 2) {
                let _ = writeln!(page, "  {part}");
            }
        }
    }
}

fn reproduction_section(page: &mut String, d: &FindingDetail) {
    let r = &d.reproduction;
    let mut repro = r.state.clone();
    if let Some(flow) = r.flow {
        let _ = write!(repro, ", flow {flow}");
    }
    if let Some(verify) = &r.verify {
        let _ = write!(repro, ", verify {verify}");
    }
    section(page, "Reproduction", &repro);
    // bn-26qq: a race finding's reproduction is the race itself.
    let race_line = (r.state == REPRO_STATE)
        .then(|| r.note.as_ref()?.get("command")?.as_str())
        .flatten();
    if let Some(line) = race_line {
        for line in wrap(line, WIDTH - 4) {
            let _ = writeln!(page, "    {line}");
        }
    } else if let Some(note) = &r.note {
        let text = compact(note);
        if text != "-" {
            for line in wrap(&text, WIDTH - 4) {
                let _ = writeln!(page, "    {line}");
            }
        }
    }
}

fn race_section(page: &mut String, race: &RaceFindingEvidence) {
    let _ = writeln!(page, "\nRecorded race evidence (first observation)");
    let job = race
        .job
        .map_or_else(|| "unavailable".to_owned(), |id| id.to_string());
    fact(page, "race job", &job);
    fact(page, "released", &race.released.to_string());
    fact(page, "successes", &race.successes.to_string());
    fact(
        page,
        "release span",
        &release_span_text(race.release_spread_ns),
    );
    for group in &race.groups {
        fact(page, "outcome", &group.text());
    }
}

fn race_evidence(
    conn: &Connection,
    found: &FindingRow,
    detail: &Value,
) -> Option<RaceFindingEvidence> {
    if found.check_id != RACE_CHECK_ID || found.source != FindingSource::Builtin {
        return None;
    }
    let mut race: RaceFindingEvidence = serde_json::from_value(detail.clone()).ok()?;
    // The finding keeps the first observation's detail. The first job ID can
    // be replaced after that job is deleted and the finding is observed again.
    race.job = original_race_job(conn, found);
    Some(race)
}

fn original_race_job(conn: &Connection, found: &FindingRow) -> Option<u64> {
    let job = teapot_store::jobs::get(conn, found.first_job?).ok()??;
    if job.kind != RACE_JOB_KIND {
        return None;
    }
    let result = job.result?;
    let created = result.pointer("/finding/new").and_then(Value::as_bool);
    let finding = result.pointer("/finding/id").and_then(Value::as_i64);
    (created == Some(true) && finding == Some(found.id)).then_some(job.id)
}

/// The evidence flows of the page: each flow with its role and job, then
/// the note the recorder wrote for it.
fn evidence_section(page: &mut String, d: &FindingDetail) {
    if d.evidence.is_empty() {
        return;
    }
    let _ = writeln!(page, "\nEvidence");
    for ev in &d.evidence {
        let flow = ev
            .flow
            .map_or_else(|| "(no flow)".to_owned(), |f| format!("flow {f}"));
        let job = ev.job.map_or_else(String::new, |j| format!("  job {j}"));
        let raw = if ev.raw_payload {
            "  sent in raw payload mode"
        } else {
            ""
        };
        let _ = writeln!(page, "  {flow}  {}{job}{raw}", ev.role);
        let note = compact(&ev.note);
        if note != "-" && note != "(-)" && !note.is_empty() {
            for line in wrap(&note, WIDTH - 4) {
                let _ = writeln!(page, "    {line}");
            }
        }
    }
    if d.evidence_more {
        let _ = writeln!(page, "  and more (the first {MAX_EVIDENCE} are listed)");
    }
}

/// `findings show` of `args.target` over `conn`.
///
/// # Errors
///
/// A usage error for a target that is neither id nor fingerprint, or that
/// names no finding; a system error when the store cannot be read.
pub fn show_reply(
    ctx: &impl ProjectCtx,
    conn: &Connection,
    args: &FindingsShowArgs,
) -> Result<Reply<FindingDetail>, CommandError> {
    let found = find(conn, &target(&args.target)?)?
        .ok_or_else(|| no_such_finding(&plain(args.target.trim())))?;
    let mask = Mask::new(!args.values);
    let rows = store::evidence(conn, found.id, MAX_EVIDENCE + 1).map_err(|e| sql_error(&e))?;
    let more = rows.len() > MAX_EVIDENCE;
    let evidence: Vec<EvidenceFlow> = rows
        .iter()
        .take(MAX_EVIDENCE)
        .map(|r| evidence_flow(r, &mask))
        .collect();
    let mut jobs: BTreeSet<u64> = BTreeSet::new();
    jobs.extend(found.first_job);
    jobs.extend(found.last_job);
    jobs.extend(rows.iter().filter_map(|r| r.job));
    // bn-2gvy: the flow to look at is the one a reproduction starts from.
    // A flow store that cannot be read only loses the judgement.
    let first_flow = crate::findings::source::of_rows(ctx, &found, &rows)
        .unwrap_or_else(|_| crate::findings::source::choose(&rows, None))
        .shown();
    let e = &found.endpoint;
    let masked_detail = mask.json(&found.detail);
    let race_evidence = race_evidence(conn, &found, &masked_detail);
    let mut detail = FindingDetail {
        id: found.id,
        fingerprint: found.fingerprint.to_string(),
        check: found.check_id.clone(),
        severity: found.severity.as_str().to_owned(),
        confidence: found.confidence.as_str().to_owned(),
        state: found.state.as_str().to_owned(),
        source: found.source.as_str().to_owned(),
        title: mask.text(&found.title),
        description: mask.text(&found.description),
        remediation: mask.text(&found.remediation),
        endpoint: FindingEndpoint {
            scheme: e.scheme.clone(),
            host: e.host.clone(),
            port: e.port,
            method: e.method.clone(),
            path: e.template.clone(),
            shape: e.shape_key.clone(),
        },
        point: found.point.as_ref().map(|p| FindingPoint {
            id: p.id.clone(),
            name: point_text(&found, "name"),
            location: point_text(&found, "location"),
            class: point_text(&found, "class"),
        }),
        group: found.group_key.clone(),
        session: found.session.clone(),
        seen: found.seen_count,
        first_seen: time_text(found.first_seen_at),
        last_seen: time_text(found.last_seen_at),
        jobs: jobs.into_iter().collect(),
        dismissed_reason: found.dismissed_reason.as_deref().map(|r| mask.text(r)),
        dismissed_at: found.dismissed_at.map(time_text),
        note: found.note.as_deref().map(|n| mask.text(n)),
        detail: masked_detail,
        race_evidence,
        reproduction: FindingRepro {
            state: found.repro_state.clone(),
            flow: found.repro_flow.map(|f| f.0),
            note: found.repro_note.as_ref().map(|n| mask.json(n)),
            verify: found.verify_state.clone(),
            verified_at: found.verified_at.map(time_text),
        },
        doubt: found.doubt.as_ref().map(|d| FindingDoubt {
            reason: d.reason.clone(),
            at: d.at.clone(),
            interaction: d.interaction.clone(),
            label: d.label.clone(),
            source: d.source.clone(),
            source_verified: d.source_verified,
            identity: d.identity.as_ref().map(|i| FindingDoubtIdentity {
                session: i.session.clone(),
                probe: i.probe.clone(),
                why: i.why.clone(),
                send: i.send,
                flow: i.flow,
            }),
        }),
        evidence,
        evidence_more: more,
        values_shown: args.values,
        text: String::new(),
    };
    detail.text = page(&detail);
    let mut reply = Reply::new(detail);
    reply = match first_flow {
        Some(flow) => reply.next(CommandLine::with_ids("teapot flows show {}", &[&flow])),
        None => reply.next("teapot findings list"),
    };
    if args.values {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "sensitive-output",
            "this output was printed without the print-time mask: keep it out of reports, tickets and chats",
        ));
    }
    Ok(reply)
}

// ---- dismiss --------------------------------------------------------------------

/// What the writer job found and did.
enum Dismissal {
    Missing,
    Already(FindingRow),
    Done(FindingRow),
}

async fn dismiss_reply<C: FindingsHost>(
    ctx: &C,
    args: &FindingsDismissArgs,
) -> Result<Reply<FindingDismissed>, CommandError> {
    let reason = args.reason.trim().to_owned();
    if reason.is_empty() {
        return Err(CommandError::usage(
            "no-reason",
            "say why with --reason TEXT: a dismissal without a reason cannot be reviewed later",
        ));
    }
    if reason.len() > MAX_REASON {
        return Err(CommandError::usage(
            "reason-too-long",
            format!("--reason is at most {MAX_REASON} bytes"),
        ));
    }
    let wanted = target(&args.target)?;
    let now = ctx.clock().now_utc();
    let done = ctx
        .write(move |conn| {
            let Some(row) = find(conn, &wanted)? else {
                return Ok((Dismissal::Missing, false));
            };
            if row.state == FindingState::Dismissed {
                return Ok((Dismissal::Already(row), false));
            }
            store::dismiss(conn, row.id, &reason, now)
                .map_err(|e| finding_error(&e))?
                .map(|row| (Dismissal::Done(row), true))
                .ok_or_else(|| no_such_finding(&row.id.to_string()))
        })
        .await?;
    let (row, changed) = match done {
        Dismissal::Missing => return Err(no_such_finding(&plain(args.target.trim()))),
        Dismissal::Already(row) => (row, false),
        Dismissal::Done(row) => (row, true),
    };
    let kept = row.dismissed_reason.clone().unwrap_or_default();
    let result = if changed {
        "dismissed".to_owned()
    } else {
        "already dismissed".to_owned()
    };
    let out = FindingDismissed {
        id: row.id,
        fingerprint: row.fingerprint.to_string(),
        check: row.check_id.clone(),
        state: row.state.as_str().to_owned(),
        reason: Mask::new(true).text(&kept),
        changed,
        result,
    };
    let mut reply = Reply::new(out);
    if !changed {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "already-dismissed",
            "already dismissed: nothing changed, and its reason is the one it has",
        ));
    }
    Ok(reply.next("teapot findings list"))
}

// ---- fix and reopen (bn-1nu2) ---------------------------------------------------

/// Which of the two commands runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Move {
    Fix,
    Reopen,
}

impl Move {
    /// The label of the line this move keeps in the finding's note.
    const fn label(self) -> &'static str {
        match self {
            Self::Fix => "fixed",
            Self::Reopen => "reopened",
        }
    }

    /// The state the finding is in after the move.
    const fn to(self) -> FindingState {
        match self {
            Self::Fix => FindingState::Fixed,
            Self::Reopen => FindingState::Open,
        }
    }
}

/// What the writer job found and did.
enum Moved {
    Missing,
    Already(FindingRow),
    /// A dismissed finding cannot be fixed: it is reopened first.
    Dismissed(FindingRow),
    Done(FindingRow, FindingState),
}

/// `note` with `line` added; the oldest lines go first when the whole would
/// not fit the store's bound for a note.
fn with_line(note: Option<&str>, line: &str) -> String {
    let mut lines: Vec<&str> = note.map_or_else(Vec::new, |n| n.lines().collect());
    lines.push(line);
    let mut skip = 0;
    let mut total: usize = lines
        .iter()
        .map(|l| l.len() + 1)
        .sum::<usize>()
        .saturating_sub(1);
    while total > store::MAX_TITLE && skip + 1 < lines.len() {
        total = total.saturating_sub(lines[skip].len() + 1);
        skip += 1;
    }
    lines[skip..].join("\n")
}

/// The reason of the newest note line labelled `label`.
fn kept_reason(note: Option<&str>, label: &str) -> Option<String> {
    let prefix = format!("{label}: ");
    note?
        .lines()
        .rev()
        .find_map(|l| l.strip_prefix(&prefix))
        .map(str::to_owned)
}

/// Moves the finding in the writer job: the read that decides `already ...`
/// runs in the same job as the write.
fn move_in_store(
    conn: &mut Connection,
    wanted: &Target,
    step: Move,
    reason: &str,
) -> Result<Moved, CommandError> {
    let Some(row) = find(conn, wanted)? else {
        return Ok(Moved::Missing);
    };
    let before = row.state;
    if before == step.to() {
        return Ok(Moved::Already(row));
    }
    if step == Move::Fix && before == FindingState::Dismissed {
        return Ok(Moved::Dismissed(row));
    }
    let mut line = format!("{}: {reason}", step.label());
    if before == FindingState::Dismissed {
        // `reopen` clears the dismissal; its reason stays in the note.
        // bn-13yf round 11: whole, or withheld when a cut could hide a value.
        let old = teapot_core::redact::cut_for_message(
            row.dismissed_reason.as_deref().unwrap_or_default(),
            200,
        );
        let _ = write!(line, " (was dismissed: {old})");
    }
    let note = with_line(row.note.as_deref(), &line);
    let tx = conn.transaction().map_err(|e| sql_error(&e))?;
    match step {
        Move::Fix => store::set_fixed(&tx, row.id, true).map(drop),
        Move::Reopen if before == FindingState::Dismissed => store::reopen(&tx, row.id).map(drop),
        Move::Reopen => store::set_fixed(&tx, row.id, false).map(drop),
    }
    .map_err(|e| finding_error(&e))?;
    store::set_note(&tx, row.id, Some(&note)).map_err(|e| finding_error(&e))?;
    tx.commit().map_err(|e| sql_error(&e))?;
    store::get(conn, row.id)
        .map_err(|e| sql_error(&e))?
        .map(|after| Moved::Done(after, before))
        .ok_or_else(|| no_such_finding(&row.id.to_string()))
}

async fn state_reply<C: FindingsHost>(
    ctx: &C,
    args: &FindingsStateArgs,
    step: Move,
) -> Result<Reply<FindingStateChanged>, CommandError> {
    let reason = args.reason.trim().to_owned();
    if reason.is_empty() {
        return Err(CommandError::usage(
            "no-reason",
            format!(
                "say why with --reason TEXT: a state change without a reason cannot be reviewed later ({})",
                step.label()
            ),
        ));
    }
    if reason.len() > MAX_STATE_REASON {
        return Err(CommandError::usage(
            "reason-too-long",
            format!("--reason is at most {MAX_STATE_REASON} bytes"),
        ));
    }
    let wanted = target(&args.target)?;
    let given = reason.clone();
    let moved = ctx
        .write(move |conn| {
            let moved = move_in_store(conn, &wanted, step, &reason)?;
            let changed = matches!(moved, Moved::Done(..));
            Ok((moved, changed))
        })
        .await?;
    let (row, previous, changed) = match moved {
        Moved::Missing => return Err(no_such_finding(&plain(args.target.trim()))),
        Moved::Dismissed(row) => {
            return Err(CommandError::usage(
                "finding-dismissed",
                format!(
                    "finding {} is dismissed, not open: open it again first, then mark it fixed",
                    row.id
                ),
            )
            .with_fix(CommandLine::with_ids(
                "teapot findings reopen {} --reason TEXT",
                &[&row.id],
            )));
        }
        Moved::Already(row) => {
            let state = row.state;
            (row, state, false)
        }
        Moved::Done(row, before) => (row, before, true),
    };
    let mask = Mask::new(true);
    let kept = if changed {
        Some(given)
    } else {
        kept_reason(row.note.as_deref(), step.label())
    };
    let result = match (changed, step) {
        (true, Move::Fix) => "fixed",
        (true, Move::Reopen) => "reopened",
        (false, Move::Fix) => "already fixed",
        (false, Move::Reopen) => "already open",
    };
    let id = row.id;
    let out = FindingStateChanged {
        id,
        fingerprint: row.fingerprint.to_string(),
        check: row.check_id.clone(),
        previous: previous.as_str().to_owned(),
        state: row.state.as_str().to_owned(),
        reason: kept.map(|r| mask.text(&r)),
        changed,
        result: result.to_owned(),
    };
    let mut reply = Reply::new(out);
    if !changed {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            if step == Move::Fix {
                "already-fixed"
            } else {
                "already-open"
            },
            format!("{result}: nothing changed"),
        ));
    }
    Ok(reply.next(CommandLine::with_ids("teapot findings show {}", &[&id])))
}

// ---- Handlers -------------------------------------------------------------------

impl Handler<Offline> for FindingsFix {
    async fn run(
        ctx: &Offline,
        args: FindingsStateArgs,
    ) -> Result<Reply<FindingStateChanged>, CommandError> {
        state_reply(ctx, &args, Move::Fix).await
    }
}

impl Handler<EngineCtx> for FindingsFix {
    async fn run(
        ctx: &EngineCtx,
        args: FindingsStateArgs,
    ) -> Result<Reply<FindingStateChanged>, CommandError> {
        state_reply(ctx, &args, Move::Fix).await
    }
}

impl Handler<Offline> for FindingsReopen {
    async fn run(
        ctx: &Offline,
        args: FindingsStateArgs,
    ) -> Result<Reply<FindingStateChanged>, CommandError> {
        state_reply(ctx, &args, Move::Reopen).await
    }
}

impl Handler<EngineCtx> for FindingsReopen {
    async fn run(
        ctx: &EngineCtx,
        args: FindingsStateArgs,
    ) -> Result<Reply<FindingStateChanged>, CommandError> {
        state_reply(ctx, &args, Move::Reopen).await
    }
}

impl Handler<Offline> for FindingsList {
    fn run(
        ctx: &Offline,
        args: FindingsListArgs,
    ) -> impl Future<Output = Result<Reply<FindingsListed>, CommandError>> + Send {
        ready(reader(ctx).and_then(|conn| list_reply(&conn, &args)))
    }
}

impl Handler<EngineCtx> for FindingsList {
    fn run(
        ctx: &EngineCtx,
        args: FindingsListArgs,
    ) -> impl Future<Output = Result<Reply<FindingsListed>, CommandError>> + Send {
        ready(reader(ctx).and_then(|conn| list_reply(&conn, &args)))
    }
}

impl Handler<Offline> for FindingsShow {
    fn run(
        ctx: &Offline,
        args: FindingsShowArgs,
    ) -> impl Future<Output = Result<Reply<FindingDetail>, CommandError>> + Send {
        ready(reader(ctx).and_then(|conn| show_reply(ctx, &conn, &args)))
    }
}

impl Handler<EngineCtx> for FindingsShow {
    fn run(
        ctx: &EngineCtx,
        args: FindingsShowArgs,
    ) -> impl Future<Output = Result<Reply<FindingDetail>, CommandError>> + Send {
        ready(reader(ctx).and_then(|conn| show_reply(ctx, &conn, &args)))
    }
}

impl Handler<Offline> for FindingsDismiss {
    async fn run(
        ctx: &Offline,
        args: FindingsDismissArgs,
    ) -> Result<Reply<FindingDismissed>, CommandError> {
        dismiss_reply(ctx, &args).await
    }
}

impl Handler<EngineCtx> for FindingsDismiss {
    async fn run(
        ctx: &EngineCtx,
        args: FindingsDismissArgs,
    ) -> Result<Reply<FindingDismissed>, CommandError> {
        dismiss_reply(ctx, &args).await
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use serde_json::json;
    use teapot_core::findings::{Confidence, Endpoint, Finding, FindingSource, Severity};
    use teapot_store::findings::{Report, record};
    use teapot_store::open::{open_read, open_write};
    use teapot_store::project::ProjectDir;
    use time::macros::datetime;

    use super::*;
    use crate::commands::snapshot::hook;

    fn finding(check: &str, shape: &str) -> Finding {
        Finding {
            check_id: check.to_owned(),
            severity: Severity::High,
            confidence: Confidence::Firm,
            source: FindingSource::Active,
            endpoint: Endpoint {
                shape_key: format!("s1-{shape:0>32}"),
                scheme: "https".to_owned(),
                host: "shop.example".to_owned(),
                port: 443,
                method: "GET".to_owned(),
                template: format!("/{shape}"),
            },
            point: None,
            title: format!("{check} on /{shape}"),
            description: "d".to_owned(),
            remediation: "r".to_owned(),
            detail: json!({}),
            group_key: None,
            session: None,
            evidence: Vec::new(),
        }
    }

    /// bn-2ydc8: `findings list` counts the findings, then lists them. A
    /// scan that records one between the two must not make the total, the
    /// severity counts and the rows disagree: all are of one snapshot.
    #[test]
    fn a_finding_recorded_while_the_page_is_read_is_not_half_on_it() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("test").expect("acquire");
        let mut conn = open_write(&dir, &acquired.lock).expect("writer");
        let at = datetime!(2026-12-15 10:00:00 UTC);
        let first = finding("xss.reflected", "a");
        record(
            &mut conn,
            &Report {
                finding: &first,
                job: None,
                at,
            },
            &[],
        )
        .expect("first");
        let recording = RefCell::new(Some(conn));
        let _hook = hook::set(move || {
            // A scan's second finding, committed while the page is read.
            let Some(mut conn) = recording.borrow_mut().take() else {
                return;
            };
            let second = finding("sqli.error", "b");
            record(
                &mut conn,
                &Report {
                    finding: &second,
                    job: None,
                    at,
                },
                &[],
            )
            .expect("second");
        });
        let reader = open_read(&dir).expect("reader");
        let args = FindingsListArgs::default();

        // The page began before the commit: one finding in every figure.
        let before = list_reply(&reader, &args).expect("list").value;
        hook::clear();
        assert_eq!(before.total, 1, "{before:#?}");
        assert_eq!(before.counts.high, 1, "{before:#?}");
        assert_eq!(before.rows.len(), 1, "{before:#?}");

        // The next page began after it: two in every figure.
        let after = list_reply(&reader, &args).expect("list").value;
        assert_eq!(after.total, 2, "{after:#?}");
        assert_eq!(after.counts.high, 2, "{after:#?}");
        assert_eq!(after.rows.len(), 2, "{after:#?}");
    }
}
