//! Handlers of `leads list|show|dismiss|promote`.
//!
//! Owner: bn-1ae3 (M5, notes/m5-layout.md). Types:
//! `teapot_api::commands::leads`; rows: `teapot_store::leads`; the engine
//! side: `crate::leads::Leads` (`ctx.leads`).
//!
//! # Reading
//!
//! `list` and `show` open `project.db` read-only in both contexts (an engine
//! and no engine), as `findings list|show` do. A lead's text is redacted when
//! it is raised; it is masked again here with the export redaction rules
//! (`Mask`) unless `show --values` says otherwise. Text pages escape
//! everything that is not printable ASCII (titles, details and names come
//! from targets and rules).
//!
//! `list` is the store's ranked order. A page is cut at `--limit`; the cursor
//! is a lead id, turned back into its (rank, id) place for the store. The
//! `--tested` and `--untested` filters are not in the store query (whether an
//! endpoint was tested is a row of another table), so a filtered list reads
//! pages until it has enough rows or [`MAX_SCANNED`] leads.
//!
//! # Writing
//!
//! `dismiss` goes through `ctx.leads.dismiss` when an engine runs, and, as
//! `findings dismiss` does, through the project lock and
//! `teapot_store::leads::dismiss` when none does. Both store one dismissal and
//! hide the open leads it covers in one transaction, so a second dismiss of
//! the same scope is `already dismissed`. `promote` needs the engine (the
//! findings recorder and the header counts live there): `ctx.leads.promote`.
//!
//! # Waiting for the lead rules (bn-3li3)
//!
//! Leads are raised by followers after a flow is stored, so `list` looks at
//! how far they are (`crate::leads::progress`): with `--wait` it waits for
//! them, within its bound, before it reads; without it, a list made while
//! they are behind carries `lead-rules-running` and its `Next:` line is
//! `leads list --wait` with the same filters. Offline there is no follower:
//! the positions are the watermarks the store recorded, nothing can move
//! them, so `--wait` answers at once and `lead-rules-not-running` says that
//! no engine runs the rules. A list made while the rules are current is
//! the list it always was.
//!
//! # The follow-up
//!
//! A lead's follow-up is a `teapot ...` line a rule wrote. It is printed as the
//! `Next:` line only when it is one line of printable ASCII (it is hostile
//! text until then); otherwise the line is `teapot leads show <n>`.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::future::{Future, ready};
use std::time::Duration;
use teapot_api::registry::CommandLine;

use teapot_api::commands::leads::{
    LeadDetail, LeadDismissal, LeadDismissed, LeadEndpoint, LeadListRow, LeadPoint, LeadPromoted,
    LeadsDismiss, LeadsDismissArgs, LeadsList, LeadsListArgs, LeadsListed, LeadsPromote,
    LeadsPromoteArgs, LeadsShow, LeadsShowArgs, LeadsStatus, LeadsStatusResult, MAX_FLOWS,
    MAX_LIMIT, MAX_TEXT, WAIT_DEFAULT_SECS, WAIT_MAX_SECS,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, NoArgs, Reply};
use teapot_core::filter::error::nearest;
use teapot_core::findings::{DismissScope, LeadState, PointRef};
use teapot_store::annotate::Connection;
use teapot_store::findings as sfindings;
use teapot_store::leads::{
    self as store, Dismissal, LeadCursor, LeadError, LeadQuery, LeadRow, Target,
};

use super::Offline;
use super::findings::{
    FindingsHost, Mask, WIDTH, compact, fact, plain, reader, section, sql_error, time_text, wrap,
};
use super::flows::Settle as _;
use super::snapshot;
use crate::engine::EngineCtx;
use crate::leads::LeadsError;
use crate::leads::progress::{self, Caught};

/// Leads a filtered list reads at most to fill its page.
pub const MAX_SCANNED: usize = 50_000;

/// Longest follow-up printed as a `Next:` line, in bytes.
const MAX_FOLLOW_UP: usize = 1024;

// ---- Errors ---------------------------------------------------------------------

fn no_such_lead(what: &str) -> CommandError {
    CommandError::usage(
        "no-such-lead",
        format!("there is no lead {what}; `leads list --state all` lists every lead"),
    )
    .with_fix("teapot leads list")
}

fn lead_error(error: &LeadError) -> CommandError {
    match error {
        LeadError::NotFound(id) => no_such_lead(&id.to_string()),
        LeadError::Invalid(message) => CommandError::usage("invalid-lead-text", message),
        other => CommandError::system("store-error", other.to_string())
            .with_fix("teapot projects verify"),
    }
}

fn leads_error(error: &LeadsError) -> CommandError {
    match error {
        LeadsError::NotFound(id) => no_such_lead(&id.to_string()),
        LeadsError::WriterGone => CommandError::system(
            "capture-not-running",
            "the store writer is not running, so the engine cannot change leads",
        )
        .with_fix("teapot proxy capture resume"),
        LeadsError::WriterBusy => CommandError::system(
            "writer-busy",
            "the store writer did not take the change in time; try again",
        ),
        LeadsError::Store(message) => {
            CommandError::system("store-error", message.clone()).with_fix("teapot projects verify")
        }
    }
}

// ---- Arguments ------------------------------------------------------------------

/// The lead id `text` names.
fn target(text: &str) -> Result<i64, CommandError> {
    let text = text.trim();
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        return text.parse::<i64>().map_err(|_| no_such_lead(text));
    }
    Err(CommandError::usage(
        "bad-lead",
        format!(
            "`{}` is not a lead id (a number from `leads list`)",
            teapot_api::registry::clipped_for_record(text, 48).escape_debug()
        ),
    )
    .with_fix("teapot leads list"))
}

/// The states `--state` names; empty means open, `all` means every state.
fn states(values: &[String]) -> Result<Vec<LeadState>, CommandError> {
    let words: Vec<&str> = values
        .iter()
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|w| !w.is_empty())
        .collect();
    if words.is_empty() {
        return Ok(vec![LeadState::Open]);
    }
    let mut out = Vec::new();
    for word in words {
        if word == "all" {
            return Ok(Vec::new());
        }
        let state = word.parse::<LeadState>().map_err(|e| {
            let mut allowed: Vec<&str> = LeadState::ALL.iter().map(|s| s.as_str()).collect();
            allowed.push("all");
            let hint = nearest(&e.name, allowed.iter().copied())
                .map_or_else(String::new, |n| format!("; did you mean `{n}`?"));
            CommandError::usage(
                "bad-state",
                format!(
                    "--state: `{}` is not a lead state; allowed: open, dismissed, promoted, all{hint}",
                    e.name.escape_debug()
                ),
            )
        })?;
        if !out.contains(&state) {
            out.push(state);
        }
    }
    Ok(out)
}

fn scope_of(word: Option<&str>) -> Result<DismissScope, CommandError> {
    let Some(word) = word.map(str::trim).filter(|w| !w.is_empty()) else {
        return Ok(DismissScope::Lead);
    };
    word.parse::<DismissScope>().map_err(|e| {
        let hint = nearest(&e.name, DismissScope::ALL.iter().map(|s| s.as_str()))
            .map_or_else(String::new, |n| format!("; did you mean `{n}`?"));
        CommandError::usage(
            "bad-scope",
            format!(
                "--scope: `{}` is not a dismiss scope; allowed: lead, endpoint, rule{hint}",
                e.name.escape_debug()
            ),
        )
    })
}

fn bounded_text(flag: &str, text: Option<&str>) -> Result<Option<String>, CommandError> {
    let Some(text) = text.map(str::trim).filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    if text.len() > MAX_TEXT {
        return Err(CommandError::usage(
            "text-too-long",
            format!("--{flag} is at most {MAX_TEXT} bytes"),
        ));
    }
    Ok(Some(text.to_owned()))
}

// ---- Rows -----------------------------------------------------------------------

fn point_text(point: Option<&PointRef>, key: &str) -> Option<String> {
    point
        .and_then(|p| p.point.get(key))
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned)
}

/// A rank as it is shown: three decimals.
fn shown_rank(rank: f64) -> f64 {
    (rank * 1000.0).round() / 1000.0
}

/// Whether endpoints were tested, asked once per endpoint.
struct Tested<'a> {
    conn: &'a Connection,
    seen: HashMap<String, bool>,
}

impl<'a> Tested<'a> {
    fn new(conn: &'a Connection) -> Self {
        Self {
            conn,
            seen: HashMap::new(),
        }
    }

    fn of(&mut self, shape_key: &str) -> Result<bool, CommandError> {
        if let Some(&t) = self.seen.get(shape_key) {
            return Ok(t);
        }
        let t = sfindings::last_tested(self.conn, shape_key, &[])
            .map_err(|e| sql_error(&e))?
            .is_some();
        self.seen.insert(shape_key.to_owned(), t);
        Ok(t)
    }
}

fn list_row(row: &LeadRow, tested: bool, mask: &Mask) -> LeadListRow {
    LeadListRow {
        id: row.id,
        rank: shown_rank(row.rank),
        weight: row.weight,
        rule: row.rule.clone(),
        source: row.source.as_str().to_owned(),
        state: row.state.as_str().to_owned(),
        title: mask.text(&row.title),
        host: row.host.clone(),
        method: row.method.clone(),
        path: row.template.clone(),
        point: point_text(row.point.as_ref(), "name"),
        seen: row.seen,
        tested,
        follow_up: row.follow_up.as_deref().and_then(CommandLine::stored),
        finding: row.promoted_finding,
        last_seen: time_text(row.last_at),
    }
}

// ---- list -----------------------------------------------------------------------

/// The command for the page after lead `after`, with the filters of `args`.
fn page_command(args: &LeadsListArgs, after: i64) -> CommandLine {
    list_line(&LeadsListArgs {
        after: u64::try_from(after).ok(),
        ..args.clone()
    })
}

/// bn-3li3: the list of `args` that waits for the lead rules.
fn wait_command(args: &LeadsListArgs) -> CommandLine {
    list_line(&LeadsListArgs {
        wait: true,
        ..args.clone()
    })
}

/// `teapot leads list` as the audit log records `args`.
fn list_line(args: &LeadsListArgs) -> CommandLine {
    teapot_api::registry::call_command::<LeadsList>(args)
        .unwrap_or_else(|| CommandLine::fixed("teapot leads list --help"))
}

/// bn-3li3: how long `--wait` waits. `--wait-timeout` without `--wait`, or
/// out of 1 to [`WAIT_MAX_SECS`], is a usage error.
fn wait_bound(args: &LeadsListArgs) -> Result<Duration, CommandError> {
    match args.wait_timeout {
        Some(_) if !args.wait => Err(CommandError::usage(
            "wait-timeout-without-wait",
            "--wait-timeout bounds --wait; give --wait too",
        )
        .with_fix("teapot leads list --wait")),
        Some(secs) if secs == 0 || secs > WAIT_MAX_SECS => Err(CommandError::usage(
            "bad-wait-timeout",
            format!("--wait-timeout is 1 to {WAIT_MAX_SECS} seconds, not {secs}"),
        )),
        secs => Ok(Duration::from_secs(secs.unwrap_or(WAIT_DEFAULT_SECS))),
    }
}

/// The newest flow id the store holds; `None` when it cannot be read.
fn newest_flow(conn: &Connection) -> Option<u64> {
    conn.query_row("SELECT coalesce(max(id), 0) FROM flows", [], |r| {
        r.get::<_, i64>(0)
    })
    .ok()
    .and_then(|id| u64::try_from(id).ok())
}

/// With no engine: the lead rules as far as the store recorded them (the
/// passive follower's and the site map's watermarks); current when they
/// cannot be read.
fn offline_rules(conn: &Connection) -> Caught {
    let marks = conn.query_row(
        "SELECT (SELECT watermark FROM passive_state WHERE singleton = 1), \
                (SELECT watermark FROM sitemap_state WHERE singleton = 1), \
                (SELECT coalesce(max(id), 0) FROM flows)",
        [],
        |r| {
            Ok((
                r.get::<_, Option<i64>>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, i64>(2)?,
            ))
        },
    );
    let word = |v: i64| u64::try_from(v).unwrap_or(0);
    match marks {
        Ok((Some(passive), Some(map), newest)) => {
            progress::offline(word(passive), word(map), word(newest))
        }
        _ => Caught::Current,
    }
}

/// bn-3k31k: says so while flows wait to be judged to the end.
fn with_waiting(reply: Reply<LeadsListed>, waiting: u64, running: bool) -> Reply<LeadsListed> {
    match crate::checks::passive::waiting_advice(waiting, running) {
        Some(advice) => reply.advise(advice),
        None => reply,
    }
}

/// The ranked rows after `cursor`, at most `limit + 1`, and the filtered
/// ones only when `--tested` or `--untested` asks.
fn page(
    conn: &Connection,
    args: &LeadsListArgs,
    states: &[LeadState],
    limit: usize,
) -> Result<Vec<(LeadRow, bool)>, CommandError> {
    let mut cursor = match args.after {
        None => None,
        Some(id) => {
            let id = i64::try_from(id).unwrap_or(i64::MAX);
            let lead = store::get(conn, id)
                .map_err(|e| sql_error(&e))?
                .ok_or_else(|| {
                    CommandError::usage(
                        "bad-after",
                        format!("--after: there is no lead {id}; use the `after` of the last page"),
                    )
                })?;
            Some(LeadCursor {
                rank: lead.rank,
                id: lead.id,
            })
        }
    };
    // The cursor is a rank the next read compares with: both are of the one
    // snapshot (bn-2ydc8), or a lead re-ranked between them is shown twice or
    // not at all.
    snapshot::between_reads();
    let filtering = args.tested || args.untested;
    let mut tested = Tested::new(conn);
    let mut out: Vec<(LeadRow, bool)> = Vec::new();
    let mut scanned = 0usize;
    loop {
        let rows = store::list(
            conn,
            &LeadQuery {
                states,
                rule: args.rule.as_deref(),
                host: args.host.as_deref(),
                shape_key: None,
                after: cursor,
                limit: if filtering {
                    sfindings::MAX_PAGE
                } else {
                    limit + 1
                },
            },
        )
        .map_err(|e| sql_error(&e))?;
        let full = rows.len()
            >= if filtering {
                sfindings::MAX_PAGE
            } else {
                limit + 1
            };
        scanned += rows.len();
        cursor = rows.last().map(|r| LeadCursor {
            rank: r.rank,
            id: r.id,
        });
        for row in rows {
            let t = tested.of(&row.shape_key)?;
            if (args.tested && !t) || (args.untested && t) {
                continue;
            }
            out.push((row, t));
            if out.len() > limit {
                return Ok(out);
            }
        }
        if !full || scanned >= MAX_SCANNED {
            return Ok(out);
        }
    }
}

/// The page of `args` over `conn`, with what `rules` says of the lead rules
/// (bn-3li3: nothing when they are current).
///
/// # Errors
///
/// A usage error for a bad filter value, limit or cursor; a system error when
/// the store cannot be read.
pub fn list_reply(
    conn: &Connection,
    args: &LeadsListArgs,
    rules: Caught,
) -> Result<Reply<LeadsListed>, CommandError> {
    wait_bound(args)?;
    if args.limit == 0 || args.limit > MAX_LIMIT {
        return Err(CommandError::usage(
            "bad-limit",
            format!("--limit is 1 to {MAX_LIMIT}, not {}", args.limit),
        ));
    }
    if args.tested && args.untested {
        return Err(CommandError::usage(
            "tested-and-untested",
            "--tested and --untested exclude each other; give one",
        ));
    }
    let states = states(&args.state)?;
    let limit = args.limit as usize;
    let mut rows = snapshot::read(conn, |conn| page(conn, args, &states, limit))?;
    let more = rows.len() > limit;
    rows.truncate(limit);
    let mask = Mask::new(true);
    let rows: Vec<LeadListRow> = rows.iter().map(|(r, t)| list_row(r, *t, &mask)).collect();
    let first = rows.first().cloned();
    let cursor = rows.last().map(|r| r.id);
    let mut reply = Reply::new(LeadsListed {
        count: rows.len() as u64,
        more,
        rows,
    });
    if more && let Some(cursor) = cursor {
        reply = reply.advise(
            Advice::new(AdviceLevel::Info, "next-page", format!("after {cursor}"))
                .with_command(page_command(args, cursor)),
        );
    }
    // bn-3li3: while the rules may still raise leads, the next thing to do
    // is to wait for them.
    let behind = match rules {
        Caught::Current => None,
        Caught::Behind(b) => Some(b),
    };
    let wait_next = behind.as_ref().is_some_and(progress::may_catch_up);
    if wait_next {
        reply = reply.next(wait_command(args));
    }
    match first {
        Some(_) if wait_next => {}
        Some(top) => {
            reply = match top.follow_up.as_deref().and_then(CommandLine::stored) {
                Some(line) if line.as_str().len() <= MAX_FOLLOW_UP => reply.next(line),
                _ => reply.next(CommandLine::with_ids("teapot leads show {}", &[&top.id])),
            };
        }
        None => {
            reply = reply.advise(Advice::new(
                AdviceLevel::Info,
                "no-leads",
                if args.after.is_none() {
                    "no lead matches; `--state all` includes dismissed and promoted ones"
                } else {
                    "no more leads"
                },
            ));
        }
    }
    if let Some(b) = behind {
        reply = reply.advise(progress::advice(&b, &wait_command(args)));
    }
    Ok(reply)
}

// ---- show -----------------------------------------------------------------------

/// True when `d` covers `lead`.
fn covers(d: &store::DismissalRow, lead: &LeadRow) -> bool {
    d.dismissal.rule == lead.rule
        && match &d.dismissal.target {
            Target::Lead(key) => *key == lead.key,
            Target::Endpoint(shape) => *shape == lead.shape_key,
            Target::Rule => true,
        }
}

/// The page `leads show` prints in text.
fn detail_page(d: &LeadDetail) -> String {
    let mut page = String::new();
    let _ = writeln!(page, "Lead {}", d.id);
    for line in wrap(&plain(&d.title), WIDTH - 2) {
        let _ = writeln!(page, "  {line}");
    }
    page.push('\n');
    fact(&mut page, "rule", &format!("{} ({})", d.rule, d.source));
    fact(&mut page, "state", &d.state);
    fact(
        &mut page,
        "rank",
        &format!(
            "{} (weight {}, {})",
            d.rank,
            d.weight,
            if d.tested { "tested" } else { "untested" }
        ),
    );
    let e = &d.endpoint;
    fact(
        &mut page,
        "endpoint",
        &format!("{} {}:{}{}", e.method, e.host, e.port, e.path),
    );
    if let Some(p) = &d.point {
        fact(
            &mut page,
            "point",
            &format!(
                "{} ({})",
                p.name.as_deref().unwrap_or("-"),
                p.class.as_deref().unwrap_or("-")
            ),
        );
    }
    fact(
        &mut page,
        "seen",
        &format!("{} time(s), last {}", d.seen, d.last_seen),
    );
    if !d.flows.is_empty() {
        let flows: Vec<String> = d.flows.iter().map(u64::to_string).collect();
        fact(&mut page, "flows", &flows.join(", "));
    }
    if let Some(f) = &d.follow_up {
        fact(&mut page, "follow-up", f);
    }
    if let Some(finding) = d.finding {
        fact(&mut page, "finding", &finding.to_string());
    }
    for dismissal in &d.dismissals {
        let why = if dismissal.reason.is_empty() {
            "no reason given"
        } else {
            &dismissal.reason
        };
        fact(
            &mut page,
            "dismissed",
            &format!("scope {}: {why}", dismissal.scope),
        );
    }
    fact(&mut page, "key", &d.key);
    if d.detail.as_object().is_some_and(|m| !m.is_empty()) {
        section(&mut page, "Detail", &compact(&d.detail));
    }
    page
}

/// `leads show` of `args.target` over `conn`.
///
/// # Errors
///
/// A usage error for a target that is not a lead id or names no lead; a
/// system error when the store cannot be read.
pub fn show_reply(
    conn: &Connection,
    args: &LeadsShowArgs,
) -> Result<Reply<LeadDetail>, CommandError> {
    let id = target(&args.target)?;
    // The lead, its flows, the dismissals that cover it and whether its
    // endpoint was tested are one moment of the store (bn-2ydc8): a dismissal
    // between the lead's read and the dismissals' must not show a lead that
    // is open with a dismissal.
    let (lead, flows, covering, tested) = snapshot::read(conn, |conn| {
        let lead = store::get(conn, id)
            .map_err(|e| sql_error(&e))?
            .ok_or_else(|| no_such_lead(&plain(args.target.trim())))?;
        snapshot::between_reads();
        let flows: Vec<u64> = store::flows_of(conn, id)
            .map_err(|e| sql_error(&e))?
            .iter()
            .take(MAX_FLOWS)
            .map(|f| f.0)
            .collect();
        let covering: Vec<store::DismissalRow> = store::dismissals(conn, sfindings::MAX_PAGE)
            .map_err(|e| sql_error(&e))?
            .into_iter()
            .filter(|d| covers(d, &lead))
            .collect();
        let tested = Tested::new(conn).of(&lead.shape_key)?;
        Ok((lead, flows, covering, tested))
    })?;
    let mask = Mask::new(!args.values);
    let dismissals = covering
        .iter()
        .map(|d| LeadDismissal {
            scope: d.dismissal.target.scope().as_str().to_owned(),
            reason: mask.text(&d.dismissal.reason),
            at: time_text(d.dismissal.at),
        })
        .collect();
    let mut detail = LeadDetail {
        id: lead.id,
        rule: lead.rule.clone(),
        key: lead.key.as_str().to_owned(),
        source: lead.source.as_str().to_owned(),
        state: lead.state.as_str().to_owned(),
        rank: shown_rank(lead.rank),
        weight: lead.weight,
        tested,
        title: mask.text(&lead.title),
        endpoint: LeadEndpoint {
            host: lead.host.clone(),
            port: lead.port,
            method: lead.method.clone(),
            path: lead.template.clone(),
            shape: lead.shape_key.clone(),
        },
        point: lead.point.as_ref().map(|p| LeadPoint {
            id: p.id.clone(),
            name: point_text(Some(p), "name"),
            class: point_text(Some(p), "class"),
        }),
        detail: mask.json(&lead.detail),
        follow_up: lead.follow_up.as_deref().and_then(CommandLine::stored),
        seen: lead.seen,
        first_seen: time_text(lead.first_at),
        last_seen: time_text(lead.last_at),
        flows,
        finding: lead.promoted_finding,
        dismissals,
        values_shown: args.values,
        text: String::new(),
    };
    detail.text = detail_page(&detail);
    let stored = detail
        .follow_up
        .as_deref()
        .and_then(CommandLine::stored)
        .filter(|l| l.as_str().len() <= MAX_FOLLOW_UP);
    let next = match (stored, detail.flows.first()) {
        (Some(line), _) => line,
        (_, Some(flow)) => CommandLine::with_ids("teapot flows show {}", &[flow]),
        _ => CommandLine::fixed("teapot leads list"),
    };
    let mut reply = Reply::new(detail).next(next);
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

/// A context that can dismiss a lead: through the engine's leads handle, or
/// under the project lock with no engine.
pub(crate) trait LeadsHost: FindingsHost {
    /// Stores the dismissal of lead `id` in `scope`.
    fn dismiss_lead(
        &self,
        id: i64,
        scope: DismissScope,
        reason: String,
    ) -> impl Future<Output = Result<store::Dismissed, CommandError>> + Send;
}

impl LeadsHost for Offline {
    async fn dismiss_lead(
        &self,
        id: i64,
        scope: DismissScope,
        reason: String,
    ) -> Result<store::Dismissed, CommandError> {
        let at = self.clock().now_utc();
        self.write(move |conn| {
            let result = store::get(conn, id)
                .map_err(LeadError::from)
                .and_then(|lead| lead.ok_or(LeadError::NotFound(id)))
                .and_then(|lead| {
                    store::dismiss(conn, &Dismissal::of_lead(&lead, scope, reason, at))
                });
            result.map(|done| (done, false)).map_err(|e| lead_error(&e))
        })
        .await
    }
}

impl LeadsHost for EngineCtx {
    async fn dismiss_lead(
        &self,
        id: i64,
        scope: DismissScope,
        reason: String,
    ) -> Result<store::Dismissed, CommandError> {
        let cx = super::writer::current_cx()?;
        self.leads
            .dismiss_async(&cx, id, scope, reason)
            .await
            .map_err(|e| leads_error(&e))
    }
}

/// The reason the dismissal of `lead` in `scope` holds in the store.
fn stored_reason(conn: &Connection, lead: &LeadRow, scope: DismissScope) -> String {
    store::dismissals(conn, sfindings::MAX_PAGE)
        .unwrap_or_default()
        .into_iter()
        .find(|d| d.dismissal.target.scope() == scope && covers(d, lead))
        .map_or_else(String::new, |d| d.dismissal.reason)
}

async fn dismiss_reply<C: LeadsHost>(
    ctx: &C,
    args: &LeadsDismissArgs,
) -> Result<Reply<LeadDismissed>, CommandError> {
    let id = target(&args.target)?;
    let scope = scope_of(args.scope.as_deref())?;
    let reason = bounded_text("reason", args.reason.as_deref())?.unwrap_or_default();
    let conn = reader(ctx)?;
    let lead = store::get(&conn, id)
        .map_err(|e| sql_error(&e))?
        .ok_or_else(|| no_such_lead(&plain(args.target.trim())))?;
    let done = ctx.dismiss_lead(id, scope, reason.clone()).await?;
    let after = store::get(&conn, id)
        .map_err(|e| sql_error(&e))?
        .ok_or_else(|| no_such_lead(&id.to_string()))?;
    let changed = done.new || done.hidden > 0;
    let kept = if done.new {
        reason
    } else {
        stored_reason(&conn, &lead, scope)
    };
    let out = LeadDismissed {
        id,
        rule: lead.rule,
        scope: scope.as_str().to_owned(),
        state: after.state.as_str().to_owned(),
        reason: Mask::new(true).text(&kept),
        hidden: done.hidden as u64,
        changed,
        result: if changed {
            "dismissed".to_owned()
        } else {
            "already dismissed".to_owned()
        },
    };
    let mut reply = Reply::new(out);
    if !changed {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "already-dismissed",
            "already dismissed: nothing changed, and its reason is the one it has",
        ));
    }
    Ok(reply.next("teapot leads list"))
}

// ---- promote --------------------------------------------------------------------

async fn promote_reply(
    ctx: &EngineCtx,
    args: &LeadsPromoteArgs,
) -> Result<Reply<LeadPromoted>, CommandError> {
    let id = target(&args.target)?;
    let note = bounded_text("note", args.note.as_deref())?;
    let cx = super::writer::current_cx()?;
    let lead = ctx
        .leads
        .get_async(&cx, id)
        .await
        .map_err(|e| leads_error(&e))?
        .ok_or_else(|| no_such_lead(&plain(args.target.trim())))?;
    let out = if let (LeadState::Promoted, Some(finding)) = (lead.state, lead.promoted_finding) {
        // Promoted before: change nothing, so the finding's seen count and
        // its first note stay as they are.
        let conn = reader(ctx)?;
        let row = sfindings::get(&conn, finding).map_err(|e| sql_error(&e))?;
        LeadPromoted {
            id,
            rule: lead.rule,
            state: LeadState::Promoted.as_str().to_owned(),
            finding,
            fingerprint: row.map_or_else(String::new, |r| r.fingerprint.to_string()),
            changed: false,
            result: "already promoted".to_owned(),
        }
    } else {
        let promoted = ctx
            .leads
            .promote_async(&cx, id, note)
            .await
            .map_err(|e| leads_error(&e))?;
        LeadPromoted {
            id,
            rule: lead.rule,
            state: LeadState::Promoted.as_str().to_owned(),
            finding: promoted.finding.id,
            fingerprint: promoted.finding.fingerprint.to_string(),
            changed: true,
            result: "promoted".to_owned(),
        }
    };
    let next = CommandLine::with_ids("teapot findings show {}", &[&out.finding]);
    let mut reply = Reply::new(out);
    if !reply.value.changed {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "already-promoted",
            "already promoted: nothing changed, and the finding keeps its first note",
        ));
    }
    Ok(reply.next(next))
}

// ---- Handlers -------------------------------------------------------------------

/// bn-33mr9: the advice that says the OAuth rules dropped something from
/// their bounded memory, so OAuth leads may be missed.
pub const OAUTH_INCOMPLETE: &str = "oauth-incomplete";

/// The `oauth-incomplete` advice for `oauth`, when it dropped anything.
fn oauth_advice(oauth: Option<crate::leads::oauth::Capacity>) -> Option<Advice> {
    oauth
        .and_then(|c| c.message())
        .map(|m| Advice::new(AdviceLevel::Warn, OAUTH_INCOMPLETE, m))
}

fn status_result(
    follower: String,
    capacity: Option<crate::leads::cross::CapacityStatus>,
    oauth: Option<crate::leads::oauth::Capacity>,
) -> LeadsStatusResult {
    LeadsStatusResult {
        follower,
        endpoints_tracked: capacity.map(|c| c.tracked),
        endpoints_limit: crate::leads::cross::MAX_ENDPOINTS,
        endpoints_single_session: capacity.map(|c| c.single_session),
        endpoints_evicted: capacity.map(|c| c.evicted),
        endpoints_dropped: capacity.map(|c| c.dropped),
        saturation_policy: "drop-new-endpoints".to_owned(),
        oauth_authorizations_limit: crate::leads::oauth::MAX_AUTHS,
        oauth_authorizations_dropped: oauth.map(|c| c.authorizations_dropped),
        oauth_redirects_dropped: oauth.map(|c| c.locations_dropped),
    }
}

/// `leads status` for a running engine: the counts, and the
/// `oauth-incomplete` advice when the OAuth rules dropped anything.
fn engine_status(
    follower: String,
    capacity: Option<crate::leads::cross::CapacityStatus>,
    oauth: Option<crate::leads::oauth::Capacity>,
) -> Reply<LeadsStatusResult> {
    let reply = Reply::new(status_result(follower, capacity, oauth));
    match oauth_advice(oauth) {
        Some(advice) => reply.advise(advice),
        None => reply,
    }
}

impl Handler<Offline> for LeadsStatus {
    fn run(
        _: &Offline,
        _: NoArgs,
    ) -> impl Future<Output = Result<Reply<LeadsStatusResult>, CommandError>> + Send {
        ready(Ok(Reply::new(status_result(
            "not-running".to_owned(),
            None,
            None,
        ))))
    }
}

impl Handler<EngineCtx> for LeadsStatus {
    fn run(
        ctx: &EngineCtx,
        _: NoArgs,
    ) -> impl Future<Output = Result<Reply<LeadsStatusResult>, CommandError>> + Send {
        ready(Ok(engine_status(
            ctx.passive.status().state,
            ctx.passive.cross_capacity(),
            ctx.passive.oauth_capacity(),
        )))
    }
}

impl Handler<Offline> for LeadsList {
    fn run(
        ctx: &Offline,
        args: LeadsListArgs,
    ) -> impl Future<Output = Result<Reply<LeadsListed>, CommandError>> + Send {
        // bn-3li3: no follower runs, so there is nothing to wait for:
        // `--wait` answers at once, with what the store recorded.
        ready(reader(ctx).and_then(|conn| {
            let rules = offline_rules(&conn);
            // What the last engine had not judged to the end.
            let waiting = teapot_store::passive::waiting(&conn).unwrap_or(0);
            Ok(with_waiting(
                list_reply(&conn, &args, rules)?,
                waiting,
                false,
            ))
        }))
    }
}

impl Handler<EngineCtx> for LeadsList {
    async fn run(ctx: &EngineCtx, args: LeadsListArgs) -> Result<Reply<LeadsListed>, CommandError> {
        let bound = wait_bound(&args)?;
        let rules = ctx.passive.rules();
        let map = ctx.discovery.progress();
        // bn-3li3: no connection is held across the wait.
        let newest = || reader(ctx).ok().as_ref().and_then(newest_flow);
        let caught = if args.wait {
            progress::caught_up(ctx.settled(), newest, &rules, map.as_ref(), bound).await
        } else {
            newest().map_or(Caught::Current, |target| {
                progress::look(&rules, map.as_ref(), target)
            })
        };
        let conn = reader(ctx)?;
        let waiting = ctx.passive.status().waiting;
        let reply = with_waiting(list_reply(&conn, &args, caught)?, waiting, true);
        // bn-33mr9: the OAuth rules' bounded memory dropped something.
        Ok(match oauth_advice(ctx.passive.oauth_capacity()) {
            Some(advice) => reply.advise(advice),
            None => reply,
        })
    }
}

impl Handler<Offline> for LeadsShow {
    fn run(
        ctx: &Offline,
        args: LeadsShowArgs,
    ) -> impl Future<Output = Result<Reply<LeadDetail>, CommandError>> + Send {
        ready(reader(ctx).and_then(|conn| show_reply(&conn, &args)))
    }
}

impl Handler<EngineCtx> for LeadsShow {
    fn run(
        ctx: &EngineCtx,
        args: LeadsShowArgs,
    ) -> impl Future<Output = Result<Reply<LeadDetail>, CommandError>> + Send {
        ready(reader(ctx).and_then(|conn| show_reply(&conn, &args)))
    }
}

impl Handler<Offline> for LeadsDismiss {
    async fn run(
        ctx: &Offline,
        args: LeadsDismissArgs,
    ) -> Result<Reply<LeadDismissed>, CommandError> {
        dismiss_reply(ctx, &args).await
    }
}

impl Handler<EngineCtx> for LeadsDismiss {
    async fn run(
        ctx: &EngineCtx,
        args: LeadsDismissArgs,
    ) -> Result<Reply<LeadDismissed>, CommandError> {
        dismiss_reply(ctx, &args).await
    }
}

impl Handler<EngineCtx> for LeadsPromote {
    async fn run(
        ctx: &EngineCtx,
        args: LeadsPromoteArgs,
    ) -> Result<Reply<LeadPromoted>, CommandError> {
        promote_reply(ctx, &args).await
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use serde_json::json;
    use teapot_core::findings::{LeadSource, PointRef};
    use teapot_store::leads::{Dismissal, NewLead, Target};
    use teapot_store::open::{open_read, open_write};
    use teapot_store::project::{Acquired, ProjectDir};
    use time::macros::datetime;

    use super::*;
    use crate::commands::snapshot::hook;

    fn new_lead(shape: &str, template: &str) -> NewLead {
        NewLead {
            rule: teapot_core::leads::params::DISCOVERED.to_owned(),
            shape_key: format!("s1-{shape:0>32}"),
            host: "shop.example".to_owned(),
            port: 443,
            method: "GET".to_owned(),
            template: template.to_owned(),
            point: Some(PointRef {
                id: format!("p1:query:{shape}"),
                point: json!({"location": "query", "name": shape, "inventory_name": shape}),
            }),
            title: format!("Discovered query parameter {shape}"),
            detail: json!({"job": 1, "outcome": "found"}),
            weight: 6,
            follow_up: None,
            source: LeadSource::Cross,
            flows: Vec::new(),
            at: datetime!(2026-12-15 10:00:00 UTC),
        }
    }

    fn project() -> (tempfile::TempDir, ProjectDir, Acquired) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("test").expect("acquire");
        (tmp, dir, acquired)
    }

    /// bn-2ydc8: `leads list --after A` reads A's rank, then the leads
    /// ranked below it. A re-rank that lands between the two reads must not
    /// show A on the page after A: both reads are of one snapshot.
    #[test]
    fn a_lead_re_ranked_while_the_page_is_read_is_not_shown_after_itself() {
        let (_tmp, dir, acquired) = project();
        let mut conn = open_write(&dir, &acquired.lock).expect("writer");
        let ids: Vec<i64> = [("a", "/a"), ("b", "/b"), ("c", "/c")]
            .iter()
            .map(|(shape, template)| {
                teapot_store::leads::raise(&mut conn, &new_lead(shape, template))
                    .expect("lead")
                    .id
            })
            .collect();
        teapot_store::leads::set_ranks(&mut conn, &[(ids[0], 3.0), (ids[1], 2.0), (ids[2], 1.0)])
            .expect("ranks");
        let ranked = RefCell::new(Some((conn, ids[0])));
        let _hook = hook::set(move || {
            // The ranking pass: lead A drops below every other lead.
            let Some((mut conn, a)) = ranked.borrow_mut().take() else {
                return;
            };
            teapot_store::leads::set_ranks(&mut conn, &[(a, 0.5)]).expect("re-rank");
        });
        let reader = open_read(&dir).expect("reader");
        let args = LeadsListArgs {
            after: Some(u64::try_from(ids[0]).expect("id")),
            ..LeadsListArgs::default()
        };
        let page = list_reply(&reader, &args, Caught::Current)
            .expect("list")
            .value;
        let shown: Vec<i64> = page.rows.iter().map(|r| r.id).collect();
        let expect = ids[1..].to_vec();
        assert_eq!(shown, expect, "{page:#?}");
    }

    /// bn-2ydc8: `leads show` reads the lead, then the dismissals that cover
    /// it. A dismissal that lands between them must not make the page show
    /// an open lead with a dismissal.
    #[test]
    fn a_dismissal_made_while_the_lead_is_read_is_not_half_on_the_page() {
        let (_tmp, dir, acquired) = project();
        let mut conn = open_write(&dir, &acquired.lock).expect("writer");
        let raised = teapot_store::leads::raise(&mut conn, &new_lead("a", "/a")).expect("lead");
        let (id, key) = (raised.id, raised.key);
        let dismissing = RefCell::new(Some(conn));
        let _hook = hook::set(move || {
            let Some(mut conn) = dismissing.borrow_mut().take() else {
                return;
            };
            teapot_store::leads::dismiss(
                &mut conn,
                &Dismissal {
                    rule: teapot_core::leads::params::DISCOVERED.to_owned(),
                    target: Target::Lead(key.clone()),
                    reason: "not interesting".to_owned(),
                    at: datetime!(2026-12-15 11:00:00 UTC),
                },
            )
            .expect("dismiss");
        });
        let reader = open_read(&dir).expect("reader");
        let args = LeadsShowArgs {
            target: id.to_string(),
            values: false,
        };
        // The page began before the dismissal: the lead as it was.
        let first = show_reply(&reader, &args).expect("show").value;
        hook::clear();
        assert_eq!(first.state, "open", "{first:#?}");
        assert!(first.dismissals.is_empty(), "{first:#?}");
        // The next page began after it.
        let second = show_reply(&reader, &args).expect("show").value;
        assert_eq!(second.state, "dismissed", "{second:#?}");
        assert_eq!(second.dismissals.len(), 1, "{second:#?}");
    }

    /// bn-33mr9 (review cr-35rlx8, th-38yyrt): when the OAuth rules dropped
    /// anything from their bounded memory, `leads status` (and `leads list`,
    /// through the same advice) says the result is incomplete, in its fields
    /// and in a warning; when they dropped nothing, neither says anything.
    #[test]
    fn a_dropped_oauth_authorization_makes_the_status_incomplete() {
        use crate::leads::oauth::Capacity;
        let dropped = Capacity {
            authorizations_dropped: 3,
            locations_dropped: 1,
        };
        let reply = engine_status("running".to_owned(), None, Some(dropped));
        let json = serde_json::to_value(&reply.value).expect("json");
        assert_eq!(json["oauth_authorizations_dropped"], 3);
        assert_eq!(json["oauth_redirects_dropped"], 1);
        assert_eq!(json["oauth_authorizations_limit"], 256);
        let warned: Vec<&Advice> = reply
            .advice
            .iter()
            .filter(|a| a.kind == OAUTH_INCOMPLETE)
            .collect();
        assert_eq!(warned.len(), 1, "{:?}", reply.advice);
        assert_eq!(warned[0].level, AdviceLevel::Warn);
        assert_eq!(
            warned[0].message,
            "3 OAuth authorizations were dropped from memory before their flows ended, and 1 \
             OAuth redirect was dropped from memory before the browser followed it; OAuth leads \
             may be missed (the memory holds 256)"
        );

        let clean = engine_status("running".to_owned(), None, Some(Capacity::default()));
        assert_eq!(clean.value.oauth_authorizations_dropped, Some(0));
        assert!(clean.advice.iter().all(|a| a.kind != OAUTH_INCOMPLETE));
        let unknown = engine_status("running".to_owned(), None, None);
        assert_eq!(unknown.value.oauth_authorizations_dropped, None);
        assert!(unknown.advice.iter().all(|a| a.kind != OAUTH_INCOMPLETE));
    }
}
