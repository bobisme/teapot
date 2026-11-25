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

use teapot_api::commands::leads::{
    DEFAULT_LIMIT, LeadDetail, LeadDismissal, LeadDismissed, LeadEndpoint, LeadListRow, LeadPoint,
    LeadPromoted, LeadsDismiss, LeadsDismissArgs, LeadsList, LeadsListArgs, LeadsListed,
    LeadsPromote, LeadsPromoteArgs, LeadsShow, LeadsShowArgs, LeadsStatus, LeadsStatusResult,
    MAX_FLOWS, MAX_LIMIT, MAX_TEXT, WAIT_DEFAULT_SECS, WAIT_MAX_SECS,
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
use super::flows::{Settle as _, shell_word};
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
            text.chars().take(48).collect::<String>().escape_debug()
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

/// A follow-up that may be printed as a `Next:` line: one line of printable
/// ASCII that is a `teapot` command.
fn runnable(line: &str) -> bool {
    line.len() <= MAX_FOLLOW_UP
        && line.starts_with("teapot ")
        && line.bytes().all(|b| (0x20..0x7f).contains(&b))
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
        follow_up: row.follow_up.clone(),
        finding: row.promoted_finding,
        last_seen: time_text(row.last_at),
    }
}

// ---- list -----------------------------------------------------------------------

/// The command for the page after lead `after`, with the filters of `args`.
fn page_command(args: &LeadsListArgs, after: i64) -> String {
    let mut cmd = filtered_command(args);
    let _ = write!(cmd, " --after {after}");
    cmd
}

/// bn-3li3: the list of `args` that waits for the lead rules.
fn wait_command(args: &LeadsListArgs) -> String {
    let mut cmd = filtered_command(args);
    cmd.push_str(" --wait");
    if let Some(secs) = args.wait_timeout.filter(|s| *s != WAIT_DEFAULT_SECS) {
        let _ = write!(cmd, " --wait-timeout {secs}");
    }
    cmd
}

/// `teapot leads list` with the filters and the limit of `args`.
fn filtered_command(args: &LeadsListArgs) -> String {
    let mut cmd = String::from("teapot leads list");
    for (flag, value) in [("--rule", &args.rule), ("--host", &args.host)] {
        if let Some(v) = value {
            let _ = write!(cmd, " {flag} {}", shell_word(v));
        }
    }
    for v in &args.state {
        let _ = write!(cmd, " --state {}", shell_word(v));
    }
    if args.untested {
        cmd.push_str(" --untested");
    }
    if args.tested {
        cmd.push_str(" --tested");
    }
    if args.limit != DEFAULT_LIMIT {
        let _ = write!(cmd, " --limit {}", args.limit);
    }
    cmd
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
    let mut rows = page(conn, args, &states, limit)?;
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
            reply = match top.follow_up.as_deref() {
                Some(line) if runnable(line) => reply.next(line.to_owned()),
                _ => reply.next(format!("teapot leads show {}", top.id)),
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
    let lead = store::get(conn, id)
        .map_err(|e| sql_error(&e))?
        .ok_or_else(|| no_such_lead(&plain(args.target.trim())))?;
    let mask = Mask::new(!args.values);
    let flows: Vec<u64> = store::flows_of(conn, id)
        .map_err(|e| sql_error(&e))?
        .iter()
        .take(MAX_FLOWS)
        .map(|f| f.0)
        .collect();
    let dismissals = store::dismissals(conn, sfindings::MAX_PAGE)
        .map_err(|e| sql_error(&e))?
        .iter()
        .filter(|d| covers(d, &lead))
        .map(|d| LeadDismissal {
            scope: d.dismissal.target.scope().as_str().to_owned(),
            reason: mask.text(&d.dismissal.reason),
            at: time_text(d.dismissal.at),
        })
        .collect();
    let tested = Tested::new(conn).of(&lead.shape_key)?;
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
        follow_up: lead.follow_up.clone(),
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
    let next = match (&detail.follow_up, detail.flows.first()) {
        (Some(line), _) if runnable(line) => line.clone(),
        (_, Some(flow)) => format!("teapot flows show {flow}"),
        _ => "teapot leads list".to_owned(),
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
    let next = format!("teapot findings show {}", out.finding);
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

fn status_result(
    follower: String,
    capacity: Option<crate::leads::cross::CapacityStatus>,
) -> LeadsStatusResult {
    LeadsStatusResult {
        follower,
        endpoints_tracked: capacity.map(|c| c.tracked),
        endpoints_limit: crate::leads::cross::MAX_ENDPOINTS,
        endpoints_single_session: capacity.map(|c| c.single_session),
        endpoints_evicted: capacity.map(|c| c.evicted),
        endpoints_dropped: capacity.map(|c| c.dropped),
        saturation_policy: "drop-new-endpoints".to_owned(),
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
        ))))
    }
}

impl Handler<EngineCtx> for LeadsStatus {
    fn run(
        ctx: &EngineCtx,
        _: NoArgs,
    ) -> impl Future<Output = Result<Reply<LeadsStatusResult>, CommandError>> + Send {
        ready(Ok(Reply::new(status_result(
            ctx.passive.status().state,
            ctx.passive.cross_capacity(),
        ))))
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
            list_reply(&conn, &args, rules)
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
        list_reply(&conn, &args, caught)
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
