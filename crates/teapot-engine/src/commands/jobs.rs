//! Handlers of `jobs list` (offline from the store, live from `crate::jobs`)
//! and `jobs stop` (audit row; `StopController::stop_job`).
//!
//! Owner: bn-19mi (M4, notes/m4-layout.md). Types:
//! `teapot_api::commands::jobs`.
//!
//! # One handler for both contexts
//!
//! Like `macros`, one set of functions serves [`Offline`] (the CLI's own
//! process, no engine) and [`EngineCtx`], through [`JobsCtx`]: the store is
//! read the same way in both, and an engine adds [`Live`], the running jobs
//! with their live counters. So both print the same columns.
//!
//! # What the store says and what is true
//!
//! A job's row says `running` from its start until its end row is written.
//! With no engine, a `running` row was left by an engine that died, and is
//! shown as `interrupted` with reason `engine-crashed`, exactly what the
//! next engine start writes (`teapot_store::jobs::interrupt_running`); its
//! end time is not known, so it has no `ended` and no `elapsed_secs`. With an
//! engine, a `running` row is live when `Jobs::status` lists the job, and
//! `ending` when it does not (its end row is still being written).
//!
//! # `jobs stop`
//!
//! `Jobs::stop_job` sets the job's end state (`stopped`, reason `operator`)
//! and cuts its requests in flight; the job's owner then finishes it and the
//! row is written. The handler waits for both, polling every
//! [`POLL`] for at most [`teapot_api::commands::jobs::STOP_WAIT_SECS`]
//! seconds counted in polls (never the wall clock), and says in the result
//! which happened: `ended` true with the end state from the row, or
//! `ending`. A script job (`scripts run`, ids from the same counter) has no
//! row. The stop controller supplies its winning reason and the tickets to
//! wait on. The result reports kind `script`.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::time::Duration;
use teapot_api::registry::{ArgClass, CommandLine};

use crate::text::stamp;
use asupersync::Cx;
use asupersync::time::sleep;
use teapot_api::commands::crawl::BackendRefused;
use teapot_api::commands::jobs::{
    DEFAULT_LIST_LIMIT, ENDING, INTERRUPTED, JobListed, JobLookup, JobShown, JobStopped, JobsList,
    JobsListArgs, JobsLookup, JobsLookupArgs, JobsShow, JobsShowArgs, JobsStop, JobsStopArgs,
    JobsStopped, MAX_LIST_LIMIT, RUNNING, STOP_WAIT_SECS, StateFilter, StoredDiscovery, StoredRace,
};
use teapot_api::commands::requests::{LookupAccounting, LookupCharge, LookupPass, LookupUnits};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply, reason};
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::redact::{reading_evidence, trusted_version};
use teapot_store::jobs::{self as store, ENGINE_CRASHED, JobFilter, JobRow, JobState};
use teapot_store::open::{self, OpenError};
use teapot_store::project::ProjectDir;
use teapot_store::send_refs::Accounting;
use time::OffsetDateTime;

use super::Offline;
use super::projects::{ProjectCtx, existing};
use crate::allocator::evidence::Evidence;
use crate::allocator::{HallpassSpender, dedicated};
use crate::clock::{Clock as _, SharedClock};
use crate::enforce::broker::{LedgerDebit, LedgerEvidence};
use crate::engine::EngineCtx;
use crate::jobs::backend_refusals::is_backend_refusal;
use crate::jobs::{ActiveJob, ChallengeNotices, JobCounters, Jobs};
use crate::stop::{JobId, ScriptStop, StopController};
use crate::upstream::backend::Route;

/// How often `jobs stop` looks whether the job ended.
pub const POLL: Duration = Duration::from_millis(25);

/// How many ids an unknown-id error names.
const NEAREST: usize = 3;
/// Rows read from the store at a time while a filter looks for a page.
const CHUNK: usize = 500;
/// Longest text a message quotes, in characters.
const CLIP: usize = 120;

/// The running engine's side of the jobs: what [`Offline`] does not have.
#[derive(Debug, Clone, Copy)]
pub struct Live<'a> {
    /// The jobs the engine runs.
    pub jobs: &'a Jobs,
    /// The stop path, for script jobs.
    pub stop: &'a StopController,
    /// The engine clock (elapsed time of a running job).
    pub clock: &'a SharedClock,
    /// bn-1bws5: the engine's backend choice, whose runtime overrides say
    /// whether a job's automatic switch is still in effect.
    pub backends: &'a crate::upstream::backend::BackendChoice,
}

/// What the `jobs` handlers need from the context they run in.
pub trait JobsCtx: ProjectCtx {
    /// The running engine's jobs; `None` with no engine.
    fn live(&self) -> Option<Live<'_>>;

    /// bn-1fva: the project's names a stored command line is checked
    /// against when it is read ([`teapot_api::registry::CommandLine::verify`]).
    /// With no engine: none, so a stored line that names a session or a
    /// check is not shown (it fails closed).
    fn known_names(&self) -> teapot_api::registry::Known;
}

impl JobsCtx for Offline {
    fn live(&self) -> Option<Live<'_>> {
        None
    }

    fn known_names(&self) -> teapot_api::registry::Known {
        teapot_api::registry::Known::EMPTY
    }
}

impl JobsCtx for EngineCtx {
    fn live(&self) -> Option<Live<'_>> {
        Some(Live {
            jobs: &self.jobs,
            stop: &self.stop,
            clock: &self.clock,
            backends: &self.backends,
        })
    }

    fn known_names(&self) -> teapot_api::registry::Known {
        super::known_names(self)
    }
}

/// Adds every automatic backend decision retained by job `id`, and what its
/// backends refused (bn-228o), to the same response envelope the CLI and TUI
/// render.
///
/// Offline readers have no live engine state; both also remain in the stored
/// job result.
pub fn challenge_advice<T>(ctx: &impl JobsCtx, id: u64, mut reply: Reply<T>) -> Reply<T> {
    let refused = refusal_advices(ctx, id);
    for advice in refused.into_iter().chain(challenge_advices(ctx, id)) {
        reply = reply.advise(advice);
    }
    reply
}

/// bn-228o: what the backends of job `id` refused, as every job's command
/// shows it: the running job's record, else the one in its stored `result`.
///
/// The way back to native is the one that works now, never the stored one: a
/// runtime override ends with its engine (bn-1bws5), and the host in a stored
/// command is typed text, which no reader can check.
pub fn backend_refused(
    ctx: &impl JobsCtx,
    id: u64,
    result: Option<&serde_json::Value>,
) -> Vec<BackendRefused> {
    let live = ctx.live();
    let mut refused = live
        .as_ref()
        .and_then(|live| live.jobs.backend_refusals(id))
        .map_or_else(|| stored_refusals(result), |log| log.listed());
    for group in &mut refused {
        let route = super::upstream::route_now(ctx, &group.host);
        group.fix = route.as_ref().and_then(Route::recovery_line);
        let clear = crate::challenge::override_clear_command(&group.host);
        let since = if group.message.contains(clear.as_str()) {
            let backends = live.as_ref().map(|live| live.backends);
            crate::challenge::OverrideNow::of(backends, &group.host)
                .map(|now| format!("{}, so the host uses its configured backend", now.why()))
        } else {
            route
                .filter(|route| route.backend == UpstreamBackend::Native)
                .map(|_| "the host went back to native".to_owned())
        };
        if let Some(since) = since {
            let told = group.message.trim_end_matches('.');
            group.message = format!("{told}. Since then {since}");
        }
    }
    refused
}

/// The refusals in a job's stored result. Their URLs are kept only when the
/// result says they are evidence of this version (bn-1nc4).
fn stored_refusals(result: Option<&serde_json::Value>) -> Vec<BackendRefused> {
    let Some(list) = result.and_then(|r| r.get("backend_refused")) else {
        return Vec::new();
    };
    let version = result
        .and_then(|r| r.get("evidence_version"))
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let read = || serde_json::from_value(list.clone()).unwrap_or_default();
    reading_evidence(version.is_some_and(trusted_version), read).0
}

/// [`backend_refused`] of a job known by its id alone, as advice.
fn refusal_advices(ctx: &impl JobsCtx, id: u64) -> Vec<Advice> {
    let result = open_store(ctx)
        .ok()
        .and_then(|conn| store::get(&conn, id).ok().flatten())
        .and_then(|row| row.result);
    refusals_told(&backend_refused(ctx, id, result.as_ref()))
}

/// One advice for each way out: hosts that one command returns to native (a
/// `*.example.test` entry) are told together, by the first (bn-2dm1e).
fn refusals_told(refused: &[BackendRefused]) -> Vec<Advice> {
    let mut told: Vec<(&BackendRefused, Vec<&BackendRefused>)> = Vec::new();
    for group in refused {
        let same = |first: &BackendRefused| {
            first.fix.is_some() && (&first.fix, &first.reason) == (&group.fix, &group.reason)
        };
        match told.iter_mut().find(|(first, _)| same(first)) {
            Some((_, others)) => others.push(group),
            None => told.push((group, Vec::new())),
        }
    }
    told.into_iter()
        .map(|(first, others)| {
            let mut advice = crate::challenge::backend_refusal_advice(first);
            if !others.is_empty() {
                let count: u64 = others.iter().map(|group| group.count).sum();
                let hosts: Vec<_> = others
                    .iter()
                    .map(|group| crate::text::display_safe(&group.host))
                    .collect();
                advice.message = format!(
                    "{}. The same holds for {count} request(s) to {}",
                    advice.message,
                    hosts.join(", ")
                );
            }
            advice
        })
        .collect()
}

/// Adds retained automatic-backend decisions to an error envelope too, and
/// what the backends refused unless the error is that refusal itself.
#[must_use]
pub fn challenge_error(ctx: &impl JobsCtx, id: u64, mut error: CommandError) -> CommandError {
    if !is_backend_refusal(error.reason()) {
        for advice in refusal_advices(ctx, id) {
            error = error.with_advice(advice);
        }
    }
    for advice in challenge_advices(ctx, id) {
        error = error.with_advice(advice);
    }
    error
}

/// Finalizes either result of a command which observed work in job `id`.
/// This is the shared success/error boundary for job entry points.
///
/// # Errors
///
/// Returns the command's original error with every retained challenge
/// decision and any truncation count added to its envelope.
pub fn challenge_result<T>(
    ctx: &impl JobsCtx,
    id: u64,
    result: Result<Reply<T>, CommandError>,
) -> Result<Reply<T>, CommandError> {
    match result {
        Ok(reply) => Ok(challenge_advice(ctx, id, reply)),
        Err(error) => Err(challenge_error(ctx, id, error)),
    }
}

fn challenge_advices(ctx: &impl JobsCtx, id: u64) -> Vec<Advice> {
    let live = ctx.live();
    let summary = live.as_ref().map_or_else(
        || stored_challenge_summary(ctx, id),
        |live| {
            let live = live.jobs.challenge_notice_summary(id);
            if live.notices.is_empty() && live.dropped == 0 {
                stored_challenge_summary(ctx, id)
            } else {
                live
            }
        },
    );
    // bn-1bws5: a switch is a runtime override, which ends with the engine
    // that set it (or at `upstream override clear`). Its undo is offered
    // only while the running engine still has it; otherwise the advice says
    // it ended, whether the notice was kept in memory or read from the
    // stored result.
    let backends = live.as_ref().map(|live| live.backends);
    // bn-f05w8: a kept notice may be older than the upstream proxy teapot
    // uses now, so its offer to switch the host no longer works.
    let proxied = !summary.notices.is_empty() && super::upstream::behind_upstream_proxy(ctx);
    let mut advice: Vec<Advice> = summary
        .notices
        .iter()
        .map(
            |notice| match crate::challenge::OverrideNow::of(backends, &notice.host) {
                Some(now) if notice.switched() => {
                    crate::challenge::ended_switch_advice(notice, now, proxied)
                }
                _ if proxied && notice.offers_switch() => {
                    let mut notice = notice.clone();
                    notice.outcome = crate::challenge::SwitchOutcome::UpstreamProxy;
                    crate::challenge::switch_advice(&notice)
                }
                _ => crate::challenge::switch_advice(notice),
            },
        )
        .collect();
    if let Some(overflow) =
        challenge_overflow_advice(summary.dropped, summary.dropped_switched, live.is_some())
    {
        advice.push(overflow);
    }
    let solve_errors = ctx.live().map_or_else(
        || stored_solve_errors(ctx, id),
        |live| {
            let errors = live.jobs.challenge_solve_errors(id);
            if errors.is_empty() {
                stored_solve_errors(ctx, id)
            } else {
                errors
            }
        },
    );
    for (host, error) in solve_errors {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "clearance-solve-failed",
            format!("contained clearance solve for {host} failed: {error}"),
        ));
    }
    advice
}

fn stored_solve_errors(ctx: &impl JobsCtx, id: u64) -> Vec<(String, String)> {
    open_store(ctx)
        .ok()
        .and_then(|conn| store::get(&conn, id).ok().flatten())
        .and_then(|row| row.result)
        .and_then(|value| value.get("clearance_solve_errors").cloned())
        .and_then(|value| serde_json::from_value(value).ok())
        .unwrap_or_default()
}

fn stored_challenge_summary(ctx: &impl JobsCtx, id: u64) -> ChallengeNotices {
    let Some(result) = open_store(ctx)
        .ok()
        .and_then(|conn| store::get(&conn, id).ok().flatten())
        .and_then(|row| row.result)
        .and_then(|value| value.as_object().cloned())
    else {
        return ChallengeNotices::default();
    };
    let mut notices: Vec<crate::challenge::SwitchNotice> = result
        .get("challenge_notices")
        .cloned()
        .and_then(|value| serde_json::from_value(value).ok())
        .unwrap_or_default();
    for notice in &mut notices {
        // bn-2zg9: the undo is rebuilt from the host, never read back.
        notice.undo = notice
            .switched()
            .then(|| crate::challenge::override_clear_command(&notice.host));
    }
    ChallengeNotices {
        notices,
        dropped: result
            .get("challenge_notices_dropped")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        dropped_switched: result
            .get("challenge_notices_dropped_switched")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
    }
}

fn challenge_overflow_advice(
    dropped: u64,
    dropped_switched: bool,
    engine_running: bool,
) -> Option<Advice> {
    (dropped > 0).then(|| {
        let message = if dropped_switched && engine_running {
            // bn-1bws5: the list shows only overrides still in effect.
            format!(
                "{dropped} additional challenge backend decision(s) were omitted from this bounded result; at least one omitted decision switched a backend and every successful switch remains in the audit log. `teapot upstream override list` shows the switched hosts whose runtime override is still in effect (an override ends when the engine that set it stops), and `teapot upstream override clear HOST` returns one to native. Undo all automatic fingerprint changes: `{}`, then restart the engine",
                crate::challenge::AUTO_IMPERSONATE_OFF
            )
        } else if dropped_switched {
            format!(
                "{dropped} additional challenge backend decision(s) were omitted from this bounded result; at least one omitted decision switched a backend and every successful switch remains in the audit log. No engine is running, so those runtime overrides ended with the engine that set them and every host uses its configured backend. Turn automatic fingerprint changes off before the next run: `{}`",
                crate::challenge::AUTO_IMPERSONATE_OFF
            )
        } else {
            format!(
                "{dropped} additional challenge backend decision(s) were omitted from this bounded result; none of the omitted decisions switched a backend"
            )
        };
        let advice = Advice::new(
            AdviceLevel::Warn,
            "challenge-backend-truncated",
            message,
        );
        if dropped_switched {
            advice.with_command(crate::challenge::AUTO_IMPERSONATE_OFF)
        } else {
            advice
        }
    })
}

/// `text` fit for a message: control characters escaped, clipped.
fn esc(text: &str) -> String {
    // bn-13yf: recorded before it is cut, so a cut never hides a credential
    // from the rules (user information past the cut, half an AWS key).
    let recorded = teapot_api::registry::message_for_record(text);
    let text = recorded.as_str();
    let mut out = String::new();
    for c in text.chars().take(CLIP) {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    if text.chars().count() > CLIP {
        out.push_str("...");
    }
    out
}

fn at(ns: i64) -> OffsetDateTime {
    // A stored time is always in range; a damaged one reads as the oldest time.
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ns))
        .unwrap_or_else(|_| OffsetDateTime::new_utc(time::Date::MIN, time::Time::MIDNIGHT))
}

fn secs_between(from: OffsetDateTime, to: OffsetDateTime) -> u64 {
    u64::try_from((to - from).whole_seconds()).unwrap_or(0)
}

fn open_error(error: &OpenError) -> CommandError {
    CommandError::system("store-unreadable", error.to_string()).with_fix("teapot projects verify")
}

fn open_store(ctx: &impl JobsCtx) -> Result<rusqlite_alias::Connection, CommandError> {
    let dir: ProjectDir = existing(ctx)?;
    open::open_read(&dir).map_err(|e| open_error(&e))
}

/// The store's connection type, named once (the engine does not depend on
/// rusqlite itself).
mod rusqlite_alias {
    pub use teapot_store::annotate::Connection;
}

fn store_error(error: &store::JobsError) -> CommandError {
    CommandError::system("store-unreadable", error.to_string()).with_fix("teapot projects verify")
}

#[derive(Default)]
struct Receipt {
    found: Option<LedgerDebit>,
    matches: Vec<u64>,
    inconclusive: bool,
}

impl Receipt {
    fn record(&mut self, debit: LedgerDebit) {
        if self.matches.len() < hallpass::evidence::DETAIL_LIMIT {
            self.matches.push(debit.seq);
        }
        self.found = (self.matches.len() == 1).then_some(debit);
    }

    const fn word(&self) -> &'static str {
        if self.inconclusive {
            return "error";
        }
        match self.matches.len() {
            0 => "absent",
            1 => "found",
            _ => "ambiguous",
        }
    }

    fn amount(&self) -> Option<u64> {
        match self.found.as_ref()?.charges.as_slice() {
            [one] if one.counter == crate::allocator::COUNTER => Some(one.amount),
            _ => None,
        }
    }
}

/// One verified ledger snapshot supplies every receipt in this namespace.
/// Its real entries, rather than the stored high-water, bound the work.
fn job_receipts(
    ledger: LedgerEvidence,
    project: &str,
    reference: &str,
) -> Result<BTreeMap<u64, Receipt>, u64> {
    if let Some(adoption) = ledger.unreconciled_adoption {
        return Err(adoption);
    }
    let prefix = dedicated::job_reference_prefix(project, reference);
    let mut by_ordinal = BTreeMap::<u64, Receipt>::new();
    for debit in ledger.debits {
        let Some(ordinal) = debit
            .receipt
            .as_ref()
            .and_then(|receipt| receipt.caller_ref.as_deref())
            .and_then(|reference| reference.strip_prefix(&prefix))
        else {
            continue;
        };
        if let Ok(n) = ordinal.parse::<u64>()
            && ordinal == n.to_string()
        {
            by_ordinal.entry(n).or_default().record(debit);
        }
    }
    for reconciliation in ledger.reconciliations {
        for reference in reconciliation {
            let Some(ordinal) = reference.strip_prefix(&prefix) else {
                continue;
            };
            if let Ok(n) = ordinal.parse::<u64>()
                && ordinal == n.to_string()
            {
                by_ordinal.entry(n).or_default().inconclusive = true;
            }
        }
    }
    Ok(by_ordinal)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum AccountingProblem {
    Inconclusive,
    Ambiguous,
    Absent,
    DigestDiffers,
    ChargeDiffers,
    Unrecorded,
    UsedExceedsCharged,
}

#[derive(Default)]
struct AccountingFindings {
    problems: BTreeSet<AccountingProblem>,
}

impl AccountingFindings {
    fn unknown(&self) -> bool {
        self.problems.contains(&AccountingProblem::Inconclusive)
            || self.problems.contains(&AccountingProblem::Ambiguous)
    }
}

fn recorded_charge(
    charge: &teapot_store::jobs::JobCharge,
    receipt: Receipt,
    started_at_ns: i64,
    findings: &mut AccountingFindings,
) -> LookupCharge {
    let word = receipt.word();
    let amount = receipt.amount();
    match word {
        "absent" => {
            findings.problems.insert(AccountingProblem::Absent);
        }
        "ambiguous" => {
            findings.problems.insert(AccountingProblem::Ambiguous);
        }
        "error" => {
            findings.problems.insert(AccountingProblem::Inconclusive);
        }
        _ => {}
    }
    if let Some(debit) = &receipt.found {
        if debit.digest != charge.digest {
            findings.problems.insert(AccountingProblem::DigestDiffers);
        }
        if debit.seq != charge.seq
            || amount != Some(charge.amount)
            || debit.time.unix_timestamp_nanos() < i128::from(started_at_ns)
        {
            findings.problems.insert(AccountingProblem::ChargeDiffers);
        }
    }
    LookupCharge {
        hop: charge.n,
        reference: charge.reference.clone(),
        sequence: Some(charge.seq),
        digest: Some(charge.digest.clone()),
        amount: Some(charge.amount),
        receipt_amount: amount,
        target: charge.target.clone(),
        recorded: true,
        receipt: word.to_owned(),
        matches: receipt.matches,
    }
}

fn accounting_verdict(
    findings: &AccountingFindings,
    ended: bool,
) -> (Option<&'static str>, String) {
    match findings.problems.first() {
        Some(AccountingProblem::Inconclusive) => (
            Some("receipt-error"),
            "Hallpass reconciliation says a job reference may be in lost ledger lines".to_owned(),
        ),
        Some(AccountingProblem::Ambiguous) => (
            Some("receipt-ambiguous"),
            "a job reference occurs more than once in the ledger".to_owned(),
        ),
        Some(AccountingProblem::Absent) => (
            Some("receipt-absent"),
            "a debit recorded by the job is absent from the ledger".to_owned(),
        ),
        Some(AccountingProblem::DigestDiffers) => (
            Some("digest-differs"),
            "a receipt's pass digest differs from the job record".to_owned(),
        ),
        Some(AccountingProblem::ChargeDiffers) => (
            Some("charge-differs"),
            "a receipt's sequence, counter or amount differs from the job record".to_owned(),
        ),
        Some(AccountingProblem::Unrecorded) => (
            Some("record-incomplete"),
            "the ledger holds a debit the job row did not record".to_owned(),
        ),
        Some(AccountingProblem::UsedExceedsCharged) => (
            Some("charge-differs"),
            "the job used more units than Hallpass receipts establish".to_owned(),
        ),
        None if !ended => (
            Some("record-incomplete"),
            "the job has no trustworthy final unit count".to_owned(),
        ),
        None => (
            None,
            "every job debit is present exactly once with the recorded sequence, digest and amount"
                .to_owned(),
        ),
    }
}

fn project_id(conn: &rusqlite_alias::Connection) -> Option<String> {
    conn.query_row("SELECT id FROM project WHERE singleton = 1", [], |r| {
        r.get(0)
    })
    .ok()
}

/// Proves that every stored debit belongs to exactly this project/job
/// namespace before any caller-controlled reference is handed to Hallpass.
fn validate_charge_record<'a>(
    conn: &rusqlite_alias::Connection,
    row: &'a JobRow,
) -> Result<(String, &'a str), String> {
    let project = project_id(conn)
        .ok_or_else(|| "the project id needed to derive charge references is missing".to_owned())?;
    let reference = row
        .reference
        .as_deref()
        .ok_or_else(|| "the dedicated job has no caller reference".to_owned())?;
    if row.charge_next > teapot_store::jobs::MAX_CHARGE_NEXT {
        return Err(format!(
            "charge high-water {} exceeds the durable limit {}",
            row.charge_next,
            teapot_store::jobs::MAX_CHARGE_NEXT
        ));
    }
    let mut ordinals = BTreeSet::new();
    let mut references = BTreeSet::new();
    let mut sequences = BTreeSet::new();
    for charge in &row.charges {
        if charge.n > teapot_store::jobs::MAX_CHARGE_ORDINAL {
            return Err(format!(
                "charge ordinal {} exceeds the durable limit {}",
                charge.n,
                teapot_store::jobs::MAX_CHARGE_ORDINAL
            ));
        }
        if charge.n >= row.charge_next {
            return Err(format!(
                "charge ordinal {} is not below high-water {}",
                charge.n, row.charge_next
            ));
        }
        if !ordinals.insert(charge.n) {
            return Err(format!("charge ordinal {} is duplicated", charge.n));
        }
        let expected = dedicated::derived_job_reference(&project, reference, charge.n);
        if charge.reference != expected {
            return Err(format!(
                "charge ordinal {} has a caller reference outside this job namespace",
                charge.n
            ));
        }
        if !references.insert(charge.reference.as_str()) {
            return Err(format!(
                "charge ordinal {} repeats a caller reference",
                charge.n
            ));
        }
        if !sequences.insert(charge.seq) {
            return Err(format!(
                "charge ordinal {} repeats ledger sequence {}",
                charge.n, charge.seq
            ));
        }
        if charge.amount != 1 {
            return Err(format!(
                "charge ordinal {} records amount {}, not one request unit",
                charge.n, charge.amount
            ));
        }
    }
    Ok((project, reference))
}

fn invalid_charge_record(
    row: &JobRow,
    pass: LookupPass,
    used: Option<u64>,
    message: &str,
) -> LookupAccounting {
    LookupAccounting {
        established: false,
        why: Some("record-invalid".to_owned()),
        message: format!("the job's accounting record is invalid: {message}"),
        pass: Some(pass),
        charges: row
            .charges
            .iter()
            .map(|charge| LookupCharge {
                hop: charge.n,
                reference: charge.reference.clone(),
                sequence: Some(charge.seq),
                digest: Some(charge.digest.clone()),
                amount: Some(charge.amount),
                receipt_amount: None,
                target: charge.target.clone(),
                recorded: true,
                receipt: "error".to_owned(),
                matches: Vec::new(),
            })
            .collect(),
        units: LookupUnits {
            charged: None,
            used,
            unused: None,
        },
    }
}

#[allow(clippy::too_many_lines)] // Receipt reconciliation is one ordered audit trail.
fn job_accounting(
    conn: &rusqlite_alias::Connection,
    row: &JobRow,
    used: Option<u64>,
    receipts: &Evidence<'_>,
) -> LookupAccounting {
    let Some(accounting) = &row.accounting else {
        return LookupAccounting {
            established: false,
            why: Some("not-dedicated".to_owned()),
            message: "this job has no caller reference and used the shared block".to_owned(),
            pass: None,
            charges: Vec::new(),
            units: LookupUnits {
                charged: None,
                used,
                unused: None,
            },
        };
    };
    let (pass_id, pass_path) = match accounting {
        Accounting::NoPass => {
            return LookupAccounting {
                established: false,
                why: Some("no-pass".to_owned()),
                message: "the project had no pass: no request unit was charged".to_owned(),
                pass: None,
                charges: Vec::new(),
                units: LookupUnits {
                    charged: Some(0),
                    used,
                    unused: Some(0),
                },
            };
        }
        Accounting::NotMetered => {
            return LookupAccounting {
                established: false,
                why: Some("not-metered".to_owned()),
                message: "the pass had no requests ceiling: no request unit was charged".to_owned(),
                pass: None,
                charges: Vec::new(),
                units: LookupUnits {
                    charged: Some(0),
                    used,
                    unused: Some(0),
                },
            };
        }
        Accounting::Dedicated { pass_id, pass_path } => (pass_id, pass_path),
    };
    let pass = LookupPass {
        id: pass_id.clone(),
        path: pass_path.clone(),
        digest: row.charges.first().map(|c| c.digest.clone()),
    };
    let (project, reference) = match validate_charge_record(conn, row) {
        Ok(validated) => validated,
        Err(message) => return invalid_charge_record(row, pass, used, &message),
    };
    let unreadable = |pass: &LookupPass, message: String| LookupAccounting {
        established: false,
        why: Some("receipt-error".to_owned()),
        message,
        pass: Some(pass.clone()),
        charges: row
            .charges
            .iter()
            .map(|charge| LookupCharge {
                hop: charge.n,
                reference: charge.reference.clone(),
                sequence: Some(charge.seq),
                digest: Some(charge.digest.clone()),
                amount: Some(charge.amount),
                receipt_amount: None,
                target: charge.target.clone(),
                recorded: true,
                receipt: "error".to_owned(),
                matches: Vec::new(),
            })
            .collect(),
        units: LookupUnits {
            charged: None,
            used,
            unused: None,
        },
    };
    let loaded = match receipts.load(std::path::Path::new(pass_path), pass_id) {
        Ok(loaded) if loaded.id() == pass_id => loaded,
        Ok(loaded) => {
            return unreadable(
                &pass,
                format!(
                    "{pass_path} is now pass `{}`, not `{pass_id}` that the job was charged under",
                    loaded.id()
                ),
            );
        }
        Err(error) => {
            return unreadable(
                &pass,
                format!("the pass the job was charged under cannot be read: {error}"),
            );
        }
    };
    let pass = LookupPass {
        path: (loaded.path()).map_or_else(|| pass.path.clone(), |now| now.display().to_string()),
        ..pass
    };
    let ledger = match receipts.ledger(&loaded) {
        Ok(ledger) => ledger,
        Err(error) => {
            return unreadable(
                &pass,
                format!("hallpass could not check the receipts: {error}"),
            );
        }
    };
    let mut receipts = match job_receipts(ledger, &project, reference) {
        Ok(receipts) => receipts,
        Err(adoption) => {
            return unreadable(
                &pass,
                format!(
                    "hallpass receipts are inconclusive after ledger adoption at sequence {adoption}; reconcile every reference from the run record before trusting job accounting"
                ),
            );
        }
    };
    let mut findings = AccountingFindings::default();
    let mut charges: Vec<LookupCharge> = row
        .charges
        .iter()
        .map(|charge| {
            recorded_charge(
                charge,
                receipts.remove(&charge.n).unwrap_or_default(),
                row.started_at_ns,
                &mut findings,
            )
        })
        .collect();
    for (n, receipt) in receipts {
        let word = receipt.word();
        if word == "ambiguous" {
            findings.problems.insert(AccountingProblem::Ambiguous);
        } else if word == "error" {
            findings.problems.insert(AccountingProblem::Inconclusive);
        }
        let mut amount = receipt.amount();
        if let Some(debit) = &receipt.found
            && (debit.time.unix_timestamp_nanos() < i128::from(row.started_at_ns)
                || amount != Some(1))
        {
            // A debit that predates the job or is for something other than
            // one request unit cannot be attributed to the job.
            findings.problems.insert(AccountingProblem::ChargeDiffers);
            amount = None;
        }
        // This also detects a receipt beyond a lost or damaged high-water.
        findings.problems.insert(AccountingProblem::Unrecorded);
        charges.push(LookupCharge {
            hop: n,
            reference: dedicated::derived_job_reference(&project, reference, n),
            sequence: receipt.found.as_ref().map(|debit| debit.seq),
            digest: receipt.found.as_ref().map(|debit| debit.digest.clone()),
            amount,
            receipt_amount: amount,
            target: None,
            recorded: false,
            receipt: word.to_owned(),
            matches: receipt.matches,
        });
    }
    charges.sort_by_key(|charge| charge.hop);
    let units_charged = (!findings.unknown())
        .then(|| {
            charges
                .iter()
                .filter(|c| c.receipt == "found")
                .try_fold(0u64, |used, c| used.checked_add(c.receipt_amount?))
        })
        .flatten();
    let unused = units_charged
        .zip(used)
        .and_then(|(charged, used)| charged.checked_sub(used));
    let ended = row.state != RUNNING && row.state != INTERRUPTED;
    if ended
        && units_charged
            .zip(used)
            .is_some_and(|(charged, used)| used > charged)
    {
        findings
            .problems
            .insert(AccountingProblem::UsedExceedsCharged);
    }
    let (why, message) = accounting_verdict(&findings, ended);
    LookupAccounting {
        established: why.is_none(),
        why: why.map(str::to_owned),
        message,
        pass: Some(pass),
        charges,
        units: LookupUnits {
            charged: units_charged,
            used,
            unused,
        },
    }
}

/// The counters to show for the job of `row` (bn-2i7m): every status and
/// list output takes a job's numbers from here.
///
/// A job the engine knows (running, or ended and its row not known read)
/// shows its live account, never the last periodic write of its row (every
/// [`crate::jobs::COUNTERS_EVERY`] counted events), so `sent` moves with
/// the work and never lags the rows a report counts. The stored row is the
/// source for a job that has ended and for no engine (`live` is `None`): an
/// ended job's account and its end row are the same counters.
pub(super) fn counters_shown(row: &JobRow, live: Option<&Live<'_>>) -> JobCounters {
    live.filter(|_| row.state == RUNNING)
        .and_then(|l| l.jobs.counters_of(row.id))
        .unwrap_or(row.counters)
}

/// The live jobs by id.
fn active_of(live: Option<&Live<'_>>) -> BTreeMap<u64, ActiveJob> {
    live.map_or_else(BTreeMap::new, |l| {
        l.jobs
            .status()
            .active
            .into_iter()
            .map(|a| (a.id, a))
            .collect()
    })
}

/// One stored row as `jobs list` shows it: with an engine a `running` row
/// is live or `ending`; with none it was left by an engine that died.
fn listed(row: &JobRow, live: Option<&Live<'_>>, active: &BTreeMap<u64, ActiveJob>) -> JobListed {
    let started = at(row.started_at_ns);
    let counters = counters_shown(row, live);
    let mut out = JobListed {
        id: row.id,
        kind: row.kind.clone(),
        state: row.state.clone(),
        started: stamp(started),
        ended: row.ended_at_ns.map(|ns| stamp(at(ns))),
        elapsed_secs: row.ended_at_ns.map(|ns| secs_between(started, at(ns))),
        sent: counters.sent,
        max_requests: row.max_requests,
        max_time_secs: row.max_time_ns.map(|ns| ns / 1_000_000_000),
        refused: counters.refused,
        blocked: counters.blocked,
        errors: counters.errors,
        units: counters.units,
        waiting: 0,
        session: row.session.clone(),
        reason: row.end_reason.clone(),
        live: false,
    };
    if row.state != RUNNING {
        return out;
    }
    if let (Some(job), Some(live)) = (active.get(&row.id), live) {
        out.elapsed_secs = Some(secs_between(started, live.clock.now_utc()));
        out.waiting = job.in_flight;
        out.max_requests = Some(job.budget.max_requests);
        out.max_time_secs = Some(job.budget.max_time.as_secs());
        out.live = true;
    } else if live.is_some() {
        ENDING.clone_into(&mut out.state);
    } else {
        INTERRUPTED.clone_into(&mut out.state);
        out.reason = Some(ENGINE_CRASHED.to_owned());
        out.ended = None;
        out.elapsed_secs = None;
    }
    out
}

fn state_matches(wanted: Option<StateFilter>, row: &JobListed) -> bool {
    wanted.is_none_or(|s| s.as_str() == row.state)
}

// ---- list -------------------------------------------------------------------------

/// The command that shows the page after `last`, with the same filters.
fn more_command(args: &JobsListArgs, last: u64) -> CommandLine {
    teapot_api::registry::call_command::<JobsList>(&JobsListArgs {
        before: Some(last),
        ..args.clone()
    })
    .unwrap_or_else(|| CommandLine::fixed("teapot jobs list --help"))
}

fn list(ctx: &impl JobsCtx, args: &JobsListArgs) -> Result<Reply<Vec<JobListed>>, CommandError> {
    if args.limit == 0 || args.limit > MAX_LIST_LIMIT {
        return Err(CommandError::usage(
            "invalid-limit",
            format!("--limit must be 1 to {MAX_LIST_LIMIT}, not {}", args.limit),
        )
        .with_fix(CommandLine::with_classed(
            "teapot jobs list --limit {}",
            &[(ArgClass::Filter, &DEFAULT_LIST_LIMIT)],
        )));
    }
    let conn = open_store(ctx)?;
    let live = ctx.live();
    let active = active_of(live.as_ref());
    // `running` and `interrupted` are what a row looks like after the
    // mapping above, not what it says: they are filtered after it.
    let in_store = match args.state {
        None | Some(StateFilter::Running | StateFilter::Interrupted) => None,
        Some(state) => JobState::parse(state.as_str()),
    };
    let want = args.limit as usize + 1;
    let mut rows: Vec<JobListed> = Vec::new();
    let mut stale = 0_usize;
    let mut before = args.before;
    'pages: loop {
        let page = store::list(
            &conn,
            &JobFilter {
                state: in_store,
                kind: args.kind.clone(),
                before,
                limit: CHUNK,
            },
        )
        .map_err(|e| store_error(&e))?;
        let full = page.len() == CHUNK;
        for row in &page {
            before = Some(row.id);
            let shown = listed(row, live.as_ref(), &active);
            if state_matches(args.state, &shown) {
                if row.state == RUNNING && live.is_none() {
                    stale += 1;
                }
                rows.push(shown);
                if rows.len() == want {
                    break 'pages;
                }
            }
        }
        if !full {
            break;
        }
    }
    let more = rows.len() == want;
    if more {
        rows.pop();
    }
    let next_stop = rows.iter().find(|r| r.live).map(|r| r.id);
    let last = rows.last().map(|r| r.id);
    let empty = rows.is_empty();
    let mut reply = Reply::new(rows);
    if stale > 0 {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "engine-crashed",
            format!(
                "{stale} job(s) were left running by an engine that died and are shown as \
                 interrupted; the next engine start records that in the store"
            ),
        ));
    }
    if more && let Some(last) = last {
        reply = reply.advise(
            Advice::new(
                AdviceLevel::Info,
                "more",
                format!("more jobs below id {last}; this is the command for the rest"),
            )
            .with_command(more_command(args, last)),
        );
    }
    if empty {
        let message = if args.state.is_some() || args.kind.is_some() || args.before.is_some() {
            "no job matches"
        } else {
            "no job has run in this project yet"
        };
        reply = reply.advise(Advice::new(AdviceLevel::Info, "no-jobs", message));
    }
    Ok(match next_stop {
        Some(id) => reply.next(CommandLine::with_ids("teapot jobs stop {}", &[&id])),
        None => reply,
    })
}

// ---- stop -------------------------------------------------------------------------

/// `jobs stop`'s answer for a job that is not running (or never was).
fn already_over(row: &JobListed, engine: bool) -> (JobStopped, Advice) {
    let how = row
        .reason
        .as_deref()
        .map_or_else(String::new, |r| format!(" ({})", esc(r)));
    let when = row
        .ended
        .as_deref()
        .map_or_else(String::new, |e| format!(" at {e}"));
    let message = if engine {
        format!(
            "job {} ({}) already ended: {}{how}{when}; nothing to stop",
            row.id,
            esc(&row.kind),
            row.state
        )
    } else {
        format!(
            "no engine is running, and job {} ({}) is not running either: {}{how}{when}",
            row.id,
            esc(&row.kind),
            row.state
        )
    };
    (
        JobStopped {
            id: row.id,
            kind: row.kind.clone(),
            state: row.state.clone(),
            reason: row.reason.clone(),
            stopped_now: false,
            ended: true,
            sent: row.sent,
        },
        Advice::new(AdviceLevel::Info, "already-ended", message).with_command("teapot jobs list"),
    )
}

/// bn-2yj11: what a stop did to a job that had a soft end (its request
/// budget, its refusal cap, a window too short for one more request) and was
/// still finishing what it had admitted: the job keeps that end, so its
/// state alone would not show that the stop cut anything. `None` when the
/// stop gave the job its end. `what` names the job (`job 3`).
pub(super) fn end_kept_advice(what: &str, state: &str, reason: Option<&str>) -> Option<Advice> {
    if state == "stopped" {
        return None;
    }
    let how = reason.map_or_else(String::new, |r| format!(" ({})", esc(r)));
    Some(Advice::new(
        AdviceLevel::Info,
        "end-kept",
        format!(
            "{what} already had an end, {state}{how}, and keeps it; it was still finishing work \
             it had admitted, and this stop cut that"
        ),
    ))
}

fn no_such_job(conn: &rusqlite_alias::Connection, id: u64) -> CommandError {
    let near = store::nearest_ids(conn, id, NEAREST).unwrap_or_default();
    let message = if near.is_empty() {
        format!("no job {id}: no job has run in this project yet")
    } else {
        let mut ids = near;
        ids.sort_unstable();
        let list: Vec<String> = ids.iter().map(u64::to_string).collect();
        format!("no job {id}; the nearest ids are {}", list.join(", "))
    };
    CommandError::usage("no-such-job", message).with_fix("teapot jobs list")
}

fn stored(conn: &rusqlite_alias::Connection, id: u64) -> Result<Option<JobRow>, CommandError> {
    store::get(conn, id).map_err(|e| store_error(&e))
}

/// Waits (counted in polls) until `done` says so; true when it did.
async fn wait_for(cx: &Cx, mut done: impl FnMut() -> bool) -> bool {
    let polls = Duration::from_secs(STOP_WAIT_SECS).as_millis() / POLL.as_millis();
    for _ in 0..polls {
        if done() {
            return true;
        }
        sleep(cx.now(), POLL).await;
    }
    done()
}

/// A job the command asked the engine to stop.
enum Asked {
    Tracked {
        id: u64,
        kind: String,
        sent: u64,
        stopped_now: bool,
    },
    Script {
        id: u64,
        stop: ScriptStop,
    },
}

fn stopped_after(dir: &ProjectDir, asked: &Asked, gone: bool) -> Result<JobStopped, CommandError> {
    let (&id, kind, &sent, &stopped_now) = match asked {
        Asked::Tracked {
            id,
            kind,
            sent,
            stopped_now,
        } => (id, kind, sent, stopped_now),
        Asked::Script { id, stop } => {
            return Ok(JobStopped {
                id: *id,
                kind: "script".to_owned(),
                state: if gone { "stopped" } else { ENDING }.to_owned(),
                reason: stop
                    .reason
                    .filter(|_| gone)
                    .map(|reason| reason.to_string()),
                stopped_now: stop.stopped_now,
                ended: gone,
                sent: 0,
            });
        }
    };
    let conn = open::open_read(dir).map_err(|e| open_error(&e))?;
    let row = stored(&conn, id)?;
    Ok(match row {
        Some(row) if row.state != RUNNING => JobStopped {
            id,
            kind: row.kind,
            state: row.state,
            reason: row.end_reason,
            stopped_now,
            ended: true,
            sent: row.counters.sent,
        },
        _ => JobStopped {
            id,
            kind: kind.clone(),
            state: ENDING.to_owned(),
            reason: None,
            stopped_now,
            ended: false,
            sent,
        },
    })
}

/// What asking the engine to stop jobs did, before the wait.
enum Asking {
    /// The reply is complete (no engine; nothing to wait for).
    Done(Reply<JobsStopped>),
    /// Stops were sent; wait for these, then answer.
    Wait {
        dir: ProjectDir,
        asked: Vec<Asked>,
        over: Vec<(JobStopped, Advice)>,
    },
}

/// The part of `jobs stop` that holds the store connection, which is not
/// `Sync` and so never lives across the wait.
fn ask(ctx: &impl JobsCtx, args: &JobsStopArgs) -> Result<Asking, CommandError> {
    match (args.id, args.all) {
        (Some(_), true) => {
            return Err(
                CommandError::usage("id-and-all", "give a job id or --all, not both")
                    .with_fix("teapot jobs stop --all"),
            );
        }
        (None, false) => {
            return Err(
                CommandError::usage("no-job-named", "name the job to stop, or give --all")
                    .with_fix("teapot jobs list"),
            );
        }
        _ => {}
    }
    let dir: ProjectDir = existing(ctx)?;
    let conn = open::open_read(&dir).map_err(|e| open_error(&e))?;
    let Some(live) = ctx.live() else {
        return stop_without_engine(&conn, args).map(Asking::Done);
    };
    let mut asked: Vec<Asked> = Vec::new();
    let mut over: Vec<(JobStopped, Advice)> = Vec::new();
    let active = active_of(Some(&live));
    let ids: Vec<u64> = args
        .id
        .map_or_else(|| active.keys().copied().collect(), |id| vec![id]);
    for id in ids {
        let stopped_now = live.jobs.stop_job(JobId(id), "teapot jobs stop").is_some();
        let job = active.get(&id);
        if stopped_now || job.is_some() {
            let (kind, sent) = if let Some(job) = job {
                (job.kind.clone(), job.counters.sent)
            } else {
                stored(&conn, id)?
                    .map_or_else(|| (String::new(), 0), |row| (row.kind, row.counters.sent))
            };
            asked.push(Asked::Tracked {
                id,
                kind,
                sent,
                stopped_now,
            });
        } else if let Some(row) = stored(&conn, id)? {
            over.push(already_over(&listed(&row, Some(&live), &active), true));
        } else if let Some(stop) = live.stop.stop_script(JobId(id), "teapot jobs stop") {
            asked.push(Asked::Script { id, stop });
        } else {
            return Err(no_such_job(&conn, id));
        }
    }
    Ok(Asking::Wait { dir, asked, over })
}

async fn stop(ctx: &impl JobsCtx, args: &JobsStopArgs) -> Result<Reply<JobsStopped>, CommandError> {
    let (dir, asked, over) = match ask(ctx, args)? {
        Asking::Done(reply) => return Ok(reply),
        Asking::Wait { dir, asked, over } => (dir, asked, over),
    };
    let Some(live) = ctx.live() else {
        return Err(CommandError::system(
            reason::INTERNAL,
            "jobs stop waits for an engine that is not there",
        ));
    };
    let cx = Cx::current();
    let mut jobs: Vec<JobStopped> = Vec::new();
    for job in &asked {
        let gone = if let Some(cx) = &cx {
            wait_for(cx, || job_gone(&live, &dir, job)).await
        } else {
            job_gone(&live, &dir, job)
        };
        jobs.push(stopped_after(&dir, job, gone)?);
    }
    let mut advice = Vec::new();
    for (row, note) in over {
        jobs.push(row);
        advice.push(note);
    }
    jobs.sort_by_key(|j| j.id);
    Ok(stop_reply(jobs, advice, true, args.all))
}

/// True once `job` left the engine's running jobs and (for a job with a
/// row) its end row is written.
fn job_gone(live: &Live<'_>, dir: &ProjectDir, job: &Asked) -> bool {
    let id = match job {
        Asked::Tracked { id, .. } => *id,
        Asked::Script { stop, .. } => return live.stop.script_ended(stop),
    };
    if live.jobs.status().active.iter().any(|a| a.id == id) {
        return false;
    }
    open::open_read(dir)
        .ok()
        .and_then(|conn| store::get(&conn, id).ok().flatten())
        .is_some_and(|row| row.state != RUNNING)
}

fn stop_without_engine(
    conn: &rusqlite_alias::Connection,
    args: &JobsStopArgs,
) -> Result<Reply<JobsStopped>, CommandError> {
    let mut jobs = Vec::new();
    let mut advice = Vec::new();
    if let Some(id) = args.id {
        let Some(row) = stored(conn, id)? else {
            return Err(no_such_job(conn, id));
        };
        let (job, note) = already_over(&listed(&row, None, &BTreeMap::new()), false);
        jobs.push(job);
        advice.push(note);
    } else {
        advice.push(
            Advice::new(
                AdviceLevel::Info,
                "not-running",
                "no engine runs for this project, so no job is running; nothing to stop",
            )
            .with_command("teapot jobs list"),
        );
    }
    Ok(stop_reply(jobs, advice, false, args.all))
}

fn stop_reply(
    jobs: Vec<JobStopped>,
    mut advice: Vec<Advice>,
    engine_running: bool,
    all: bool,
) -> Reply<JobsStopped> {
    if all && engine_running && jobs.is_empty() {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "none-running",
            "no job is running; nothing to stop",
        ));
    }
    for job in jobs.iter().filter(|j| j.stopped_now && j.ended) {
        let what = format!("job {}", job.id);
        advice.extend(end_kept_advice(&what, &job.state, job.reason.as_deref()));
    }
    for job in jobs.iter().filter(|j| !j.ended) {
        advice.push(
            Advice::new(
                AdviceLevel::Warn,
                "still-ending",
                format!(
                    "job {} was cut and has not ended after {STOP_WAIT_SECS} s; it ends at its \
                     next step",
                    job.id
                ),
            )
            .with_command("teapot jobs list"),
        );
    }
    let mut reply = Reply::new(JobsStopped {
        engine_running,
        wait_secs: STOP_WAIT_SECS,
        jobs,
    });
    for note in advice {
        reply = reply.advise(note);
    }
    reply.next("teapot jobs list")
}

fn lookup_job(
    ctx: &impl JobsCtx,
    args: &JobsLookupArgs,
    receipts: &Evidence<'_>,
) -> Result<Reply<JobLookup>, CommandError> {
    teapot_api::commands::requests::check_ref(&args.reference)?;
    let conn = open_store(ctx)?;
    let Some(row) = store::get_reference(&conn, &args.reference).map_err(|e| store_error(&e))?
    else {
        return Err(CommandError::usage(
            "unknown-ref",
            format!(
                "no job has reference `{}`; nothing was recorded under it",
                esc(&args.reference)
            ),
        )
        .with_fix("teapot jobs list"));
    };
    let live = ctx.live();
    let active = active_of(live.as_ref());
    let shown = listed(&row, live.as_ref(), &active);
    let used = if shown.state == INTERRUPTED || shown.state == ENDING {
        None
    } else {
        Some(counters_shown(&row, live.as_ref()).units)
    };
    let accounting = job_accounting(&conn, &row, used, receipts);
    let established = accounting.established;
    let mut reply = Reply::new(JobLookup {
        reference: args.reference.clone(),
        job: row.id,
        kind: row.kind,
        state: shown.state,
        reason: shown.reason,
        sent: shown.sent,
        accounting,
    });
    if !established {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "accounting-unestablished",
            "the job's Hallpass charge is not established; read accounting.why and do not infer it from pass totals",
        ));
    }
    Ok(reply)
}

/// A stored race result as read; a field the record lacks stays `None`.
#[must_use]
pub fn stored_race(result: &serde_json::Value) -> StoredRace {
    let count = |name: &str| result.get(name).and_then(serde_json::Value::as_u64);
    StoredRace {
        requested: count("requested"),
        released: count("released"),
        successes: count("successes"),
        release_spread_ns: count("release_spread_ns"),
        groups: result
            .get("groups")
            .and_then(|g| serde_json::from_value(g.clone()).ok()),
        finding: result
            .get("finding")
            .and_then(|f| serde_json::from_value(f.clone()).ok()),
    }
}

/// A stored `params-discover` result as read; a field the record lacks
/// stays `None` (bn-1m2s).
#[must_use]
pub fn stored_discovery(result: &serde_json::Value) -> StoredDiscovery {
    let count = |name: &str| result.get(name).and_then(serde_json::Value::as_u64);
    let list = |name: &str| {
        result
            .get(name)
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    StoredDiscovery {
        flow: count("flow"),
        end: result
            .get("end")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        sent: count("sent"),
        found_total: count("found_total"),
        found: list("found")
            .into_iter()
            .filter_map(|f| serde_json::from_value(f).ok())
            .take(teapot_api::commands::jobs::MAX_STORED_FOUND)
            .collect(),
        inconclusive: list("inconclusive")
            .into_iter()
            .filter_map(|f| serde_json::from_value(f).ok())
            .collect(),
        leads_total: count("leads_total"),
    }
}

fn show_job(ctx: &impl JobsCtx, args: &JobsShowArgs) -> Result<Reply<JobShown>, CommandError> {
    let conn = open_store(ctx)?;
    let Some(row) = stored(&conn, args.id)? else {
        return Err(no_such_job(&conn, args.id));
    };
    let live = ctx.live();
    let active = active_of(live.as_ref());
    let shown = listed(&row, live.as_ref(), &active);
    let race = (row.kind == "race" && shown.state != RUNNING && shown.state != ENDING)
        .then(|| row.result.as_ref().map(stored_race))
        .flatten();
    let discovery = (row.kind == teapot_api::commands::params_discover::JOB_KIND
        && shown.state != RUNNING
        && shown.state != ENDING)
        .then(|| row.result.as_ref().map(stored_discovery))
        .flatten();
    let mut reply = Reply::new(JobShown {
        id: row.id,
        kind: row.kind,
        state: shown.state,
        race,
        discovery,
    });
    // bn-228o: a race has no status command of its own.
    for advice in refusal_advices(ctx, row.id) {
        reply = reply.advise(advice);
    }
    reply = reply.next("teapot jobs list");
    Ok(reply)
}

macro_rules! handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for JobsList {
            fn run(
                ctx: &$ctx,
                args: JobsListArgs,
            ) -> impl Future<Output = Result<Reply<Vec<JobListed>>, CommandError>> + Send {
                std::future::ready(list(ctx, &args))
            }
        }

        impl Handler<$ctx> for JobsShow {
            fn run(
                ctx: &$ctx,
                args: JobsShowArgs,
            ) -> impl Future<Output = Result<Reply<JobShown>, CommandError>> + Send {
                std::future::ready(show_job(ctx, &args))
            }
        }

        impl Handler<$ctx> for JobsStop {
            fn run(
                ctx: &$ctx,
                args: JobsStopArgs,
            ) -> impl Future<Output = Result<Reply<JobsStopped>, CommandError>> + Send {
                async move { stop(ctx, &args).await }
            }
        }
    };
}

handlers!(Offline);
handlers!(EngineCtx);

#[cfg(test)]
mod stored_race_tests {
    use serde_json::json;

    use super::stored_race;

    #[test]
    fn a_current_record_reads_back_its_groups_and_timing() {
        let race = stored_race(&json!({
            "requested": 20, "released": 20, "successes": 11, "release_spread_ns": 900,
            "groups": [
                {"state": "answered", "status": 200, "length": 31, "success": true,
                 "count": 11, "flows": [1, 2]},
                {"state": "answered", "status": 200, "length": 40, "success": false,
                 "count": 9, "flows": []},
            ],
            "finding": null,
        }));
        assert_eq!(race.release_spread_ns, Some(900));
        assert_eq!(race.successes, Some(11));
        let groups = race.groups.expect("groups");
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[1].length, Some(40));
        assert!(race.finding.is_none());
    }

    #[test]
    fn an_older_record_shows_missing_fields_as_none_not_zero() {
        let race = stored_race(&json!({"requested": 5, "released": 5}));
        assert_eq!(race.requested, Some(5));
        assert_eq!(race.successes, None);
        assert_eq!(race.release_spread_ns, None);
        assert_eq!(race.groups, None);
    }
}

#[cfg(test)]
mod challenge_tests {
    use super::*;

    #[test]
    fn overflow_advice_is_explicit_and_keeps_the_exact_undo() {
        assert!(challenge_overflow_advice(0, false, true).is_none());
        let no_switch = challenge_overflow_advice(7, false, true).expect("overflow advice");
        assert!(no_switch.command.is_none());
        assert!(
            no_switch
                .message
                .contains("none of the omitted decisions switched")
        );
        let advice = challenge_overflow_advice(7, true, true).expect("overflow advice");
        assert_eq!(advice.kind, "challenge-backend-truncated");
        assert!(advice.message.contains("still in effect"));
        assert!(advice.message.contains("7 additional"));
        assert!(
            advice
                .message
                .contains("at least one omitted decision switched")
        );
        assert_eq!(
            advice.command.as_deref(),
            Some(crate::challenge::AUTO_IMPERSONATE_OFF)
        );
    }

    /// bn-f05w8: behind an upstream proxy the switch cannot work, so the kept
    /// notice of job 41 no longer offers it.
    fn assert_no_switch_offered_behind_a_proxy(ctx: &Offline, project: &std::path::Path) {
        let config = teapot_store::project::ProjectDir::new(project).config_path();
        let kept = std::fs::read_to_string(&config).unwrap_or_default();
        std::fs::write(
            &config,
            format!("{kept}\n[proxy]\nmode = \"upstream:http://127.0.0.1:3128\"\n"),
        )
        .expect("proxy mode");
        let proxied = challenge_advice(ctx, 41, Reply::new(()));
        let switch = proxied
            .advice
            .iter()
            .find(|advice| advice.kind == "challenge-backend")
            .expect("persisted switch advice");
        assert_eq!(switch.command, None, "{switch:?}");
        assert!(switch.message.contains("upstream proxy"), "{switch:?}");
        assert!(!switch.message.contains("backend set"), "{switch:?}");
    }

    #[test]
    fn offline_job_status_recovers_switch_undo_and_solve_failure_from_the_store() {
        let tmp = tempfile::tempdir().expect("project");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("challenge-status-test").expect("project store");
        let conn = open::open_write(&dir, &acquired.lock).expect("writer");
        let fixed_time = OffsetDateTime::from_unix_timestamp(1_790_000_000)
            .expect("fixed deterministic timestamp");
        store::insert(
            &conn,
            &teapot_store::jobs::NewJob {
                id: 41,
                kind: "scan".to_owned(),
                instance: "previous-engine".to_owned(),
                started_at: fixed_time,
                session: None,
                scope: serde_json::json!([]),
                settings: serde_json::json!({}),
                pass: None,
                max_requests: None,
                max_time: None,
                reference: None,
                run: None,
                accounting: None,
                pass_path: None,
            },
        )
        .expect("start row");
        store::finish(
            &conn,
            41,
            &teapot_store::jobs::JobEnd {
                state: JobState::Completed,
                ended_at: fixed_time,
                reason: None,
                result: serde_json::json!({
                    "challenge_notices": [{
                        "host": "app.example",
                        "vendor": "cloudflare",
                        "outcome": "switched",
                        "undo": "teapot upstream override clear app.example",
                        "flow": 7,
                    }],
                    "challenge_notices_dropped": 1,
                    "challenge_notices_dropped_switched": true,
                    "challenge_notices_dropped_undo": crate::challenge::AUTO_IMPERSONATE_OFF,
                    "clearance_solve_errors": [["app.example", "browser process exited"]],
                }),
                counters: JobCounters::default(),
            },
        )
        .expect("finish row");
        drop(conn);
        drop(acquired);

        let ctx = Offline::new(Some(tmp.path().to_owned()));
        let reply = challenge_advice(&ctx, 41, Reply::new(()));
        let advice = reply
            .advice
            .iter()
            .find(|advice| advice.kind == "challenge-backend-truncated")
            .expect("persisted overflow advice");
        assert_eq!(advice.kind, "challenge-backend-truncated");
        assert_eq!(
            advice.command.as_deref(),
            Some(crate::challenge::AUTO_IMPERSONATE_OFF)
        );
        // bn-1bws5: no engine, so no runtime override is left to clear.
        assert!(
            advice.message.contains("No engine is running"),
            "{advice:?}"
        );
        assert!(!advice.message.contains("override list"), "{advice:?}");
        let switch = reply
            .advice
            .iter()
            .find(|advice| advice.kind == "challenge-backend")
            .expect("persisted switch advice");
        assert_eq!(
            switch.command.as_deref(),
            Some("teapot upstream backend set app.example impersonate")
        );
        assert!(!switch.message.contains("override clear"), "{switch:?}");
        assert!(
            switch.message.contains(
                "that runtime override ended when the engine that set it stopped, and no engine is running"
            ),
            "{switch:?}"
        );
        assert!(switch.message.contains("(flow 7, tag `challenge`)"));
        assert_no_switch_offered_behind_a_proxy(&ctx, tmp.path());
        let solve = reply
            .advice
            .iter()
            .find(|advice| advice.kind == "clearance-solve-failed")
            .expect("persisted solve failure advice");
        assert!(solve.message.contains("app.example"));
        assert!(solve.message.contains("browser process exited"));
    }

    #[test]
    fn every_eligible_job_command_uses_the_shared_finalizer() {
        for (name, source, results, errors) in [
            ("macros run", include_str!("macros_run.rs"), 2, 0),
            ("macros verify", include_str!("macros_verify.rs"), 2, 3),
            (
                "flows replay --macro",
                include_str!("flows_replay_macro.rs"),
                1,
                1,
            ),
            ("authz compare", include_str!("authz_compare.rs"), 2, 1),
            ("flows minimise", include_str!("flows_minimise.rs"), 1, 0),
            ("crawl start", include_str!("crawl.rs"), 1, 3),
            ("fuzz start", include_str!("fuzz.rs"), 1, 2),
            ("scan start", include_str!("scan.rs"), 2, 2),
        ] {
            assert!(
                source.matches("challenge_result(").count() >= results,
                "{name} must finalize every post-job success/error result"
            );
            assert!(
                source.matches("challenge_error(").count() >= errors,
                "{name} must decorate implicit post-job error exits"
            );
        }
    }

    /// bn-u4h5: these handlers can return their dry-run plan before a job is
    /// started, so all five must invoke the shared reference/run preflight.
    #[test]
    fn every_run_capable_job_uses_the_shared_reference_preflight() {
        for (name, source) in [
            ("crawl start", include_str!("crawl.rs")),
            ("scan start", include_str!("scan.rs")),
            ("fuzz start", include_str!("fuzz.rs")),
            ("flows race", include_str!("flows_race.rs")),
            ("authz compare", include_str!("authz_compare.rs")),
        ] {
            assert_eq!(
                source.matches("check_run_ref(").count(),
                1,
                "{name} must call the shared reference/run preflight exactly once"
            );
        }
    }
}

impl Handler<EngineCtx> for JobsLookup {
    fn run(
        ctx: &EngineCtx,
        args: JobsLookupArgs,
    ) -> impl Future<Output = Result<Reply<JobLookup>, CommandError>> + Send {
        let receipts = ctx.allocator.spender();
        std::future::ready(lookup_job(
            ctx,
            &args,
            &Evidence::new(receipts.as_ref(), ctx.gate.broker()),
        ))
    }
}

impl Handler<Offline> for JobsLookup {
    fn run(
        ctx: &Offline,
        args: JobsLookupArgs,
    ) -> impl Future<Output = Result<Reply<JobLookup>, CommandError>> + Send {
        let project = super::projects::existing(ctx).ok();
        let receipts = Evidence::offline(&HallpassSpender, project.as_ref());
        std::future::ready(lookup_job(ctx, &args, &receipts))
    }
}

#[cfg(test)]
mod accounting_tests {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use hallpass::{Charge, SpendRequest, StateDir};
    use serde_json::json;
    use teapot_store::jobs::{JobCharge, JobCounters, JobEnd, NewJob, PassRef};
    use time::macros::datetime;

    use super::*;
    use crate::allocator::spender::LedgerEvidence;
    use crate::allocator::{Spender, StateDirSpender};

    const JOBS_PASS: &str = r#"format = 1
id = "jobs-lookup"
name = "jobs lookup"

[approval]
owner = "Owner"
reference = "test"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-02T00:00:00Z"
revoked = false

[[destination]]
label = "test"
address = "192.0.2.1"
protocol = "tcp"
ports = [80]

[ceilings]
requests = 10
"#;

    fn accounting_with_stored_charges(
        high_water: u64,
        used: u64,
        stored: impl FnOnce(JobCharge, JobCharge) -> Vec<JobCharge>,
    ) -> LookupAccounting {
        accounting_of(high_water, used, stored, None)
    }

    /// The pass that was in `old` is in `now`, with its ledger or (`!whole`)
    /// without.
    fn moved_pass(old: &std::path::Path, now: &std::path::Path, whole: bool) -> std::path::PathBuf {
        std::fs::rename(old, now).expect("the move");
        let pass = now.join("engagement.pass.toml");
        for entry in std::fs::read_dir(now).expect("the new place") {
            let path = entry.expect("entry").path();
            if !whole && path != pass && path.is_file() {
                std::fs::remove_file(path).expect("take the ledger away");
            }
        }
        pass
    }

    /// `moved`: the project was moved after the charges, with its ledger or
    /// without ([`moved_pass`]), and the lookup knows the pass it has now.
    #[allow(clippy::too_many_lines)] // One job with its charges, then its lookup.
    fn accounting_of(
        high_water: u64,
        used: u64,
        stored: impl FnOnce(JobCharge, JobCharge) -> Vec<JobCharge>,
        moved: Option<bool>,
    ) -> LookupAccounting {
        let tmp = tempfile::tempdir().expect("tempdir");
        let old = tmp.path().join("old");
        std::fs::create_dir(&old).expect("directory");
        let pass_path = old.join("engagement.pass.toml");
        std::fs::write(&pass_path, JOBS_PASS).expect("pass");
        std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o600)).expect("mode");
        let loaded = hallpass::load(&pass_path).expect("load");
        let state = StateDir::new(tmp.path().join("state"));
        let spender = StateDirSpender(state);
        let project = "0123456789abcdef0123456789abcdef";
        let now = datetime!(2030-01-01 00:00:00 UTC);
        let make_debit = |reference: String, seconds: i64| {
            let outcome = spender
                .spend_charges(
                    &pass_path,
                    &referenced(&reference),
                    now + time::Duration::seconds(seconds),
                )
                .expect("spend");
            JobCharge {
                n: 0,
                reference,
                seq: outcome.seq.expect("sequence"),
                digest: outcome.digest.to_string(),
                amount: 1,
                target: None,
            }
        };
        let correct = make_debit(dedicated::derived_job_reference(project, "nightly", 0), 0);
        let unrelated = make_debit(
            dedicated::derived_job_reference(project, "someone-else", 0),
            1,
        );

        let mut conn = rusqlite_alias::Connection::open_in_memory().expect("open");
        teapot_store::schema::migrate(&mut conn).expect("schema");
        conn.execute(
            "INSERT INTO project (singleton, id, created_at) VALUES (1, ?1, 0)",
            [project],
        )
        .expect("project");
        store::insert(
            &conn,
            &NewJob {
                id: 1,
                kind: "scan".to_owned(),
                instance: "test".to_owned(),
                started_at: now,
                session: None,
                scope: json!([]),
                settings: json!({}),
                pass: Some(PassRef {
                    id: loaded.pass.id.clone(),
                    digest: loaded.digest.to_string(),
                }),
                max_requests: Some(10),
                max_time: Some(Duration::from_secs(60)),
                reference: Some("nightly".to_owned()),
                run: None,
                accounting: Some(Accounting::Dedicated {
                    pass_id: loaded.pass.id,
                    pass_path: pass_path.to_string_lossy().into_owned(),
                }),
                pass_path: Some(pass_path.to_string_lossy().into_owned()),
            },
        )
        .expect("job");
        store::charge_attempt(&conn, 1, high_water).expect("attempt high-water");
        for charge in stored(correct, unrelated) {
            store::charge(&conn, 1, &charge).expect("stored charge");
        }
        store::finish(
            &conn,
            1,
            &JobEnd {
                state: JobState::Completed,
                ended_at: now + time::Duration::seconds(2),
                reason: None,
                result: json!({}),
                counters: JobCounters {
                    sent: used,
                    units: used,
                    ..JobCounters::default()
                },
            },
        )
        .expect("finish");
        let row = store::get_reference(&conn, "nightly")
            .expect("lookup")
            .expect("row");
        let receipts = moved.map_or(Evidence::Local(&spender), |whole| {
            let now = moved_pass(&old, &tmp.path().join("now"), whole);
            Evidence::Project(&spender, Some(now))
        });
        job_accounting(&conn, &row, Some(row.counters.units), &receipts)
    }

    /// bn-37n0h, review cr-1novcc (th-6qucys): the job of a project that was
    /// moved is accounted by the pass it has now, and that pass is named, also
    /// when its receipts cannot be checked.
    #[test]
    fn lookup_of_a_moved_project_names_the_pass_it_checked() {
        for whole in [true, false] {
            let accounting = accounting_of(1, 1, |correct, _| vec![correct], Some(whole));
            let case = format!("{whole}: {accounting:?}");
            assert_eq!(accounting.established, whole, "{case}");
            assert_eq!(accounting.units.charged, whole.then_some(1), "{case}");
            let why = (!whole).then_some("receipt-error");
            assert_eq!(accounting.why.as_deref(), why, "{case}");
            let pass = accounting.pass.as_ref().expect("a pass");
            assert!(pass.path.ends_with("/now/engagement.pass.toml"), "{case}");
        }
    }

    #[test]
    fn lookup_rejects_an_unrelated_valid_receipt_in_the_stored_job_namespace() {
        let accounting = accounting_with_stored_charges(1, 1, |_, unrelated| vec![unrelated]);
        assert!(!accounting.established);
        assert_eq!(accounting.why.as_deref(), Some("record-invalid"));
        assert_eq!(accounting.units.charged, None);
        assert!(accounting.message.contains("ordinal 0"), "{accounting:?}");
        assert!(
            accounting.message.contains("outside this job namespace"),
            "{accounting:?}"
        );
    }

    #[test]
    fn lookup_rejects_duplicate_stored_references_before_counting_the_receipt() {
        let accounting =
            accounting_with_stored_charges(1, 1, |correct, _| vec![correct.clone(), correct]);
        assert!(!accounting.established);
        assert_eq!(accounting.why.as_deref(), Some("record-invalid"));
        assert_eq!(accounting.units.charged, None);
        assert!(accounting.message.contains("duplicated"), "{accounting:?}");
    }

    #[test]
    fn lookup_rejects_final_used_units_above_verified_charges() {
        let accounting = accounting_with_stored_charges(1, 2, |correct, _| vec![correct]);
        assert!(!accounting.established, "{accounting:?}");
        assert_eq!(accounting.why.as_deref(), Some("charge-differs"));
        assert!(accounting.message.contains("used more units"));
        assert_eq!(accounting.units.charged, Some(1));
        assert_eq!(accounting.units.used, Some(2));
        assert_eq!(accounting.units.unused, None);
    }

    #[test]
    fn lookup_recovers_receipts_beyond_a_lost_high_water() {
        let accounting = accounting_with_stored_charges(0, 1, |_, _| vec![]);
        assert!(!accounting.established, "{accounting:?}");
        assert_eq!(accounting.why.as_deref(), Some("record-incomplete"));
        assert_eq!(accounting.units.charged, Some(1));
        assert_eq!(accounting.charges.len(), 1);
        assert!(!accounting.charges[0].recorded);
    }

    fn accounting_after_lost_debit(reconcile: bool) -> LookupAccounting {
        let tmp = tempfile::tempdir().expect("tempdir");
        let pass_path = tmp.path().join("engagement.pass.toml");
        std::fs::write(&pass_path, JOBS_PASS).expect("pass");
        std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o600)).expect("mode");
        let loaded = hallpass::load(&pass_path).expect("load");
        let state = StateDir::new(tmp.path().join("state"));
        let spender = StateDirSpender(state);
        let project = "0123456789abcdef0123456789abcdef";
        let reference = "lost-batch";
        let caller_ref = dedicated::derived_job_reference(project, reference, 0);
        let now = datetime!(2030-01-01 00:00:00 UTC);
        spender
            .spend_charges(&pass_path, &referenced(&caller_ref), now)
            .expect("durable debit before the job record was lost");

        let mut conn = rusqlite_alias::Connection::open_in_memory().expect("open");
        teapot_store::schema::migrate(&mut conn).expect("schema");
        conn.execute(
            "INSERT INTO project (singleton, id, created_at) VALUES (1, ?1, 0)",
            [project],
        )
        .expect("project");
        store::insert(
            &conn,
            &NewJob {
                id: 1,
                kind: "race".to_owned(),
                instance: "test".to_owned(),
                started_at: now,
                session: None,
                scope: json!([]),
                settings: json!({}),
                pass: Some(PassRef {
                    id: loaded.pass.id.clone(),
                    digest: loaded.digest.to_string(),
                }),
                max_requests: Some(10),
                max_time: Some(Duration::from_secs(60)),
                reference: Some(reference.to_owned()),
                run: None,
                accounting: Some(Accounting::Dedicated {
                    pass_id: loaded.pass.id,
                    pass_path: pass_path.to_string_lossy().into_owned(),
                }),
                pass_path: Some(pass_path.to_string_lossy().into_owned()),
            },
        )
        .expect("job");
        store::charge_attempt(&conn, 1, 1).expect("durable high-water");
        store::finish(
            &conn,
            1,
            &JobEnd {
                state: JobState::Completed,
                ended_at: now + time::Duration::seconds(3),
                reason: None,
                result: json!({}),
                counters: JobCounters::default(),
            },
        )
        .expect("finish");

        let row = store::get_reference(&conn, reference)
            .expect("lookup")
            .expect("row");
        let adopted = AfterLossyAdoption {
            inner: spender,
            reconciled: reconcile.then_some(caller_ref),
        };
        job_accounting(&conn, &row, Some(0), &Evidence::Local(&adopted))
    }

    /// One referenced unit of `requests`, as a job's debit.
    fn referenced(caller_ref: &str) -> SpendRequest {
        SpendRequest::new(Charge::new(crate::allocator::COUNTER, 1))
            .caller_ref(caller_ref)
            .require_new_ref()
    }

    /// The ledger as hallpass reports it after the ledger holding the job's
    /// debit was lost and the operator ran `hallpass ledger adopt`: the
    /// debit's line is gone and the adoption (sequence 1) may have lost
    /// references. With `reconciled`, the operator then listed that
    /// reference with `hallpass ledger references`, which settles the
    /// adoption. Recovery is a hallpass command-line step since 0.2.0, so
    /// the test states hallpass's report and checks teapot's reading of it.
    #[derive(Debug)]
    struct AfterLossyAdoption {
        inner: StateDirSpender,
        reconciled: Option<String>,
    }

    impl Spender for AfterLossyAdoption {
        fn spend(
            &self,
            pass: &std::path::Path,
            request: &SpendRequest,
            now: time::OffsetDateTime,
        ) -> Result<hallpass::SpendOutcome, hallpass::Error> {
            self.inner.spend(pass, request, now)
        }

        fn ledger(&self, loaded: &hallpass::LoadedPass) -> Result<LedgerEvidence, hallpass::Error> {
            let mut ledger = self.inner.ledger(loaded)?;
            ledger.debits.clear();
            match &self.reconciled {
                None => ledger.unreconciled_adoption = Some(1),
                Some(reference) => ledger.reconciliations.push(vec![reference.clone()]),
            }
            Ok(ledger)
        }
    }

    #[test]
    fn lookup_refuses_to_establish_zero_after_an_unreconciled_lossy_adoption() {
        let accounting = accounting_after_lost_debit(false);
        assert!(!accounting.established, "{accounting:?}");
        assert_eq!(accounting.why.as_deref(), Some("receipt-error"));
        assert_eq!(accounting.units.charged, None);
        assert!(accounting.message.contains("adoption"), "{accounting:?}");
    }

    #[test]
    fn lookup_refuses_to_establish_zero_for_a_reconciled_lost_job_reference() {
        let accounting = accounting_after_lost_debit(true);
        assert!(!accounting.established, "{accounting:?}");
        assert_eq!(accounting.why.as_deref(), Some("receipt-error"));
        assert_eq!(accounting.units.charged, None);
        assert_eq!(accounting.charges.len(), 1, "{accounting:?}");
        assert_eq!(accounting.charges[0].receipt, "error");
        assert!(!accounting.charges[0].recorded);
    }

    #[test]
    fn lookup_work_is_bounded_by_ledger_size_when_high_water_is_huge() {
        let accounting =
            accounting_with_stored_charges(store::MAX_CHARGE_NEXT, 1, |correct, _| vec![correct]);
        assert!(accounting.established, "{accounting:?}");
        assert_eq!(accounting.units.charged, Some(1));
        assert_eq!(accounting.charges.len(), 1);
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One three-debit recovery scenario and its final reconciliation.
    fn lookup_finds_an_unrecorded_debit_then_establishes_it_when_recorded() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let pass_path = tmp.path().join("engagement.pass.toml");
        std::fs::write(&pass_path, JOBS_PASS).expect("pass");
        std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o600)).expect("mode");
        let loaded = hallpass::load(&pass_path).expect("load");
        let state = StateDir::new(tmp.path().join("state"));
        let spender = StateDirSpender(state);
        let project = "0123456789abcdef0123456789abcdef";
        let now = datetime!(2030-01-01 00:00:00 UTC);

        let mut conn = rusqlite_alias::Connection::open_in_memory().expect("open");
        teapot_store::schema::migrate(&mut conn).expect("schema");
        conn.execute(
            "INSERT INTO project (singleton, id, created_at) VALUES (1, ?1, 0)",
            [project],
        )
        .expect("project");
        store::insert(
            &conn,
            &NewJob {
                id: 1,
                kind: "scan".to_owned(),
                instance: "test".to_owned(),
                started_at: now,
                session: None,
                scope: json!([]),
                settings: json!({}),
                pass: Some(PassRef {
                    id: loaded.pass.id.clone(),
                    digest: loaded.digest.to_string(),
                }),
                max_requests: Some(10),
                max_time: Some(Duration::from_secs(60)),
                reference: Some("nightly".to_owned()),
                run: None,
                accounting: Some(Accounting::Dedicated {
                    pass_id: loaded.pass.id,
                    pass_path: pass_path.to_string_lossy().into_owned(),
                }),
                pass_path: Some(pass_path.to_string_lossy().into_owned()),
            },
        )
        .expect("job");
        let mut debits = Vec::new();
        for n in 0..3 {
            let reference = dedicated::derived_job_reference(project, "nightly", n);
            let outcome = spender
                .spend_charges(
                    &pass_path,
                    &referenced(&reference),
                    now + time::Duration::seconds(i64::try_from(n).expect("small")),
                )
                .expect("spend");
            debits.push(JobCharge {
                n,
                reference,
                seq: outcome.seq.expect("sequence"),
                digest: outcome.digest.to_string(),
                amount: 1,
                target: None,
            });
        }
        store::charge_attempt(&conn, 1, 3).expect("attempt high-water");
        store::finish(
            &conn,
            1,
            &JobEnd {
                state: JobState::Completed,
                ended_at: now + time::Duration::seconds(2),
                reason: None,
                result: json!({}),
                counters: JobCounters {
                    sent: 1,
                    units: 1,
                    ..JobCounters::default()
                },
            },
        )
        .expect("finish");
        let row = store::get_reference(&conn, "nightly")
            .expect("lookup")
            .expect("row");
        let incomplete = job_accounting(&conn, &row, Some(1), &Evidence::Local(&spender));
        assert!(!incomplete.established);
        assert_eq!(incomplete.why.as_deref(), Some("record-incomplete"));
        assert_eq!(
            (
                incomplete.units.charged,
                incomplete.units.used,
                incomplete.units.unused,
            ),
            (Some(3), Some(1), Some(2))
        );
        assert_eq!(
            incomplete
                .charges
                .iter()
                .filter(|charge| !charge.recorded)
                .count(),
            3,
            "every receipt survives even when the charge list rolled back completely"
        );

        store::charge(&conn, 1, &debits[0]).expect("recovered first record");
        store::charge(&conn, 1, &debits[1]).expect("recovered record");
        store::charge(&conn, 1, &debits[2]).expect("second recovered record");
        let row = store::get_reference(&conn, "nightly")
            .expect("lookup")
            .expect("row");
        let established = job_accounting(&conn, &row, Some(1), &Evidence::Local(&spender));
        assert!(established.established, "{established:?}");
        assert_eq!(established.why, None);
        assert!(established.charges.iter().all(|charge| charge.recorded));
    }
}
