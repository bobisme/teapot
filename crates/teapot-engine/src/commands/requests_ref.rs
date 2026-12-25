//! `requests send --ref` and `requests lookup` (bn-1gah): the caller's
//! reference, written ahead of the send, and the read-only lookup by it.
//!
//! [`Ledger`] is what `requests send` (`super::requests`) holds for a
//! referenced send. Each step is one write on the store writer's
//! connection (`CaptureHandle::run_on_writer`, autocommit: committed when
//! the call returns), in the order of the send:
//!
//! 1. [`Ledger::record`]: before `SessionSend::prepare`, so before anything
//!    is admitted. A reference already recorded is refused here
//!    (`ref-in-use`, exit 4) and nothing is admitted or spent.
//! 2. [`Ledger::refused`]: `prepare` refused (scope, pass, stop, ceiling,
//!    a paused session), or `send_prepared` failed before the first byte
//!    of the request was written (the connection failed, a stop came
//!    first). `send_prepared` returns an error only then, except a raced
//!    request aborted part-written, which `requests send` never makes and
//!    which is recorded `failed` ([`Ledger::failed`]). Once a byte is
//!    written the result is the hops, whatever happened after.
//! 3. [`Ledger::dispatching`]: `prepare` admitted it (one unit reserved);
//!    before `send_prepared` dials. When it cannot be written the send is
//!    dropped unsent (the unit goes back).
//! 4. [`Ledger::completed`]: after `send_prepared` and the store committed
//!    every flow, each hop's flow and outcome: `completed` when every hop
//!    answered, `failed` (reason `outcome-unknown` or `stopped`) when one
//!    did not: the peer closed, a timeout, a reset, a stop mid-exchange.
//!    Bytes may have reached the target, so that is never `refused`.
//!
//! Every flow of the send carries the tag `send-ref:REF` (`Send::tags`), so
//! a send cut short by a crash still names the flows the store committed.
//!
//! The ledger also holds an in-memory mark (engine instance, reference)
//! from before step 1 until the handler ends however it ends, so the
//! lookup tells `in-progress` (this engine is sending it now) from
//! `uncertain` (the engine that held it is gone, or the handler ended
//! without recording an end).
//!
//! [`lookup`] reads `send_refs` and the flows; it never sends and never
//! replays, with the engine running or not.
//!
//! # Accounting (bn-6e58)
//!
//! Step 1 also records where the send's units come from: under a pass with
//! a `requests` ceiling each request of the send is its own hallpass debit
//! (`crate::allocator::dedicated`), and [`ChargeWriter`] appends each one
//! (reference, ledger sequence, digest) to the row after hallpass recorded
//! it and before its request is dialled. The order of a send is then:
//! recorded, the checks, the debit, the charge written, dispatching, the
//! dial; each redirect hop: the checks, the debit, the charge, the dial.
//!
//! The lookup's `accounting` asks hallpass for the receipt of every
//! recorded debit (read-only), and also of every ordinal the record lacks
//! up to one past the last, so a debit the record did not get to name (a
//! crash between the ledger and the store) still shows. It is
//! `established` only when every debit is found exactly once as recorded,
//! nothing unrecorded is found, and the send ended. `units.charged` comes
//! from the receipts alone.
//!
//! Owner: bn-1gah.

use std::collections::HashSet;
use std::future::{Future, ready};
use std::pin::Pin;
use std::sync::{LazyLock, Mutex, PoisonError};
use teapot_api::registry::{ArgClass, CommandLine};

use asupersync::Cx;
use teapot_api::commands::requests::{
    LookupAccounting, LookupCharge, LookupEvidence, LookupFlow, LookupPass, LookupUnits,
    RequestsLookup, RequestsLookupArgs, SendLookup, check_ref,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, ErrorClass, Handler, Reply};
use teapot_store::annotate::Connection;
use teapot_store::budget::{CaptureHandle, GcError};
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;
use teapot_store::send_refs::{self as store, Accounting, RefCharge, RefError, RefHop, RefState};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::Offline;
use super::findings::reader;
use super::projects::existing;
use crate::allocator::evidence::{Evidence, EvidencePass};
use crate::allocator::{ChargeLog, Dedicated, DedicatedCharge, UnitSource, dedicated};
use crate::capture::writer_wait;
use crate::clock::SharedClock;
use crate::engine::EngineCtx;
use crate::replay::{Outcome, Replayed};

/// The referenced sends this process is running: (engine instance,
/// reference).
static IN_FLIGHT: LazyLock<Mutex<HashSet<(String, String)>>> = LazyLock::new(Mutex::default);

fn in_flight() -> std::sync::MutexGuard<'static, HashSet<(String, String)>> {
    IN_FLIGHT.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether engine `instance` is running the send with `reference` now.
fn is_in_flight(instance: &str, reference: &str) -> bool {
    in_flight().contains(&(instance.to_owned(), reference.to_owned()))
}

/// The mark of one running referenced send; removed when dropped.
#[derive(Debug)]
struct Flight(String, String);

impl Drop for Flight {
    fn drop(&mut self) {
        in_flight().remove(&(std::mem::take(&mut self.0), std::mem::take(&mut self.1)));
    }
}

fn ns(at: OffsetDateTime) -> i64 {
    i64::try_from(at.unix_timestamp_nanos()).unwrap_or(i64::MAX)
}

fn in_use(reference: &str) -> CommandError {
    CommandError::new(
        ErrorClass::Refused,
        "ref-in-use",
        format!(
            "reference `{reference}` is already recorded for a send in this project; \
             nothing was admitted or sent. Look up what became of that send instead of sending again"
        ),
    )
    .with_fix(CommandLine::with_classed("teapot requests lookup {}", &[(ArgClass::Filter, &reference)]))
}

fn writer_error(error: &GcError, what: &str) -> CommandError {
    match error {
        GcError::WriterGone => CommandError::system(
            "capture-not-running",
            format!(
                "the store writer is not running, so the reference cannot be {what}; nothing was sent"
            ),
        )
        .with_fix("teapot proxy capture resume"),
        GcError::Busy | GcError::Timeout => CommandError::system(
            "writer-busy",
            format!("the store writer did not take the reference in time, so it was not {what}"),
        )
        .with_fix("teapot proxy status"),
        GcError::Blob(e) => CommandError::system("store-error", e.to_string()),
    }
}

fn ref_error(error: &RefError) -> CommandError {
    CommandError::system("store-error", error.to_string()).with_fix("teapot projects verify")
}

/// A referenced send's write-ahead record (module docs).
#[derive(Debug)]
pub(crate) struct Ledger {
    capture: CaptureHandle,
    clock: SharedClock,
    reference: String,
    /// bn-6e58: the send's units, when each is its own debit.
    units: UnitSource,
    _flight: Flight,
}

/// bn-6e58: where a referenced send's units come from, from the engine's
/// allocator and the pass it was bound to at start (the pass the allocator
/// debits).
fn accounting_of(ctx: &EngineCtx) -> Accounting {
    match ctx.gate.start_pass() {
        None => Accounting::NoPass,
        Some(_) if !ctx.allocator.is_metered() => Accounting::NotMetered,
        Some(start) => Accounting::Dedicated {
            pass_id: start.pass.id.clone(),
            pass_path: std::path::absolute(&start.path)
                .unwrap_or_else(|_| start.path.clone())
                .to_string_lossy()
                .into_owned(),
        },
    }
}

/// bn-6e58: appends each dedicated debit to the send's row (one writer
/// job, committed when it returns).
struct ChargeWriter {
    capture: CaptureHandle,
    reference: String,
}

impl ChargeLog for ChargeWriter {
    fn charged<'a>(
        &'a self,
        cx: &'a Cx,
        charge: DedicatedCharge,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        let reference = self.reference.clone();
        Box::pin(async move {
            let charge = RefCharge {
                n: u32::try_from(charge.n)
                    .map_err(|_| "a referenced send's debit ordinal did not fit u32".to_owned())?,
                reference: charge.reference,
                seq: charge.seq,
                digest: charge.digest,
                amount: charge.amount,
                target: charge.target,
            };
            writer_wait(
                cx,
                self.capture.run_on_writer_async(move |conn, _, _, _| {
                    teapot_store::writer::WriterJobOutcome::no_flow_change(store::charge(
                        conn, &reference, &charge,
                    ))
                }),
            )
            .await
            .map_err(|e| writer_error(&e, "charged").message().to_owned())?
            .map_err(|e| e.to_string())
        })
    }
}

impl Ledger {
    /// Step 1: records `reference` before anything is admitted.
    ///
    /// # Errors
    ///
    /// `ref-in-use` (exit 4) when it is recorded or being sent;
    /// `capture-not-running` or `writer-busy` (exit 2) when the store
    /// cannot take it. Nothing is sent in any of these.
    pub(crate) async fn record(
        cx: &Cx,
        ctx: &EngineCtx,
        reference: &str,
        run: Option<&str>,
    ) -> Result<Self, CommandError> {
        check_ref(reference)?;
        let key = (ctx.instance.clone(), reference.to_owned());
        if !in_flight().insert(key.clone()) {
            return Err(in_use(reference));
        }
        let flight = Flight(key.0, key.1);
        let (owned, engine, at) = (
            reference.to_owned(),
            ctx.instance.clone(),
            ns(ctx.clock.now_utc()),
        );
        let accounting = accounting_of(ctx);
        let run = run.map(str::to_owned);
        let units = match &accounting {
            Accounting::Dedicated { .. } => UnitSource::Dedicated(Dedicated::new(
                &ctx.project_id.to_string(),
                reference,
                Box::new(ChargeWriter {
                    capture: ctx.capture.clone(),
                    reference: reference.to_owned(),
                }),
            )),
            Accounting::NoPass | Accounting::NotMetered => UnitSource::Shared,
        };
        let written = writer_wait(
            cx,
            ctx.capture.run_on_writer_async(move |conn, _, _, _| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(store::record_with_run(
                    conn,
                    &owned,
                    &engine,
                    at,
                    &accounting,
                    run.as_deref(),
                ))
            }),
        )
        .await
        .map_err(|e| writer_error(&e, "recorded"))?;
        match written {
            Ok(()) => Ok(Self {
                capture: ctx.capture.clone(),
                clock: ctx.clock.clone(),
                reference: reference.to_owned(),
                units,
                _flight: flight,
            }),
            Err(RefError::InUse(_)) => Err(in_use(reference)),
            Err(e) => Err(ref_error(&e)),
        }
    }

    /// bn-6e58: where the send's units come from (the send's
    /// `Send::units`): each its own debit under the pass with a `requests`
    /// ceiling, the shared allocator otherwise (which then spends nothing).
    pub(crate) fn units(&self) -> UnitSource {
        self.units.clone()
    }

    async fn write(
        &self,
        cx: &Cx,
        what: &str,
        job: impl FnOnce(&Connection, &str, i64) -> Result<(), RefError> + Send + 'static,
    ) -> Result<(), CommandError> {
        let reference = self.reference.clone();
        let at = ns(self.clock.now_utc());
        writer_wait(
            cx,
            self.capture.run_on_writer_async(move |conn, _, _, _| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(job(conn, &reference, at))
            }),
        )
        .await
        .map_err(|e| writer_error(&e, what))?
        .map_err(|e| ref_error(&e))
    }

    /// An error of `send_prepared` after request bytes were written (a
    /// raced request aborted part-written): `failed` with its reason, as
    /// the error's advice when it cannot be written.
    pub(crate) async fn failed(&self, cx: &Cx, error: CommandError) -> CommandError {
        let reason = error.reason().to_owned();
        match self
            .write(cx, "recorded as failed", move |conn, r, at| {
                store::fail(conn, r, &[], 1, &reason, at)
            })
            .await
        {
            Ok(()) => error,
            Err(e) => error.with_advice(not_recorded(&self.reference, "failure", &e)),
        }
    }

    /// Step 2: no byte of the request was written to the target, for
    /// `reason`. A failure to write it is an advice on the refusal, which
    /// is returned anyway.
    pub(crate) async fn refused(&self, cx: &Cx, error: CommandError) -> CommandError {
        let reason = error.reason().to_owned();
        match self
            .write(cx, "refused", move |conn, r, at| {
                store::refuse(conn, r, &reason, at)
            })
            .await
        {
            Ok(()) => error,
            Err(e) => error.with_advice(not_recorded(&self.reference, "refusal", &e)),
        }
    }

    /// Step 3: admitted, before the dial.
    ///
    /// # Errors
    ///
    /// The store's error, as `ref-unrecorded`: the caller drops the send
    /// unsent.
    pub(crate) async fn dispatching(&self, cx: &Cx) -> Result<(), CommandError> {
        self.write(cx, "recorded as dispatching", |conn, r, at| {
            store::dispatching(conn, r, 1, at)
        })
        .await
        .map_err(|e| {
            CommandError::system(
                "ref-unrecorded",
                format!(
                    "the send was admitted but its reference could not be recorded as dispatching ({}), so it was not sent",
                    e.message()
                ),
            )
            .with_fix(CommandLine::with_classed("teapot requests lookup {}", &[(ArgClass::Filter, &self.reference)]))
        })
    }

    /// Step 4: every hop, once the store committed the flows. `None` when it
    /// was written; otherwise the advice that says it was not (the send
    /// happened, so its result is returned anyway).
    pub(crate) async fn completed(&self, cx: &Cx, replayed: &Replayed) -> Option<Advice> {
        let hops: Vec<RefHop> = replayed
            .hops
            .iter()
            .map(|h| RefHop {
                flow: h.flow.map(|f| f.0),
                outcome: match h.outcome {
                    Outcome::Complete => "complete",
                    Outcome::Unknown { .. } => "unknown",
                    Outcome::Stopped { .. } => "stopped",
                }
                .to_owned(),
            })
            .collect();
        let tag = store::tag_of(&self.reference);
        self.write(cx, "recorded as completed", move |conn, r, at| {
            // One unit per flow the send wrote: every hop, and the first
            // send before a retry after a login (each carries the tag).
            let tagged: i64 = conn.query_row(
                "SELECT count(*) FROM flow_tags WHERE tag = ?1",
                [&tag],
                |row| row.get(0),
            )?;
            let used = u64::try_from(tagged).unwrap_or(0).max(hops.len() as u64);
            // The first hop that did not answer says why it failed.
            let failure = hops.iter().find(|h| h.outcome != "complete").map(|h| {
                if h.outcome == "stopped" {
                    "stopped"
                } else {
                    "outcome-unknown"
                }
            });
            failure.map_or_else(
                || store::complete(conn, r, &hops, used, at),
                |reason| store::fail(conn, r, &hops, used, reason, at),
            )
        })
        .await
        .err()
        .map(|e| not_recorded(&self.reference, "completion", &e))
    }
}

fn not_recorded(reference: &str, what: &str, error: &CommandError) -> Advice {
    Advice::new(
        AdviceLevel::Warn,
        "ref-unrecorded",
        format!(
            "the {what} of reference `{reference}` was not recorded ({}); `requests lookup` will say uncertain and show what else is known",
            error.message()
        ),
    )
    .with_command(CommandLine::with_classed("teapot requests lookup {}", &[(ArgClass::Filter, &reference)]))
}

// ---- Lookup ----------------------------------------------------------------------

/// The engine that runs for the project now.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Running {
    /// This instance.
    Engine(String),
    /// None.
    No,
    /// The project is held, or may be, and by whom cannot be read (bn-2frw4).
    Unknown,
}

impl Running {
    /// As the project's locks say it, read with no engine.
    fn of(dir: &ProjectDir) -> Self {
        match EngineLock::holder(&dir.lock_path()) {
            Ok(Some(holder)) => Self::Engine(holder.instance),
            // An engine whose lock file was taken away still holds the
            // directory.
            Ok(None) if matches!(dir.root_held(), Ok(false)) => Self::No,
            Ok(None) | Err(_) => Self::Unknown,
        }
    }

    /// Whether `engine` is it; `None` when that is not known.
    fn is(&self, engine: &str) -> Option<bool> {
        match self {
            Self::Engine(running) => Some(running == engine),
            Self::No => Some(false),
            Self::Unknown => None,
        }
    }
}

/// Who may hold a send now: the running engine's instance, and whether a
/// recorded send of `engine` is running in this process.
struct Holder<'a> {
    running: Running,
    in_flight: &'a dyn Fn(&str) -> bool,
    /// bn-6e58: reads hallpass's receipts (the engine's spender, or
    /// hallpass with the environment's state directory offline).
    receipts: Evidence<'a>,
}

fn time_text(at: i64) -> String {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(at))
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_else(|| at.to_string())
}

fn unknown_ref(reference: &str) -> CommandError {
    CommandError::usage(
        "unknown-ref",
        format!(
            "no send with reference `{reference}` was recorded in this project: nothing was sent under it \
             (a reference is recorded before anything is admitted)"
        ),
    )
    .with_fix("teapot requests send --help")
}

fn flow_list(conn: &Connection, row: &store::SendRef) -> Result<Vec<LookupFlow>, RefError> {
    let mut flows = Vec::new();
    for (i, hop) in row.hops.iter().enumerate() {
        let Some(id) = hop.flow else { continue };
        let facts = store::flow(conn, id)?;
        flows.push(LookupFlow {
            flow: id,
            hop: u32::try_from(i).ok(),
            outcome: Some(hop.outcome.clone()),
            source: "record".to_owned(),
            present: facts.is_some(),
            state: facts.as_ref().map(|f| f.state.clone()),
            status: facts.and_then(|f| f.status),
        });
    }
    for facts in store::tagged_flows(conn, &row.reference)? {
        if flows.iter().any(|f| f.flow == facts.id) {
            continue;
        }
        flows.push(LookupFlow {
            flow: facts.id,
            hop: None,
            outcome: None,
            source: "tag".to_owned(),
            present: true,
            state: Some(facts.state),
            status: facts.status,
        });
    }
    Ok(flows)
}

fn ids(flows: &[LookupFlow]) -> String {
    flows
        .iter()
        .map(|f| f.flow.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The state word and the sentence for `row`: `in_flight` when the running
/// engine is the one that holds it and is sending it now.
fn verdict(
    row: &store::SendRef,
    flows: &[LookupFlow],
    engine_running: Option<bool>,
    in_flight: bool,
) -> (&'static str, String) {
    let since = |at: Option<i64>| at.map_or_default(time_text);
    let reason = row.reason.as_deref().unwrap_or_default();
    let ended = if engine_running == Some(true) {
        "ended the send"
    } else {
        "stopped"
    };
    match row.state {
        RefState::Refused if row.dispatching_at.is_none() => (
            "refused",
            format!("refused before it was admitted ({reason}); nothing was sent"),
        ),
        RefState::Refused => (
            "refused",
            format!(
                "refused after it was admitted ({reason}); the connection failed or a stop came before the request was written; the connection may have reached the target, but no byte of the request was sent"
            ),
        ),
        RefState::Failed => (
            "failed",
            format!(
                "admitted and dialled, and the exchange did not complete ({reason}){}: bytes of the request may have reached the target, so do not assume it was not processed; read the flow before sending it again",
                if flows.is_empty() {
                    String::new()
                } else {
                    format!("; flow {}", ids(flows))
                }
            ),
        ),
        RefState::Completed => (
            "completed",
            format!(
                "completed at {}: {} request{} (flow {})",
                since(row.ended_at),
                row.hops.len(),
                if row.hops.len() == 1 { "" } else { "s" },
                ids(flows)
            ),
        ),
        RefState::Recorded | RefState::Dispatching if engine_running.is_none() => (
            "uncertain",
            format!(
                "last recorded as {} by engine {}; teapot cannot tell whether that engine still runs, so it may be sending it now{}; look it up again",
                row.state.as_str(),
                row.engine,
                if flows.is_empty() {
                    String::new()
                } else {
                    format!("; flow {} of it is stored", ids(flows))
                }
            ),
        ),
        RefState::Recorded | RefState::Dispatching if engine_running == Some(true) && in_flight => {
            (
                "in-progress",
                format!(
                    "the running engine is sending it now (last recorded: {}); look it up again",
                    row.state.as_str()
                ),
            )
        }
        RefState::Recorded => (
            "uncertain",
            format!(
                "recorded at {} by engine {}, which {ended} before admitting it: it was never admitted, so the request itself was not dialled",
                time_text(row.recorded_at),
                row.engine,
            ),
        ),
        RefState::Dispatching if flows.is_empty() => (
            "uncertain",
            format!(
                "admitted at {} by engine {}, which {ended} before the send was completed; the dial may have started and no flow of it was stored, so the target may or may not have received it; teapot does not guess",
                since(row.dispatching_at),
                row.engine,
            ),
        ),
        RefState::Dispatching => (
            "uncertain",
            format!(
                "admitted at {} by engine {}, which {ended} before the send was completed; flow {} of it {} stored, and bytes may have reached the target: read the flow before doing anything; teapot does not guess",
                since(row.dispatching_at),
                row.engine,
                ids(flows),
                if flows.len() == 1 { "was" } else { "were" }
            ),
        ),
    }
}

/// The answer for `reference` from `conn` (module docs).
fn lookup(
    conn: &Connection,
    reference: &str,
    holder: &Holder<'_>,
) -> Result<Reply<SendLookup>, CommandError> {
    check_ref(reference)?;
    let row = store::get(conn, reference)
        .map_err(|e| ref_error(&e))?
        .ok_or_else(|| unknown_ref(reference))?;
    let flows = flow_list(conn, &row).map_err(|e| ref_error(&e))?;
    let engine_running = holder.running.is(&row.engine);
    let dial = match row.state {
        RefState::Recorded => "not-started",
        RefState::Refused if row.dispatching_at.is_none() => "not-started",
        RefState::Dispatching if flows.is_empty() => "may-have-started",
        RefState::Refused | RefState::Dispatching | RefState::Completed | RefState::Failed => {
            "started"
        }
    };
    let (state, message) = verdict(
        &row,
        &flows,
        engine_running,
        (holder.in_flight)(&row.engine),
    );
    let next = flows
        .first()
        .map(|f| CommandLine::with_ids("teapot flows show {}", &[&f.flow]));
    let accounting = accounting(conn, &row, &holder.receipts);
    let mut reply = Reply::new(SendLookup {
        reference: reference.to_owned(),
        state: state.to_owned(),
        reason: row
            .reason
            .clone()
            .filter(|_| matches!(row.state, RefState::Refused | RefState::Failed)),
        message,
        flows,
        evidence: LookupEvidence {
            last_recorded: row.state.as_str().to_owned(),
            recorded_at: time_text(row.recorded_at),
            dispatching_at: row.dispatching_at.map(time_text),
            ended_at: row.ended_at.map(time_text),
            units_admitted: row.units_admitted,
            units_used: row.units_used,
            dial: dial.to_owned(),
            engine: row.engine,
            engine_running,
        },
        accounting,
    });
    if state == "uncertain" {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "outcome-uncertain",
            "the outcome is not known: do not send it again to find out; read the flows and the target first",
        ));
    }
    if let Some(next) = next {
        reply = reply.next(next);
    }
    Ok(reply)
}

// ---- Accounting (bn-6e58) ---------------------------------------------------------

/// Units the send's record shows used: none before admission or after a
/// refusal (no byte of the request was written), its count once ended,
/// unknown while admitted with no end.
const fn used_of(row: &store::SendRef) -> Option<u64> {
    match row.state {
        RefState::Recorded | RefState::Refused => Some(0),
        RefState::Completed | RefState::Failed => row.units_used,
        RefState::Dispatching => None,
    }
}

/// What hallpass's receipts say of one reference.
struct Receipt {
    word: &'static str,
    /// The receipt's sequence, digest, amount and time, when found once.
    found: Option<(u64, String, Option<u64>, i64)>,
    matches: Vec<u64>,
    error: Option<String>,
}

fn receipt_of(receipts: &Evidence<'_>, loaded: &EvidencePass, reference: &str) -> Receipt {
    match receipts.receipt(loaded, reference) {
        Ok(lookup) => {
            let matches = lookup.matches.iter().map(|m| m.seq).collect();
            let found = (lookup.result == "found")
                .then(|| lookup.matches.first())
                .flatten()
                .map(|m| {
                    let amount = match m.charges.as_slice() {
                        [one] if one.counter == crate::allocator::COUNTER => Some(one.amount),
                        _ => None,
                    };
                    let at = OffsetDateTime::parse(&m.time, &Rfc3339).map_or(i64::MAX, ns);
                    (m.seq, m.digest.clone(), amount, at)
                });
            Receipt {
                word: match lookup.result {
                    "found" => "found",
                    "ambiguous" => "ambiguous",
                    _ => "absent",
                },
                found,
                matches,
                error: None,
            }
        }
        Err(e) => Receipt {
            word: "error",
            found: None,
            matches: Vec::new(),
            error: Some(e.to_string()),
        },
    }
}

/// The project's id, from the store (the derived references carry it).
fn project_id(conn: &Connection) -> Option<String> {
    conn.query_row("SELECT id FROM project WHERE singleton = 1", [], |r| {
        r.get(0)
    })
    .ok()
}

/// One thing a receipt check found wrong, in the order the reason is chosen
/// (the first that applies).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Problem {
    Ambiguous,
    Absent,
    DigestDiffers,
    ChargeDiffers,
    Unrecorded,
}

/// What the receipts showed, across a send's debits.
#[derive(Default)]
struct Findings {
    errors: Vec<String>,
    problems: std::collections::BTreeSet<Problem>,
}

impl Findings {
    /// The receipt could not be read, or was ambiguous: no total.
    fn unknown(&self) -> bool {
        !self.errors.is_empty() || self.problems.contains(&Problem::Ambiguous)
    }
}

/// Each debit the send recorded, checked against its receipt.
fn check_recorded(
    row: &store::SendRef,
    receipts: &Evidence<'_>,
    loaded: &EvidencePass,
    found: &mut Findings,
) -> Vec<LookupCharge> {
    row.charges
        .iter()
        .map(|recorded| {
            let receipt = receipt_of(receipts, loaded, &recorded.reference);
            match receipt.word {
                "absent" => {
                    found.problems.insert(Problem::Absent);
                }
                "ambiguous" => {
                    found.problems.insert(Problem::Ambiguous);
                }
                "error" => found.errors.extend(receipt.error),
                _ => {}
            }
            if let Some((seq, digest, amount, _)) = &receipt.found {
                if *digest != recorded.digest {
                    found.problems.insert(Problem::DigestDiffers);
                }
                if *seq != recorded.seq || *amount != Some(recorded.amount) {
                    found.problems.insert(Problem::ChargeDiffers);
                }
            }
            LookupCharge {
                receipt_amount: receipt.found.as_ref().and_then(|f| f.2),
                receipt: receipt.word.to_owned(),
                matches: receipt.matches,
                ..charge_as_recorded(recorded)
            }
        })
        .collect()
}

/// A recorded debit as the lookup lists it, its receipt not read yet.
fn charge_as_recorded(recorded: &RefCharge) -> LookupCharge {
    LookupCharge {
        hop: u64::from(recorded.n),
        reference: recorded.reference.clone(),
        sequence: Some(recorded.seq),
        digest: Some(recorded.digest.clone()),
        amount: Some(recorded.amount),
        receipt_amount: None,
        target: recorded.target.clone(),
        recorded: true,
        receipt: "error".to_owned(),
        matches: Vec::new(),
    }
}

/// A debit hallpass recorded that the send's record did not get to name:
/// every ordinal the record lacks, up to one past the last. Only a receipt
/// made after the send was recorded is the send's (an earlier copy of this
/// store may have used the reference), and a refusal of the reference
/// itself made no debit.
fn probe_unrecorded(
    conn: &Connection,
    row: &store::SendRef,
    receipts: &Evidence<'_>,
    loaded: &EvidencePass,
    found: &mut Findings,
) -> Vec<LookupCharge> {
    let refused_reference = matches!(
        row.reason.as_deref(),
        Some("duplicate-reference" | "reference-inconclusive")
    );
    let Some(project) = project_id(conn).filter(|_| !refused_reference) else {
        return Vec::new();
    };
    let last = row.charges.iter().map(|c| c.n).max();
    let upto = last.map_or(0, |n| n + 1).min(dedicated::MAX_ORDINAL);
    let mut extra = Vec::new();
    for n in (0..=upto).filter(|n| !row.charges.iter().any(|c| c.n == *n)) {
        let reference = dedicated::derived_reference(&project, &row.reference, n);
        let receipt = receipt_of(receipts, loaded, &reference);
        let (sequence, digest, amount) = match receipt.word {
            "found" => match receipt.found.clone() {
                Some((seq, digest, amount, at)) if at >= row.recorded_at => {
                    (Some(seq), Some(digest), amount)
                }
                _ => continue,
            },
            "ambiguous" => {
                found.problems.insert(Problem::Ambiguous);
                (None, None, None)
            }
            "error" => {
                found.errors.extend(receipt.error);
                (None, None, None)
            }
            _ => continue,
        };
        found.problems.insert(Problem::Unrecorded);
        extra.push(LookupCharge {
            hop: u64::from(n),
            reference,
            sequence,
            digest,
            amount,
            receipt_amount: amount,
            target: None,
            recorded: false,
            receipt: receipt.word.to_owned(),
            matches: receipt.matches,
        });
    }
    extra
}

/// The reason word and the sentence: the first that applies (module docs).
fn verdict_of(
    found: &Findings,
    ended: bool,
    debits: usize,
    charged: Option<u64>,
) -> (Option<&'static str>, String) {
    if !found.errors.is_empty() {
        return (
            Some("receipt-error"),
            format!(
                "hallpass could not check the receipts: {}",
                found.errors.join("; ")
            ),
        );
    }
    let (why, message) = match found.problems.first() {
        Some(Problem::Ambiguous) => (
            "receipt-ambiguous",
            "a reference of this send occurs more than once in the ledger: the charge cannot be attributed (see `matches`)",
        ),
        Some(Problem::Absent) => (
            "receipt-absent",
            "a debit the send recorded is not in the ledger's history (a replaced or adopted ledger): the charge is not established",
        ),
        Some(Problem::DigestDiffers) => (
            "digest-differs",
            "a receipt's pass digest differs from the one the send recorded",
        ),
        Some(Problem::ChargeDiffers) => (
            "charge-differs",
            "a receipt's sequence, counter or amount differs from what the send recorded",
        ),
        Some(Problem::Unrecorded) => (
            "record-incomplete",
            "the ledger holds a debit of this send that its record does not name: the send was cut short after hallpass recorded it",
        ),
        None if !ended => (
            "record-incomplete",
            "the send has no recorded end: what it used is not known, and a later lookup may show more",
        ),
        None if debits == 0 => {
            return (
                None,
                "nothing was charged: the send was refused before any unit was debited, and the ledger holds no debit of it".to_owned(),
            );
        }
        None => {
            let charged = charged.unwrap_or(0);
            return (
                None,
                format!(
                    "every debit of the send is in the ledger once, as recorded: {charged} unit{} charged",
                    if charged == 1 { "" } else { "s" }
                ),
            );
        }
    };
    (Some(why), message.to_owned())
}

/// A dedicated row's pass id and path, or the whole accounting of a row
/// whose units were not dedicated.
fn undedicated(
    row: &store::SendRef,
    used: Option<u64>,
) -> Result<(&str, &str), Box<LookupAccounting>> {
    let (why, message, charged) = match &row.accounting {
        Some(Accounting::Dedicated { pass_id, pass_path }) => return Ok((pass_id, pass_path)),
        None => (
            "not-dedicated",
            "this send's request units were not recorded per reference, so what the ledger charged it cannot be established",
            None,
        ),
        Some(Accounting::NoPass) => (
            "no-pass",
            "the project had no pass when the send was recorded: no ledger was charged",
            Some(0),
        ),
        Some(Accounting::NotMetered) => (
            "not-metered",
            "the pass sets no `requests` ceiling: no request unit was charged",
            Some(0),
        ),
    };
    Err(Box::new(LookupAccounting {
        established: false,
        why: Some(why.to_owned()),
        message: message.to_owned(),
        pass: None,
        charges: Vec::new(),
        units: LookupUnits {
            charged,
            used,
            unused: charged,
        },
    }))
}

/// The `accounting` of `row` (module docs): every recorded debit, and every
/// ordinal the record lacks up to one past the last, checked against
/// hallpass's receipts; never inferred from anything else.
fn accounting(
    conn: &Connection,
    row: &store::SendRef,
    receipts: &Evidence<'_>,
) -> LookupAccounting {
    let used = used_of(row);
    let (pass_id, pass_path) = match undedicated(row, used) {
        Ok(pass) => pass,
        Err(accounting) => return *accounting,
    };
    let pass = LookupPass {
        id: pass_id.to_owned(),
        path: pass_path.to_owned(),
        digest: row.charges.first().map(|c| c.digest.clone()),
    };
    let unreadable = |message: String| LookupAccounting {
        established: false,
        why: Some("receipt-error".to_owned()),
        message,
        pass: Some(pass.clone()),
        charges: row.charges.iter().map(charge_as_recorded).collect(),
        units: LookupUnits {
            charged: None,
            used,
            unused: None,
        },
    };
    let loaded = match receipts.load(std::path::Path::new(pass_path), pass_id) {
        Ok(loaded) if loaded.id() == pass_id => loaded,
        Ok(loaded) => {
            return unreadable(format!(
                "{pass_path} is now pass `{}`, not `{pass_id}` that the send was charged under, so its receipts cannot be checked",
                loaded.id()
            ));
        }
        Err(e) => {
            return unreadable(format!(
                "the pass the send was charged under cannot be read, so its receipts cannot be checked: {e}"
            ));
        }
    };
    let pass = LookupPass {
        path: (loaded.path()).map_or_else(|| pass.path.clone(), |now| now.display().to_string()),
        ..pass.clone()
    };
    let mut found = Findings::default();
    let mut debits = check_recorded(row, receipts, &loaded, &mut found);
    debits.extend(probe_unrecorded(conn, row, receipts, &loaded, &mut found));
    debits.sort_by_key(|c| c.hop);
    // From the receipts only: a found receipt with no single `requests`
    // amount makes the total unknown, never a smaller sum.
    let units_charged = (!found.unknown())
        .then(|| {
            debits
                .iter()
                .filter(|c| c.receipt == "found")
                .map(|c| c.receipt_amount)
                .sum::<Option<u64>>()
        })
        .flatten();
    let unused = units_charged
        .zip(used)
        .and_then(|(charged, used)| charged.checked_sub(used));
    let ended = matches!(
        row.state,
        RefState::Refused | RefState::Completed | RefState::Failed
    );
    let (why, message) = verdict_of(&found, ended, debits.len(), units_charged);
    LookupAccounting {
        established: why.is_none(),
        why: why.map(str::to_owned),
        message,
        pass: Some(pass),
        charges: debits,
        units: LookupUnits {
            charged: units_charged,
            used,
            unused,
        },
    }
}

impl Handler<EngineCtx> for RequestsLookup {
    fn run(
        ctx: &EngineCtx,
        args: RequestsLookupArgs,
    ) -> impl Future<Output = Result<Reply<SendLookup>, CommandError>> + Send {
        let reference = args.reference;
        let instance = ctx.instance.clone();
        let flying = |engine: &str| is_in_flight(engine, &reference);
        let receipts = ctx.allocator.spender();
        let holder = Holder {
            running: Running::Engine(instance),
            in_flight: &flying,
            receipts: Evidence::new(receipts.as_ref(), ctx.gate.broker()),
        };
        ready(reader(ctx).and_then(|conn| lookup(&conn, &reference, &holder)))
    }
}

impl Handler<Offline> for RequestsLookup {
    fn run(
        ctx: &Offline,
        args: RequestsLookupArgs,
    ) -> impl Future<Output = Result<Reply<SendLookup>, CommandError>> + Send {
        // No engine runs in this process: a send recorded by the engine
        // that holds the project now (one starting as this runs) is not
        // known to be in flight, so it reads as uncertain with
        // `engine_running` true.
        let project = existing(ctx).ok();
        let running = project.as_ref().map_or(Running::No, Running::of);
        let holder = Holder {
            running,
            in_flight: &|_| false,
            receipts: Evidence::offline(&crate::allocator::HallpassSpender, project.as_ref()),
        };
        ready(reader(ctx).and_then(|conn| lookup(&conn, &args.reference, &holder)))
    }
}

#[cfg(test)]
mod running_tests {
    use super::*;

    /// bn-2frw4: a project held with an unreadable record, or with its lock
    /// file taken away, does not say that the engine of a send stopped.
    #[test]
    fn a_held_project_whose_holder_cannot_be_read_is_not_a_stopped_engine() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let lock = dir.acquire("engine-a").expect("acquire");
        assert_eq!(Running::of(&dir), Running::Engine("engine-a".to_owned()));
        std::fs::write(dir.lock_path(), b"").expect("clear the record");
        assert_eq!(Running::of(&dir), Running::Unknown);
        std::fs::remove_file(dir.lock_path()).expect("take the lock file away");
        assert_eq!(Running::of(&dir), Running::Unknown);
        drop(lock);
        assert_eq!(Running::of(&dir), Running::No);

        assert_eq!(Running::Unknown.is("engine-a"), None);
        for state in [RefState::Recorded, RefState::Dispatching] {
            let row = store::SendRef {
                reference: "order-7".to_owned(),
                run: None,
                state,
                engine: "engine-a".to_owned(),
                recorded_at: 0,
                dispatching_at: None,
                ended_at: None,
                units_admitted: 1,
                units_used: None,
                reason: None,
                hops: Vec::new(),
                accounting: None,
                charges: Vec::new(),
            };
            let (word, message) = verdict(&row, &[], None, false);
            assert_eq!(word, "uncertain");
            assert!(
                message.contains("cannot tell whether that engine still runs")
                    && !message.contains("stopped")
                    && !message.contains("never admitted"),
                "{message}"
            );
            let (_, stopped) = verdict(&row, &[], Some(false), false);
            assert!(stopped.contains("which stopped before"), "{stopped}");
        }
    }
}
