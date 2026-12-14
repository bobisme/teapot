//! Handler of `baselines diff` over `teapot_core::run_baseline::diff`.
//!
//! Owner: bn-3rkk (M6.5, notes/m6-5-layout.md). Types:
//! `teapot_api::commands::baselines_diff`.
//!
//! Both baselines are read in one read transaction, so they are one
//! committed state of the store (an import or a save that is being written
//! is either whole in it or not there). Each is read through
//! `teapot_store::run_baselines::load`, the one reader every way in shares,
//! and sealed again ([`RunBaseline::seal`](teapot_core::run_baseline::RunBaseline::seal)),
//! as an export is: the diff compares only what this teapot reads back from
//! its own file. A refusal is the reader's, in fixed words.

use std::future::{Future, ready};

use teapot_api::commands::baselines::MAX_SHOWN;
use teapot_api::commands::baselines_diff::{BaselinesDiff, BaselinesDiffArgs, BaselinesDiffed};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply};
use teapot_core::redact::Redactor;
use teapot_core::run_baseline::diff::{Status, diff};
use teapot_core::run_baseline::{Limits, Sealed};
use teapot_store::annotate::Connection;

use super::Offline;
use super::baselines::{check_name, file_error, store_error, unknown};
use super::findings::{reader, sql_error};
use super::projects::ProjectCtx;
use crate::engine::EngineCtx;

/// Loads and seals the baseline `name` (bn-3ba1's `scan start --baseline`
/// reads it so too).
pub(super) fn sealed(conn: &Connection, name: &str) -> Result<Sealed, CommandError> {
    teapot_store::run_baselines::load(conn, name)
        .map_err(|e| store_error(&e))?
        .ok_or_else(|| unknown(name))?
        .seal(&Redactor::standard(), &Limits::DEFAULT)
        .map_err(|e| file_error(&e))
}

/// The advice for runs that differ, from the count of findings it calls
/// gone (review th-s1b5nh): a difference in the point classes, the methods
/// or the passive checks does not keep a check from being compared where
/// both runs ran it on equal terms, so some findings can still be gone.
fn incomparable(gone: u64) -> String {
    let rule = "a finding of A is gone only where B ran its check cleanly on equal terms (the \
                same scope, profile and teapot, and the check in both runs' check sets)";
    match gone {
        0 => format!("the two runs differ (see `differences`); {rule}, and none is"),
        1 => format!("the two runs differ (see `differences`); {rule}: 1 is"),
        n => format!("the two runs differ (see `differences`); {rule}: {n} are"),
    }
}

fn run(
    ctx: &impl ProjectCtx,
    args: &BaselinesDiffArgs,
) -> Result<Reply<BaselinesDiffed>, CommandError> {
    check_name(&args.a)?;
    check_name(&args.b)?;
    let conn = reader(ctx)?;
    let tx = conn.unchecked_transaction().map_err(|e| sql_error(&e))?;
    let a = sealed(&tx, &args.a)?;
    let b = sealed(&tx, &args.b)?;
    drop(tx);
    drop(conn);
    let shown = usize::try_from(MAX_SHOWN).unwrap_or(usize::MAX);
    let diff = diff(&a, &b, shown);
    let text = diff.text();
    let status = diff.status;
    let unevaluated = diff.counts.findings.unevaluated;
    let gone = diff.counts.findings.gone;
    let mut reply = Reply::new(BaselinesDiffed { diff, text });
    match status {
        Status::Comparable => {}
        Status::Incomparable => {
            reply = reply.advise(Advice::new(
                AdviceLevel::Warn,
                "baselines-incomparable",
                incomparable(gone),
            ));
        }
        Status::Incomplete => {
            reply = reply.advise(Advice::new(
                AdviceLevel::Warn,
                "baseline-incomplete",
                "B ended incomplete or left planned insertion points unevaluated, so what it \
                 did not evaluate is unevaluated, not gone",
            ));
        }
    }
    if unevaluated > 0 {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "unevaluated-findings",
            format!(
                "{unevaluated} findings of A were not comparably evaluated by B; each says why"
            ),
        ));
    }
    Ok(reply)
}

macro_rules! handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for BaselinesDiff {
            fn run(
                ctx: &$ctx,
                args: BaselinesDiffArgs,
            ) -> impl Future<Output = Result<Reply<BaselinesDiffed>, CommandError>> + Send {
                ready(run(ctx, &args))
            }
        }
    };
}

handlers!(Offline);
handlers!(EngineCtx);
