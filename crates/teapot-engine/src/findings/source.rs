//! The source of a finding's reproduction (bn-2gvy).
//!
//! Which evidence flow `findings repro`, its `--verify`, `findings show`'s
//! next step and the scan-end reproduction stage (`crate::scan::repro`)
//! start from. They all call [`of`] or [`of_rows`]; nothing else chooses.
//!
//! # The rule
//!
//! The candidates are the finding's evidence flows in evidence order, the
//! flows with the `evidence` role first and then the rest (a finding whose
//! flows have other roles only still has a request).
//!
//! - A finding with a `detail.verify` that parses: the source is the first
//!   candidate whose **stored** answer meets it. A check may record probes
//!   that did not show the issue before the one that did (`xxe.inband`
//!   records its internal-entity probe before the file-entity one its
//!   condition matches); replaying the first one would judge the wrong
//!   request, and a `--verify` would answer `fixed` for a finding that still
//!   reproduces. When no candidate meets it the answer is
//!   [`CONDITION_NOT_IN_EVIDENCE`], never a guess: the stage keeps the full
//!   request with that reason and `--verify` sends nothing and changes no
//!   state.
//! - No `detail.verify`, or one that does not parse: the first candidate,
//!   as before (the callers report `no-condition` / `bad-condition` on
//!   their own).
//!
//! Reading a candidate that is gone from the store, or whose body cannot be
//! read, counts as not meeting the condition.

use teapot_api::registry::CommandError;
use teapot_core::findings::EvidenceRole;
use teapot_core::flow::FlowId;
use teapot_core::session::logged_out::{CompiledRule, MAX_BODY_PREFIX};
use teapot_store::findings::{self as store, EvidenceRow, FindingRow};
use teapot_store::query::{BodyRead, FlowReader};
use teapot_store::record::MessageKind;

use crate::commands::flows::open_reader;
use crate::commands::projects::ProjectCtx;

/// No evidence flow's stored answer meets the finding's `detail.verify`.
///
/// No request is known to show the issue, so nothing is minimised or judged
/// from one. A scan-end reproduction reason, a `findings repro --verify`
/// verdict and a `findings repro` warning.
pub const CONDITION_NOT_IN_EVIDENCE: &str =
    teapot_api::commands::findings_repro::verdicts::CONDITION_NOT_IN_EVIDENCE;

/// The most evidence rows read to find the source.
pub const EVIDENCE_READ: usize = 256;

/// What [`choose`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The first candidate whose stored answer meets the condition.
    Meets(FlowId),
    /// No condition to judge by: the first candidate.
    First(FlowId),
    /// A condition, and no candidate's stored answer meets it. `first` is
    /// the first candidate (what to show a person, never what to judge).
    NoneMeets {
        /// The first candidate.
        first: FlowId,
        /// How many candidates were judged.
        judged: usize,
    },
    /// No evidence row has a flow in the store.
    NoFlow,
}

impl Source {
    /// The flow a reproduction is read from: none when no candidate meets
    /// the condition.
    #[must_use]
    pub const fn flow(self) -> Option<FlowId> {
        match self {
            Self::Meets(f) | Self::First(f) => Some(f),
            Self::NoneMeets { .. } | Self::NoFlow => None,
        }
    }

    /// The flow to show a person: the source, else the first candidate.
    #[must_use]
    pub const fn shown(self) -> Option<FlowId> {
        match self {
            Self::Meets(f) | Self::First(f) | Self::NoneMeets { first: f, .. } => Some(f),
            Self::NoFlow => None,
        }
    }
}

/// The rule, over rows already read. `meets` is `None` without a condition;
/// with one it says whether a flow's stored answer meets it.
pub fn choose(rows: &[EvidenceRow], meets: Option<&mut dyn FnMut(FlowId) -> bool>) -> Source {
    let mut seen: Vec<FlowId> = Vec::new();
    for flow in rows
        .iter()
        .filter(|e| e.role == EvidenceRole::Evidence)
        .chain(rows.iter())
        .filter_map(|e| e.flow)
    {
        if !seen.contains(&flow) {
            seen.push(flow);
        }
    }
    let Some(&first) = seen.first() else {
        return Source::NoFlow;
    };
    let Some(meets) = meets else {
        return Source::First(first);
    };
    seen.iter().copied().find(|&f| meets(f)).map_or(
        Source::NoneMeets {
            first,
            judged: seen.len(),
        },
        Source::Meets,
    )
}

/// The finding's `detail.verify`, compiled; `None` when there is none or it
/// does not parse.
#[must_use]
pub fn condition(row: &FindingRow) -> Option<CompiledRule> {
    row.detail
        .get("verify")
        .and_then(serde_json::Value::as_str)
        .and_then(|text| CompiledRule::parse(text).ok())
}

/// Whether flow `id`'s stored answer meets `rule`.
fn stored_meets(reader: &FlowReader, rule: &CompiledRule, id: FlowId) -> bool {
    let Ok(Some(flow)) = reader.get(id) else {
        return false;
    };
    let Some(response) = flow.response.as_ref() else {
        return false;
    };
    let has_body = response.body.is_some();
    let body = if has_body && rule.needs_body() {
        let read = BodyRead {
            decode: true,
            max_bytes: MAX_BODY_PREFIX,
        };
        match reader.read_body(id, MessageKind::Response, read) {
            Ok(Some(b)) => b.bytes,
            Ok(None) => Vec::new(),
            Err(_) => return false,
        }
    } else {
        Vec::new()
    };
    rule.matches(response, &body, has_body)
}

/// The source of `row`'s reproduction, read from the project's store.
///
/// # Errors
///
/// A system error when the evidence or the flows cannot be read.
pub fn of(ctx: &impl ProjectCtx, row: &FindingRow) -> Result<Source, CommandError> {
    let conn = crate::commands::findings::reader(ctx)?;
    let rows = store::evidence(&conn, row.id, EVIDENCE_READ).map_err(|e| {
        CommandError::system("store-error", e.to_string()).with_fix("teapot projects verify")
    })?;
    drop(conn);
    of_rows(ctx, row, &rows)
}

/// [`of`] over evidence rows the caller has read.
///
/// # Errors
///
/// A system error when the flows cannot be read.
pub fn of_rows(
    ctx: &impl ProjectCtx,
    row: &FindingRow,
    rows: &[EvidenceRow],
) -> Result<Source, CommandError> {
    let Some(rule) = condition(row) else {
        return Ok(choose(rows, None));
    };
    if rows.iter().all(|e| e.flow.is_none()) {
        return Ok(Source::NoFlow);
    }
    let reader = open_reader(ctx)?;
    let mut meets = |f: FlowId| stored_meets(&reader, &rule, f);
    Ok(choose(rows, Some(&mut meets)))
}

#[cfg(test)]
mod tests {
    use super::{Source, choose};
    use teapot_core::findings::EvidenceRole;
    use teapot_core::flow::FlowId;
    use teapot_store::findings::EvidenceRow;

    fn row(flow: Option<u64>, role: EvidenceRole) -> EvidenceRow {
        EvidenceRow {
            id: 0,
            finding: 1,
            flow: flow.map(FlowId),
            job: None,
            role,
            note: serde_json::json!({}),
            at: time::macros::datetime!(2026-11-23 00:00:00 UTC),
            raw_payload: false,
        }
    }

    const EV: EvidenceRole = EvidenceRole::Evidence;
    const CTL: EvidenceRole = EvidenceRole::Control;

    #[test]
    fn without_a_condition_the_first_evidence_flow_is_the_source() {
        let rows = [
            row(Some(9), CTL),
            row(None, EV),
            row(Some(3), EV),
            row(Some(4), EV),
        ];
        assert_eq!(choose(&rows, None), Source::First(FlowId(3)));
        // Only other roles: the first of them.
        assert_eq!(choose(&rows[..2], None), Source::First(FlowId(9)));
        assert_eq!(choose(&rows[1..2], None), Source::NoFlow);
    }

    #[test]
    fn with_a_condition_the_first_flow_that_met_it_is_the_source() {
        let rows = [
            row(Some(1), EV),
            row(Some(2), EV),
            row(Some(3), EV),
            row(Some(4), EV),
        ];
        let mut judged = Vec::new();
        let mut meets = |f: FlowId| {
            judged.push(f.0);
            f.0 >= 3
        };
        assert_eq!(choose(&rows, Some(&mut meets)), Source::Meets(FlowId(3)));
        assert_eq!(
            judged,
            [1, 2, 3],
            "in evidence order, stopping at the first"
        );
    }

    #[test]
    fn with_a_condition_no_flow_meets_is_said_and_names_no_source() {
        let rows = [row(Some(1), EV), row(Some(2), CTL)];
        let mut never = |_: FlowId| false;
        let got = choose(&rows, Some(&mut never));
        assert_eq!(
            got,
            Source::NoneMeets {
                first: FlowId(1),
                judged: 2
            }
        );
        assert_eq!(got.flow(), None);
        assert_eq!(got.shown(), Some(FlowId(1)));
    }
}
