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
//! read, counts as not meeting the condition. Of one whose answer had not
//! ended, or whose body was lost, the condition is judged by what is there
//! (bn-31z5n, `CompiledRule::known`): the head, and a text a lost body holds
//! already, may decide it. Where they do not it is not known whether the
//! answer meets it, and [`Unmet`] counts it.

use std::fmt::Write as _;

use teapot_api::registry::CommandError;
use teapot_core::findings::EvidenceRole;
use teapot_core::flow::{BodyPresence, Completeness, FlowId};
use teapot_core::session::logged_out::{BodyPart, CompiledRule, MAX_BODY_PREFIX};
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
        /// What was read.
        unmet: Unmet,
    },
    /// No evidence row has a flow in the store.
    NoFlow,
}

/// Candidates none of which is known to meet the condition.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Unmet {
    /// How many there are.
    pub flows: usize,
    /// Those whose answer had not ended.
    pub open: usize,
    /// Those whose body was lost: the flow broke off.
    pub lost: usize,
}

impl Unmet {
    /// What is not known, to follow a sentence; empty when all is.
    #[must_use]
    pub fn unknown(self) -> String {
        let mut text = String::new();
        if self.open > 0 {
            let _ = write!(
                text,
                "; {} of them had not ended, so ask again when they have",
                self.open
            );
        }
        if self.lost > 0 {
            let _ = write!(
                text,
                "; {} of them lost their body (the flow broke off), so whether they met it is not known",
                self.lost
            );
        }
        text
    }
}

/// Whether a stored answer meets a condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Meets {
    /// It does.
    Yes,
    /// It does not.
    No,
    /// Not known: the answer, or its body, may still come.
    Open,
    /// Not known: the body was lost.
    Lost,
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
#[must_use]
pub fn choose(rows: &[EvidenceRow], meets: Option<&mut dyn FnMut(FlowId) -> Meets>) -> Source {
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
    let mut unmet = Unmet::default();
    for flow in seen {
        unmet.flows += 1;
        match meets(flow) {
            Meets::Yes => return Source::Meets(flow),
            Meets::No => {}
            Meets::Open => unmet.open += 1,
            Meets::Lost => unmet.lost += 1,
        }
    }
    Source::NoneMeets { first, unmet }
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
fn stored_meets(reader: &FlowReader, rule: &CompiledRule, id: FlowId) -> Meets {
    let Ok(Some(flow)) = reader.get(id) else {
        return Meets::No;
    };
    let Some(response) = flow.response.as_ref() else {
        return if flow.state.is_final() {
            Meets::No
        } else {
            Meets::Open
        };
    };
    let mut whole = matches!(
        flow.response_body_presence(),
        BodyPresence::Recorded | BodyPresence::Absent
    ) && flow.response_gap().is_none();
    let body = if response.body.is_some() && rule.needs_body() {
        let read = BodyRead {
            decode: true,
            max_bytes: MAX_BODY_PREFIX,
        };
        let Ok(read) = reader.read_body(id, MessageKind::Response, read) else {
            return Meets::No;
        };
        // A body cut short, however it was recorded, is what was kept of it.
        whole &= (read.as_ref()).is_none_or(|b| b.completeness == Completeness::Complete);
        Some(read.map_or_else(Vec::new, |b| b.bytes))
    } else {
        None
    };
    let part = if whole {
        BodyPart::Whole
    } else if flow.state.is_final() {
        BodyPart::Kept
    } else {
        BodyPart::Arriving
    };
    match rule.known(response, body.as_deref(), part) {
        Some(true) => Meets::Yes,
        Some(false) => Meets::No,
        None if flow.state.is_final() => Meets::Lost,
        None => Meets::Open,
    }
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
    use super::{Meets, Source, Unmet, choose, stored_meets};
    use crate::commands::flows::open_reader;
    use crate::commands::flows::tests::{Project, open_answer};
    use teapot_core::findings::EvidenceRole;
    use teapot_core::flow::FlowId;
    use teapot_core::flow::FlowState;
    use teapot_core::session::logged_out::CompiledRule;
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
            if f.0 >= 3 { Meets::Yes } else { Meets::Open }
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
        let mut never = |_: FlowId| Meets::No;
        let got = choose(&rows, Some(&mut never));
        assert_eq!(
            got,
            Source::NoneMeets {
                first: FlowId(1),
                unmet: Unmet {
                    flows: 2,
                    ..Unmet::default()
                }
            }
        );
        assert_eq!(got.flow(), None);
        assert_eq!(got.shown(), Some(FlowId(1)));
    }

    /// bn-31z5n: a condition on the body says neither yes nor no of an answer
    /// whose body is still to come, or was lost; one on the head does.
    #[test]
    fn an_answer_without_its_body_is_not_judged_by_a_condition_on_it() {
        let rule = |text: &str| CompiledRule::parse(text).expect("rule");
        let (has, lacks) = (rule("res.body:secret"), rule("not res.body:secret"));
        let head = rule("status:200");
        for (end, unknown, judged) in [
            (FlowState::Complete, Meets::Open, true),
            (FlowState::Interrupted, Meets::Open, false),
        ] {
            let p = Project::new();
            let flow = open_answer("/a", "text/html");
            let id = p.store(&flow);
            let reader = || open_reader(&p.offline()).expect("reader");
            for r in [&has, &lacks] {
                assert_eq!(stored_meets(&reader(), r, id), unknown, "{end}");
            }
            assert_eq!(stored_meets(&reader(), &head, id), Meets::Yes, "{end}");
            let rows = [row(Some(id.0), EV)];
            let read = reader();
            let mut meets = |f: FlowId| stored_meets(&read, &has, f);
            let got = choose(&rows, Some(&mut meets));
            let open = Unmet {
                flows: 1,
                open: 1,
                lost: 0,
            };
            assert_eq!(
                got,
                Source::NoneMeets {
                    first: id,
                    unmet: open
                }
            );
            assert!(open.unknown().contains("had not ended"));

            p.end_answer(id, judged.then_some(b"the secret"), end);
            let (yes, no) = if judged {
                (Meets::Yes, Meets::No)
            } else {
                (Meets::Lost, Meets::Lost)
            };
            assert_eq!(stored_meets(&reader(), &has, id), yes, "{end}");
            assert_eq!(stored_meets(&reader(), &lacks, id), no, "{end}");
        }
    }

    /// th-3hyfjh: only a condition that what is there leaves undecided is not
    /// known, for an answer still arriving and for one that broke off.
    #[test]
    fn what_is_there_of_an_answer_may_decide_the_condition() {
        use Meets::{No, Yes};
        for (state, unknown) in [
            (FlowState::Live, Meets::Open),
            (FlowState::Interrupted, Meets::Lost),
        ] {
            let p = Project::new();
            let none = p.store(&open_answer("/none", "text/html"));
            let mut some = open_answer("/some", "text/html");
            // What a body still arriving, or cut, has in the store.
            let mut kept = teapot_core::flow::Body::complete_bytes(b"<p>a secret".to_vec());
            kept.completeness = teapot_core::flow::Completeness::Interrupted;
            some.response.as_mut().expect("response").body = Some(kept);
            let some = p.store(&some);
            if state.is_final() {
                p.end_answer(none, None, state);
                p.end_answer(some, None, state);
            }
            let reader = open_reader(&p.offline()).expect("reader");
            // th-1lgo6f: a text that is there counts once no more can come.
            let (found, not_found) = if state.is_final() {
                (Yes, No)
            } else {
                (unknown, unknown)
            };
            for (text, with_none, with_some) in [
                ("status:200", Yes, Yes),
                ("status:404", No, No),
                ("res.body:secret", unknown, found),
                ("not res.body:secret", unknown, not_found),
                ("res.body:later", unknown, unknown),
                ("not res.body:later", unknown, unknown),
                ("status:200 or res.body:later", Yes, Yes),
                ("status:404 or res.body:later", unknown, unknown),
                ("status:404 and res.body:secret", No, No),
                ("status:200 and res.body:later", unknown, unknown),
                ("status:200 and res.body:secret", unknown, found),
                ("not (status:404 and res.body:later)", Yes, Yes),
                ("not (status:200 or res.body:later)", No, No),
                ("res.header:content-type=html or res.body:later", Yes, Yes),
                // A pattern may stop matching when more comes.
                ("res.body~/secret$/", unknown, unknown),
                ("status:200 or res.body~/x/", Yes, Yes),
            ] {
                let rule = CompiledRule::parse(text).expect("rule");
                assert_eq!(
                    stored_meets(&reader, &rule, none),
                    with_none,
                    "{state}: {text}"
                );
                assert_eq!(
                    stored_meets(&reader, &rule, some),
                    with_some,
                    "{state}: {text}"
                );
            }
        }
    }

    /// th-1lgo6f: an open answer that shows the text so far is no source
    /// before one that met the condition whole: a NUL may still come and make
    /// it one that does not, and replaying it would judge the wrong request.
    #[test]
    fn an_open_answer_that_shows_the_text_so_far_is_not_chosen_before_a_whole_one() {
        let p = Project::new();
        let shows = |body: &[u8], completeness| {
            let mut flow = open_answer("/a", "text/html");
            let mut body = teapot_core::flow::Body::complete_bytes(body.to_vec());
            body.completeness = completeness;
            flow.response.as_mut().expect("response").body = Some(body);
            flow
        };
        let whole = teapot_core::flow::Completeness::Complete;
        // What has arrived of the first: `Interrupted` stands for its pieces.
        let first = p.store(&shows(
            b"secret",
            teapot_core::flow::Completeness::Interrupted,
        ));
        let ended = |body: &[u8]| {
            let id = p.store(&shows(body, whole));
            p.end_answer(id, None, FlowState::Complete);
            id
        };
        let second = ended(b"secret");
        // What the first is once a NUL has come.
        let binary = ended(b"secret\0");
        let reader = open_reader(&p.offline()).expect("reader");
        let rule = CompiledRule::parse("res.body:secret").expect("rule");
        let source = |flows: &[FlowId]| {
            let rows: Vec<_> = flows.iter().map(|f| row(Some(f.0), EV)).collect();
            choose(&rows, Some(&mut |f| stored_meets(&reader, &rule, f)))
        };
        assert_eq!(source(&[first, second]), Source::Meets(second));
        assert_eq!(source(&[binary, second]), Source::Meets(second));
        let Source::NoneMeets { unmet, .. } = source(&[first]) else {
            panic!("an open answer was judged");
        };
        assert_eq!((unmet.flows, unmet.open, unmet.lost), (1, 1, 0));
        assert_eq!(stored_meets(&reader, &rule, binary), Meets::No);
    }
}
