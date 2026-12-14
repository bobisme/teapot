//! The verdict on fixture job outcomes (bn-3ba1): each outcome is a run
//! made with the product's own `assemble`, as `baselines save` makes one
//! from a job's rows, with the rows of its work items as
//! `run_baselines::outcomes` reads them and the work items of its plan,
//! judged against a baseline of the same plan. `m6_5_ci_exit.rs` drives the
//! real CLI for the outcomes a loopback scan can be made to have.

use teapot_api::commands::scan::{ScanBaseline, reasons};
use teapot_core::findings::{Confidence, FindingState, Severity, fingerprint};
use teapot_core::redact::Redactor;
use teapot_core::run_baseline::{
    Challenged, EndpointFacts, Evidence, Finding, Head, Limits, Planned as Counted, Run, Sealed,
    Source, Test, assemble,
};
use teapot_store::run_baselines::{Outcome as Row, WorkOutcome};

use super::{Planned, causes, incomplete, unread, verdict};

const SHAPE: &str = "s1-0123456789abcdef0123456789abcdef";
const ORIGIN: &str = "http://127.0.0.1:8080";
const A: &str = "p1:query:a";
const B: &str = "p1:query:b";
const X: &str = "lab.x";
const Y: &str = "lab.y";

/// Every work item of the fixture plan: both checks at both points.
const FULL: [(Option<&str>, &str); 4] = [(Some(A), X), (Some(A), Y), (Some(B), X), (Some(B), Y)];

/// One job: its plan, how it ended and what its rows hold.
struct Job {
    state: &'static str,
    incomplete: Option<&'static str>,
    profile: &'static str,
    session: Option<&'static str>,
    /// The plan's work items: point (None: the endpoint), check.
    plan: Vec<(Option<&'static str>, &'static str)>,
    /// The work the job recorded as planned; `plan`'s length unless set.
    recorded: Option<u64>,
    /// Check runs: point, check, finished cleanly.
    tests: Vec<(Option<&'static str>, &'static str, bool)>,
    /// Decisions not to run a check: point, check, why.
    decided: Vec<(Option<&'static str>, &'static str, &'static str)>,
    /// Findings of `X`, by point.
    findings: Vec<&'static str>,
    challenged: Vec<&'static str>,
}

impl Job {
    /// A completed run that evaluated both points with both checks and
    /// found nothing.
    fn clean() -> Self {
        Self {
            state: "completed",
            incomplete: None,
            profile: "standard",
            session: None,
            plan: FULL.to_vec(),
            recorded: None,
            tests: FULL.iter().map(|(p, c)| (*p, *c, true)).collect(),
            decided: Vec::new(),
            findings: Vec::new(),
            challenged: Vec::new(),
        }
    }

    /// Ended in `state`, incomplete for that reason (as `conclude` says).
    fn ended(mut self, state: &'static str) -> Self {
        self.state = state;
        self.incomplete = Some(state);
        self
    }

    /// No row at `point` (the scan never got there).
    fn without(mut self, point: &str) -> Self {
        self.tests.retain(|(p, _, _)| *p != Some(point));
        self
    }

    /// No row for `check` at `point`.
    fn without_run(mut self, point: &str, check: &str) -> Self {
        self.tests
            .retain(|(p, c, _)| !(*p == Some(point) && *c == check));
        self
    }

    /// The scan recorded why `check` did not apply at `point`.
    fn decided(mut self, point: &'static str, check: &'static str, why: &'static str) -> Self {
        self.decided.push((Some(point), check, why));
        self
    }

    /// Planned only the work at `point`.
    fn narrowed_to(mut self, point: &str) -> Self {
        self.plan.retain(|(p, _)| *p == Some(point));
        self.tests.retain(|(p, _, _)| *p == Some(point));
        self
    }

    fn unclean(mut self, point: &str, check: &str) -> Self {
        for t in &mut self.tests {
            if t.0 == Some(point) && t.1 == check {
                t.2 = false;
            }
        }
        self
    }

    fn finding(mut self, point: &'static str) -> Self {
        self.findings.push(point);
        self
    }

    fn sealed(&self, name: &str) -> Sealed {
        let words = |w: &[&str]| w.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let head = Head {
            name: name.to_owned(),
            saved: "2026-12-14T00:00:00Z".to_owned(),
            teapot: "0.1.0".to_owned(),
            source: Source {
                job: 7,
                ..Source::default()
            },
            run: Run {
                kind: "scan".to_owned(),
                state: self.state.to_owned(),
                complete: self.incomplete.is_none(),
                incomplete: self.incomplete.map(str::to_owned),
                profile: self.profile.to_owned(),
                methods: "get".to_owned(),
                active: true,
                session: self.session.map(str::to_owned),
                checks: words(&[X, Y]),
                checks_partial: Some(false),
                classes: words(&["query"]),
                scope: words(&["127.0.0.1"]),
                planned: Counted {
                    endpoints: 1,
                    points: 2,
                    work: self.recorded.unwrap_or(self.plan.len() as u64),
                },
                challenged: Challenged {
                    hosts: words(&self.challenged),
                    partial: false,
                },
                ..Run::default()
            },
        };
        let evidence = Evidence {
            tests: self
                .tests
                .iter()
                .map(|(point, check, clean)| Test {
                    shape_key: SHAPE.to_owned(),
                    point_id: point.map(str::to_owned),
                    check: (*check).to_owned(),
                    clean: *clean,
                })
                .collect(),
            endpoints: vec![EndpointFacts {
                shape_key: SHAPE.to_owned(),
                method: "GET".to_owned(),
                origin: ORIGIN.to_owned(),
                template: "/a".to_owned(),
            }],
            findings: self
                .findings
                .iter()
                .map(|point| Finding {
                    fingerprint: fingerprint(X, SHAPE, Some(point)).as_str().to_owned(),
                    check: X.to_owned(),
                    endpoint: SHAPE.to_owned(),
                    point: Some((*point).to_owned()),
                    severity: Severity::High,
                    confidence: Confidence::Firm,
                    state: FindingState::Open,
                    title: "found".to_owned(),
                })
                .collect(),
        };
        assemble(head, evidence, &Redactor::standard(), &Limits::DEFAULT).expect("a baseline")
    }

    /// Its rows, as `run_baselines::outcomes` reads them.
    fn outcomes(&self) -> Vec<WorkOutcome> {
        let row = |point: Option<&str>, check: &str, outcome| WorkOutcome {
            shape_key: SHAPE.to_owned(),
            point_id: point.map(str::to_owned),
            check: check.to_owned(),
            outcome,
        };
        let ran = self
            .tests
            .iter()
            .map(|(p, c, clean)| row(*p, c, if *clean { Row::Clean } else { Row::Unfinished }));
        let decided = self
            .decided
            .iter()
            .map(|(p, c, why)| row(*p, c, Row::Decided((*why).to_owned())));
        ran.chain(decided).collect()
    }

    fn planned(&self) -> Planned {
        Planned::from_items(self.plan.iter().map(|(p, c)| {
            (
                (SHAPE.to_owned(), p.map(str::to_owned), (*c).to_owned()),
                ORIGIN.to_owned(),
            )
        }))
    }
}

fn against(base: &Job, run: &Job, allowed: u64) -> ScanBaseline {
    verdict(
        &base.sealed("main"),
        &run.sealed("job-9"),
        &run.planned(),
        &run.outcomes(),
        allowed,
    )
}

fn judged(run: &Job, allowed: u64) -> ScanBaseline {
    against(&Job::clean(), run, allowed)
}

fn reason(run: &Job, allowed: u64) -> Vec<String> {
    judged(run, allowed).reason
}

fn words(w: &[&str]) -> Vec<String> {
    w.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn a_complete_comparable_clean_run_passes() {
    let v = judged(&Job::clean(), 0);
    assert!(v.passed, "{v:#?}");
    assert_eq!(v.reason, Vec::<String>::new(), "{v:#?}");
    assert_eq!(v.incomplete, Vec::<String>::new());
    assert_eq!(v.new_findings, 0);
    assert_eq!(v.not_retested, 0);
    assert_eq!(v.coverage.planned_work, 4);
    assert_eq!(v.coverage.evaluated_work, 4);
    assert_eq!(v.coverage.unevaluated, 0);
    assert_eq!(causes(9, &v), Vec::new());
}

#[test]
fn a_new_finding_fails_new_findings() {
    let v = judged(&Job::clean().finding(A), 0);
    assert_eq!(v.reason, words(&[reasons::NEW_FINDINGS]), "{v:#?}");
    assert_eq!(v.new_findings, 1);
    assert!(!v.passed);
}

#[test]
fn a_finding_the_baseline_holds_is_not_new() {
    let v = against(&Job::clean().finding(A), &Job::clean().finding(A), 0);
    assert!(v.passed, "{v:#?}");
    // Retested and gone: the baseline's finding is no longer there.
    let v = against(&Job::clean().finding(A), &Job::clean(), 0);
    assert!(v.passed, "{v:#?}");
}

#[test]
fn a_cancelled_run_is_incomplete() {
    // `scan stop` ends it `stopped`; the second point was never reached.
    let v = judged(&Job::clean().ended("stopped").without(B), 0);
    assert_eq!(v.reason, words(&[reasons::INCOMPLETE]));
    assert_eq!(
        v.incomplete,
        words(&[incomplete::RUN_INCOMPLETE, incomplete::UNEVALUATED_WORK])
    );
    assert_eq!(v.coverage.no_outcome_work, 2);
    // Even with every item evaluated, a run that did not complete fails.
    let v = judged(&Job::clean().ended("stopped"), 0);
    assert_eq!(v.incomplete, words(&[incomplete::RUN_INCOMPLETE]));
}

#[test]
fn pass_exhaustion_and_the_budget_are_incomplete() {
    for state in ["pass-stop", "budget", "refused-limit"] {
        let run = Job::clean().ended(state);
        assert_eq!(reason(&run, 0), words(&[reasons::INCOMPLETE]), "{state}");
    }
}

#[test]
fn an_interrupted_write_is_incomplete() {
    // The engine went away mid-run: the job is `interrupted` and the cut
    // check runs at B are unfinished, never clean.
    let run = Job::clean()
        .ended("interrupted")
        .unclean(B, X)
        .unclean(B, Y);
    let v = judged(&run, 0);
    assert_eq!(v.reason, words(&[reasons::INCOMPLETE]), "{v:#?}");
    assert_eq!(v.coverage.unfinished_work, 2);
    assert_eq!(v.coverage.evaluated_work, 2);
}

#[test]
fn challenged_or_blocked_work_is_unevaluated_even_when_the_run_completed() {
    // bn-dmw5: the host challenged and was not cleared: its clean rows are
    // no evaluation.
    let mut run = Job::clean();
    run.challenged = vec!["127.0.0.1"];
    let v = judged(&run, 0);
    assert_eq!(
        v.incomplete,
        words(&[incomplete::UNEVALUATED_WORK]),
        "{v:#?}"
    );
    assert_eq!(v.coverage.challenged_work, 4);
    assert_eq!(v.coverage.evaluated_work, 0);
    assert_eq!(v.coverage.unevaluated, 4);
    // Blocked: the probes of B were challenged, so no check ran there and
    // nothing was decided.
    let v = judged(&Job::clean().without(B), 0);
    assert_eq!(v.reason, words(&[reasons::INCOMPLETE]), "{v:#?}");
    assert_eq!(v.coverage.no_outcome_work, 2);
    assert_eq!(v.coverage.unevaluated, 2);
}

#[test]
fn an_errored_or_refused_check_is_unevaluated() {
    let v = judged(&Job::clean().unclean(A, Y), 0);
    assert_eq!(v.coverage.unfinished_work, 1);
    assert_eq!(v.coverage.unevaluated, 1);
    assert_eq!(v.reason, words(&[reasons::INCOMPLETE]), "{v:#?}");
    // A check run that did not finish outweighs a clean one of the same
    // item.
    let mut run = Job::clean();
    run.tests.push((Some(A), X, false));
    assert_eq!(judged(&run, 0).coverage.unfinished_work, 1);
    // An endpoint check is an item of its own.
    let mut run = Job::clean();
    run.plan.push((None, X));
    run.tests.push((None, X, false));
    let v = judged(&run, 0);
    assert_eq!(v.coverage.planned_work, 5, "{v:#?}");
    assert_eq!(v.coverage.unfinished_work, 1, "{v:#?}");
    assert_eq!(v.reason, words(&[reasons::INCOMPLETE]));
}

#[test]
fn one_clean_check_does_not_cover_another_at_the_same_point() {
    // Review th-38zkag: X finished cleanly at A, Y left no row there. The
    // point was evaluated; the item (A, Y) was not.
    let v = judged(&Job::clean().without_run(A, Y), 0);
    assert_eq!(
        v.incomplete,
        words(&[incomplete::UNEVALUATED_WORK]),
        "{v:#?}"
    );
    assert_eq!(v.coverage.no_outcome_work, 1);
    assert_eq!(v.coverage.unevaluated, 1);
    assert!(judged(&Job::clean().without_run(A, Y), 1).passed);
}

#[test]
fn a_recorded_decision_is_an_outcome() {
    for why in ["check-method", "silent"] {
        let run = Job::clean().without_run(A, Y).decided(A, Y, why);
        let v = judged(&run, 0);
        assert!(v.passed, "{why}: {v:#?}");
        assert_eq!(v.coverage.evaluated_work, 4);
        assert_eq!(v.coverage.decided_work, 1);
    }
    // A decision does not outweigh a check run that did not finish.
    let run = Job::clean().unclean(A, Y).decided(A, Y, "silent");
    assert_eq!(judged(&run, 0).coverage.unfinished_work, 1);
}

#[test]
fn a_gated_finding_of_the_baseline_not_retested_is_incomplete_both_ways() {
    // The reviewer's reproducer: the baseline holds X's finding at A; this
    // run's gate saw no reaction at A, so X did not run there.
    let base = Job::clean().finding(A);
    // Rule 2: the decision is not recorded, so the item has no outcome.
    let run = Job::clean().without_run(A, X);
    let v = against(&base, &run, 0);
    assert_eq!(v.reason, words(&[reasons::INCOMPLETE]), "{v:#?}");
    assert_eq!(
        v.incomplete,
        words(&[
            incomplete::BASELINE_NOT_RETESTED,
            incomplete::UNEVALUATED_WORK
        ])
    );
    assert_eq!(v.not_retested, 1);
    assert_eq!(v.coverage.no_outcome_work, 1);
    // Rule 1: the decision is recorded, so the item is covered; the
    // baseline's finding is still not retested, and no allowance passes it.
    let run = Job::clean().without_run(A, X).decided(A, X, "silent");
    for allowed in [0, 1_000] {
        let v = against(&base, &run, allowed);
        assert_eq!(v.reason, words(&[reasons::INCOMPLETE]), "{v:#?}");
        assert_eq!(v.incomplete, words(&[incomplete::BASELINE_NOT_RETESTED]));
        assert_eq!(v.not_retested, 1);
        assert_eq!(v.coverage.unevaluated, 0);
    }
    // With no finding there to retest, the recorded decision passes.
    assert!(against(&Job::clean(), &run, 0).passed);
}

#[test]
fn a_narrowed_run_leaves_the_baseline_unevaluated() {
    // Review th-3295kn: the baseline holds a finding at A; this run planned
    // only B.
    let base = Job::clean().finding(A);
    let run = Job::clean().narrowed_to(B);
    let v = against(&base, &run, 0);
    assert_eq!(v.reason, words(&[reasons::INCOMPLETE]), "{v:#?}");
    assert_eq!(
        v.incomplete,
        words(&[
            incomplete::BASELINE_NOT_RETESTED,
            incomplete::UNEVALUATED_WORK
        ])
    );
    assert_eq!(v.not_retested, 1);
    assert_eq!(v.coverage.planned_work, 2);
    assert_eq!(v.coverage.evaluated_work, 2);
    assert_eq!(v.coverage.baseline_unplanned_work, 2);
    assert_eq!(v.coverage.unevaluated, 2);
    let v = against(&base, &run, 1_000);
    assert_eq!(v.incomplete, words(&[incomplete::BASELINE_NOT_RETESTED]));
    // A baseline with no finding there: the unplanned items use up the
    // allowance.
    let v = against(&Job::clean(), &run, 1);
    assert_eq!(
        v.incomplete,
        words(&[incomplete::UNEVALUATED_WORK]),
        "{v:#?}"
    );
    assert!(against(&Job::clean(), &run, 2).passed);
}

#[test]
fn a_plan_that_disagrees_with_the_recorded_work_fails_closed() {
    let mut run = Job::clean();
    run.recorded = Some(5);
    let v = judged(&run, 0);
    assert_eq!(v.coverage.unevaluated, 1, "{v:#?}");
    assert_eq!(v.incomplete, words(&[incomplete::UNEVALUATED_WORK]));
    // Two items under one key share their rows: one counts as evaluated.
    let mut run = Job::clean();
    run.plan.push((Some(A), X));
    let v = judged(&run, 0);
    assert_eq!(v.coverage.planned_work, 5, "{v:#?}");
    assert_eq!(v.coverage.unevaluated, 1);
}

#[test]
fn another_profile_or_session_is_incomparable() {
    let mut run = Job::clean();
    run.profile = "thorough";
    let v = judged(&run, 0);
    assert_eq!(v.reason, words(&[reasons::INCOMPARABLE]), "{v:#?}");
    // Review th-vhtyz3: a run as another session is not the same run.
    let mut run = Job::clean();
    run.session = Some("admin");
    let v = judged(&run, 1_000);
    assert_eq!(v.reason, words(&[reasons::INCOMPARABLE]), "{v:#?}");
    assert!(!v.passed);
}

#[test]
fn a_partial_run_with_a_new_finding_says_both_in_order() {
    let run = Job::clean().ended("stopped").without(B).finding(A);
    let v = judged(&run, 0);
    assert_eq!(
        v.reason,
        words(&[reasons::NEW_FINDINGS, reasons::INCOMPLETE]),
        "{v:#?}"
    );
    let lines: Vec<&str> = causes(9, &v).iter().map(|(r, _)| *r).collect();
    assert_eq!(lines, [reasons::NEW_FINDINGS, reasons::INCOMPLETE]);
    // And all three, in the fixed order.
    let mut run = Job::clean().ended("pass-stop").finding(A);
    run.profile = "quick";
    assert_eq!(
        reason(&run, 0),
        words(&[
            reasons::NEW_FINDINGS,
            reasons::INCOMPLETE,
            reasons::INCOMPARABLE
        ])
    );
}

#[test]
fn the_allowance_holds_at_its_edge_and_never_passes_anything_else() {
    let one_short = Job::clean().without_run(B, Y);
    assert_eq!(reason(&one_short, 0), words(&[reasons::INCOMPLETE]));
    assert!(judged(&one_short, 1).passed);
    let two_short = Job::clean().without(B);
    assert_eq!(reason(&two_short, 1), words(&[reasons::INCOMPLETE]));
    assert!(judged(&two_short, 2).passed);
    // It relaxes the work-item count only.
    assert_eq!(
        reason(&Job::clean().without(B).finding(A), 1_000),
        words(&[reasons::NEW_FINDINGS])
    );
    assert_eq!(
        reason(&Job::clean().ended("stopped"), 1_000),
        words(&[reasons::INCOMPLETE])
    );
    let mut run = Job::clean();
    run.profile = "quick";
    assert_eq!(reason(&run, 1_000), words(&[reasons::INCOMPARABLE]));
}

#[test]
fn a_run_that_does_not_read_back_is_incomplete() {
    let v = unread(&Job::clean().sealed("main"), 3, "the job has not ended");
    assert!(!v.passed);
    assert_eq!(v.reason, words(&[reasons::INCOMPLETE]));
    assert_eq!(v.incomplete, words(&[incomplete::UNREAD]));
    let lines = causes(9, &v);
    assert!(lines[0].1.contains("the job has not ended"), "{lines:?}");
}

#[test]
fn each_cause_says_what_it_stands_for() {
    let base = Job::clean().finding(B);
    let run = Job::clean().ended("stopped").without(B).finding(A);
    let lines = causes(9, &against(&base, &run, 0));
    assert!(lines[0].1.contains("1 finding(s)"), "{lines:?}");
    let incomplete = &lines[1].1;
    for part in [
        "run-incomplete: it ended incomplete (stopped)",
        "baseline-not-retested: 1 finding(s) of the baseline",
        "unevaluated-work: 2 work item(s) unevaluated, 0 allowed",
        "of 4 planned, 2 have no recorded outcome",
    ] {
        assert!(incomplete.contains(part), "{part}: {lines:?}");
    }
}
