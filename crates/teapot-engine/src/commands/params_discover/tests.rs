//! The lists of a result are held to [`MAX_LISTED`] with the whole counts
//! beside them (bn-1m2s), and the leads land on the names they record.

use serde_json::json;

use super::*;
use crate::params_discover::FoundName;

const FOUND: usize = 40;

/// A result with one class that found [`FOUND`] names.
fn result() -> ParamsDiscovered {
    let found: Vec<serde_json::Value> = (0..FOUND)
        .map(|i| {
            json!({"name": format!("n{i}"), "sources": ["bundled"], "flows": [100 + i, 200 + i],
                   "point": format!("p1:query:n{i}"), "lead": null})
        })
        .collect();
    let evidence: Vec<serde_json::Value> = (0..FOUND)
        .map(|i| json!({"class": "query", "name": format!("n{i}"), "status": 200, "changes": [], "more": false}))
        .collect();
    serde_json::from_value(json!({
        "job": 9, "state": "completed", "dry_run": false, "flow": 1, "method": "GET",
        "path": "/p", "session": {"name": null, "source": "none"}, "seed": 1,
        "seed_source": "flag", "marker": "m", "batch_size": 32, "max_depth": 7,
        "controls": 3, "estimate": 100, "units": 50, "units_left": null,
        "within_ceiling": null, "sent": 50, "end": "completed", "baseline": null,
        "classes": [{"class": "query", "slot": "query", "outcome": "found", "candidates": 100,
                     "batches": 4, "estimate": 97, "skipped": [], "found": found,
                     "found_total": FOUND, "inconclusive": [
                         {"reason": "interaction", "count": 5, "names": ["x"]}]}],
        "candidates": {"word_list": "w v1", "total": 100, "capped": false, "observed_read": 0,
                       "observed_cut": false, "scripts_read": 0, "scripts_skipped": 0, "refused": 0},
        "trace": [], "evidence": evidence, "leads": [], "leads_total": 0,
        "leads_not_raised": 0, "summary": ""
    }))
    .expect("a result")
}

fn found_names() -> RunOutcome {
    RunOutcome {
        found: (0..FOUND)
            .map(|i| FoundName {
                class: 0,
                index: i,
                flows: vec![FlowId(100 + i as u64), FlowId(200 + i as u64)],
                status: Some(200),
                changes: Vec::new(),
                more: false,
            })
            .collect(),
        ..RunOutcome::default()
    }
}

#[test]
fn the_lists_are_held_to_the_cap_with_the_whole_counts_beside_them() {
    let mut out = result();
    let done = found_names();
    // Every name has a lead but the last three (past a limit).
    let raised = leads::Raised {
        leads: (0..FOUND)
            .map(|i| (i < FOUND - 3).then_some(500 + i as u64))
            .collect(),
        why: (0..FOUND)
            .map(|i| (i >= FOUND - 3).then_some("lead-cap"))
            .collect(),
        dropped: 3,
        failed: None,
    };
    attach(&mut out, &done, &raised);
    let row = &out.classes[0];
    assert_eq!(row.found.len(), MAX_LISTED);
    assert_eq!(row.found_total, FOUND as u64, "the whole count stays");
    assert_eq!(out.evidence.len(), MAX_LISTED);
    assert_eq!(out.leads.len(), MAX_LISTED);
    assert_eq!(out.leads_total, (FOUND - 3) as u64);
    assert_eq!(out.leads_not_raised, 3);
    // Each lead is on the name it records.
    assert_eq!(row.found[0].lead, Some(500));
    assert_eq!(
        row.found[MAX_LISTED - 1].lead,
        Some(500 + MAX_LISTED as u64 - 1)
    );
    assert_eq!(out.leads[..2], [500, 501]);
    // The stored result: names with their leads, the whole counts, and the
    // inconclusive names by reason.
    let stored = stored(&out);
    assert_eq!(stored["found_total"], FOUND);
    assert_eq!(
        stored["found"].as_array().map(Vec::len),
        Some(MAX_STORED_FOUND)
    );
    assert_eq!(
        stored["found"][1],
        json!({"class": "query", "name": "n1", "lead": 501, "not_raised": null})
    );
    assert_eq!(stored["leads_total"], FOUND - 3);
    assert_eq!(
        stored["inconclusive"],
        json!([{"class": "query", "reason": "interaction", "count": 5}])
    );
    // And the job's status reads it back the way `jobs show` does.
    let shown = super::super::jobs::stored_discovery(&stored);
    assert_eq!(shown.found_total, Some(FOUND as u64));
    assert_eq!(shown.found.len(), MAX_STORED_FOUND);
    assert_eq!(shown.found[1].lead, Some(501));
    assert_eq!(shown.inconclusive[0].count, 5);
    assert_eq!(shown.leads_total, Some((FOUND - 3) as u64));
}

#[test]
fn the_summary_names_a_few_found_names_and_counts_the_rest() {
    let out = result();
    let text = summary(&out);
    assert!(text.starts_with("query: found n0, n1,"), "{text}");
    assert!(
        text.ends_with(&format!("and {} more", FOUND - NAMES_SHOWN)),
        "{text}"
    );
    assert!(!text.contains("n39"), "{text}");
}

/// bn-31z5n: a script still arriving is counted, not passed over in silence;
/// one lost with its flow counts as not read.
#[test]
fn a_script_that_has_not_ended_is_counted_and_read_once_it_has() {
    use crate::commands::flows::tests::{Project, open_answer};
    use teapot_core::flow::FlowState;

    let p = Project::new();
    let id = p.store(&open_answer("/app.js", "application/javascript"));
    let gone = p.store(&open_answer("/gone.js", "application/javascript"));
    let count = || {
        let reader = open_reader(&p.offline()).expect("reader");
        let (set, unread) =
            harvest(&reader, &[PointClass::Query], Budget::default()).expect("harvest");
        let named = set
            .candidates
            .iter()
            .any(|c| format!("{c:?}").contains("hiddenflagx"));
        let s = candidate_sources(&set, unread);
        (s.scripts_read, s.scripts_skipped, s.scripts_open, named)
    };
    assert_eq!(count(), (0, 0, 2, false));
    p.end_answer(
        id,
        Some(b"fetch('/api/x?hiddenflagx=1');"),
        FlowState::Complete,
    );
    p.end_answer(gone, None, FlowState::Interrupted);
    assert_eq!(count(), (1, 1, 0, true));

    let mut out = result();
    assert!(open_scripts(&out).is_none());
    out.candidates.scripts_open = 2;
    let advice = open_scripts(&out).expect("advice");
    assert!(
        advice
            .message
            .starts_with("2 captured script(s) had not ended")
    );
}
