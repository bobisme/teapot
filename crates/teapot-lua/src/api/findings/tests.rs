//! `t.findings` against a fake runner: the filter text, the arguments that
//! reach the engine, the result tables, and the hook-state error (bn-3jf5).

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;

use super::*;
use crate::check::{CheckHost, install_module};
use crate::handoff::OpId;
use crate::limits::Limits;
use crate::ops::{
    Caller, CompletionFn, Job, JobId, JobKind, JobResult, OpError, OpResult, OpRunner,
};

/// Hang guard only (rule 11).
const HANG: Duration = Duration::from_secs(30);

struct Fake {
    seen: Mutex<Vec<OpRequest>>,
    answer: Box<dyn Fn(&OpRequest) -> OpResult + Send + Sync>,
}

impl OpRunner for Fake {
    fn start(&self, _job: JobId, _op: OpId, request: OpRequest, done: CompletionFn) {
        let result = (self.answer)(&request);
        self.seen.lock().expect("lock").push(request);
        done(result);
    }

    fn cancel(&self, _job: JobId) {}
}

fn run(
    chunk: &str,
    answer: impl Fn(&OpRequest) -> OpResult + Send + Sync + 'static,
) -> (JobResult, Vec<OpRequest>) {
    let fake = Arc::new(Fake {
        seen: Mutex::default(),
        answer: Box::new(answer),
    });
    let host = CheckHost::start(
        Limits::default(),
        Arc::clone(&fake) as Arc<dyn OpRunner>,
        install_module(),
    )
    .expect("start");
    let (tx, rx) = mpsc::channel();
    host.submit(Job {
        id: JobId(1),
        kind: JobKind::Eval {
            chunk: format!("local t = require('teapot') {chunk}"),
        },
        caller: Caller {
            script: None,
            depth: 0,
        },
        done: Box::new(move |r| {
            let _ = tx.send(r);
        }),
    })
    .expect("queued");
    let result = rx.recv_timeout(HANG).expect("result");
    host.stop();
    let seen = fake.seen.lock().expect("lock").clone();
    (result, seen)
}

/// What the engine answers a list with: one high finding whose evidence note
/// is already redacted, as the store holds it.
fn one_high(_: &OpRequest) -> OpResult {
    Ok(OpValue::Json(json!({
        "findings": [{
            "id": 7,
            "check_id": "xss.reflected",
            "severity": "high",
            "state": "open",
            "title": "Reflected cross-site scripting",
            "detail": { "param": "q", "cookie": "[REDACTED]" },
            "point": null,
            "evidence": [{ "flow": 12, "role": "evidence", "note": { "extract": "token=[REDACTED]" } }],
        }],
        "cut": false,
        "next": null,
    })))
}

#[test]
fn list_with_a_filter_returns_the_stored_masked_evidence() {
    let chunk = r#"
        local l = t.findings.list("severity:high")
        assert(#l == 1 and l.cut == false and l.next == nil)
        local f = l[1]
        assert(f.id == 7 and f.severity == "high" and f.check_id == "xss.reflected")
        assert(f.detail.cookie == "[REDACTED]")
        assert(f.evidence[1].flow == 12 and f.evidence[1].note.extract == "token=[REDACTED]")
        assert(f.point == nil, "a null is an absent field")
        return f.title
    "#;
    let (result, seen) = run(chunk, one_high);
    assert_eq!(result.expect("ok"), json!("Reflected cross-site scripting"));
    assert_eq!(
        seen,
        vec![OpRequest::Findings(FindingsOp::List {
            filter: Box::new(FindingsFilter {
                severities: vec![Severity::High],
                ..FindingsFilter::default()
            }),
            limit: DEFAULT_LIMIT,
            after: None,
            values: false,
            script: Some(crate::check::EVAL_NAME.to_owned()),
        })]
    );
}

#[test]
fn values_true_reaches_the_engine_and_the_same_strings_come_back() {
    let chunk = r#"
        local masked = t.findings.list("severity:high")
        local shown = t.findings.list("severity:high", { values = true })
        assert(shown[1].evidence[1].note.extract == masked[1].evidence[1].note.extract)
        local f = t.findings.get(7, { values = true })
        return f.detail.cookie
    "#;
    let (result, seen) = run(chunk, |request| match request {
        OpRequest::Findings(FindingsOp::Get { .. }) => Ok(OpValue::Json(json!({
            "id": 7, "detail": { "cookie": "[REDACTED]" }
        }))),
        other => one_high(other),
    });
    assert_eq!(result.expect("ok"), json!("[REDACTED]"));
    let values: Vec<bool> = seen
        .iter()
        .map(|r| match r {
            OpRequest::Findings(
                FindingsOp::List { values, .. } | FindingsOp::Get { values, .. },
            ) => *values,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(values, [false, true, true]);
}

#[test]
fn list_options_cut_and_next() {
    let chunk = r#"
        local l = t.findings.list("state:open", { limit = 1, after = "6" })
        assert(l.cut == true and l.next == "7")
        local again = t.findings.list(nil, { after = 7 })
        assert(#again == 0)
        return true
    "#;
    let (result, seen) = run(chunk, |request| match request {
        OpRequest::Findings(FindingsOp::List { after: Some(7), .. }) => Ok(OpValue::Json(
            json!({ "findings": [], "cut": false, "next": null }),
        )),
        _ => Ok(OpValue::Json(
            json!({ "findings": [{"id": 7}], "cut": true, "next": "7" }),
        )),
    });
    assert_eq!(result.expect("ok"), json!(true));
    assert!(matches!(
        &seen[0],
        OpRequest::Findings(FindingsOp::List {
            limit: 1,
            after: Some(6),
            filter,
            ..
        }) if filter.states == [FindingState::Open]
    ));
}

#[test]
fn get_returns_the_finding_and_a_missing_one_raises() {
    let chunk = r#"
        local f = t.findings.get(7)
        assert(f.id == 7 and #f.evidence == 2)
        assert(t.findings.get("7").id == 7)
        local ok, e = pcall(t.findings.get, 8)
        assert(not ok and e.reason == "no-such-finding" and e.code == 1, tostring(e))
        return f.check_id
    "#;
    let (result, seen) = run(chunk, |request| match request {
        OpRequest::Findings(FindingsOp::Get { id: 7, .. }) => Ok(OpValue::Json(json!({
            "id": 7, "check_id": "a.b", "evidence": [{"flow": 1}, {"flow": 2}]
        }))),
        _ => Err(OpError {
            code: 1,
            reason: "no-such-finding".into(),
            message: "no finding 8".into(),
            fix: Some("teapot findings list".into()),
        }),
    });
    assert_eq!(result.expect("ok"), json!("a.b"));
    assert_eq!(seen.len(), 3);
}

#[test]
fn bad_arguments_raise_before_anything_is_asked() {
    let chunk = r#"
        local function fails(f, needle)
          local ok, e = pcall(f)
          assert(not ok and tostring(e):find(needle, 1, true), tostring(e))
        end
        fails(function() t.findings.list("severity:urgent") end, "info, low, medium, high, critical")
        fails(function() t.findings.list("sevrity:high") end, "Did you mean `severity`?")
        fails(function() t.findings.list("high") end, "terms are key:value")
        fails(function() t.findings.list("severity:high severity:low") end, "given twice")
        fails(function() t.findings.list("job:abc") end, "job number")
        fails(function() t.findings.list("state:") end, "needs a value")
        fails(function() t.findings.list(5) end, "the filter is a string")
        fails(function() t.findings.list("", { limit = 0 }) end, "limit must be 1 to 500")
        fails(function() t.findings.list("", { limit = 501 }) end, "limit must be 1 to 500")
        fails(function() t.findings.list("", { limt = 5 }) end, "Did you mean `limit`?")
        fails(function() t.findings.list("", { values = "yes" }) end, "wrong type for option `values`")
        fails(function() t.findings.list("", 5) end, "the options are a table")
        fails(function() t.findings.get(0) end, "finding number")
        fails(function() t.findings.get("x") end, "finding number")
        fails(function() t.findings.get() end, "finding number")
        fails(function() t.findings.get(1, { limit = 5 }) end, "unknown option `limit`")
        return true
    "#;
    let (result, seen) = run(chunk, one_high);
    assert_eq!(result.expect("ok"), json!(true));
    assert!(seen.is_empty(), "{seen:?}");
}

#[test]
fn the_filter_grammar() {
    let f = FindingsFilter::parse(
        "severity:high,critical state:open,fixed check:a.b,c.d host:Shop.Example job:12 group:k",
    )
    .expect("parses");
    assert_eq!(f.severities, [Severity::High, Severity::Critical]);
    assert_eq!(f.states, [FindingState::Open, FindingState::Fixed]);
    assert_eq!(f.checks, ["a.b", "c.d"]);
    assert_eq!(f.host.as_deref(), Some("shop.example"));
    assert_eq!((f.job, f.group.as_deref()), (Some(12), Some("k")));
    let f = FindingsFilter::parse("severity:>=medium").expect("parses");
    assert_eq!(f.min_severity, Some(Severity::Medium));
    assert_eq!(f.severities.len(), 0);
    assert_eq!(
        FindingsFilter::parse("").expect("empty"),
        FindingsFilter::default()
    );
    assert_eq!(
        FindingsFilter::parse("  \t ").expect("blank"),
        FindingsFilter::default()
    );
    // Bounded: too many terms, too long.
    let many = (0..17)
        .map(|n| format!("check:a.b{n}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(FindingsFilter::parse(&many).is_err());
    assert!(FindingsFilter::parse(&"x".repeat(2000)).is_err());
    let values = (0..17)
        .map(|n| format!("c.d{n}"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(FindingsFilter::parse(&format!("check:{values}")).is_err());
    // Hostile text is escaped in the message.
    let e = FindingsFilter::parse("\u{1b}[2J").expect_err("not a term");
    assert!(!e.contains('\u{1b}'), "{e}");
}

#[test]
fn in_a_hook_both_raise_not_in_hook_and_pcall_catches_it() {
    let lua = mlua::Lua::new();
    lua.globals()
        .set("t", crate::api::module(&lua, Role::Hook).expect("module"))
        .expect("set");
    let (ok, reason, list, get): (bool, String, String, String) = lua
        .load(
            r#"
            local a, e1 = pcall(t.findings.list, "severity:high")
            local b, e2 = pcall(t.findings.get, 1)
            return (not a) and (not b), e1.reason, tostring(e1), tostring(e2)
            "#,
        )
        .eval()
        .expect("runs");
    assert!(ok);
    assert_eq!(reason, "not-in-hook");
    assert!(
        list.contains("t.findings.list is not available in hooks"),
        "{list}"
    );
    assert!(
        get.contains("t.findings.get is not available in hooks"),
        "{get}"
    );
}

#[test]
fn outside_a_coroutine_it_raises_the_defined_error() {
    let lua = mlua::Lua::new();
    lua.globals()
        .set("t", crate::api::module(&lua, Role::Check).expect("module"))
        .expect("set");
    let message: String = lua
        .load(r#"local ok, e = pcall(t.findings.list, ""); return tostring(e)"#)
        .eval()
        .expect("runs");
    assert!(
        message.contains("t.findings.list must be called inside"),
        "{message}"
    );
}

#[test]
fn the_reference_lists_both_as_check_only_and_there_is_no_write() {
    for name in ["t.findings.list", "t.findings.get"] {
        let entry = crate::api::reference::entry(name).expect("listed");
        assert_eq!(
            entry.availability,
            crate::api::reference::Availability::CheckOnly
        );
    }
    let lua = mlua::Lua::new();
    let t = crate::api::module(&lua, Role::Check).expect("module");
    let findings: mlua::Table = t.get("findings").expect("t.findings");
    let mut names: Vec<String> = findings
        .pairs::<String, mlua::Value>()
        .map(|p| p.expect("pair").0)
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["get", "list"],
        "read only: nothing else is installed"
    );
}
