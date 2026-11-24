//! Tests of `t.lead` registration through the real loader, and of what a
//! rule returns on a fixture flow (bn-3jf5).

use mlua::Lua;
use teapot_core::findings::lead_key;
use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Timing, WireBytes,
};

use super::*;
use crate::error::{ErrorKind, ScriptError};
use crate::handoff::{BodyState, FlowSnapshot};
use crate::loader::{Choice, Planned, Prepared, ScriptFile, check_setup, commit, prepare};
use crate::script::{Generation, ScriptId, Source};

fn state() -> Lua {
    let lua = Lua::new();
    (check_setup(&[]))(&lua).expect("setup");
    lua
}

fn file(name: &str, source: Source, text: &str) -> ScriptFile {
    ScriptFile::new(ScriptId::new(name, source, None), text.as_bytes().to_vec())
}

fn load(lua: &Lua, files: &[ScriptFile]) -> Prepared {
    prepare(lua, Generation(1), files, &|| {})
}

fn load_error(text: &str) -> ScriptError {
    let lua = state();
    load(&lua, &[file("bad", Source::User, text)])
        .remove(0)
        .expect_err("fails to load")
}

/// The fixture flow: `GET /search?q=<value>` on `shop.example.com`, as flow `id`.
fn snapshot(id: u64, target: &str) -> FlowSnapshot {
    let timing: Timing = serde_json::from_str(
        r#"{"start":"2026-11-19T10:00:00Z","headers_done":null,"body_done":null}"#,
    )
    .expect("timing");
    FlowSnapshot {
        flow: Flow {
            http_version: None,
            h2_stream: None,
            id: FlowId(id),
            state: FlowState::Complete,
            origin: Origin::Proxy,
            parent: None,
            provenance: Provenance::Relayed,
            destination: Some(Destination {
                scheme: Scheme::Https,
                host: "shop.example.com".to_owned(),
                port: 443,
            }),
            connection: ConnectionFacts::default(),
            request: Request {
                line: Some(RequestLine {
                    method: "GET".into(),
                    target: target.into(),
                    version: HttpVersion::Http11,
                }),
                headers: Headers::default(),
                body: Some(Body::complete_bytes(Vec::new())),
                trailers: None,
                raw_head: WireBytes::default(),
                anomalies: vec![],
                timing,
            },
            request_sent: None,
            response: None,
            response_sent: None,
            tunnel: None,
            websocket: None,
            error: None,
            annotations: Annotations::default(),
        },
        request_body: BodyState::None,
        response_body: BodyState::None,
        in_scope: true,
    }
}

const REFLECTION: &str = r#"local t = require("teapot")
t.lead{
  id = "lead.reflection", title = "A parameter is reflected", weight = 7,
  follow_up = "teapot fuzz start {flow} --at {point} --payloads xss",
  run = function(flow)
    local q = flow.request.query
    if q and q:find("q=", 1, true) then
      return { detail = "the value of q is echoed", point = "query:q" }
    end
  end,
}
"#;

/// Loads `text` as `name` in a check state and returns the state and the rule's
/// registration and handler.
fn loaded(name: &str, text: &str) -> (Lua, LeadReg, mlua::Function) {
    let lua = state();
    let answers = load(&lua, &[file(name, Source::Bundled, text)]);
    let reg = answers[0].as_ref().expect("loads").leads[0].clone();
    commit(
        &lua,
        Generation(1),
        &[Planned {
            name: name.to_owned(),
            choice: Choice::New,
        }],
    )
    .expect("commit");
    let run = crate::loader::lead_handler(&lua, name, &reg.id).expect("kept");
    (lua, reg, run)
}

fn run_on(lua: &Lua, run: &mlua::Function, snapshot: FlowSnapshot) -> mlua::Value {
    let flow = crate::flow::read::flow_object(lua, snapshot).expect("flow");
    run.call::<mlua::Value>(flow).expect("runs")
}

fn context(flow: u64) -> LeadContext {
    LeadContext {
        flow: FlowId(flow),
        host: "shop.example.com".to_owned(),
    }
}

#[test]
fn a_rule_registers_with_its_fields_and_the_check_state_keeps_run() {
    let (lua, reg, run) = loaded("reflect", REFLECTION);
    assert_eq!(
        reg,
        LeadReg {
            id: "lead.reflection".to_owned(),
            title: "A parameter is reflected".to_owned(),
            weight: 7,
            follow_up: Some("teapot fuzz start {flow} --at {point} --payloads xss".to_owned()),
            line: Some(2),
        }
    );
    drop(run);
    assert!(crate::loader::lead_handler(&lua, "reflect", "nope.nope").is_none());
    assert!(crate::loader::lead_handler(&lua, "other", "lead.reflection").is_none());
    // A check handler lookup does not see a lead rule and the reverse.
    assert!(crate::loader::check_handler(&lua, "reflect", "lead.reflection").is_none());
}

#[test]
fn the_hook_state_checks_the_same_but_keeps_no_function() {
    let lua = Lua::new();
    (crate::loader::hook_setup(&[]))(&lua).expect("setup");
    let answers = load(&lua, &[file("reflect", Source::Bundled, REFLECTION)]);
    assert_eq!(answers[0].as_ref().expect("loads").leads.len(), 1);
    let e = load(
        &lua,
        &[file(
            "bad",
            Source::User,
            "local t = require('teapot')\nt.lead{ id = 'x' }\n",
        )],
    )
    .remove(0)
    .expect_err("fails in the hook state too");
    assert_eq!(e.line, Some(2));
}

#[test]
fn a_lead_rule_on_a_fixture_flow_creates_one_lead_with_its_follow_up() {
    let (lua, reg, run) = loaded("reflect", REFLECTION);
    let leads = run_rule(&lua, &run, snapshot(42, "/search?q=teapot"), &reg).expect("valid");
    assert_eq!(
        leads,
        [LeadOut {
            title: "A parameter is reflected".to_owned(),
            detail: "the value of q is echoed".to_owned(),
            point: Some(LeadPoint {
                class: PointClass::Query,
                name: "q".to_owned(),
            }),
            follow_up: Some("teapot fuzz start 42 --at query:q --payloads xss".to_owned()),
        }]
    );
    assert_eq!(
        leads[0].detail_json(),
        serde_json::json!({"text": "the value of q is echoed"})
    );
    // A flow the rule has nothing to say about raises nothing.
    assert_eq!(
        run_rule(&lua, &run, snapshot(43, "/about"), &reg)
            .expect("valid")
            .len(),
        0
    );
    // A rule that raises is an error naming the rule, not a lead.
    let boom = lua
        .create_function(|_, _flow: mlua::Value| -> mlua::Result<()> {
            Err(mlua::Error::runtime("boom"))
        })
        .expect("function");
    let e = run_rule(&lua, &boom, snapshot(44, "/x"), &reg).expect_err("raised");
    assert!(
        e.contains("lead rule lead.reflection") && e.contains("boom"),
        "{e}"
    );
}

#[test]
fn the_same_lead_on_the_same_endpoint_has_one_merge_key() {
    // Two flows of one endpoint raise leads with one key (the store merges
    // them into one row: `teapot_store::leads::raise`, tested there and in
    // the engine's lead test); another point or another rule is another key.
    let (lua, reg, run) = loaded("reflect", REFLECTION);
    let shape = "s1-0000000000000000000000000000000a";
    let key = |flow: u64, target: &str| {
        let returned = run_on(&lua, &run, snapshot(flow, target));
        let lead = collect(&reg, &context(flow), &returned)
            .expect("valid")
            .remove(0);
        lead_key(
            &reg.id,
            shape,
            lead.point.as_ref().map(ToString::to_string).as_deref(),
        )
    };
    let first = key(1, "/search?q=a");
    assert_eq!(first, key(2, "/search?q=b"));
    assert_ne!(first, lead_key("lead.other", shape, Some("query:q")));
    assert_ne!(first, lead_key(&reg.id, shape, Some("query:r")));
}

#[test]
fn a_rule_may_return_a_list_and_its_own_title_and_follow_up() {
    let reg = LeadReg {
        id: "lead.many".to_owned(),
        title: "Rule title".to_owned(),
        weight: 3,
        follow_up: Some("teapot flows show {flow}".to_owned()),
        line: None,
    };
    let lua = Lua::new();
    let returned: mlua::Value = lua
        .load(
            r#"return {
              { detail = "one" },
              { detail = "two", title = "Own title", point = "header:X-Id",
                follow_up = "teapot fuzz start {flow} --at {point}" },
            }"#,
        )
        .eval()
        .expect("table");
    let leads = collect(&reg, &context(9), &returned).expect("valid");
    assert_eq!(leads.len(), 2);
    assert_eq!(leads[0].title, "Rule title");
    assert_eq!(leads[0].follow_up.as_deref(), Some("teapot flows show 9"));
    assert_eq!(leads[1].title, "Own title");
    assert_eq!(
        leads[1].follow_up.as_deref(),
        Some("teapot fuzz start 9 --at header:X-Id")
    );
}

#[test]
fn a_hostile_point_name_cannot_add_words_to_the_follow_up() {
    let reg = LeadReg {
        id: "lead.reflection".to_owned(),
        title: "t".to_owned(),
        weight: 1,
        follow_up: Some("teapot fuzz start {flow} --at {point}".to_owned()),
        line: None,
    };
    let lua = Lua::new();
    let eval = |code: &str| lua.load(code).eval::<mlua::Value>().expect("eval");
    let leads = collect(
        &reg,
        &context(1),
        &eval(r#"return { detail = "d", point = "query:a b; rm -rf /'x" }"#),
    )
    .expect("valid");
    assert_eq!(
        leads[0].follow_up.as_deref(),
        Some(r"teapot fuzz start 1 --at 'query:a b; rm -rf /'\''x'")
    );
    // A control character refuses the lead.
    let e = collect(
        &reg,
        &context(1),
        &eval("return { detail = 'd', point = 'query:a\\nb' }"),
    )
    .expect_err("refused");
    assert!(e.contains("`point` is `<class>:<name>`"), "{e}");
    // A host with a control character cannot be expanded either.
    let hostile = LeadContext {
        flow: FlowId(1),
        host: "a\nb".to_owned(),
    };
    let reg_host = LeadReg {
        follow_up: Some("teapot sitemap show {host}".to_owned()),
        ..reg
    };
    let e = collect(&reg_host, &hostile, &eval("return { detail = 'd' }")).expect_err("refused");
    assert!(e.contains("control character"), "{e}");
}

#[test]
fn what_run_returns_is_checked() {
    let reg = LeadReg {
        id: "lead.x".to_owned(),
        title: "t".to_owned(),
        weight: 1,
        follow_up: Some("teapot flows show {flow}".to_owned()),
        line: None,
    };
    let lua = Lua::new();
    let cases: &[(&str, &str)] = &[
        ("return 5", "not integer"),
        ("return 'text'", "not string"),
        ("return { detail = 5 }", "`detail` must be a string"),
        ("return { title = 'x' }", "needs a `detail`"),
        ("return { detial = 'x' }", "Did you mean `detail`?"),
        (
            "return { detail = 'x', point = 'cookie' }",
            "`point` is `<class>:<name>`",
        ),
        ("return { detail = 'x', point = 'cookies:a' }", "classes:"),
        (
            "return { detail = 'x', title = 'a\\nb' }",
            "one non-empty line",
        ),
        (
            "return { { detail = 'x' }, 5 }",
            "a list of leads holds tables",
        ),
        (
            "return { detail = 'x', follow_up = 'teapot fuzz start {flow} --at {point}' }",
            "uses {point} but the lead names no point",
        ),
        (
            "return { detail = 'x', point = 'query:q', follow_up = 'rm -rf /' }",
            "must start with `teapot `",
        ),
        (
            "return { detail = 'x', point = 'query:q', follow_up = 'teapot {nope}' }",
            "`{nope}` is not a placeholder",
        ),
        (
            "return { detail = string.rep('x', 3000), point = 'query:q' }",
            "at most 2048",
        ),
    ];
    for (code, wants) in cases {
        let returned: mlua::Value = lua.load(*code).eval().expect(code);
        let e = collect(&reg, &context(1), &returned).expect_err(code);
        assert!(e.contains("lead rule lead.x"), "{code}: {e}");
        assert!(e.contains(wants), "{code}: {e}");
    }
    let many: mlua::Value = lua
        .load(
            "local l = {} for i = 1, 17 do l[i] = { detail = 'd', point = 'query:q' } end return l",
        )
        .eval()
        .expect("list");
    let e = collect(&reg, &context(1), &many).expect_err("too many");
    assert!(e.contains("more than 16 leads"), "{e}");
    // Nothing and an empty list are no leads.
    for ok in ["return nil", "return {}"] {
        let returned: mlua::Value = lua.load(ok).eval().expect(ok);
        assert_eq!(
            collect(&reg, &context(1), &returned).expect("fine").len(),
            0
        );
    }
}

#[test]
fn invalid_registrations_fail_the_load_with_the_line_and_the_reason() {
    let cases: &[(&str, &str)] = &[
        (
            "t.lead{ id = 'Lead.X', title = 'x', weight = 1, run = function() end }",
            "bad id `Lead.X`",
        ),
        (
            "t.lead{ id = 'nodot', title = 'x', weight = 1, run = function() end }",
            "<family>.<name>",
        ),
        (
            "t.lead{ id = 'a.b', titel = 'x', weight = 1, run = function() end }",
            "Did you mean `title`?",
        ),
        (
            "t.lead{ id = 'a.b', title = 'x', run = function() end }",
            "needs a `weight`",
        ),
        (
            "t.lead{ id = 'a.b', title = 'x', weight = 0, run = function() end }",
            "from 1 to 10",
        ),
        (
            "t.lead{ id = 'a.b', title = 'x', weight = 11, run = function() end }",
            "from 1 to 10",
        ),
        (
            "t.lead{ id = 'a.b', title = 'x', weight = 2.5, run = function() end }",
            "from 1 to 10",
        ),
        (
            "t.lead{ id = 'a.b', title = 'x', weight = 1 }",
            "needs `run = function(flow) ... end`",
        ),
        (
            "t.lead{ id = 'a.b', weight = 1, run = function() end }",
            "needs a `title`",
        ),
        (
            "t.lead{ id = 'a.b', title = 'two\\nlines', weight = 1, run = function() end }",
            "one non-empty line",
        ),
        (
            "t.lead{ id = 'a.b', title = 'x', weight = 1, follow_up = 'ls', run = function() end }",
            "must start with `teapot `",
        ),
        (
            "t.lead{ id = 'a.b', title = 'x', weight = 1, follow_up = 'teapot {x}', run = function() end }",
            "`{x}` is not a placeholder",
        ),
        (
            "t.lead{ id = 'authz.idor', title = 'x', weight = 1, run = function() end }",
            "built into teapot",
        ),
        ("t.lead('a.b')", "needs one table"),
    ];
    for (call, wants) in cases {
        let e = load_error(&format!("local t = require('teapot')\n{call}\n"));
        assert_eq!(e.kind, ErrorKind::Load, "{call}");
        assert_eq!(e.line, Some(2), "{call}: {e}");
        assert!(e.message.contains(wants), "{call}: {}", e.message);
    }
}

#[test]
fn an_id_twice_in_one_script_fails_with_both_lines() {
    let e = load_error(
        "local t = require('teapot')\n\
         t.lead{ id = 'a.b', title = 'x', weight = 1, run = function() end }\n\
         \n\
         t.lead{ id = 'a.b', title = 'y', weight = 2, run = function() end }\n",
    );
    assert_eq!(e.line, Some(4), "{e}");
    assert!(
        e.message
            .contains("registered twice in this script (first at line 2)"),
        "{}",
        e.message
    );
}

const LEAD_AB: &str = "local t = require('teapot')\n\
     t.lead{ id = 'a.b', title = 'x', weight = 1, run = function() return nil end }\n";
const CHECK_AB: &str = "local t = require('teapot')\n\
     t.check.passive{ id = 'a.b', title = 'x', severity = 'low', run = function() end }\n";

#[test]
fn a_check_and_a_lead_rule_never_share_an_id() {
    // In one script (either order of the calls), across scripts of one place,
    // and across places.
    let both = format!(
        "{CHECK_AB}t.lead{{ id = 'a.b', title = 'x', weight = 1, run = function() end }}\n"
    );
    let e = load_error(&both);
    assert_eq!(e.line, Some(3), "{e}");
    assert!(
        e.message
            .contains("t.lead: id `a.b` is already the id of a check of this script"),
        "{}",
        e.message
    );
    let lua = state();
    for (first, second) in [
        (Source::User, Source::User),
        (Source::Bundled, Source::Project),
    ] {
        let answers = load(
            &lua,
            &[file("c", first, CHECK_AB), file("l", second, LEAD_AB)],
        );
        assert!(answers[0].is_ok());
        let e = answers[1].as_ref().expect_err("the later one fails");
        assert!(
            e.message
                .contains("is already the id of a check of script `c`"),
            "{}",
            e.message
        );
        assert_eq!(e.line, Some(2));
    }
}

#[test]
fn two_scripts_of_one_place_fail_the_later_and_a_later_place_replaces() {
    let lua = state();
    let later = format!("-- a comment\n{LEAD_AB}");
    let answers = load(
        &lua,
        &[
            file("first", Source::User, LEAD_AB),
            file("second", Source::User, &later),
        ],
    );
    assert!(answers[0].is_ok());
    let e = answers[1].as_ref().expect_err("the later one fails");
    assert_eq!((e.script.as_str(), e.line), ("second", Some(3)));
    assert!(
        e.message
            .contains("registered by two user scripts: `first` line 2 and `second` line 3"),
        "{}",
        e.message
    );
    assert!(e.message.contains("lead rule"), "{}", e.message);
    let answers = load(
        &lua,
        &[
            file("headers", Source::Bundled, LEAD_AB),
            file("mine", Source::User, LEAD_AB),
            file("theirs", Source::Project, LEAD_AB),
        ],
    );
    assert!(answers.iter().all(Result::is_ok), "{answers:?}");
}

#[test]
fn outside_a_top_level_it_raises_and_registers_nothing() {
    let lua = state();
    let (ok, message, reason): (bool, String, String) = lua
        .load(
            "local t = require('teapot')\n\
             local ok, e = pcall(t.lead, { id = 'a.b', title = 'x', weight = 1, run = function() end })\n\
             return ok, tostring(e), e.reason",
        )
        .eval()
        .expect("runs");
    assert!(!ok);
    assert!(
        message.contains("t.lead can only be called while a script loads"),
        "{message}"
    );
    assert_eq!(reason, "load-only");
    let lua = Lua::new();
    let t = crate::api::module(&lua, Role::Hook).expect("module");
    lua.globals().set("t", t).expect("set");
    let (ok, message, reason): (bool, String, String) = lua
        .load(
            "local ok, e = pcall(t.lead, { id = 'a.b', title = 'x', weight = 1, run = function() end })\n\
             return ok, tostring(e), e.reason",
        )
        .eval()
        .expect("runs");
    assert!(!ok);
    assert!(
        message.contains("t.lead is not available in hooks"),
        "{message}"
    );
    assert_eq!(reason, "not-in-hook");
}
