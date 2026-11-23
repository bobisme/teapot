use super::*;
use crate::api::reference::Availability;

fn run(src: &str) -> Report {
    check(src.as_bytes())
}

fn codes(report: &Report) -> Vec<&'static str> {
    report.findings.iter().map(|f| f.code).collect()
}

const HEAD: &str = "local t = require(\"teapot\")\n";

fn script(body: &str) -> String {
    format!("{HEAD}{body}")
}

#[test]
fn syntax_error_has_a_line_and_lua_message() {
    let report = run("local t = require(\"teapot\")\nlocal x = = 1\n");
    assert_eq!(codes(&report), ["syntax-error"]);
    let f = &report.findings[0];
    assert_eq!(f.line, Some(2));
    assert!(f.message.contains("unexpected symbol"), "{}", f.message);
}

#[test]
fn precompiled_chunks_are_refused_not_loaded() {
    let report = check(b"\x1bLua\x54\x00garbage");
    assert_eq!(report.errors(), 1);
}

#[test]
fn clean_script_has_no_findings() {
    let report = run(&script(
        r#"
t.on("request", { filter = "in:scope method:post" }, function(flow)
  flow.request.headers:set("X-Debug", "1")
end)
t.on("response", { filter = "type:json" }, function(flow) end)
t.on("start", function() end)
t.command("orders.dump", { help = "List orders", level = 1 }, function(args)
  return t.flows.list("path:/v1/orders/*"):map(function(f) return f.id end)
end)
local ok = t.util.json.encode({})
"#,
    ));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!((report.hooks, report.commands), (3, 1));
}

#[test]
fn misspelled_event_gets_the_nearest_event() {
    let report = run(&script("t.on(\"reqeust\", function(flow) end)\n"));
    assert_eq!(codes(&report), ["unknown-event"]);
    let f = &report.findings[0];
    assert_eq!(f.line, Some(2));
    assert!(
        f.message.contains("Did you mean `request`?"),
        "{}",
        f.message
    );
    assert_eq!(f.fix.as_deref(), Some("t.on(\"request\", ...)"));
}

#[test]
fn bad_filter_reports_the_filters_own_error_with_a_caret() {
    let report = run(&script(
        "t.on(\"request\", { filter = \"hots:example.com\" }, function(flow) end)\n",
    ));
    assert_eq!(codes(&report), ["bad-filter"]);
    let f = &report.findings[0];
    assert!(f.message.contains("hots"), "{}", f.message);
    let detail = f.detail.as_deref().expect("detail");
    assert!(detail.contains("^^^^"), "{detail}");
    assert!(detail.contains("did you mean `host`?"), "{detail}");
}

#[test]
fn filter_on_lifecycle_hook_and_unknown_option() {
    let report = run(&script(
        "t.on(\"start\", { filter = \"host:a\" }, function() end)\nt.on(\"request\", { fliter = \"host:a\" }, function(f) end)\n",
    ));
    assert_eq!(
        codes(&report),
        ["filter-on-lifecycle-hook", "unknown-option"]
    );
    assert!(
        report.findings[1]
            .message
            .contains("Did you mean `filter`?")
    );
}

#[test]
fn missing_handler_is_reported() {
    let report = run(&script("t.on(\"request\")\nt.on(\"response\", \"nope\")\n"));
    assert_eq!(codes(&report), ["missing-handler", "handler-not-function"]);
}

#[test]
fn unknown_api_names_get_the_nearest_name() {
    let report = run(&script(
        "local function f() return t.flwos.list(\"x\") end\nlocal s = t.http.snd\nlocal j = t.util.jsno\n",
    ));
    assert_eq!(
        codes(&report),
        ["unknown-api", "unknown-api", "unknown-api"]
    );
    assert_eq!(report.findings[0].fix.as_deref(), Some("t.flows"));
    assert_eq!(report.findings[1].fix.as_deref(), Some("t.http.send"));
    assert_eq!(report.findings[2].fix.as_deref(), Some("t.util.json"));
}

#[test]
fn known_top_level_fields_without_a_reference_row_are_not_flagged() {
    let report = run(&script("local v = t.store.get(\"k\")\nt.log.info(\"x\")\n"));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn waiting_call_in_a_hook_is_an_error_and_in_a_command_is_fine() {
    let report = run(&script(
        r#"
t.on("request", function(flow)
  local r = t.http.send{ url = "http://x" }
  local nested = function() return t.flows.get(1) end
end)
t.command("a.b", {}, function(args)
  return t.http.send{ url = "http://x" }
end)
"#,
    ));
    assert_eq!(codes(&report), ["check-api-in-hook", "check-api-in-hook"]);
    assert_eq!(report.findings[0].line, Some(4));
    assert!(
        report.findings[0]
            .message
            .contains("not available in hooks")
    );
}

#[test]
fn waiting_call_in_a_named_handler_is_found_too() {
    let report = run(&script(
        "local function on_req(flow) return t.flows.list('x') end\nt.on('request', on_req)\n",
    ));
    assert_eq!(codes(&report), ["check-api-in-hook"]);
}

#[test]
fn waiting_call_at_top_level_raises_outside_a_coroutine() {
    let report = run(&script("local r = t.http.send{ url = 'http://x' }\n"));
    assert_eq!(codes(&report), ["waits-at-load"]);
    assert!(
        report.findings[0]
            .message
            .contains("cannot run at a script's top level")
    );
}

#[test]
fn later_apis_are_reported() {
    // `t.later` is the name kept for this (bn-3jf5): `t.check`, `t.lead` and
    // `t.findings` are real.
    let report = run(&script("t.later{ id = 'x' }\n"));
    assert_eq!(codes(&report), ["not-available"]);
    assert!(
        report.findings[0]
            .message
            .contains("t.later is not available")
    );
}

#[test]
fn registering_inside_a_hook_is_reported() {
    let report = run(&script(
        "t.on('request', function(f) t.on('response', function(g) end) end)\n",
    ));
    assert_eq!(codes(&report), ["registration-after-load"]);
}

#[test]
fn level_three_cannot_be_declared_and_bad_names_are_refused() {
    let report = run(&script(
        "t.command('a b', { level = 3 }, function() end)\nt.command('ok.x', { levle = 1 }, function() end)\n",
    ));
    assert_eq!(
        codes(&report),
        ["bad-command-name", "bad-level", "unknown-option"]
    );
    // The loader refuses an unknown option, so the check calls it an error.
    assert_eq!(report.findings[2].severity, Severity::Error);
    assert_eq!(report.findings[2].fix.as_deref(), Some("{ level = ... }"));
}

#[test]
fn command_options_and_argument_declarations_match_the_loader() {
    // bn-6keo: level 0 does not exist; argument keys and types are the loader's.
    let report = run(&script(
        r#"t.command("orders.show", {
  level = 0,
  args = {
    { name = "id", type = "flwo", required = true },
    { name = "all", type = "boolean", positionl = true },
    { name = "n", type = "integer", positional = true },
  },
}, function(args) return args.id end)
"#,
    ));
    assert_eq!(
        codes(&report),
        ["bad-level", "bad-arg-type", "unknown-arg-key"],
        "{:?}",
        report.findings
    );
    let lines: Vec<Option<u32>> = report.findings.iter().map(|f| f.line).collect();
    assert_eq!(lines, [Some(3), Some(5), Some(6)]);
    assert_eq!(report.findings[1].fix.as_deref(), Some("type = \"flow\""));
    assert_eq!(
        report.findings[2].fix.as_deref(),
        Some("{ positional = ... }")
    );
    // bn-f11l: `secret` and `redact` are keys, and a bad redact word is the
    // load's error, with the nearest word.
    let report = run(&script(
        r#"t.command("orders.show", {
  args = {
    { name = "key", type = "string", secret = true },
    { name = "note", type = "string", redact = "bdy" },
    { name = "id", type = "string", redact = "kept" },
  },
}, function(args) return args.key end)
"#,
    ));
    assert_eq!(codes(&report), ["bad-redact"], "{:?}", report.findings);
    assert_eq!(report.findings[0].fix.as_deref(), Some("redact = \"body\""));
    // What the loader accepts, the check accepts.
    let clean = run(&script(
        r#"t.command("orders.show", { help = "x", mutates = false, level = 1, args = {
  { name = "id", type = "flow", required = true, positional = true, help = "The flow" },
} }, function(args) return args.id end)
"#,
    ));
    assert!(clean.findings.is_empty(), "{:?}", clean.findings);
}

#[test]
fn global_written_in_a_hook_and_read_in_a_command_names_t_store() {
    let report = run(&script(
        r#"
seen = {}
t.on("response", function(flow)
  seen[flow.id] = true
  count = (count or 0) + 1
end)
t.command("a.seen", {}, function(args)
  return seen
end)
"#,
    ));
    assert_eq!(codes(&report), ["shared-state"]);
    let f = &report.findings[0];
    assert_eq!(f.severity, Severity::Warning);
    assert_eq!(f.line, Some(5));
    assert!(f.message.contains("`seen`"), "{}", f.message);
    assert!(f.message.contains("heuristic"));
    assert!(f.fix.as_deref().is_some_and(|x| x.contains("t.store")));
}

#[test]
fn file_level_local_shared_between_roles_is_found_and_the_other_way_round() {
    let report = run(&script(
        r#"
local total = 0
local label = "x"
t.command("a.bump", {}, function() total = total + 1 end)
t.on("response", function(flow) flow:tag(label .. total) end)
"#,
    ));
    assert_eq!(codes(&report), ["shared-state"]);
    assert!(
        report.findings[0]
            .message
            .contains("local variable `total`")
    );
    assert!(report.findings[0].message.contains("written in a command"));
}

#[test]
fn no_warning_for_locals_inside_the_function_constants_or_table_keys() {
    let report = run(&script(
        r#"
local LIMIT = 10
local seen = {}
t.on("response", function(flow)
  local seen = {}
  seen[1] = flow.id
  local x = { LIMIT = 1 }
  table.insert(seen, 2)
end)
t.command("a.b", {}, function(args)
  return LIMIT, seen, string.rep("a", 2)
end)
"#,
    ));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn table_insert_counts_as_a_write() {
    let report = run(&script(
        "local log = {}\nt.on('request', function(f) table.insert(log, f.id) end)\nt.command('a.b', {}, function() return #log end)\n",
    ));
    assert_eq!(codes(&report), ["shared-state"]);
}

#[test]
fn hook_only_method_in_a_command_uses_the_reference() {
    let mut reference = REFERENCE.to_vec();
    reference.push(ApiEntry {
        name: "flow:tag",
        availability: Availability::HookOnly,
        signature: "flow:tag(name)",
        summary: "tag",
    });
    let src = script(
        "t.command('a.b', {}, function(args) local f = t.flows.get(1); f:tag('x') end)\nt.on('request', function(f) f:tag('y') end)\n",
    );
    let report = check_with(src.as_bytes(), &reference);
    assert_eq!(codes(&report), ["hook-api-in-command"]);
    assert_eq!(report.findings[0].line, Some(2));
}

#[test]
fn text_from_the_script_is_escaped_in_messages() {
    let report = run(&script("t.on(\"re\\27[31mq\", function() end)\n"));
    assert_eq!(codes(&report), ["unknown-event"]);
    assert!(!report.findings[0].message.contains('\u{1b}'));
    assert!(report.findings[0].message.contains("\\u{1b}"));
}

#[test]
fn checking_runs_nothing() {
    // The top level would write a file and loop forever if it ran.
    let dir = std::env::temp_dir().join(format!("teapot-lint-{}", std::process::id()));
    let target = dir.join("written");
    let src = script(&format!(
        "local f = io.open({:?}, 'w')\nos.execute('touch {}')\nwhile true do end\n",
        target.display().to_string(),
        target.display()
    ));
    let report = run(&src);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(!target.exists());
}

#[test]
fn every_installed_t_field_is_known_to_the_check() {
    // A name the check calls unknown must not be one the module installs.
    for role in [crate::api::Role::Hook, crate::api::Role::Check] {
        let lua = Lua::new();
        let t = crate::api::module(&lua, role).expect("module");
        let known = known::Known::new(REFERENCE);
        for pair in t.pairs::<String, mlua::Value>() {
            let (name, _) = pair.expect("pair");
            assert!(
                !matches!(
                    known.resolve(std::slice::from_ref(&name)),
                    known::Resolution::Unknown { .. }
                ),
                "t.{name} is installed but missing from REFERENCE"
            );
        }
    }
}

#[test]
fn registrations_are_listed_by_line_escaped_and_bounded() {
    // bn-1s43: `scripts trust` shows what a script registers, from this read.
    let report = run(&script(
        "t.on(\"request\", function() end)\nlocal ev = 'response'\nt.on(ev, function() end)\nt.command(\"orders.\u{202e}dump\", function() end)\n",
    ));
    assert_eq!(
        report.registered,
        [
            "line 2: on request",
            "line 4: on ?",
            "line 5: command orders.\\u{202e}dump",
        ]
    );
    let many: String = (0..100)
        .map(|_| "t.on(\"request\", function() end)\n")
        .collect();
    assert_eq!(run(&script(&many)).registered.len(), calls::REGISTERED_MAX);
}

// bn-36rx: aliases of `t` and its tables.

#[test]
fn an_alias_of_t_on_is_checked_like_t_on() {
    let report = run(&script(
        "local on = t.on\non(\"reqeust\", function(flow) end)\non(\"response\", { filter = \"hots:x\" }, function(flow) end)\n",
    ));
    assert_eq!(codes(&report), ["unknown-event", "bad-filter"]);
    assert_eq!(report.hooks, 2);
}

#[test]
fn an_alias_of_a_table_gives_the_hook_findings() {
    let report = run(&script(
        "local h = t.http\nlocal send = h.send\nt.on(\"request\", function(flow)\n  h.send{ url = \"x\" }\n  send{ url = \"y\" }\n  h.snd{}\nend)\n",
    ));
    assert_eq!(
        codes(&report),
        ["check-api-in-hook", "check-api-in-hook", "unknown-api"]
    );
    let lines: Vec<_> = report.findings.iter().map(|f| f.line).collect();
    assert_eq!(lines, [Some(5), Some(6), Some(7)]);
}

#[test]
fn a_second_require_of_teapot_is_an_alias_too() {
    let report = run("local teapot = require('teapot')\nteapot.on(\"reqeust\", function() end)\n");
    assert_eq!(codes(&report), ["unknown-event"]);
}

#[test]
fn a_reassigned_alias_gives_no_finding() {
    for body in [
        "local on = t.on\non = function() end\non(\"reqeust\", function() end)\n",
        "local on = t.on\nlocal on = print\non(\"reqeust\", function() end)\n",
        "local http = t.http\nfunction go(http) http.send{} end\nt.on(\"request\", function(flow) http.send{} end)\n",
        "local on = t.on\nlocal function f(...) on, x = ... end\non(\"reqeust\", function() end)\n",
        "local h = t.http\nfor h in pairs({}) do end\nt.on(\"request\", function(flow) h.send{} end)\n",
        "local h = t.http or fake\nt.on(\"request\", function(flow) h.send{} end)\n",
    ] {
        let report = run(&script(body));
        assert!(report.findings.is_empty(), "{body}: {:?}", report.findings);
    }
}

// bn-36rx: what the reference says cannot work where it is written.

#[test]
fn a_body_read_in_a_headers_hook_raises_and_is_reported() {
    let report = run(&script(
        "t.on(\"request_headers\", function(flow)\n  local b = flow.request.body\n  local j = flow.request:json()\n  local r = flow.request.raw_body\nend)\nt.on(\"response_headers\", function(res)\n  local x = res.response:text()\nend)\n",
    ));
    assert_eq!(report.findings.len(), 4, "{:?}", report.findings);
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.code == "body-read-in-headers-hook")
    );
    assert!(
        report.findings[0].message.contains("body not read yet"),
        "{}",
        report.findings[0].message
    );
}

#[test]
fn headers_hooks_that_do_not_read_the_body_are_clean() {
    let report = run(&script(
        "t.on(\"request_headers\", function(flow)\n  flow.request.headers:set('X', '1')\n  local s = flow.request.body_state\n  local ok = pcall(function() return flow.request.body end)\n  local fine = flow.response == nil and flow.request.path\n  flow.request.body = nil\nend)\nt.on(\"response_headers\", function(flow)\n  local b = flow.request.body\n  flow:stream()\nend)\nt.on(\"request\", function(flow)\n  local b = flow.request.body\n  local j = flow.request:json()\nend)\n",
    ));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn a_shadowed_flow_parameter_is_not_the_flow() {
    let report = run(&script(
        "t.on(\"request_headers\", function(flow)\n  local flow = { request = { body = 1 } }\n  local b = flow.request.body\nend)\nt.on(\"request_headers\", function(flow)\n  local function g(flow) return flow.request.body end\nend)\n",
    ));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn intercept_in_a_headers_hook_and_stream_in_a_body_hook_are_reported() {
    let report = run(&script(
        "t.on(\"request_headers\", function(flow) flow:intercept() end)\nt.on(\"response_headers\", function(flow) flow:intercept() end)\nt.on(\"request\", function(flow) flow:stream() end)\nt.on(\"response\", function(flow) flow:intercept() end)\nt.on(\"request_headers\", function(flow) flow:stream() end)\n",
    ));
    assert_eq!(
        codes(&report),
        [
            "intercept-in-headers-hook",
            "intercept-in-headers-hook",
            "stream-in-body-hook"
        ]
    );
}

#[test]
fn a_function_registered_for_two_kinds_of_hook_is_not_judged() {
    let report = run(&script(
        "local function both(flow) flow:intercept() local b = flow.request.body end\nt.on(\"request_headers\", both)\nt.on(\"request\", both)\n",
    ));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn t_cmd_of_a_command_a_script_may_not_call_is_reported() {
    let report = run(&script(
        "t.command(\"x.go\", {}, function(args)\n  t.cmd(\"scripts.trust\", { name = \"a\" })\n  t.cmd(\"browser\")\n  t.cmd(\"flows.list\", {})\n  local name = \"scope.add\"\n  t.cmd(name)\nend)\n",
    ));
    assert_eq!(codes(&report), ["cmd-refused", "cmd-refused"]);
    assert!(report.findings[0].message.contains("scripts.trust"));
    assert!(report.findings[0].message.contains("a person runs it"));
    // Through an alias too.
    let report = run(&script(
        "local cmd = t.cmd\nt.command(\"x.go\", {}, function() cmd(\"rules.approve\") end)\n",
    ));
    assert_eq!(codes(&report), ["cmd-refused"]);
}

#[test]
fn every_refused_command_is_found() {
    for entry in crate::api::cmd::SCRIPT_REFUSED {
        let report = run(&script(&format!(
            "t.command(\"x.go\", {{}}, function() t.cmd(\"{}\") end)\n",
            entry.command
        )));
        assert_eq!(codes(&report), ["cmd-refused"], "{}", entry.command);
    }
}

#[test]
fn t_cmd_in_a_hook_is_a_check_api_in_a_hook() {
    let report = run(&script(
        "t.on(\"request\", function(flow) t.cmd(\"flows.list\") end)\n",
    ));
    assert_eq!(codes(&report), ["check-api-in-hook"]);
}

#[test]
fn every_hook_event_of_the_reference_is_known_to_the_lint() {
    for event in crate::handoff::HookEvent::ALL {
        let report = run(&script(&format!(
            "t.on(\"{}\", function(flow) end)\n",
            event.as_str()
        )));
        assert!(
            report.findings.is_empty(),
            "{}: {:?}",
            event.as_str(),
            report.findings
        );
    }
}

#[test]
fn a_registration_through_an_alias_is_listed_for_scripts_trust() {
    // bn-36rx with bn-1s43: an aliased `on` must not hide a hook from what
    // `scripts trust` shows a person.
    let report = run(&script(
        "local on = t.on\non(\"request\", function() end)\n",
    ));
    assert_eq!(report.registered, ["line 3: on request"]);
}

/// bn-240q: `__gc` and `__close` keys and `<close>` locals are warnings
/// (the run-time refusal is the gate); a mere mention is not.
#[test]
fn finalizers_and_close_handlers_are_warned_about_where_they_are_set() {
    let report = run(&script(
        r#"
local mt = { __gc = function() end }
local mt2 = { ["__close"] = function() end }
mt.__close = function() end
mt2["__gc"] = function() end
t.on("request", function(flow)
  local x <close> = setmetatable({}, mt)
  local y <const> = 1
  if mt.__gc == nil then end
  local name = "__close"
end)
"#,
    ));
    let warned: Vec<(&str, Option<u32>)> =
        report.findings.iter().map(|f| (f.code, f.line)).collect();
    assert_eq!(
        warned,
        [
            ("gc-refused", Some(3)),
            ("close-handler", Some(4)),
            ("close-handler", Some(5)),
            ("gc-refused", Some(6)),
            ("close-handler", Some(8)),
        ],
        "{:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.severity == Severity::Warning)
    );
    assert_eq!(report.errors(), 0);
    assert!(
        report.findings[1]
            .message
            .contains("replaces it and disables this script"),
        "{}",
        report.findings[1].message
    );
    assert!(report.findings[0].message.contains("refused"));
}

// ---- bn-dev6: checks, lead rules, t.findings and t.html ------------------------

#[test]
fn the_check_apis_are_known_names() {
    let report = run(&script(
        r#"
t.check.passive{
  id = "headers.csp", title = "x", severity = "low",
  run = function(flow)
    local doc = t.html.parse(flow.response:text() or "")
    local forms = doc:forms()
    local old = t.findings.list("state:open")
    return nil
  end,
}
t.check.active{
  id = "xss.reflected", title = "x", severity = "high",
  run = function(ctx) local r = ctx:send(ctx.point:with("x")) end,
}
t.lead{ id = "lead.a", title = "x", weight = 3, run = function(flow) end }
"#,
    ));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn a_misspelt_check_api_gets_the_nearest_name() {
    let report = run(&script(
        "t.check.pasive{ id = 'a.b' }\nt.leads{ id = 'a.c' }\n",
    ));
    assert_eq!(codes(&report), ["unknown-api", "unknown-api"]);
    assert!(
        report.findings[0]
            .message
            .contains("Did you mean `t.check.passive`?"),
        "{}",
        report.findings[0].message
    );
}

#[test]
fn a_send_in_a_passive_check_or_a_lead_rule_is_a_warning() {
    let report = run(&script(
        r#"
t.check.passive{
  id = "a.one", title = "x", severity = "low",
  run = function(flow)
    local r = t.http.send{ url = "http://127.0.0.1:9/" }
  end,
}
t.lead{
  id = "lead.two", title = "x", weight = 1,
  run = function(flow)
    local function again() return t.http.send_all({}) end
    return again()
  end,
}
local function named(flow) return t.http.send{ url = "http://127.0.0.1:9/x" } end
t.check.passive{ id = "a.three", title = "x", severity = "low", run = named }
"#,
    ));
    assert_eq!(
        codes(&report),
        [
            "send-in-passive-check",
            "send-in-passive-check",
            "send-in-passive-check"
        ],
        "{:?}",
        report.findings
    );
    assert_eq!(
        report.findings.iter().map(|f| f.line).collect::<Vec<_>>(),
        [Some(6), Some(12), Some(16)]
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.severity == Severity::Warning && f.fix.is_some())
    );
    assert_eq!(report.errors(), 0);
    assert!(report.findings[0].message.contains("t.http.send"));
}

#[test]
fn a_send_in_an_active_check_or_a_helper_is_not_flagged_as_passive() {
    // Helpers: where they run is not known, so nothing is said inside them.
    let report = run(&script(
        r#"
local function helper() return t.http.send{ url = "http://127.0.0.1:9/" } end
t.check.active{
  id = "a.one", title = "x", severity = "low",
  run = function(ctx) local r = ctx:send(ctx.point:with("x")) end,
}
"#,
    ));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn a_direct_send_in_an_active_check_is_a_warning() {
    // bn-34w5: the engine refuses it (`not-in-check`); ctx:send is the way.
    // A t.cmd is not flagged (a read-only built-in is allowed), nor a
    // helper (where it runs is not known).
    let report = run(&script(
        r#"
local function helper() return t.http.send{ url = "http://127.0.0.1:9/" } end
t.check.active{
  id = "a.one", title = "x", severity = "low",
  run = function(ctx)
    local r = ctx:send(ctx.point:with("x"))
    local s = t.http.send{ url = "http://127.0.0.1:9/" }
    local all = t.http.send_all({})
    local scope = t.cmd("scope.list", {})
  end,
}
local function named(ctx) return t.http.send{ url = "http://127.0.0.1:9/x" } end
t.check.active{ id = "a.two", title = "x", severity = "low", run = named }
"#,
    ));
    assert_eq!(
        codes(&report),
        [
            "send-in-active-check",
            "send-in-active-check",
            "send-in-active-check"
        ],
        "{:?}",
        report.findings
    );
    assert_eq!(
        report.findings.iter().map(|f| f.line).collect::<Vec<_>>(),
        [Some(8), Some(9), Some(13)]
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.severity == Severity::Warning
                && f.fix.as_deref().is_some_and(|fix| fix.contains("ctx:send")))
    );
    assert_eq!(report.errors(), 0);
    assert!(report.findings[1].message.contains("t.http.send_all"));
}

#[test]
fn ctx_send_outside_an_active_check_is_a_warning() {
    let report = run(&script(
        r#"
t.check.passive{
  id = "a.one", title = "x", severity = "low",
  run = function(flow) return ctx:send(flow) end,
}
t.on("request", function(ctx) ctx:send(ctx) end)
t.command("a.b", {}, function(args) return ctx:send(args) end)
local function helper(ctx) return ctx:send(ctx) end
t.check.active{
  id = "a.two", title = "x", severity = "low",
  run = function(ctx)
    local function inner() return ctx:send(ctx.point:with("x")) end
    return inner()
  end,
}
"#,
    ));
    assert_eq!(
        codes(&report),
        [
            "send-outside-active-check",
            "send-outside-active-check",
            "send-outside-active-check"
        ],
        "{:?}",
        report.findings
    );
    assert_eq!(
        report.findings.iter().map(|f| f.line).collect::<Vec<_>>(),
        [Some(5), Some(7), Some(8)]
    );
    assert_eq!(report.errors(), 0);
}

#[test]
fn a_check_api_in_a_hook_is_still_refused_and_a_registration_there_is_not_a_run() {
    // A passive `run` is not a hook: t.flows.get is a read the check state allows.
    let report = run(&script(
        r#"
t.check.passive{
  id = "a.one", title = "x", severity = "low",
  run = function(flow) return t.flows.get(1) end,
}
t.on("request", function(flow) return t.flows.get(1) end)
"#,
    ));
    assert_eq!(codes(&report), ["check-api-in-hook"]);
    assert_eq!(report.findings[0].line, Some(7));
}
