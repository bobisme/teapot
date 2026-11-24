//! `scripts new hook|command|passive-check|active-check|lead [name]`: the
//! commented templates (plan 8.3).
//!
//! As `include_str!` of `crates/teapot-lua/templates/*.lua`. Each passes
//! `scripts check` with no finding and, once loaded, works: tests run the
//! check over every template (so a template cannot rot when the API
//! changes), run the hook template against a flow, and load the passive
//! check and the lead template and run them on a fixture flow (bn-dev6). The
//! active check template is loaded and its `run` is called with a stand-in
//! `ctx`: the real one is bn-2hj1's.
//!
//! A template holds two placeholders: `@NAME@`, the script's name (the file
//! stem, which the loader limits to letters, digits, `-` and `_`, so it is
//! safe in a comment and in a string), and `@CMD@`, the command prefix made
//! from it ([`command_prefix`]), which the check and lead templates use as
//! the second word of their id (`custom.<prefix>`, `lead.<prefix>`).
//!
//! Owner: bn-2wv9; the check and lead kinds are bn-dev6's.

use crate::loader::discover::check_name;

/// The kinds of template written in this version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `t.on` hooks, with the two-state model explained.
    Hook,
    /// `t.command` commands.
    Command,
    /// `t.check.passive`: a check that reads flows and never sends.
    PassiveCheck,
    /// `t.check.active`: a check a scan calls once per insertion point.
    ActiveCheck,
    /// `t.lead`: a lead rule.
    Lead,
}

/// Why a kind is not written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KindError {
    /// Not a kind.
    #[error(
        "unknown template kind `{0}`; the kinds are `hook`, `command`, `passive-check`, `active-check` and `lead`"
    )]
    Unknown(String),
}

/// Every kind this version writes, with its name.
pub const KINDS: &[(&str, Kind)] = &[
    ("hook", Kind::Hook),
    ("command", Kind::Command),
    ("passive-check", Kind::PassiveCheck),
    ("active-check", Kind::ActiveCheck),
    ("lead", Kind::Lead),
];

impl Kind {
    /// The kind's name, as a person types it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hook => "hook",
            Self::Command => "command",
            Self::PassiveCheck => "passive-check",
            Self::ActiveCheck => "active-check",
            Self::Lead => "lead",
        }
    }

    /// The name used when none is given: `my-hook`, `my-command`,
    /// `my-passive-check`, `my-active-check` or `my-lead`.
    #[must_use]
    pub const fn default_name(self) -> &'static str {
        match self {
            Self::Hook => "my-hook",
            Self::Command => "my-command",
            Self::PassiveCheck => "my-passive-check",
            Self::ActiveCheck => "my-active-check",
            Self::Lead => "my-lead",
        }
    }

    /// Parses what a person typed.
    ///
    /// # Errors
    ///
    /// [`KindError::Unknown`] for anything that is not a kind.
    pub fn parse(text: &str) -> Result<Self, KindError> {
        let lower = text.to_ascii_lowercase();
        KINDS
            .iter()
            .find(|(n, _)| *n == lower)
            .map(|(_, kind)| *kind)
            .ok_or_else(|| KindError::Unknown(text.escape_default().to_string()))
    }

    const fn source(self) -> &'static str {
        match self {
            Self::Hook => include_str!("../templates/hook.lua"),
            Self::Command => include_str!("../templates/command.lua"),
            Self::PassiveCheck => include_str!("../templates/passive-check.lua"),
            Self::ActiveCheck => include_str!("../templates/active-check.lua"),
            Self::Lead => include_str!("../templates/lead.lua"),
        }
    }
}

/// The longest command prefix: a command name has at most 64 bytes and the
/// templates add `.count` or `.probe`.
const PREFIX_MAX: usize = 40;

/// A valid first word of a command name made from a script name: lowercase
/// letters, digits and single `-`, starting with a letter.
///
/// `My_Script` becomes `my-script`; a name that starts with a digit gets a
/// `script-` in front.
#[must_use]
pub fn command_prefix(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        let c = if c == '_' {
            '-'
        } else {
            c.to_ascii_lowercase()
        };
        if (c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            && !(c == '-' && (out.is_empty() || out.ends_with('-')))
        {
            out.push(c);
        }
    }
    if !out.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
        out.insert_str(0, "script-");
    }
    out.truncate(PREFIX_MAX);
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// The template of `kind` for a script called `name`.
///
/// # Errors
///
/// `name` is not a valid script name (the loader's rule).
pub fn render(kind: Kind, name: &str) -> Result<String, String> {
    check_name(name)?;
    Ok(kind
        .source()
        .replace("@CMD@", &command_prefix(name))
        .replace("@NAME@", name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_parses_and_an_unknown_one_lists_the_kinds() {
        assert_eq!(Kind::parse("hook"), Ok(Kind::Hook));
        assert_eq!(Kind::parse("Command"), Ok(Kind::Command));
        assert_eq!(Kind::parse("passive-check"), Ok(Kind::PassiveCheck));
        assert_eq!(Kind::parse("ACTIVE-CHECK"), Ok(Kind::ActiveCheck));
        assert_eq!(Kind::parse("lead"), Ok(Kind::Lead));
        for (name, kind) in KINDS {
            assert_eq!(kind.as_str(), *name);
            assert!(kind.default_name().starts_with("my-"));
        }
        for bad in ["check", "passive", "active", "hok", "lead\u{1b}[2J"] {
            let err = Kind::parse(bad).expect_err(bad);
            let text = err.to_string();
            assert!(
                !text.contains('\u{1b}'),
                "the kind is escaped in the message: {text}"
            );
            for (name, _) in KINDS {
                assert!(text.contains(name), "{text}");
            }
        }
    }

    #[test]
    fn prefixes_are_valid_command_words() {
        for (name, want) in [
            ("orders", "orders"),
            ("My_Script", "my-script"),
            ("7up", "script-7up"),
            ("-_-", "script"),
            ("a--b", "a-b"),
        ] {
            let got = command_prefix(name);
            assert_eq!(got, want, "{name}");
            let full = format!("{got}.count");
            assert!(crate::api::command::bad_name(&full).is_none(), "{full}");
        }
        let long = command_prefix(&"a".repeat(64));
        assert!(crate::api::command::bad_name(&format!("{long}.probe")).is_none());
    }

    #[test]
    fn a_bad_name_is_refused_with_the_loaders_rule() {
        for bad in ["", "a b", "a.b", "../x", &"x".repeat(65)] {
            assert!(render(Kind::Hook, bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn no_placeholder_is_left_and_the_name_is_in_the_header() {
        for (_, kind) in KINDS {
            let text = render(*kind, "orders_v2").expect("render");
            assert!(!text.contains("@CMD@") && !text.contains("@NAME@"));
            assert!(text.starts_with("-- orders_v2.lua: "), "{text}");
        }
    }

    #[test]
    fn every_template_passes_scripts_check_with_no_finding() {
        for (_, kind) in KINDS {
            for name in ["orders", "My_Script", "7up"] {
                let text = render(*kind, name).expect("render");
                let report = crate::lint::check(text.as_bytes());
                assert!(
                    report.findings.is_empty(),
                    "{kind:?} {name}: {:?}",
                    report.findings
                );
            }
            // The roles are seen: hooks in the hook template, commands in the
            // command template; the check kinds register neither.
            let report = crate::lint::check(render(*kind, "x").expect("render").as_bytes());
            match kind {
                Kind::Hook => assert!(report.hooks > 0),
                Kind::Command => assert!(report.commands > 0),
                Kind::PassiveCheck | Kind::ActiveCheck | Kind::Lead => {
                    assert_eq!(report.hooks + report.commands, 0, "{kind:?}");
                }
            }
        }
    }

    // ---- the hook template works: loaded, run against a flow ----------------

    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex, PoisonError};

    use serde_json::Value;
    use teapot_core::flow::connection::Scheme;
    use teapot_core::flow::{
        Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
        Origin, Provenance, Request, RequestLine, Response, StatusLine, Timing, WireBytes,
    };

    use crate::access::{EngineAccess, LogLevel, ScopeView, ScriptLog, ScriptStore, StoreError};
    use crate::api::on::{ScriptText, load_scripts};
    use crate::handoff::{BodyState, FlowSnapshot, HookCall, HookEvent, OpId};
    use crate::hook::Dispatch as _;
    use crate::script::Generation;

    #[derive(Default)]
    struct Memory(Mutex<BTreeMap<String, Value>>);

    impl ScriptStore for Memory {
        fn get(&self, script: &str, key: &str) -> Option<Value> {
            let map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            map.get(&format!("{script}/{key}")).cloned()
        }
        fn set(&self, script: &str, key: &str, value: Value) -> Result<(), StoreError> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(format!("{script}/{key}"), value);
            Ok(())
        }
        fn delete(&self, script: &str, key: &str) -> bool {
            let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            map.remove(&format!("{script}/{key}")).is_some()
        }
        fn keys(&self, _: &str) -> Vec<String> {
            Vec::new()
        }
    }

    struct NoScope;
    impl ScopeView for NoScope {
        fn contains(&self, _: &str) -> bool {
            true
        }
        fn list(&self) -> Vec<String> {
            Vec::new()
        }
    }

    #[derive(Default)]
    struct Lines(Mutex<Vec<String>>);
    impl ScriptLog for Lines {
        fn log(&self, script: &str, _: LogLevel, message: &[u8]) {
            let line = format!("{script}: {}", String::from_utf8_lossy(message));
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(line);
        }
    }

    fn timing() -> Timing {
        serde_json::from_str(
            r#"{"start":"2026-11-20T10:00:00Z","headers_done":null,"body_done":null}"#,
        )
        .expect("timing")
    }

    fn flow(method: &str, response_body: Option<&str>) -> FlowSnapshot {
        flow_at(
            method,
            "/v1/orders",
            response_body,
            &[("Content-Type", "application/json")],
        )
    }

    fn flow_at(
        method: &str,
        target: &str,
        response_body: Option<&str>,
        response_headers: &[(&str, &str)],
    ) -> FlowSnapshot {
        let headers: Headers = std::iter::once(("Host", "app.example.test")).collect();
        let request = Request {
            line: Some(RequestLine {
                method: method.into(),
                target: target.into(),
                version: HttpVersion::Http11,
            }),
            headers,
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing: timing(),
        };
        let response = response_body.map(|_| Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status: 200,
                reason: "OK".into(),
            }),
            headers: response_headers.iter().copied().collect(),
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing: timing(),
        });
        FlowSnapshot {
            flow: Flow {
                http_version: None,
                h2_stream: None,
                id: FlowId(1),
                state: FlowState::Complete,
                origin: Origin::Proxy,
                parent: None,
                provenance: Provenance::Relayed,
                destination: Some(Destination {
                    scheme: Scheme::Https,
                    host: "app.example.test".to_owned(),
                    port: 443,
                }),
                connection: ConnectionFacts::default(),
                request,
                request_sent: None,
                response,
                response_sent: None,
                tunnel: None,
                websocket: None,
                error: None,
                annotations: Annotations::default(),
            },
            request_body: BodyState::None,
            response_body: response_body.map_or(BodyState::None, |b| BodyState::Buffered {
                decoded: b.as_bytes().to_vec(),
                raw: None,
            }),
            in_scope: true,
        }
    }

    #[test]
    fn the_hook_template_loads_and_its_hooks_edit_a_flow() {
        let lua = mlua::Lua::new();
        let store = Arc::new(Memory::default());
        let lines = Arc::new(Lines::default());
        crate::access::attach(
            &lua,
            EngineAccess {
                store: store.clone(),
                scope: Arc::new(NoScope),
                log: lines.clone(),
                sessions: None,
            },
        );
        let text = render(Kind::Hook, "demo").expect("render");
        let mut loaded = load_scripts(
            &lua,
            Generation(1),
            &[ScriptText::new("demo", text.as_str())],
        )
        .expect("the template loads");
        assert_eq!(
            lines.0.lock().expect("lines").as_slice(),
            ["demo: demo loaded"]
        );
        let run =
            |event: HookEvent, snapshot: FlowSnapshot, loaded: &mut crate::api::on::Loaded| {
                let plan = loaded.table.plan(event, Some(snapshot))?;
                let call = HookCall {
                    op: OpId(1),
                    generation: plan.generation,
                    event: plan.event,
                    hooks: plan.hooks,
                    flow: plan.flow,
                    reply: Box::new(|_| {}),
                };
                Some(loaded.dispatch.run(&lua, call).expect("the hook runs"))
            };

        // A POST in scope: the header is added and the flow tagged.
        let change = run(HookEvent::Request, flow("POST", None), &mut loaded).expect("matches");
        assert_eq!(change.tags, ["debug-header"]);
        let request = change.request.expect("an edit").request;
        assert_eq!(request.headers.get(b"x-debug"), Some(&b"1"[..]));
        // A GET does not match the filter: Lua is not called.
        assert!(run(HookEvent::Request, flow("GET", None), &mut loaded).is_none());

        // A JSON response with debug set: tag and note; the store counts it.
        let change = run(
            HookEvent::Response,
            flow("GET", Some(r#"{"debug":true}"#)),
            &mut loaded,
        )
        .expect("matches");
        assert_eq!(change.tags, ["debug-enabled"]);
        assert_eq!(
            change.note.as_deref(),
            Some("the server answered with debug set")
        );
        assert_eq!(store.get("demo", "json-responses"), Some(Value::from(1)));
    }

    // ---- the check and lead templates work: loaded in a check state ---------

    use crate::api::check::{CheckKind, Confidence, Profile, Severity as CheckSeverity};
    use crate::api::lead::{LeadContext, collect};
    use crate::loader::{Choice, Planned, ScriptFile, check_setup, commit, prepare};
    use crate::registrations::Registrations;
    use crate::script::{ScriptId, Source};

    /// A check state with `kind`'s template loaded as `demo`.
    fn loaded_template(kind: Kind) -> (mlua::Lua, Registrations) {
        let lua = mlua::Lua::new();
        check_setup(&[])(&lua).expect("setup");
        let text = render(kind, "demo").expect("render");
        let file = ScriptFile::new(ScriptId::new("demo", Source::User, None), text.into_bytes());
        let mut answers = prepare(&lua, Generation(1), &[file], &|| {});
        let regs = answers.remove(0).expect("the template loads");
        commit(
            &lua,
            Generation(1),
            &[Planned {
                name: "demo".to_owned(),
                choice: Choice::New,
            }],
        )
        .expect("commit");
        (lua, regs)
    }

    fn call(lua: &mlua::Lua, run: &mlua::Function, snapshot: FlowSnapshot) -> mlua::Value {
        let flow = crate::flow::flow_object(lua, snapshot).expect("flow");
        run.call(flow).expect("run returns")
    }

    #[test]
    fn the_passive_check_template_registers_and_reports_a_missing_header() {
        let (lua, regs) = loaded_template(Kind::PassiveCheck);
        assert!(regs.leads.is_empty() && regs.hooks.is_empty() && regs.commands.is_empty());
        let [check] = regs.checks.as_slice() else {
            panic!("one check: {:?}", regs.checks);
        };
        assert_eq!(check.id, "custom.demo");
        assert_eq!(
            (check.kind, check.severity, check.confidence, check.profile),
            (
                CheckKind::Passive,
                CheckSeverity::Low,
                Confidence::Firm,
                Profile::Quick
            )
        );
        let run = crate::loader::check_handler(&lua, "demo", "custom.demo").expect("kept");

        // A 200 with no X-Content-Type-Options: one report, in the shape the
        // passive runner reads (`detail`, `note`).
        let page = flow_at(
            "GET",
            "/a",
            Some("<p>x</p>"),
            &[("Content-Type", "text/html")],
        );
        let mlua::Value::Table(report) = call(&lua, &run, page) else {
            panic!("a report table");
        };
        let keys: Vec<String> = report
            .pairs::<String, mlua::Value>()
            .map(|p| p.expect("pair").0)
            .collect();
        assert!(
            keys.iter()
                .all(|k| ["detail", "note"].contains(&k.as_str())),
            "{keys:?}"
        );
        let detail: mlua::Table = report.get("detail").expect("detail");
        assert_eq!(
            detail.get::<String>("header").expect("header"),
            "X-Content-Type-Options"
        );
        assert_eq!(
            report.get::<String>("note").expect("note"),
            "the response to GET /a has no X-Content-Type-Options header"
        );

        // With the header, and with no response at all: nothing.
        let guarded = flow_at(
            "GET",
            "/a",
            Some("x"),
            &[
                ("Content-Type", "text/html"),
                ("x-content-type-options", "nosniff"),
            ],
        );
        assert!(matches!(call(&lua, &run, guarded), mlua::Value::Nil));
        assert!(matches!(
            call(&lua, &run, flow_at("GET", "/a", None, &[])),
            mlua::Value::Nil
        ));
    }

    #[test]
    fn the_lead_template_registers_and_raises_a_lead_for_an_echoed_value() {
        let (lua, regs) = loaded_template(Kind::Lead);
        assert_eq!(regs.checks, Vec::new());
        let [reg] = regs.leads.as_slice() else {
            panic!("one rule: {:?}", regs.leads);
        };
        assert_eq!(reg.id, "lead.demo");
        let run = crate::loader::lead_handler(&lua, "demo", "lead.demo").expect("kept");
        let context = LeadContext {
            flow: teapot_core::flow::FlowId(1),
            host: "app.example.test".to_owned(),
        };

        let echoed = flow_at(
            "GET",
            "/search?q=needle42&page=2",
            Some("you searched for needle42"),
            &[("Content-Type", "text/html")],
        );
        let returned = call(&lua, &run, echoed);
        // The returned value is accepted by the lead collector, follow-up included.
        let leads = collect(reg, &context, &returned).expect("valid leads");
        assert_eq!(leads.len(), 1, "{leads:?}");
        assert_eq!(
            leads[0].point.as_ref().map(ToString::to_string).as_deref(),
            Some("query:q")
        );
        assert_eq!(
            leads[0].follow_up.as_deref(),
            Some("teapot fuzz start 1 --at query:q --payloads xss")
        );

        // A value that is not in the body, and a flow with no query: no lead.
        let quiet = flow_at("GET", "/search?q=needle42", Some("nothing"), &[]);
        let quiet = collect(reg, &context, &call(&lua, &run, quiet)).expect("valid");
        assert_eq!(quiet, Vec::new());
        let none = flow_at("GET", "/search", Some("needle42"), &[]);
        let none = collect(reg, &context, &call(&lua, &run, none)).expect("valid");
        assert_eq!(none, Vec::new());
    }

    #[test]
    fn the_active_check_template_registers_and_reports_a_reflected_marker() {
        let (lua, regs) = loaded_template(Kind::ActiveCheck);
        let [check] = regs.checks.as_slice() else {
            panic!("one check: {:?}", regs.checks);
        };
        assert_eq!(
            (check.id.as_str(), check.kind),
            ("custom.demo", CheckKind::Active)
        );
        assert_eq!(
            check.points,
            [
                teapot_core::points::PointClass::Query,
                teapot_core::points::PointClass::Body
            ]
        );
        let run = crate::loader::check_handler(&lua, "demo", "custom.demo").expect("kept");

        // The real ctx is bn-2hj1's: this one follows its contract (ctx.point,
        // ctx:send, ctx:report). The server "echoes" its input unless blocked.
        let stand_in = lua
            .load(
                r#"
                local sent, reported = {}, {}
                local function ctx(echo, blocked)
                  return {
                    point = { name = "q", location = "query",
                              with = function(_, value) return { value = value } end },
                    send = function(_, edited)
                      sent[#sent + 1] = edited.value
                      return { status = 200, blocked = blocked, body = echo and ("hi " .. edited.value) or "hi" }
                    end,
                    report = function(_, r) reported[#reported + 1] = r end,
                  }
                end
                return ctx, sent, reported
                "#,
            )
            .eval::<(mlua::Function, mlua::Table, mlua::Table)>()
            .expect("stand-in");
        let (make, sent, reported) = stand_in;
        let call_with = |echo: bool, blocked: bool| {
            let ctx: mlua::Table = make.call((echo, blocked)).expect("ctx");
            run.call::<()>(ctx).expect("run");
        };

        call_with(false, false);
        call_with(true, true);
        assert_eq!(
            reported.len().expect("len"),
            0,
            "nothing reflected or blocked"
        );
        call_with(true, false);
        assert_eq!(reported.len().expect("len"), 1);
        let report: mlua::Table = reported.get(1).expect("report");
        assert_eq!(
            report.get::<String>("confidence").expect("confidence"),
            "tentative"
        );
        let detail: mlua::Table = report.get("detail").expect("detail");
        assert_eq!(detail.get::<String>("point").expect("point"), "q");
        // One harmless marker per call, letters and digits only.
        assert_eq!(sent.len().expect("len"), 3);
        let marker: String = sent.get(1).expect("marker");
        assert!(
            marker.bytes().all(|b| b.is_ascii_alphanumeric()),
            "{marker}"
        );
    }

    #[test]
    fn a_check_template_is_not_flagged_for_sending_but_a_sending_one_is() {
        // The same text with a send added to the passive run function warns.
        let text = render(Kind::PassiveCheck, "demo")
            .expect("render")
            .replace(
                "local response = flow.response",
                "t.http.send{ method = \"GET\", url = \"http://127.0.0.1:9/\" }\n    local response = flow.response",
            );
        let report = crate::lint::check(text.as_bytes());
        let codes: Vec<_> = report.findings.iter().map(|f| f.code).collect();
        assert_eq!(codes, ["send-in-passive-check"], "{:?}", report.findings);
        // bn-34w5: the active template as made sends only through ctx:send;
        // a direct send added to its run function warns.
        let active = render(Kind::ActiveCheck, "demo").expect("render");
        assert!(
            crate::lint::check(active.as_bytes()).findings.is_empty(),
            "the active template as made"
        );
        let text = active.replace(
            "local response = ctx:send(ctx.point:with(marker))",
            "t.http.send{ method = \"GET\", url = \"http://127.0.0.1:9/\" }\n    local response = ctx:send(ctx.point:with(marker))",
        );
        let report = crate::lint::check(text.as_bytes());
        let codes: Vec<_> = report.findings.iter().map(|f| f.code).collect();
        assert_eq!(codes, ["send-in-active-check"], "{:?}", report.findings);
    }
}
