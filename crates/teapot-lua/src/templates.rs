//! `scripts new hook|command [name]`: the commented templates (plan 8.3).
//!
//! As `include_str!` of `crates/teapot-lua/templates/*.lua`. Each passes
//! `scripts check` with no finding and, once loaded, works: tests run the
//! check over every template (so a template cannot rot when the API
//! changes) and run the hook template against a flow. Check templates are M5
//! (lead decision): asking for one says so.
//!
//! A template holds two placeholders: `@NAME@`, the script's name (the file
//! stem, which the loader limits to letters, digits, `-` and `_`, so it is
//! safe in a comment and in a string), and `@CMD@`, the command prefix made
//! from it ([`command_prefix`]).
//!
//! Owner: bn-2wv9.

use crate::loader::discover::check_name;

/// The kinds of template written in this version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `t.on` hooks, with the two-state model explained.
    Hook,
    /// `t.command` commands.
    Command,
}

/// Why a kind is not written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KindError {
    /// A check template: it arrives with `t.check`.
    #[error(
        "`{0}` templates arrive with t.check in M5; this version writes `hook` and `command` templates"
    )]
    Later(String),
    /// Not a kind.
    #[error("unknown template kind `{0}`; the kinds are `hook` and `command`")]
    Unknown(String),
}

/// Every kind this version writes, with its name.
pub const KINDS: &[(&str, Kind)] = &[("hook", Kind::Hook), ("command", Kind::Command)];

impl Kind {
    /// The kind's name, as a person types it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hook => "hook",
            Self::Command => "command",
        }
    }

    /// The name used when none is given: `my-hook` or `my-command`.
    #[must_use]
    pub const fn default_name(self) -> &'static str {
        match self {
            Self::Hook => "my-hook",
            Self::Command => "my-command",
        }
    }

    /// Parses what a person typed.
    ///
    /// # Errors
    ///
    /// [`KindError::Later`] for the check templates, [`KindError::Unknown`]
    /// for anything else.
    pub fn parse(text: &str) -> Result<Self, KindError> {
        let lower = text.to_ascii_lowercase();
        if let Some((_, kind)) = KINDS.iter().find(|(n, _)| *n == lower) {
            return Ok(*kind);
        }
        if matches!(lower.as_str(), "check" | "passive" | "active")
            || lower.ends_with("-check")
            || lower.starts_with("check-")
            || lower.starts_with("passive-")
            || lower.starts_with("active-")
        {
            return Err(KindError::Later(text.escape_default().to_string()));
        }
        Err(KindError::Unknown(text.escape_default().to_string()))
    }

    const fn source(self) -> &'static str {
        match self {
            Self::Hook => include_str!("../templates/hook.lua"),
            Self::Command => include_str!("../templates/command.lua"),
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
    fn kinds_parse_and_check_templates_say_when_they_come() {
        assert_eq!(Kind::parse("hook"), Ok(Kind::Hook));
        assert_eq!(Kind::parse("Command"), Ok(Kind::Command));
        for later in [
            "check",
            "passive",
            "active",
            "passive-check",
            "active-check",
        ] {
            let err = Kind::parse(later).expect_err(later);
            assert!(matches!(err, KindError::Later(_)), "{later}");
            assert!(err.to_string().contains("M5"));
        }
        assert!(matches!(Kind::parse("hok"), Err(KindError::Unknown(_))));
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
            // Both roles are seen: hooks in the hook template, commands in the other.
            let report = crate::lint::check(render(*kind, "x").expect("render").as_bytes());
            assert!(report.hooks + report.commands > 0, "{kind:?}");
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
        let headers: Headers = std::iter::once(("Host", "app.example.test")).collect();
        let request = Request {
            line: Some(RequestLine {
                method: method.into(),
                target: "/v1/orders".into(),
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
            headers: std::iter::once(("Content-Type", "application/json")).collect(),
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing: timing(),
        });
        FlowSnapshot {
            flow: Flow {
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
}
