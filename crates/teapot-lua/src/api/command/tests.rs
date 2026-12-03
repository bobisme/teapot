//! `t.command`: registration rules, and commands run as jobs in a real check
//! thread against a fake runner.

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mlua::Lua;
use serde_json::{Value as Json, json};

use super::*;
use crate::check::CheckHost;
use crate::error::ErrorKind;
use crate::handoff::OpId;
use crate::limits::Limits;
use crate::loader::{self, FileOutcome, ScriptFile};
use crate::ops::{
    Caller, CompletionFn, Job, JobError, JobId, JobKind, JobResult, OpRequest, OpRunner,
};
use crate::script::{Generation, ScriptId, Source};

/// Hang guard only (rule 11).
const HANG: Duration = Duration::from_secs(30);

fn file(name: &str, text: &str) -> ScriptFile {
    ScriptFile::new(
        ScriptId::new(name, Source::User, None),
        text.as_bytes().to_vec(),
    )
}

/// Loads `files` into a fresh check-role state (with `reserved`) and returns
/// each file's outcome.
fn load(reserved: Reserved, files: &[ScriptFile]) -> Vec<Result<Vec<CommandReg>, String>> {
    let lua = Lua::new();
    loader::check_setup(&[])(&lua).expect("setup");
    set_reserved(&lua, reserved);
    loader::prepare(&lua, Generation(1), files, &|| {})
        .into_iter()
        .map(|r| r.map(|r| r.commands).map_err(|e| e.to_string()))
        .collect()
}

fn builtins() -> Reserved {
    Reserved::new(
        ["flows.list", "scope.add", "version"],
        ["project", "dry-run"],
    )
}

fn one(text: &str) -> Result<Vec<CommandReg>, String> {
    load(builtins(), &[file("orders", text)]).remove(0)
}

#[test]
fn a_command_is_registered_with_its_declarations_and_defaults() {
    let regs = one(r#"local t = require("teapot")
t.command("orders.dump", { help = "List order IDs seen" }, function(args) return {} end)
t.command("orders.show", {
  help = "Show one order",
  args = {
    { name = "id", type = "flow", required = true, positional = true, help = "The flow" },
    { name = "raw", type = "boolean" },
  },
  mutates = false,
  level = 1,
}, function(args) return args.id end)
"#)
    .expect("loads");
    assert_eq!(regs.len(), 2);
    let dump = &regs[0];
    assert_eq!(dump.name, "orders.dump");
    assert_eq!(dump.help, "List order IDs seen");
    assert!(dump.mutates, "mutates by default");
    assert_eq!(dump.level, CommandLevel::Two, "level 2 by default");
    assert!(
        !dump.level_declared,
        "bn-2e30: the default is not a declaration"
    );
    assert_eq!(dump.line, Some(2));
    let show = &regs[1];
    assert!(!show.mutates);
    assert_eq!(show.level, CommandLevel::One);
    assert!(show.level_declared);
    assert_eq!(
        show.args,
        [
            ArgSpec {
                name: "id".into(),
                kind: ArgKind::Flow,
                required: true,
                help: "The flow".into(),
                positional: true,
                secret: None,
                redact: None,
            },
            ArgSpec {
                name: "raw".into(),
                kind: ArgKind::Boolean,
                required: false,
                help: String::new(),
                positional: false,
                secret: None,
                redact: None,
            },
        ]
    );
}

/// bn-f11l: the table of one argument, loaded.
fn arg(fields: &str) -> Result<ArgSpec, String> {
    one(&format!(
        "local t = require('teapot')\nt.command('orders.dump', {{args = {{ {{{fields}}} }}}}, function() end)"
    ))
    .map(|mut regs| regs.remove(0).args.remove(0))
}

#[test]
fn an_argument_declares_secret_and_a_redaction_class() {
    let a = arg(r#"name = "key", type = "string""#).expect("loads");
    assert_eq!(
        (a.secret, a.redact),
        (None, None),
        "absent when not written"
    );
    let a = arg(r#"name = "key", type = "string", secret = true"#).expect("loads");
    assert_eq!((a.secret, a.redact), (Some(true), None));
    let a = arg(r#"name = "token", type = "string", secret = false"#).expect("loads");
    assert_eq!(a.secret, Some(false), "an explicit false is kept");
    for word in ["header", "body", "set", "url", "cookie", "kept"] {
        let a = arg(&format!(
            r#"name = "note", type = "string", redact = "{word}""#
        ))
        .expect("loads");
        assert_eq!(a.redact.map(Redact::as_str), Some(word));
    }
    // `secret = false` with a class is fine: the class decides.
    let a = arg(r#"name = "token", type = "string", secret = false, redact = "header""#)
        .expect("loads");
    assert_eq!((a.secret, a.redact), (Some(false), Some(Redact::Header)));
}

#[test]
fn a_bad_secret_or_redact_fails_the_load_naming_the_command_and_the_argument() {
    let bad = arg(r#"name = "note", type = "string", redact = "bdy""#).expect_err("unknown word");
    assert!(
        bad.contains("orders.dump")
            && bad.contains("`note`")
            && bad.contains("unknown redact `bdy`"),
        "{bad}"
    );
    assert!(bad.contains("Did you mean `body`?"), "{bad}");
    assert!(
        bad.contains(
            r#"Fix: write redact = one of "header", "body", "set", "url", "cookie", "filter", "kept""#
        ),
        "{bad}"
    );
    // Not a string, and not a boolean.
    let bad = arg(r#"name = "note", type = "string", redact = 3"#).expect_err("number");
    assert!(bad.contains("`redact` must be a string"), "{bad}");
    let bad = arg(r#"name = "note", type = "string", secret = "yes""#).expect_err("string");
    assert!(
        bad.contains("`secret` must be true or false, not string") && bad.contains("Fix:"),
        "{bad}"
    );
    // Both at once.
    let bad =
        arg(r#"name = "key", type = "string", secret = true, redact = "body""#).expect_err("both");
    assert!(
        bad.contains("`key`") && bad.contains("both `secret = true` and `redact`"),
        "{bad}"
    );
    // A class on an argument that is no text; a secret switch.
    let bad = arg(r#"name = "limit", type = "integer", redact = "kept""#).expect_err("integer");
    assert!(
        bad.contains("`redact` applies to a string argument"),
        "{bad}"
    );
    let bad = arg(r#"name = "raw", type = "boolean", secret = true"#).expect_err("switch");
    assert!(bad.contains("cannot be `secret = true`"), "{bad}");
}

#[test]
fn summary_is_the_option_and_help_is_still_read_but_not_with_it() {
    let regs = one(r#"local t = require("teapot")
t.command("orders.dump", { summary = "List order IDs seen" }, function(args) return {} end)
t.command("orders.old", { help = "Older script" }, function(args) return {} end)
"#)
    .expect("loads");
    assert_eq!(regs[0].help, "List order IDs seen");
    assert_eq!(regs[1].help, "Older script");
    let both = one(
        "local t = require('teapot')\nt.command('orders.both', {summary = 'a', help = 'b'}, function() end)",
    );
    assert!(
        both.is_err_and(|e| e.contains("not both")),
        "one word per command"
    );
    let typo = one(
        "local t = require('teapot')\nt.command('orders.typo', {sumary = 'a'}, function() end)",
    );
    assert!(typo.is_err_and(|e| e.contains("Did you mean `summary`")));
}

#[test]
fn a_name_that_collides_with_a_built_in_fails_the_load_naming_the_clash() {
    for (name, clash) in [
        ("flows.dump", "`flows`"),
        ("version", "`version`"),
        ("scope", "`scope`"),
    ] {
        let err = one(&format!(
            "local t = require('teapot')\n\nt.command('{name}', function() end)\n"
        ))
        .expect_err("collides");
        assert!(err.starts_with("orders:3: "), "{err}");
        assert!(err.contains("collides with the built-in"), "{err}");
        assert!(err.contains(clash), "{err}");
    }
}

#[test]
fn two_scripts_with_one_name_fail_the_later_one() {
    let text = "require('teapot').command('orders.dump', function() end)";
    let out = load(builtins(), &[file("a", text), file("b", text)]);
    assert!(out[0].is_ok());
    let err = out[1].clone().expect_err("taken");
    assert!(err.contains("already a command of script `a`"), "{err}");
}

#[test]
fn bad_declarations_fail_the_load_with_the_reason() {
    let cases: &[(&str, &str)] = &[
        ("t.command('Orders.Dump', function() end)", "bad name"),
        ("t.command('a.b.c.d.e', function() end)", "bad name"),
        ("t.command('orders.dump')", "needs a function"),
        (
            "t.command('orders.dump', {level = 3}, function() end)",
            "level 3",
        ),
        (
            "t.command('orders.dump', {level = 0}, function() end)",
            "`level` is 1",
        ),
        (
            "t.command('orders.dump', {hlep = 'x'}, function() end)",
            "Did you mean `help`",
        ),
        (
            "t.command('orders.dump', {help = 'a\\nb'}, function() end)",
            "one line",
        ),
        (
            "t.command('orders.dump', {args = {{name = 'x', type = 'int'}}}, function() end)",
            "Did you mean `integer`",
        ),
        (
            "t.command('orders.dump', {args = {{name = 'on', type = 'boolean', required = true}}}, function() end)",
            "cannot be required",
        ),
        (
            "t.command('orders.dump', {args = {{name = 'x'}, {name = 'x'}}}, function() end)",
            "declared twice",
        ),
        (
            "t.command('orders.dump', {args = {{name = 'dry_run'}}}, function() end)",
            "global flag",
        ),
        (
            "t.command('orders.dump', {args = {{name = 'Max'}}}, function() end)",
            "snake_case",
        ),
        (
            "t.command('orders.dump', {args = {{name = 'a', positional = true}, {name = 'b', positional = true, required = true}}}, function() end)",
            "follows an optional one",
        ),
        (
            "t.command('orders.dump', function() end)\nt.command('orders.dump', function() end)",
            "registered twice",
        ),
    ];
    for (line, want) in cases {
        let err = one(&format!("local t = require('teapot')\n{line}\n")).expect_err(line);
        assert!(err.contains(want), "{line}: {err}");
        let at = if line.contains('\n') {
            "orders:3: "
        } else {
            "orders:2: "
        };
        assert!(err.starts_with(at), "{line}: {err}");
    }
}

#[test]
fn t_command_outside_a_top_level_raises() {
    let lua = Lua::new();
    let t = crate::api::module(&lua, Role::Check).expect("module");
    lua.globals().set("t", t).expect("set");
    let (ok, message): (bool, String) = lua
        .load("local ok, e = pcall(t.command, 'a.b', function() end); return ok, tostring(e)")
        .eval()
        .expect("runs");
    assert!(!ok);
    assert!(message.contains("while a script loads"), "{message}");
}

#[test]
fn the_hook_state_records_the_command_but_keeps_no_function() {
    let lua = Lua::new();
    let t = crate::api::module(&lua, Role::Hook).expect("module");
    lua.globals().set("t", t).expect("set");
    begin(&lua, "orders");
    lua.load("t.command('orders.dump', function() end)")
        .exec()
        .expect("runs");
    let got = finish(&lua);
    assert_eq!(got.len(), 1);
    assert!(got[0].function.is_none());
}

// ---- Running commands as jobs ----------------------------------------------

/// Completes every op at once: `t.http.send` with a refusal, anything else
/// with nothing.
#[derive(Default)]
struct Refuser {
    cancelled: Mutex<Vec<JobId>>,
}

impl OpRunner for Refuser {
    fn start(&self, _job: JobId, _op: OpId, request: OpRequest, done: CompletionFn) {
        match request {
            OpRequest::HttpSend(_) => done(Err(OpError {
                code: 4,
                reason: "out-of-scope".into(),
                message: "app.example.test is not in scope".into(),
                fix: Some("teapot scope add app.example.test".into()),
            })),
            _ => done(Ok(crate::ops::OpValue::Unit)),
        }
    }

    fn cancel(&self, job: JobId) {
        self.cancelled.lock().expect("lock").push(job);
    }
}

struct Host {
    host: CheckHost,
    next: u64,
}

impl Host {
    fn new(files: &[ScriptFile]) -> Self {
        let host = CheckHost::start(
            Limits::default(),
            Arc::new(Refuser::default()),
            loader::check_setup(&[]),
        )
        .expect("starts");
        let me = Self { host, next: 1 };
        let outcomes = me.load(Generation(1), files);
        assert!(
            outcomes.iter().all(Result::is_ok),
            "every script loads: {outcomes:?}"
        );
        me
    }

    /// Prepares and commits `files` on the check thread.
    fn load(&self, generation: Generation, files: &[ScriptFile]) -> Vec<Result<(), String>> {
        let files = Arc::new(files.to_vec());
        let (tx, rx) = mpsc::channel();
        let work = loader::prepare_on_check(
            generation,
            Arc::clone(&files),
            Box::new(move |p| {
                let _ = tx.send(p);
            }),
        );
        assert!(self.host.run(work).is_ok(), "queued");
        let prepared = rx.recv_timeout(HANG).expect("prepared");
        let (plan, outcomes) = loader::decide(&files, &prepared, &prepared, &[]);
        let (tx, rx) = mpsc::channel();
        let work = loader::commit_on_check(
            generation,
            Arc::new(plan),
            Box::new(move |c| {
                let _ = tx.send(c);
            }),
        );
        assert!(self.host.run(work).is_ok(), "queued");
        rx.recv_timeout(HANG).expect("committed").expect("commit");
        outcomes
            .into_iter()
            .map(|o| match o {
                FileOutcome::Loaded(_) => Ok(()),
                FileOutcome::Failed { error, .. } => Err(error.to_string()),
            })
            .collect()
    }

    fn run(&mut self, name: &str, args: Json) -> JobResult {
        let (tx, rx) = mpsc::channel();
        let id = JobId(self.next);
        self.next += 1;
        self.host
            .submit(Job {
                id,
                kind: JobKind::Command {
                    name: name.into(),
                    args,
                },
                caller: Caller {
                    script: Some("orders".into()),
                    depth: 0,
                },
                done: Box::new(move |r| {
                    let _ = tx.send(r);
                }),
            })
            .expect("submitted");
        rx.recv_timeout(HANG).expect("finished")
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.host.stop();
    }
}

const ORDERS: &str = r#"local t = require("teapot")
t.command("orders.echo", { args = { { name = "n", type = "integer" }, { name = "s" } } }, function(args)
  return { n = args.n, s = args.s, kind = type(args) }
end)
t.command("orders.list", function() return { "a", "b" } end)
t.command("orders.boom", function()
  local x = nil
  error("no orders here")
end)
t.command("orders.send", function()
  return t.http.send{ method = "GET", url = "https://app.example.test/" }
end)
t.command("orders.caught", function()
  local ok, e = pcall(t.http.send, { method = "GET", url = "https://app.example.test/" })
  return { ok = ok, reason = e.reason }
end)
t.command("orders.bad", function() return function() end end)
t.command("orders.rows", function()
  local list = setmetatable({ "/a", "/b", cut = true, next = "9" }, { __name = "teapot.flows.list" })
  return list
end)
t.command("orders.none", function()
  return setmetatable({ cut = false }, { __name = "teapot.flows.list" })
end)
"#;

#[test]
fn a_command_runs_with_its_arguments_and_returns_json() {
    let mut host = Host::new(&[file("orders", ORDERS)]);
    assert_eq!(
        host.run("orders.echo", json!({"n": 3, "s": "x"})),
        Ok(json!({"n": 3, "s": "x", "kind": "table"}))
    );
    assert_eq!(
        host.run("orders.echo", Json::Null),
        Ok(json!({"kind": "table"}))
    );
    assert_eq!(host.run("orders.list", json!({})), Ok(json!(["a", "b"])));
    // A `t.flows.list` list is its rows, also when it has none.
    assert_eq!(host.run("orders.rows", json!({})), Ok(json!(["/a", "/b"])));
    assert_eq!(host.run("orders.none", json!({})), Ok(json!([])));
}

#[test]
fn a_lua_error_names_the_script_and_line() {
    let mut host = Host::new(&[file("orders", ORDERS)]);
    match host.run("orders.boom", json!({})) {
        Err(JobError::Script(e)) => {
            assert_eq!((e.script.as_str(), e.line), ("orders", Some(8)), "{e}");
            assert_eq!(e.kind, ErrorKind::Runtime);
            assert_eq!(e.message, "no orders here");
        }
        other => panic!("{other:?}"),
    }
    match host.run("orders.bad", json!({})) {
        Err(JobError::Script(e)) => assert_eq!(e.kind, ErrorKind::BadResult, "{e}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_uncaught_refusal_keeps_its_code_reason_and_fix() {
    let mut host = Host::new(&[file("orders", ORDERS)]);
    assert_eq!(
        host.run("orders.send", json!({})),
        Err(JobError::Refused(OpError {
            code: 4,
            reason: "out-of-scope".into(),
            message: "app.example.test is not in scope".into(),
            fix: Some("teapot scope add app.example.test".into()),
        }))
    );
    // Caught, it is the script's to handle.
    assert_eq!(
        host.run("orders.caught", json!({})),
        Ok(json!({"ok": false, "reason": "out-of-scope"}))
    );
}

#[test]
fn a_command_a_reload_removed_is_no_command() {
    let mut host = Host::new(&[file("orders", ORDERS)]);
    assert!(host.run("orders.list", json!({})).is_ok());
    let out = host.load(
        Generation(2),
        &[file(
            "orders",
            "require('teapot').command('orders.lst', function() return 1 end)",
        )],
    );
    assert!(out.iter().all(Result::is_ok), "{out:?}");
    assert_eq!(
        host.run("orders.list", json!({})),
        Err(JobError::NoCommand("orders.list".into()))
    );
    assert_eq!(host.run("orders.lst", json!({})), Ok(json!(1)));
}
