//! Tests of the loader with both states on one thread (the engine runs each
//! on its own; `tests/lab/lua_load.rs` covers that).

use mlua::{Lua, Value};

use super::discover::tests::Scratch;
use super::*;
use crate::error::not_in_hook;
use crate::handoff::{HookEvent, HookReply, OpId};
use crate::hook::Dispatch;
use crate::ops::OpRequest;
use crate::script::Source;

const LIBRARY: &[Bundled] = &[Bundled {
    name: "shared.greet",
    text: "return { hello = function() return 'hi from the bundled library' end }",
}];

/// The two states of an engine, side by side.
struct Pair {
    hook: Lua,
    dispatch: Box<dyn Dispatch>,
    check: Lua,
    generation: Generation,
    running: Vec<String>,
    table: Option<Arc<HookTable>>,
}

impl Pair {
    fn new() -> Self {
        let hook = Lua::new();
        let dispatch = hook_setup(LIBRARY)(&hook).expect("hook setup");
        hook.globals().set("ROLE", "hook").expect("role");
        let check = Lua::new();
        check_setup(LIBRARY)(&check).expect("check setup");
        check.globals().set("ROLE", "check").expect("role");
        // A waiting API, as `t.http.send` is made (bn-33ca).
        let wait = crate::check::yielding(
            &check,
            "t.wait",
            |_, _| Ok(OpRequest::Sleep(std::time::Duration::ZERO)),
            |_, _| Ok(Value::Nil),
        )
        .expect("yielding");
        check.globals().set("wait", wait).expect("wait");
        Self {
            hook,
            dispatch,
            check,
            generation: Generation::default(),
            running: Vec::new(),
            table: None,
        }
    }

    /// One whole load: prepare in both, decide, commit in both.
    fn load(&mut self, files: &[ScriptFile]) -> Vec<FileOutcome> {
        let generation = self.generation.next();
        let h = prepare(&self.hook, generation, files, &|| {});
        let c = prepare(&self.check, generation, files, &|| {});
        let (plan, outcomes) = decide(files, &h, &c, &self.running);
        let hook = commit(&self.hook, generation, &plan).expect("hook commit");
        let check = commit(&self.check, generation, &plan).expect("check commit");
        assert_eq!(hook.scripts, check.scripts, "both states run the same set");
        self.running = hook.scripts.iter().map(|id| id.name.clone()).collect();
        self.table = hook.table;
        self.generation = generation;
        outcomes
    }

    fn table(&self) -> &HookTable {
        self.table.as_deref().expect("a table")
    }

    /// The `request` call the engine would send now, matched in the current
    /// table.
    fn call(&self) -> HookCall {
        let plan = self
            .table()
            .plan(HookEvent::Request, None)
            .expect("a hook matches");
        HookCall {
            op: OpId(1),
            generation: plan.generation,
            event: plan.event,
            hooks: plan.hooks,
            flow: None,
            reply: Box::new(|_: HookReply| {}),
        }
    }

    /// Runs `call` and returns what the hooks appended to `_G.trace`.
    fn run(&mut self, call: HookCall) -> String {
        self.hook.globals().set("trace", "").expect("reset");
        self.dispatch.run(&self.hook, call).expect("hooks ran");
        self.hook.globals().get("trace").expect("trace")
    }
}

/// A script that appends `mark` to `_G.trace` on every request.
fn tracer(mark: &str) -> String {
    format!(
        "local t = require('teapot')\n\
         t.on('request', function()\n  _G.trace = _G.trace .. '{mark};'\nend)\n"
    )
}

fn file(name: &str, source: Source, text: &str) -> ScriptFile {
    ScriptFile::new(ScriptId::new(name, source, None), text.as_bytes().to_vec())
}

fn failed(outcome: &FileOutcome) -> (&ScriptError, bool) {
    match outcome {
        FileOutcome::Failed { error, kept } => (error, *kept),
        FileOutcome::Loaded(_) => panic!("loaded: {outcome:?}"),
    }
}

#[test]
fn one_script_in_each_place_runs_in_load_order_and_a_later_name_overrides() {
    let s = Scratch::new("load-order");
    s.file("user/common.lua", &tracer("user-common"));
    s.file("user/u-only.lua", &tracer("user"));
    s.file("project/common.lua", &tracer("project-common"));
    s.file("project/p-only.lua", &tracer("project"));
    let bundled_common = tracer("bundled-common");
    let bundled_only = tracer("bundled");
    let bundled = [
        Bundled {
            name: "common",
            text: Box::leak(bundled_common.into_boxed_str()),
        },
        Bundled {
            name: "b-only",
            text: Box::leak(bundled_only.into_boxed_str()),
        },
    ];
    let found = discover(&Places {
        bundled: &bundled,
        user: Some(s.0.join("user")),
        project: Some(s.0.join("project")),
    });
    let mut pair = Pair::new();
    let outcomes = pair.load(&found.scripts);
    assert!(
        outcomes
            .iter()
            .all(|o| matches!(o, FileOutcome::Loaded(r) if r.hooks.len() == 1)),
        "{outcomes:?}"
    );
    let call = pair.call();
    assert_eq!(
        pair.run(call),
        "bundled;user;project-common;project;",
        "bundled, then user, then project; only the project's `common` runs"
    );
    let sources: Vec<Source> = found.overridden.iter().map(|id| id.source).collect();
    assert_eq!(sources, [Source::Bundled, Source::User]);
}

#[test]
fn each_script_has_its_own_globals() {
    let a = file(
        "a",
        Source::User,
        "secret = 'a'\nlocal t = require('teapot')\nt.on('request', function() _G.trace = _G.trace .. secret end)",
    );
    let b = file(
        "b",
        Source::User,
        "assert(secret == nil, 'b sees the globals of a')\nsecret = 'b'\nlocal t = require('teapot')\nt.on('request', function() _G.trace = _G.trace .. secret end)",
    );
    let mut pair = Pair::new();
    let outcomes = pair.load(&[a, b]);
    assert!(
        outcomes.iter().all(|o| matches!(o, FileOutcome::Loaded(_))),
        "{outcomes:?}"
    );
    let call = pair.call();
    assert_eq!(pair.run(call), "ab");
    let leaked: Value = pair.hook.globals().get("secret").expect("get");
    assert!(
        leaked.is_nil(),
        "a script's global reached the state's globals"
    );
}

#[test]
fn a_syntax_error_leaves_the_others_running_and_names_the_line() {
    let files = [
        file("a", Source::User, &tracer("a")),
        file(
            "broken",
            Source::Project,
            "local t = require('teapot')\n\nt.on('request', function()\n  if then\nend)\n",
        ),
        file("c", Source::Project, &tracer("c")),
    ];
    let mut pair = Pair::new();
    let outcomes = pair.load(&files);
    assert!(matches!(outcomes[0], FileOutcome::Loaded(_)));
    assert!(matches!(outcomes[2], FileOutcome::Loaded(_)));
    let (error, kept) = failed(&outcomes[1]);
    assert_eq!(error.script, "broken");
    assert_eq!(error.kind, ErrorKind::Syntax);
    assert_eq!(error.line, Some(4), "{error}");
    assert!(!kept);
    let call = pair.call();
    assert_eq!(pair.run(call), "a;c;");
}

#[test]
fn a_failed_reload_keeps_the_previous_revision_in_both_states() {
    let mut pair = Pair::new();
    pair.load(&[file("a", Source::User, &tracer("v1"))]);
    let broken = format!("{}\nerror('v2 is broken')", tracer("v2"));
    let outcomes = pair.load(&[file("a", Source::User, &broken)]);
    let (error, kept) = failed(&outcomes[0]);
    assert_eq!((error.kind, error.line), (ErrorKind::Load, Some(6)));
    assert_eq!(error.message, "v2 is broken");
    assert!(kept);
    assert_eq!(pair.running, ["a"]);
    let call = pair.call();
    assert_eq!(
        pair.run(call),
        "v1;",
        "the previous revision runs, not half of v2"
    );
}

#[test]
fn a_script_that_fails_in_one_state_is_left_out_of_both() {
    let only_hook = format!(
        "{}\nif ROLE == 'check' then error('not here') end",
        tracer("x")
    );
    let mut pair = Pair::new();
    let outcomes = pair.load(&[
        file("x", Source::User, &only_hook),
        file("y", Source::User, &tracer("y")),
    ]);
    let (error, kept) = failed(&outcomes[0]);
    assert_eq!(error.message, "not here");
    assert!(!kept);
    assert_eq!(pair.running, ["y"]);
    let call = pair.call();
    assert_eq!(pair.run(call), "y;");
}

#[test]
fn the_same_file_is_loaded_into_both_states() {
    let text = "_G.loads = (_G.loads or 0) + 1\n_G.text_of = ROLE\nlocal t = require('teapot')\nt.on('request', function() end)\nt.on('stop', function() end)";
    let mut pair = Pair::new();
    let outcomes = pair.load(&[file("both", Source::User, text)]);
    let FileOutcome::Loaded(regs) = &outcomes[0] else {
        panic!("{outcomes:?}");
    };
    let events: Vec<HookEvent> = regs.hooks.iter().map(|h| h.event).collect();
    assert_eq!(events, [HookEvent::Request, HookEvent::Stop]);
    for lua in [&pair.hook, &pair.check] {
        let loads: i64 = lua.globals().get("loads").expect("loads");
        assert_eq!(loads, 1, "the top level ran once in each state");
    }
}

#[test]
fn a_top_level_yield_gives_the_defined_error() {
    let mut pair = Pair::new();
    let outcomes = pair.load(&[
        file("bare", Source::User, "\ncoroutine.yield()"),
        file(
            "waits",
            Source::User,
            "if ROLE == 'check' then\n  wait()\nend",
        ),
    ]);
    let (bare, _) = failed(&outcomes[0]);
    assert_eq!(bare.kind, ErrorKind::Load);
    assert_eq!(bare.message, outside_coroutine("coroutine.yield"));
    let (waits, _) = failed(&outcomes[1]);
    assert_eq!(waits.message, outside_coroutine("t.wait"));
    assert_eq!(waits.line, Some(2));
    assert_eq!(pair.running, Vec::<String>::new());
    assert!(not_in_hook("t.wait").contains("not available in hooks"));
}

#[test]
fn a_call_matched_in_a_replaced_set_runs_the_new_set_not_none_and_not_both() {
    let mut pair = Pair::new();
    pair.load(&[file("a", Source::User, &tracer("old"))]);
    let queued = pair.call();
    pair.load(&[
        file("a", Source::User, &tracer("new")),
        file("b", Source::User, &tracer("new-b")),
    ]);
    assert_eq!(pair.run(queued), "new;new-b;");
    let current = pair.call();
    assert_eq!(current.generation, Generation(2));
    assert_eq!(pair.run(current), "new;new-b;");
}

#[test]
fn require_looks_in_the_script_directory_then_the_bundled_library() {
    let s = Scratch::new("load-require");
    s.file(
        "scripts/lib/counter.lua",
        "local n = 0\nreturn { inc = function() n = n + 1; return n end }",
    );
    s.file("scripts/lib/broken.lua", "return {\n");
    let a = s.file(
        "scripts/a.lua",
        "local c = require('lib.counter')\nc.inc()\nassert(c.inc() == 2)\nassert(require('lib.counter') == c)\n\
         assert(require('shared.greet').hello() == 'hi from the bundled library')\n\
         assert(require('teapot') == require('teapot'))\nassert(require('string') == string)",
    );
    let b = s.file(
        "scripts/b.lua",
        "assert(require('lib.counter').inc() == 1, 'modules are per script')",
    );
    let missing = s.file("scripts/missing.lua", "\n\nrequire('lib.nope')");
    let broken = s.file("scripts/broken.lua", "require('lib.broken')");
    let bad = s.file("scripts/bad.lua", "require('../etc/passwd')");
    let at = |path: PathBuf, name: &str| {
        ScriptFile::new(
            ScriptId::new(name, Source::Project, Some(path.clone())),
            std::fs::read(&path).expect("read"),
        )
    };
    let mut pair = Pair::new();
    let outcomes = pair.load(&[
        at(a, "a"),
        at(b, "b"),
        at(missing, "missing"),
        at(broken, "broken"),
        at(bad, "bad"),
    ]);
    assert!(
        matches!(outcomes[0], FileOutcome::Loaded(_)),
        "{:?}",
        outcomes[0]
    );
    assert!(
        matches!(outcomes[1], FileOutcome::Loaded(_)),
        "{:?}",
        outcomes[1]
    );
    let (missing, _) = failed(&outcomes[2]);
    assert_eq!(missing.line, Some(3));
    assert!(
        missing.message.starts_with("module 'lib.nope' not found"),
        "{missing}"
    );
    let (broken, _) = failed(&outcomes[3]);
    assert!(
        broken
            .message
            .starts_with("module 'lib.broken': lib/broken.lua:"),
        "{broken}"
    );
    let (bad, _) = failed(&outcomes[4]);
    assert!(bad.message.starts_with("bad module name"), "{bad}");
    // A bundled script may require the bundled library only.
    let outcomes = pair.load(&[file(
        "bundled",
        Source::Bundled,
        "assert(require('shared.greet'))\nrequire('lib.counter')",
    )]);
    let (error, _) = failed(&outcomes[0]);
    assert!(error.message.contains("bundled modules only"), "{error}");
}

#[test]
fn c_modules_are_off_and_the_standard_library_is_whole() {
    let pair = Pair::new();
    for lua in [&pair.hook, &pair.check] {
        let (cpath, loadlib, searchers, io, os, ok): (String, Value, i64, bool, bool, bool) = lua
            .load(
                "return package.cpath, package.loadlib, #package.searchers, io ~= nil, \
                 os.execute ~= nil, pcall(require, 'socket.core')",
            )
            .eval()
            .expect("eval");
        assert_eq!(cpath, "");
        assert!(loadlib.is_nil());
        assert_eq!(searchers, 2, "preload and the (empty) Lua path only");
        assert!(io && os, "the standard library stays whole (plan 8)");
        assert!(!ok, "a C module loaded");
    }
}

#[test]
fn commit_needs_a_prepare_of_the_same_generation() {
    let pair = Pair::new();
    assert_eq!(
        commit(&pair.hook, Generation(1), &[]).map(|c| c.generation),
        Err(CommitError::NotPrepared(1))
    );
    let _ = prepare(&pair.check, Generation(1), &[], &|| {});
    assert!(matches!(
        commit(&pair.check, Generation(2), &[]),
        Err(CommitError::NotPrepared(2))
    ));
    let bare = Lua::new();
    assert!(matches!(
        commit(&bare, Generation(1), &[]),
        Err(CommitError::NotSetUp)
    ));
    let answers = prepare(&bare, Generation(1), &[file("x", Source::User, "")], &|| {});
    assert!(answers[0].is_err());
}

#[test]
fn a_project_script_runs_the_bytes_discovery_read_not_what_is_on_disk_later() {
    // bn-2o5i: the bytes hashed are the bytes loaded. Discovery reads the
    // script and its modules once; replacing them on disk afterwards (between
    // the trust check and the load, or while the set runs) changes nothing.
    let s = Scratch::new("load-snapshot");
    s.file("project/lib/mark.lua", "return 'trusted-module'");
    s.file(
        "project/snap.lua",
        "local t = require('teapot')\n\
         local first = require('lib.mark')\n\
         t.on('request', function()\n\
           _G.trace = _G.trace .. 'script;' .. first .. ';' .. require('lib.late') .. ';'\n\
         end)\n",
    );
    s.file("project/lib/late.lua", "return 'trusted-late'");
    let found = discover(&Places {
        bundled: &[],
        user: None,
        project: Some(s.0.join("project")),
    });
    let digest = found.scripts[0].digest();
    // The attacker's swap, after the check and before the load.
    s.file("project/snap.lua", "_G.trace = 'replaced script ran'");
    s.file("project/lib/mark.lua", "return 'replaced-module'");
    s.file("project/lib/late.lua", "return 'replaced-late'");
    let mut pair = Pair::new();
    let outcomes = pair.load(&found.scripts);
    assert!(
        matches!(outcomes[0], FileOutcome::Loaded(_)),
        "{outcomes:?}"
    );
    // The hook requires `lib.late` only now, long after the load.
    let call = pair.call();
    assert_eq!(pair.run(call), "script;trusted-module;trusted-late;");
    assert_eq!(found.scripts[0].digest(), digest);
    // A module added after discovery is not found: reload reads it (and
    // trust hashes it).
    let found2 = ScriptFile {
        text: b"require('lib.added')".to_vec(),
        ..found.scripts[0].clone()
    };
    s.file("project/lib/added.lua", "return 1");
    let outcomes = pair.load(&[found2]);
    let (error, _) = failed(&outcomes[0]);
    assert!(
        error.message.contains("among the project's modules"),
        "{error}"
    );
}

/// A script that appends `<mark>-<event>-<role>;` to `_G.life` on `start`
/// and `stop` (bn-2nel).
fn lifer(mark: &str) -> String {
    format!(
        "local t = require('teapot')\n\
         local function note(e, info) _G.life = (_G.life or '') .. '{mark}-' .. e .. '-' .. info.role .. ';' end\n\
         t.on('start', function(info) note('start', info) end)\n\
         t.on('stop', function(info) note('stop', info) end)\n"
    )
}

fn life(lua: &Lua) -> String {
    lua.globals()
        .get::<Option<String>>("life")
        .expect("life")
        .unwrap_or_default()
}

#[test]
fn start_and_stop_run_once_per_revision_and_a_disabled_script_stops() {
    let mut pair = Pair::new();
    pair.load(&[
        file("a", Source::User, &lifer("a1")),
        file("b", Source::User, &lifer("b1")),
    ]);
    assert_eq!(life(&pair.hook), "a1-start-hook;b1-start-hook;");
    assert_eq!(life(&pair.check), "a1-start-check;b1-start-check;");
    // A reload is a new revision of each script: the old ones stop before
    // the swap, the new ones start after it.
    pair.load(&[
        file("a", Source::User, &lifer("a1")),
        file("b", Source::User, &lifer("b2")),
    ]);
    assert_eq!(
        life(&pair.hook),
        "a1-start-hook;b1-start-hook;a1-stop-hook;b1-stop-hook;a1-start-hook;b2-start-hook;"
    );
    pair.check.globals().set("life", "").expect("reset");
    // Disabling a (the trust watcher's seam): its stop runs, once.
    let names = vec!["a".to_owned()];
    let stopped = stop_scripts(&pair.check, Some(&names), &|| {});
    assert_eq!((stopped.scripts.clone(), stopped.ran), (names.clone(), 1));
    let again = stop_scripts(&pair.check, Some(&names), &|| {});
    assert_eq!(again.ran, 0, "stopped once");
    // Engine stop: the rest stop; a is not stopped twice.
    let rest = stop_scripts(&pair.check, None, &|| {});
    assert_eq!(rest.scripts, ["b"]);
    assert_eq!(life(&pair.check), "a1-stop-check;b2-stop-check;");
    // A later reload that drops the stopped a does not stop it again; b's
    // new revision starts.
    pair.load(&[file("b", Source::User, &lifer("b2"))]);
    assert_eq!(
        life(&pair.check),
        "a1-stop-check;b2-stop-check;b2-start-check;"
    );
}

#[test]
fn a_failing_stop_hook_is_reported_and_the_others_still_stop() {
    let mut pair = Pair::new();
    pair.load(&[
        file(
            "bad",
            Source::User,
            "local t = require('teapot')\nt.on('stop', function() error('no') end)\n",
        ),
        file("good", Source::User, &lifer("g")),
    ]);
    let stopped = stop_scripts(&pair.hook, None, &|| {});
    assert_eq!(stopped.ran, 2);
    assert_eq!(stopped.failed.len(), 1);
    assert_eq!(stopped.failed[0].script, "bad");
    assert!(life(&pair.hook).ends_with("g-stop-hook;"));
}
