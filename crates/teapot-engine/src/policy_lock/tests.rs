//! Policy-lock tests at the registry boundary: stand-in commands for the ones
//! not built yet, and the real offline registry against a project with a
//! simulated locked engine. The engine registry over the control socket is in
//! `tests/policy_lock.rs`.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use serde_json::{Value, json};
use teapot_api::registry::{
    AuditLog, Client, ClientKind, CollectItems, Command, CommandError, CommandSpec, Confirmation,
    Destructive, Effect, Envelope, Example, Exit, Handler, MemorySink, NoArgs, PassInForce,
    Registry, Reply, Request,
};
use teapot_store::lock::EngineLock;
use time::macros::datetime;

use super::*;
use crate::commands::projects::tests::call;

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("a handler waited"),
    }
}

// ---- Stand-ins for commands other bones build ------------------------------------

macro_rules! stand_in {
    ($ty:ident, $args:ty, $spec:expr) => {
        struct $ty;
        impl Command for $ty {
            type Args = $args;
            type Output = bool;
            const SPEC: CommandSpec = $spec;
        }
        impl Handler<()> for $ty {
            fn run(
                _ctx: &(),
                _args: $args,
            ) -> impl std::future::Future<Output = Result<Reply<bool>, CommandError>> + Send {
                std::future::ready(Ok(Reply::new(true)))
            }
        }
    };
}

stand_in!(
    PassAttach,
    NoArgs,
    CommandSpec::new("pass.attach", "Attach a pass", "attached")
        .mutating()
        .examples(&[Example::new("Attach", "teapot pass attach e.pass.toml")])
        .workflow(&[Example::new("Attach", "teapot pass attach e.pass.toml")])
);
stand_in!(
    PassDetach,
    NoArgs,
    CommandSpec::new("pass.detach", "Detach the pass", "detached")
        .mutating()
        .destructive(Destructive::Confirm)
        .examples(&[Example::new("Detach", "teapot pass detach --yes")])
        .workflow(&[Example::new("Detach", "teapot pass detach --yes")])
);
stand_in!(
    PassShow,
    NoArgs,
    CommandSpec::new("pass.show", "Show the pass", "pass")
        .examples(&[Example::new("Show", "teapot pass show")])
        .workflow(&[Example::new("Show", "teapot pass show")])
);
stand_in!(
    ScriptsTrust,
    // bn-1s43: the real arguments, which the lock reads (`dry_run`).
    teapot_api::commands::scripts_trust::ScriptsTrustArgs,
    CommandSpec::new("scripts.trust", "Trust the scripts", "trusted")
        .mutating()
        .examples(&[Example::new("Trust", "teapot scripts trust")])
        .workflow(&[Example::new("Trust", "teapot scripts trust")])
);
stand_in!(
    LuaEval,
    NoArgs,
    CommandSpec::new("lua.eval", "Evaluate Lua", "result")
        .mutating()
        .examples(&[Example::new("Eval", "teapot lua eval 'return 1'")])
        .workflow(&[Example::new("Eval", "teapot lua eval 'return 1'")])
);
stand_in!(
    Resume,
    NoArgs,
    CommandSpec::new("resume", "Lift a pass stop", "resumed")
        .mutating()
        .examples(&[Example::new("Resume", "teapot resume")])
        .workflow(&[Example::new("Resume", "teapot resume")])
);

fn the_pass() -> PassInForce {
    PassInForce {
        id: "engagement-7".to_owned(),
        digest: "sha256:00ff".to_owned(),
    }
}

struct Stage {
    registry: Registry<()>,
    sink: Arc<MemorySink>,
    _dir: tempfile::TempDir,
}

fn stage(policy: &StartPolicy) -> Stage {
    let dir = tempfile::tempdir().expect("tempdir");
    let lock = PolicyLock::at_start(policy, None, &PassConfig::default());
    let mut registry = Registry::new();
    registry.register::<PassAttach>().expect("attach");
    registry.register::<PassDetach>().expect("detach");
    registry.register::<PassShow>().expect("show");
    registry.register::<ScriptsTrust>().expect("trust");
    registry.register::<LuaEval>().expect("eval");
    registry.register::<Resume>().expect("resume");
    registry.add_middleware(lock.middleware(ProjectDir::new(dir.path())));
    let sink = Arc::new(MemorySink::new());
    registry.add_middleware(
        AuditLog::new(Arc::clone(&sink) as Arc<dyn teapot_api::registry::AuditSink>)
            .with_pass(|| Some(the_pass())),
    );
    Stage {
        registry,
        sink,
        _dir: dir,
    }
}

impl Stage {
    fn call_as(
        &self,
        kind: ClientKind,
        command: &str,
        args: Value,
        confirmation: Confirmation,
    ) -> Result<Envelope, CommandError> {
        let request = Request::new(
            command,
            args,
            Client::new(kind),
            datetime!(2026-11-19 12:00 UTC),
        )
        .confirmed(confirmation);
        block_on(
            self.registry
                .invoke(&(), &request, &mut CollectItems::default()),
        )
    }

    fn call(&self, command: &str, args: Value) -> Result<Envelope, CommandError> {
        self.call_as(ClientKind::Socket, command, args, Confirmation::Yes)
    }
}

fn locked_policy() -> StartPolicy {
    StartPolicy {
        lock_policy: true,
        ..StartPolicy::default()
    }
}

fn assert_locked(result: Result<Envelope, CommandError>, what: &str) -> CommandError {
    let err = result.expect_err(what);
    assert_eq!(
        (err.exit(), err.reason(), err.fix()),
        (Exit::Refused, REASON, Some(FIX)),
        "{what}: {err:?}"
    );
    err
}

// ---- The declared commands --------------------------------------------------------

#[test]
fn a_locked_engine_refuses_each_listed_command_from_every_client() {
    let stage = stage(&locked_policy());
    for kind in [
        ClientKind::Cli,
        ClientKind::Socket,
        ClientKind::Tui,
        ClientKind::Lua,
        ClientKind::Engine,
    ] {
        for (command, args) in [
            ("pass.attach", json!({})),
            ("pass.detach", json!({})),
            ("scripts.trust", json!({})),
            ("lua.eval", json!({})),
        ] {
            let err = assert_locked(
                stage.call_as(kind, command, args, Confirmation::Typed),
                command,
            );
            assert!(err.message().contains("--lock-policy"), "{}", err.message());
        }
    }
    // The lock comes before the confirmation check: no `--yes` still gets 4.
    assert_locked(
        stage.call_as(
            ClientKind::Cli,
            "pass.detach",
            json!({}),
            Confirmation::None,
        ),
        "detach without --yes",
    );
    // Reads, and `resume`, are never refused.
    stage.call("pass.show", json!({})).expect("show");
    stage.call("resume", json!({})).expect("resume");
}

#[test]
fn a_locked_engine_answers_a_trust_dry_run_and_refuses_follow() {
    // bn-1s43: a dry run records nothing; every other form is refused.
    let stage = stage(&locked_policy());
    stage
        .call("scripts.trust", json!({"dry_run": true}))
        .expect("a dry run is answered");
    stage
        .call("scripts.trust", json!({"dry_run": true, "follow": true}))
        .expect("a dry run of --follow is answered");
    assert_locked(
        stage.call("scripts.trust", json!({"follow": true})),
        "follow",
    );
    assert_locked(
        stage.call("scripts.trust", json!({"dry_run": false})),
        "trust",
    );
}

#[test]
fn scripts_trust_is_never_callable_from_a_script() {
    // bn-1s43 (and bn-125r's decision): every form, at every level, locked
    // or not, is refused from a Lua client; other clients are not.
    for policy in [StartPolicy::default(), locked_policy()] {
        let stage = stage(&policy);
        for args in [json!({}), json!({"dry_run": true}), json!({"follow": true})] {
            for confirmation in [Confirmation::None, Confirmation::Yes, Confirmation::Typed] {
                let err = stage
                    .call_as(ClientKind::Lua, "scripts.trust", args.clone(), confirmation)
                    .expect_err("from a script");
                assert_eq!(err.exit(), Exit::Refused, "{err:?}");
                let locked = policy.lock_policy && args["dry_run"] != json!(true);
                let want = if locked { REASON } else { NOT_FROM_SCRIPT };
                assert_eq!(err.reason(), want, "{args} {err:?}");
            }
        }
    }
    let stage = stage(&StartPolicy::default());
    stage
        .call_as(
            ClientKind::Socket,
            "scripts.trust",
            json!({}),
            Confirmation::Yes,
        )
        .expect("an agent over the socket is not a script");
}

#[test]
fn an_unlocked_engine_runs_them() {
    let stage = stage(&StartPolicy::default());
    stage.call("pass.attach", json!({})).expect("attach");
    stage.call("pass.detach", json!({})).expect("detach");
    stage.call("scripts.trust", json!({})).expect("trust");
    stage.call("lua.eval", json!({})).expect("eval");
    // Unlocked, the normal confirmation rule applies again.
    let err = stage
        .call_as(
            ClientKind::Cli,
            "pass.detach",
            json!({}),
            Confirmation::None,
        )
        .expect_err("needs --yes");
    assert_eq!(err.reason(), "confirmation-required");
}

#[test]
fn allow_eval_keeps_only_lua_eval() {
    let stage = stage(&StartPolicy {
        allow_eval: true,
        ..locked_policy()
    });
    stage.call("lua.eval", json!({})).expect("eval kept");
    assert_locked(stage.call("scripts.trust", json!({})), "trust");
    let err = assert_locked(
        self::stage(&locked_policy()).call("lua.eval", json!({})),
        "eval",
    );
    assert!(err.message().contains("--allow-eval"), "{}", err.message());
}

#[test]
fn refusals_are_audited_with_the_pass_in_force() {
    let stage = stage(&locked_policy());
    assert_locked(stage.call("pass.attach", json!({})), "attach");
    assert_locked(stage.call("pass.detach", json!({})), "detach");
    stage.call("pass.show", json!({})).expect("show");
    let records = stage.sink.records();
    let seen: Vec<_> = records
        .iter()
        .map(|r| {
            (
                r.command.as_str(),
                r.exit,
                r.reason.as_deref(),
                r.pass.clone(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            ("pass.attach", Exit::Refused, Some(REASON), Some(the_pass())),
            ("pass.detach", Exit::Refused, Some(REASON), Some(the_pass())),
        ]
    );
}

#[test]
fn every_policy_command_is_classified() {
    let mut engine: Registry<crate::engine::EngineCtx> = Registry::new();
    for register in crate::commands::ENGINE {
        register(&mut engine).expect("engine registry");
    }
    let mut offline: Registry<crate::commands::Offline> = Registry::new();
    for register in crate::commands::OFFLINE {
        register(&mut offline).expect("offline registry");
    }
    let infos = engine.commands().chain(offline.commands());
    for info in infos {
        let noun = info.name().split('.').next().unwrap_or_default();
        if ["pass", "scripts", "lua", "config"].contains(&noun)
            && info.spec().effect == Effect::Mutating
        {
            assert!(
                rule_for(info.name()).is_some()
                    || NOT_LOCKED.iter().any(|(n, _)| *n == info.name()),
                "{} changes policy-related state: add it to LOCKED or NOT_LOCKED",
                info.name()
            );
        }
    }
    // The config commands the plan names are in force today.
    for name in ["config.set", "config.unset", "config.reload"] {
        assert!(offline.get(name).is_some() && engine.get(name).is_some());
        assert!(rule_for(name).is_some(), "{name}");
    }
}

/// bn-2nv: not only the policy nouns. A command that changes state is either
/// refused while the policy is locked, or listed with the reason it is not, so
/// a new mutating command cannot arrive without that decision.
#[test]
fn every_mutating_command_is_classified() {
    let mut engine: Registry<crate::engine::EngineCtx> = Registry::new();
    for register in crate::commands::ENGINE {
        register(&mut engine).expect("engine registry");
    }
    let public = teapot_api::commands::all().expect("declarations");
    // Every public command has a handler in the engine.
    for info in &public {
        assert!(
            engine.get(info.name()).is_some(),
            "{} is declared but the engine has no handler",
            info.name()
        );
    }
    let mut unclassified = Vec::new();
    for info in public
        .iter()
        .filter(|i| i.spec().effect == Effect::Mutating)
    {
        let name = info.name();
        if rule_for(name).is_none() && !NOT_LOCKED.iter().any(|(n, _)| *n == name) {
            unclassified.push(name);
        }
    }
    assert!(
        unclassified.is_empty(),
        "{unclassified:?} change state but are in neither LOCKED nor NOT_LOCKED: decide whether \
         the policy lock refuses them, and say why not if it does not"
    );
    // Nothing is classified twice, and nothing stale is listed: LOCKED may
    // name commands built later (`scripts.trust`, `lua.eval`), NOT_LOCKED
    // may not.
    for (name, why) in NOT_LOCKED {
        assert!(rule_for(name).is_none(), "{name} is in both lists");
        assert_ne!(*why, "");
        // `resume` (plan 9.5) is listed before it is built.
        if let Some(info) = public.iter().find(|i| i.name() == *name) {
            assert_eq!(
                info.spec().effect,
                Effect::Mutating,
                "NOT_LOCKED lists {name}, which does not change state"
            );
        }
    }
}

#[test]
fn status_reports_what_is_refused_and_what_the_lock_is_not() {
    let unlocked = PolicyLock::unlocked().status(None);
    assert!(!unlocked.locked);
    assert!(unlocked.refused.is_empty() && unlocked.locked_keys.is_empty());

    let location = PassLocation {
        path: PathBuf::from("/p/e.pass.toml"),
        source: PassSource::Config,
    };
    let lock = PolicyLock::at_start(
        &StartPolicy {
            enforce: true,
            allow_eval: true,
            ..StartPolicy::default()
        },
        Some(&location),
        &PassConfig::default(),
    );
    let status = lock.status(Some(the_pass()));
    assert!(status.locked);
    assert_eq!(
        status.reasons,
        [LockReason::AttachedPass, LockReason::Enforce]
    );
    // bn-24i0: and the listener mode.
    assert_eq!(status.locked_keys, ["pass.*", "proxy.mode"]);
    assert!(status.refused.contains(&"pass detach".to_owned()));
    assert!(!status.refused.contains(&"lua eval".to_owned()));
    assert_eq!(status.pass, Some(the_pass()));
    assert_eq!(status.pass_path.as_deref(), Some("/p/e.pass.toml"));
    assert!(status.note.contains("not containment"));
    let json = serde_json::to_value(&status).expect("json");
    assert_eq!(json["reasons"], json!(["attached-pass", "enforce"]));
}

// ---- Keys --------------------------------------------------------------------------

#[test]
fn every_spelling_of_a_locked_key_is_matched_and_a_typo_is_not() {
    for (key, setting) in [
        ("pass", "pass"),
        ("pass.relay", "pass.relay"),
        ("pass.required", "pass.required"),
        ("pass.path", "pass.path"),
        ("PASS.Relay", "pass.relay"),
        ("Pass.REQUIRED", "pass.required"),
        ("\"pass\".\"relay\"", "pass.relay"),
        ("'pass'.'path'", "pass.path"),
        (" pass . relay ", "pass.relay"),
        ("pass..relay", "pass.relay"),
        (".pass.relay", "pass.relay"),
        ("pass.", "pass"),
        ("pass.relay.inner", "pass.relay"),
        // bn-24i0: the listener mode, and the section that holds it.
        ("proxy.mode", "proxy.mode"),
        ("Proxy.MODE", "proxy.mode"),
        ("\"proxy\".\"mode\"", "proxy.mode"),
        ("proxy..mode", "proxy.mode"),
        ("proxy", "proxy.mode"),
    ] {
        assert_eq!(locked_key(key).as_deref(), Some(setting), "{key:?}");
    }
    for key in [
        "pass.relya",
        "pass.requird",
        "passes.relay",
        "proxy.listen",
        "proxy.port",
        "proxy.modes",
        "hosts.pass",
        "log.level",
        "",
        ".",
    ] {
        assert_eq!(locked_key(key), None, "{key:?}");
    }
}

// ---- The offline registry ----------------------------------------------------------

/// A project with a simulated engine: the engine lock held by `instance`, and
/// the marker a locked engine writes.
struct Project {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Project {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("acme");
        call(&dir, "projects.init", json!({})).expect("init");
        Self { _tmp: tmp, dir }
    }

    fn project(&self) -> ProjectDir {
        ProjectDir::new(&self.dir)
    }

    fn config(&self) -> String {
        fs::read_to_string(self.project().config_path()).expect("config")
    }

    /// Takes the engine lock as `instance` and, when `policy` locks, writes
    /// the marker as that engine would.
    fn engine(&self, instance: &str, policy: &StartPolicy) -> (EngineLock, Published) {
        let lock = EngineLock::acquire(&self.project().lock_path(), instance).expect("lock");
        let start = Config::load(&self.project().config_path())
            .expect("config")
            .section::<PassConfig>()
            .expect("pass");
        let marker = PolicyLock::at_start(policy, None, &start)
            .publish(&self.project(), instance, Some(the_pass()))
            .expect("publish");
        (lock, marker)
    }

    fn set(&self, key: &str, value: &str) -> Result<Envelope, CommandError> {
        call(&self.dir, "config.set", json!({"key": key, "value": value}))
    }
}

const LOCKED_SETS: &[(&str, &str)] = &[
    ("pass.relay", "block"),
    ("pass.required", "false"),
    ("pass.path", "other.pass.toml"),
    ("pass", "{relay = \"allow\", required = false}"),
    ("PASS.Relay", "allow"),
    ("pass.Required", "false"),
];

#[test]
fn offline_with_no_engine_nothing_is_locked() {
    let p = Project::new();
    for (key, value) in [("pass.relay", "block"), ("pass.required", "true")] {
        p.set(key, value).expect(key);
    }
    call(&p.dir, "config.unset", json!({"key": "pass.relay"})).expect("unset");
    call(&p.dir, "config.unset", json!({"key": "pass"})).expect("unset table");
}

#[test]
fn offline_while_a_locked_engine_runs_policy_keys_are_refused() {
    let p = Project::new();
    p.set("pass.relay", "allow").expect("before the engine");
    let (_lock, _marker) = p.engine("engine-a", &locked_policy());
    let before = p.config();

    for (key, value) in LOCKED_SETS {
        let err = assert_locked(p.set(key, value), key);
        assert!(err.message().contains(key), "{}", err.message());
        // Dry runs are refused too: the change is not allowed.
        assert_locked(
            call(
                &p.dir,
                "config.set",
                json!({"key": key, "value": value, "dry_run": true}),
            ),
            key,
        );
    }
    for key in ["pass.relay", "pass.path", "pass", "Pass.Required"] {
        assert_locked(
            call(&p.dir, "config.unset", json!({"key": key})),
            &format!("unset {key}"),
        );
    }
    assert_eq!(p.config(), before, "nothing was written");

    // A typo still gets the typo error, with the nearest key.
    let err = p.set("pass.relya", "block").expect_err("typo");
    assert_eq!((err.exit(), err.reason()), (Exit::Usage, "unknown-key"));
    assert!(err.message().contains("pass.relay"), "{}", err.message());

    // Reads are never refused; other settings change as usual.
    let got = call(&p.dir, "config.get", json!({"key": "pass.relay"})).expect("get");
    assert_eq!(got.value["value"], "allow");
    call(&p.dir, "config.list", json!({})).expect("list");
    call(&p.dir, "config.path", json!({})).expect("path");
    p.set("log.level", "debug").expect("other keys");

    // The offline audit rows carry the locked engine's pass.
    assert_eq!(offline_pass(Some(&p.dir)), Some(the_pass()));
    assert_eq!(
        live_status(&p.project()).map(|s| s.reasons),
        Some(vec![LockReason::LockPolicyFlag])
    );
}

/// bn-3rgp: approving `browser.path` with no terminal is refused while a
/// locked engine runs, before the handler looks at the path or the digest.
#[test]
fn offline_while_a_locked_engine_runs_browser_approve_is_refused() {
    let p = Project::new();
    p.set("browser.path", "/usr/bin/chromium") // skip-guard: test data: a path given to the code under test, never looked up here
        .expect("before the engine");
    let (_lock, _marker) = p.engine("engine-b", &locked_policy());
    let err = assert_locked(
        call(
            &p.dir,
            "browser.approve",
            // skip-guard: test data: a path given to the code under test, never looked up here
            json!({"path": "/usr/bin/chromium", "digest": "0".repeat(64)}),
        ),
        "browser approve",
    );
    assert!(
        err.message().contains("browser approve"),
        "{}",
        err.message()
    );
}

/// bn-24i0 (lead default): `proxy.mode` decides where all traffic goes, so a
/// locked project cannot be pointed at a new upstream proxy through teapot's
/// own commands; other `[proxy]` settings still change.
#[test]
fn a_locked_project_cannot_change_the_listener_mode() {
    let p = Project::new();
    p.set("proxy.mode", "regular").expect("before the engine");
    let (_lock, _marker) = p.engine("engine-m", &locked_policy());
    let before = p.config();
    for (key, value) in [
        ("proxy.mode", "upstream:http://corp.example.test:3128"),
        ("Proxy.Mode", "reverse:https://app.example.test"),
    ] {
        let err = assert_locked(p.set(key, value), key);
        assert!(err.message().contains("proxy.mode"), "{}", err.message());
    }
    for key in ["proxy.mode", "proxy"] {
        assert_locked(
            call(&p.dir, "config.unset", json!({"key": key})),
            &format!("unset {key}"),
        );
    }
    assert_eq!(p.config(), before, "nothing was written");
    p.set("proxy.workers", "4").expect("other proxy keys");
}

#[test]
fn offline_reload_of_a_hand_edited_pass_section_is_refused() {
    let p = Project::new();
    let (_lock, _marker) = p.engine("engine-b", &locked_policy());
    // Other edits reload.
    let path = p.project().config_path();
    let original = p.config();
    fs::write(&path, format!("{original}\n[log]\nlevel = \"debug\"\n")).expect("edit");
    call(&p.dir, "config.reload", json!({})).expect("reload of other keys");
    // A hand edit of the pass section is refused at reload, naming it.
    fs::write(&path, format!("{original}\n[pass]\nrelay = \"block\"\n")).expect("edit");
    let err = assert_locked(call(&p.dir, "config.reload", json!({})), "reload");
    assert!(err.message().contains("pass.relay"), "{}", err.message());
    fs::write(&path, &original).expect("revert");
    call(&p.dir, "config.reload", json!({})).expect("reverted");
}

#[test]
fn offline_once_the_engine_is_gone_or_unlocked_changes_are_allowed() {
    let p = Project::new();
    {
        let (_lock, _marker) = p.engine("engine-c", &locked_policy());
        assert_locked(p.set("pass.relay", "block"), "locked");
    }
    // The marker went with the engine.
    assert!(!p.project().store().join(MARKER_FILE).exists());
    p.set("pass.relay", "block").expect("no engine");

    // A marker left by a crashed engine names an instance nobody holds.
    let (lock, marker) = p.engine("engine-d", &locked_policy());
    std::mem::forget(marker);
    drop(lock);
    assert!(p.project().store().join(MARKER_FILE).exists());
    p.set("pass.relay", "allow")
        .expect("stale marker, no engine");
    // And one from another instance than the live engine's is ignored.
    let _other = EngineLock::acquire(&p.project().lock_path(), "engine-e").expect("lock");
    p.set("pass.required", "true")
        .expect("live engine is another instance");
    assert_eq!(offline_pass(Some(&p.dir)), None);
}

#[test]
fn offline_an_unreadable_marker_fails_closed() {
    let p = Project::new();
    let _lock = EngineLock::acquire(&p.project().lock_path(), "engine-f").expect("lock");
    fs::write(p.project().store().join(MARKER_FILE), "not json").expect("write");
    let err = assert_locked(p.set("pass.relay", "block"), "unreadable marker");
    assert!(err.message().contains("cannot tell"), "{}", err.message());
    // Commands the lock does not cover do not read it.
    p.set("log.level", "info").expect("other keys");
}

#[test]
fn publish_writes_an_owner_only_marker_and_an_unlocked_start_clears_a_stale_one() {
    let p = Project::new();
    let path = p.project().store().join(MARKER_FILE);
    let marker = PolicyLock::at_start(&locked_policy(), None, &PassConfig::default())
        .publish(&p.project(), "engine-g", None)
        .expect("publish");
    let mode = fs::metadata(&path).expect("marker").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    std::mem::forget(marker);
    PolicyLock::unlocked()
        .publish(&p.project(), "engine-h", None)
        .expect("clear");
    assert!(!path.exists());
    // A link planted at the marker path is replaced, not followed.
    let target = p.dir.join("elsewhere");
    fs::write(&target, "keep").expect("target");
    std::os::unix::fs::symlink(&target, &path).expect("link");
    let marker = PolicyLock::at_start(&locked_policy(), None, &PassConfig::default())
        .publish(&p.project(), "engine-i", None)
        .expect("publish over a link");
    assert_eq!(fs::read_to_string(&target).expect("target"), "keep");
    assert!(path.symlink_metadata().expect("meta").is_file());
    drop(marker);
    assert!(!path.exists());
}
