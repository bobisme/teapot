//! Tests of the `pass` handlers (bn-2sh): attach and detach edit one key, show
//! reports how the pass is applied, check agrees with the gate.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::commands::pass::{PassCheckArgs, PassReport};
use teapot_api::registry::{
    Client, ClientKind, CollectItems, CommandError, Confirmation, Envelope, Exit, Request,
};
use teapot_core::names::canonical::{CanonicalName, WireHost, canonicalize_authority};
use time::OffsetDateTime;
use time::macros::datetime;

use super::*;
use crate::clock::Clock;
use crate::commands::offline_registry;
use crate::commands::projects::tests::call;
use crate::upstream::gate_hook::{Admission, Admit, Candidate, CandidateSource};
use crate::upstream::resolve::ResolveError;
use teapot_store::project::ProjectDir;

/// A clock a test sets.
#[derive(Debug)]
struct FixedClock(Mutex<OffsetDateTime>);

impl FixedClock {
    fn at(at: OffsetDateTime) -> Arc<Self> {
        Arc::new(Self(Mutex::new(at)))
    }

    fn set(&self, at: OffsetDateTime) {
        *self.0.lock().expect("clock") = at;
    }
}

impl Clock for FixedClock {
    fn now_utc(&self) -> OffsetDateTime {
        *self.0.lock().expect("clock")
    }

    fn monotonic(&self) -> Duration {
        Duration::ZERO
    }
}

/// `call` with a confirmation (`--yes`), through the offline registry.
fn call_with(
    dir: &Path,
    command: &str,
    args: Value,
    confirmation: Confirmation,
) -> Result<Envelope, CommandError> {
    let registry = offline_registry(Some(dir.to_owned())).expect("registry");
    let request = Request::new(
        command,
        args,
        Client::new(ClientKind::Cli),
        datetime!(2026-11-19 12:00 UTC),
    )
    .confirmed(confirmation);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let mut items = CollectItems::default();
    let ctx = Offline::new(Some(dir.to_owned()));
    let mut future = std::pin::pin!(registry.invoke(&ctx, &request, &mut items));
    match future.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(out) => out,
        std::task::Poll::Pending => panic!("a handler waited"),
    }
}

const DESTINATIONS: &str = r#"
[[destination]]
label = "app"
address = "192.0.2.10"
protocol = "tcp"
ports = [443]
names = ["app.example.test", "api.example.test", "xn--bcher-kva.test"]

[[destination]]
label = "plain"
address = "192.0.2.20"
protocol = "tcp"
ports = "80-81"
hostname = "plain.example.test"
"#;

fn pass_text(from: &str, until: &str, destinations: &str, ceilings: &str) -> String {
    format!(
        r#"format = 1
id = "t-1"
name = "bn-2sh tests"

[approval]
owner = "Owner Ltd"
reference = "SOW-9"
operator = "tester"
valid_from = "{from}"
valid_until = "{until}"
revoked = false
{destinations}
{ceilings}
"#
    )
}

fn write_pass(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, text).expect("write pass");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("mode");
    path
}

fn open_pass(until: &str) -> String {
    pass_text("2020-01-01T00:00:00Z", until, DESTINATIONS, "")
}

fn project() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("acme");
    call(&dir, "projects.init", json!({})).expect("init");
    (tmp, dir)
}

fn config_text(dir: &Path) -> String {
    fs::read_to_string(dir.join(".teapot/config.toml")).expect("config")
}

fn failing_doctor() -> Doctor {
    Doctor::Failed("test: no playpen".to_owned())
}

fn show_report(dir: &Path, doctor: &dyn Fn() -> Doctor) -> Reply<PassReport> {
    show(&Offline::new(Some(dir.to_owned())), doctor).expect("show")
}

// ---- attach and detach -------------------------------------------------------

#[test]
fn attach_records_one_key_and_keeps_the_comments() {
    let (tmp, dir) = project();
    let file = write_pass(
        tmp.path(),
        "e.pass.toml",
        &open_pass("2099-01-01T00:00:00Z"),
    );
    let before = config_text(&dir);

    let out = call(&dir, "pass.attach", json!({"file": file.to_string_lossy()})).expect("attach");
    assert_eq!(out.key, "attached");
    assert_eq!(out.value["saved"], true);
    assert_eq!(out.value["previous"], Value::Null);
    assert_eq!(out.value["id"], "t-1");
    assert_eq!(out.value["owner"], "Owner Ltd");
    assert_eq!(out.value["window"], "valid");

    let text = config_text(&dir);
    assert!(text.contains(before.trim_end()), "{text}");
    assert!(
        text.contains(&format!("path = \"{}\"", file.display())),
        "{text}"
    );

    // The same pass again changes nothing.
    let again = call(&dir, "pass.attach", json!({"file": file.to_string_lossy()})).expect("again");
    assert_eq!(again.value["saved"], false);
    assert_eq!(config_text(&dir), text);
}

#[test]
fn a_pass_inside_the_project_is_stored_relative() {
    let (_tmp, dir) = project();
    let file = write_pass(&dir, "e.pass.toml", &open_pass("2099-01-01T00:00:00Z"));
    let out = call(&dir, "pass.attach", json!({"file": file.to_string_lossy()})).expect("attach");
    assert_eq!(out.value["attached"], "e.pass.toml");
    assert!(config_text(&dir).contains("path = \"e.pass.toml\""));
}

#[test]
fn attach_refuses_a_pass_that_does_not_load_and_changes_nothing() {
    let (tmp, dir) = project();
    let before = config_text(&dir);
    let bad = write_pass(tmp.path(), "bad.pass.toml", "this is not a pass");
    let err = call(&dir, "pass.attach", json!({"file": bad.to_string_lossy()})).expect_err("bad");
    assert_eq!((err.exit(), err.reason()), (Exit::Usage, "pass-invalid"));
    assert!(
        err.fix()
            .is_some_and(|f| f.starts_with("hallpass check --pass "))
    );

    let open = write_pass(
        tmp.path(),
        "open.pass.toml",
        &open_pass("2099-01-01T00:00:00Z"),
    );
    fs::set_permissions(&open, fs::Permissions::from_mode(0o666)).expect("mode");
    let err = call(&dir, "pass.attach", json!({"file": open.to_string_lossy()})).expect_err("open");
    assert_eq!(err.reason(), "pass-unreadable");

    let missing = tmp.path().join("missing.pass.toml");
    let err = call(
        &dir,
        "pass.attach",
        json!({"file": missing.to_string_lossy()}),
    )
    .expect_err("missing");
    assert_eq!(err.reason(), "pass-unreadable");
    assert_eq!(config_text(&dir), before);
}

#[test]
fn attach_warns_when_the_window_is_not_open() {
    let (tmp, dir) = project();
    let file = write_pass(
        tmp.path(),
        "old.pass.toml",
        &open_pass("2021-01-01T00:00:00Z"),
    );
    let out = call(&dir, "pass.attach", json!({"file": file.to_string_lossy()})).expect("attach");
    assert_eq!(out.value["window"], "expired");
    assert!(out.advice.iter().any(|a| a.kind == "window-not-open"));
}

#[test]
fn a_dry_run_writes_nothing() {
    let (tmp, dir) = project();
    let file = write_pass(
        tmp.path(),
        "e.pass.toml",
        &open_pass("2099-01-01T00:00:00Z"),
    );
    let before = config_text(&dir);
    let out = call(
        &dir,
        "pass.attach",
        json!({"file": file.to_string_lossy(), "dry_run": true}),
    )
    .expect("dry");
    assert_eq!(out.value["saved"], false);
    assert_eq!(out.value["attached"], file.to_string_lossy().as_ref());
    assert_eq!(config_text(&dir), before);
}

#[test]
fn detach_is_level_2_and_removes_only_the_path() {
    let (tmp, dir) = project();
    let file = write_pass(
        tmp.path(),
        "e.pass.toml",
        &open_pass("2099-01-01T00:00:00Z"),
    );
    call(&dir, "pass.attach", json!({"file": file.to_string_lossy()})).expect("attach");
    call(
        &dir,
        "config.set",
        json!({"key": "pass.relay", "value": "block"}),
    )
    .expect("relay");
    let attached = config_text(&dir);
    assert!(attached.contains("relay"), "{attached}");

    // No confirmation: refused by the registry, nothing changes.
    let err = call(&dir, "pass.detach", json!({})).expect_err("needs --yes");
    assert_eq!(err.exit(), Exit::Usage);
    assert_eq!(config_text(&dir), attached);

    let dry = call(&dir, "pass.detach", json!({"dry_run": true})).expect("dry run needs no --yes");
    assert_eq!(dry.value["saved"], false);
    assert_eq!(config_text(&dir), attached);

    let out = call_with(&dir, "pass.detach", json!({}), Confirmation::Yes).expect("detach");
    assert_eq!(out.value["saved"], true);
    assert_eq!(out.value["previous"], file.to_string_lossy().as_ref());
    let text = config_text(&dir);
    assert!(!text.contains("path = "), "{text}");
    assert!(text.contains("relay = \"block\""), "{text}");
    assert!(file.exists(), "the pass file is never touched");

    let again = call_with(&dir, "pass.detach", json!({}), Confirmation::Yes).expect("again");
    assert_eq!(again.value["saved"], false);
    assert!(again.advice.iter().any(|a| a.kind == "not-attached"));
}

#[test]
fn attach_and_detach_are_audited() {
    let (tmp, dir) = project();
    let file = write_pass(
        tmp.path(),
        "e.pass.toml",
        &open_pass("2099-01-01T00:00:00Z"),
    );
    call(&dir, "pass.attach", json!({"file": file.to_string_lossy()})).expect("attach");
    call_with(&dir, "pass.detach", json!({}), Confirmation::Yes).expect("detach");
    let conn =
        teapot_store::open::open_read(&teapot_store::project::ProjectDir::new(&dir)).expect("open");
    let rows = teapot_store::audit::recent(&conn, 100).expect("events");
    for command in ["pass.attach", "pass.detach"] {
        assert!(rows.iter().any(|r| r.command == command), "{command}");
    }
}

// ---- show ---------------------------------------------------------------------

#[test]
fn show_with_no_pass_says_unbound_and_why_enforcement_is_off() {
    let (_tmp, dir) = project();
    let out = call(&dir, "pass.show", json!({})).expect("show");
    assert_eq!(out.key, "pass");
    assert_eq!(out.value["state"], "unbound");
    assert_eq!(out.value["enforcement"]["on"], false);
    assert_eq!(out.value["enforcement"]["code"], "no-pass");
    assert_eq!(out.value["enforcement"]["playpen_enforces_names"], false);
    assert_eq!(out.value["lock"]["locked"], false);
    assert!(out.advice.iter().any(|a| a.kind == "unbound"));
}

#[test]
fn show_prints_the_pass_the_relay_the_names_rule_and_the_lock() {
    let (tmp, dir) = project();
    let ceilings = "[ceilings]\nrequests = 100\n";
    let text = pass_text(
        "2020-01-01T00:00:00Z",
        "2099-01-01T00:00:00Z",
        DESTINATIONS,
        ceilings,
    );
    let file = write_pass(tmp.path(), "e.pass.toml", &text);
    call(&dir, "pass.attach", json!({"file": file.to_string_lossy()})).expect("attach");
    call(
        &dir,
        "config.set",
        json!({"key": "pass.relay", "value": "block"}),
    )
    .expect("relay");

    let report = show_report(&dir, &failing_doctor);
    let r = &report.value;
    assert_eq!(r.state, "bound");
    assert_eq!(r.source.as_deref(), Some("config"));
    assert_eq!(r.owner.as_deref(), Some("Owner Ltd"));
    assert_eq!(r.reference.as_deref(), Some("SOW-9"));
    assert_eq!(r.window.as_deref(), Some("valid"));
    assert_eq!(r.relay, "block");
    assert!(!r.required);
    assert_eq!(r.destinations.len(), 2);
    assert_eq!(r.destinations[0].name_rules, "pass");
    assert_eq!(r.destinations[0].names.len(), 3);
    assert_eq!(r.destinations[1].name_rules, "scope");
    assert_eq!(r.ceilings.len(), 1);
    assert_eq!((r.ceilings[0].total, r.ceilings[0].spent), (100, Some(0)));
    assert!(
        r.names
            .contains("playpen does not enforce a destination's names")
    );
    assert!(r.names.contains("weaker"));
    assert!(!r.lock.locked);
    assert!(r.newer_pass.is_none());
    assert!(r.stop.is_none());
}

#[test]
fn show_says_whether_enforcement_is_on_and_why_not() {
    let (tmp, dir) = project();
    let file = write_pass(
        tmp.path(),
        "e.pass.toml",
        &open_pass("2099-01-01T00:00:00Z"),
    );
    call(&dir, "pass.attach", json!({"file": file.to_string_lossy()})).expect("attach");
    let report = show_report(&dir, &failing_doctor);
    let e = &report.value.enforcement;
    assert!(!e.on);
    if cfg!(target_os = "linux") {
        assert_eq!(e.code, "playpen-unavailable");
        assert!(e.why.contains("test: no playpen"), "{}", e.why);
    } else {
        assert_eq!(e.code, "not-linux");
    }
    assert!(!e.playpen_enforces_names);
    assert!(report.advice.iter().any(|a| a.kind == "not-enforced"));
}

/// bn-2803: a pass with a loopback destination says first, in `pass show`
/// and `pass check`, that playpen cannot enforce it, and why.
#[test]
fn show_and_check_say_first_that_a_loopback_pass_cannot_be_enforced() {
    let (tmp, dir) = project();
    let destinations = "\n[[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = 8080\n\n[[destination]]\nlabel = \"web\"\naddress = \"192.0.2.20\"\nprotocol = \"tcp\"\nports = 80\n";
    let text = pass_text(
        "2020-01-01T00:00:00Z",
        "2099-01-01T00:00:00Z",
        destinations,
        "",
    );
    let file = write_pass(tmp.path(), "lo.pass.toml", &text);
    call(&dir, "pass.attach", json!({"file": file.to_string_lossy()})).expect("attach");

    let report = show_report(&dir, &|| Doctor::Passed);
    let e = &report.value.enforcement;
    assert!(!e.enforceable);
    assert_eq!(e.code, "not-enforceable");
    assert_eq!(e.not_enforceable.len(), 1, "{:?}", e.not_enforceable);
    assert!(
        e.not_enforceable[0].contains("destination 'testbed' (127.0.0.1)"),
        "{:?}",
        e.not_enforceable
    );
    let first = report.advice.first().expect("advice");
    assert_eq!(first.kind, "pass-not-enforceable");
    assert!(first.message.contains("--no-enforce"), "{}", first.message);
    assert!(!report.advice.iter().any(|a| a.kind == "not-enforced"));

    let out = call(&dir, "pass.check", json!({"target": "192.0.2.20:80"})).expect("check");
    assert_eq!(out.value["enforceable"], false);
    assert!(
        out.value["not_enforceable"][0]
            .as_str()
            .is_some_and(|r| r.contains("'testbed' (127.0.0.1)")),
        "{}",
        out.value
    );
    assert_eq!(out.advice[0].kind, "pass-not-enforceable");
    // A refused target carries it too.
    let err = call(&dir, "pass.check", json!({"target": "192.0.2.21:80"})).expect_err("refused");
    assert_eq!(err.advice()[0].kind, "pass-not-enforceable");

    // Without the loopback destination the pass can be enforced.
    let only_web = pass_text(
        "2020-01-01T00:00:00Z",
        "2099-01-01T00:00:00Z",
        "\n[[destination]]\nlabel = \"web\"\naddress = \"192.0.2.20\"\nprotocol = \"tcp\"\nports = 80\n",
        "",
    );
    let file = write_pass(tmp.path(), "web.pass.toml", &only_web);
    call(&dir, "pass.attach", json!({"file": file.to_string_lossy()})).expect("attach");
    let report = show_report(&dir, &|| Doctor::Passed);
    assert!(report.value.enforcement.enforceable);
    assert_eq!(
        report.value.enforcement.not_enforceable,
        Vec::<String>::new()
    );
    let out = call(&dir, "pass.check", json!({"target": "192.0.2.20:80"})).expect("check");
    assert_eq!(out.value["enforceable"], true);
}

#[test]
fn enforcement_codes_cover_every_reason() {
    let passed = || Doctor::Passed;
    let drops = Some(DropList {
        packets: 2,
        destinations: Vec::new(),
    });
    let facts = |on, has_pass, engine_running, linux| Facts {
        on,
        has_pass,
        engine_running,
        linux,
    };
    let on = enforcement(
        facts(true, true, true, true),
        &failing_doctor,
        drops.clone(),
        Vec::new(),
    );
    assert_eq!((on.on, on.code.as_str()), (true, "on"));
    assert!(on.enforceable);
    assert_eq!(on.last_drop_list, drops);
    let code = |has_pass, running, linux, doctor: &dyn Fn() -> Doctor| {
        let e = enforcement(
            facts(false, has_pass, running, linux),
            doctor,
            None,
            Vec::new(),
        );
        assert!(!e.on && !e.why.is_empty() && !e.playpen_enforces_names && e.enforceable);
        e.code
    };
    // bn-2803: a pass playpen refuses says so before anything else, and the
    // doctor is not asked.
    let boom = || -> Doctor { panic!("doctor must not be run") };
    let lo = enforcement(
        facts(false, true, false, true),
        &boom,
        None,
        vec!["destination 'testbed' (127.0.0.1) includes loopback addresses".to_owned()],
    );
    assert_eq!(lo.code, "not-enforceable");
    assert!(!lo.enforceable);
    assert!(
        lo.why.contains("'testbed' (127.0.0.1)") && lo.why.contains("--no-enforce"),
        "{}",
        lo.why
    );
    assert_eq!(code(false, true, true, &passed), "no-pass");
    assert_eq!(code(true, true, false, &passed), "not-linux");
    assert_eq!(
        code(true, true, true, &failing_doctor),
        "playpen-unavailable"
    );
    assert_eq!(code(true, true, true, &passed), "not-enforced");
    assert_eq!(code(true, false, true, &passed), "default-on");
    // The doctor is asked only when nothing else already says no.
    assert_eq!(code(false, false, true, &boom), "no-pass");
    assert_eq!(code(true, false, false, &boom), "not-linux");
}

#[test]
fn the_last_drop_list_is_read_with_the_launchers_parser() {
    let (_tmp, dir) = project();
    let project_dir = ProjectDir::new(&dir);
    let report = json!({"outcome": "ran", "playpen_exit_status": 0, "dropped": {"packets": 7, "destinations": [
        {"address": "104.20.23.154", "protocol": "tcp", "port": 8443, "packets": 3},
        {"address": "evil\u{1b}[31m", "protocol": "udp", "port": null, "packets": 4}
    ]}});
    let file = crate::enforce::report::last_report_path(&project_dir);
    fs::write(&file, serde_json::to_vec(&report).expect("json")).expect("write");
    let list = read_drop_list(&project_dir).expect("drop list");
    assert_eq!(list.packets, 7);
    assert_eq!(list.destinations.len(), 2);
    assert_eq!(list.destinations[0].port, Some(8443));
    assert!(!list.destinations[1].address.contains('\u{1b}'), "{list:?}");
    fs::write(&file, "not json").expect("write");
    assert_eq!(read_drop_list(&project_dir), None);
    fs::remove_file(&file).expect("rm");
    assert_eq!(read_drop_list(&project_dir), None);
}

#[test]
fn a_pass_with_control_characters_is_not_attached_and_its_text_is_escaped() {
    let (tmp, dir) = project();
    let text = open_pass("2099-01-01T00:00:00Z").replace("Owner Ltd", "Owner\\u001b[31m Ltd");
    let file = write_pass(tmp.path(), "e.pass.toml", &text);
    let before = config_text(&dir);
    let err = call(&dir, "pass.attach", json!({"file": file.to_string_lossy()})).expect_err("bad");
    assert_eq!(err.reason(), "pass-invalid");
    assert!(!err.message().contains('\u{1b}'), "{:?}", err.message());
    assert_eq!(config_text(&dir), before);
}

#[test]
fn the_gates_view_of_edits_is_reported_widening_waiting_and_narrowing_applied() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let clock = FixedClock::at(datetime!(2030-01-01 12:00 UTC));
    let file = write_pass(
        tmp.path(),
        "e.pass.toml",
        &pass_text(
            "2030-01-01T00:00:00Z",
            "2030-01-02T00:00:00Z",
            DESTINATIONS,
            "",
        ),
    );
    let gate = Gate::bound(
        hallpass::load(&file).expect("load"),
        GateSettings::default(),
        clock,
    );
    let view = |gate: &Gate| newer_pass(gate, &gate.status());
    assert_eq!(view(&gate), None);

    let edit = |text: &str| {
        write_pass(tmp.path(), "e.pass.toml", text);
        let _ = gate.recheck();
    };
    let base = pass_text(
        "2030-01-01T00:00:00Z",
        "2030-01-02T00:00:00Z",
        DESTINATIONS,
        "",
    );

    // A comment-only edit says nothing.
    edit(&format!("{base}\n# a comment\n"));
    assert_eq!(view(&gate), None);

    // A name added: waiting, and named.
    edit(&base.replace(
        "names = [\"app.example.test\",",
        "names = [\"new.example.test\", \"app.example.test\",",
    ));
    let newer = view(&gate).expect("waiting");
    assert!(newer.narrows.is_empty(), "{newer:?}");
    assert!(
        newer.widens.iter().any(|w| w.contains("new.example.test")),
        "{newer:?}"
    );

    // A name removed: applied, with nothing waiting.
    edit(&base.replace(", \"api.example.test\"", ""));
    let newer = view(&gate).expect("narrowed");
    assert!(
        newer.widens.is_empty() && newer.narrows.len() == 1,
        "{newer:?}"
    );
    assert!(
        newer_text(&newer).contains("in force from the next request"),
        "{}",
        newer_text(&newer)
    );
}

// ---- check -------------------------------------------------------------------

fn name(text: &str) -> CanonicalName {
    match canonicalize_authority(text.as_bytes()) {
        Ok(WireHost::Name(n)) => n,
        other => panic!("{text}: {other:?}"),
    }
}

fn loaded(tmp: &Path, from: &str, until: &str) -> hallpass::LoadedPass {
    let file = write_pass(
        tmp,
        "check.pass.toml",
        &pass_text(from, until, DESTINATIONS, ""),
    );
    hallpass::load(&file).expect("load")
}

fn pins() -> PinTable {
    [
        ("app.example.test", "192.0.2.10"),
        ("api.example.test", "192.0.2.10"),
        ("other.example.test", "192.0.2.10"),
        ("xn--bcher-kva.test", "192.0.2.10"),
        ("wrong.example.test", "192.0.2.99"),
    ]
    .into_iter()
    .map(|(n, a)| (n.to_owned(), vec![a.parse().expect("ip")]))
    .collect()
}

fn lookup(asked: &str) -> Result<Vec<IpAddr>, ResolveError> {
    match asked {
        "sys.example.test" => Ok(vec!["192.0.2.20".parse().expect("ip")]),
        other => Err(ResolveError::NoSuchName {
            name: other.to_owned(),
        }),
    }
}

fn check_args(target: &str) -> PassCheckArgs {
    PassCheckArgs {
        target: target.to_owned(),
    }
}

/// `(target, the name the gate is asked with, the address, the port,
/// expected: Ok(destination) or Err(code))`.
type Row = (
    &'static str,
    Option<&'static str>,
    &'static str,
    u16,
    Result<&'static str, &'static str>,
);

const ROWS: &[Row] = &[
    (
        "app.example.test:443",
        Some("app.example.test"),
        "192.0.2.10",
        443,
        Ok("app"),
    ),
    (
        "https://app.example.test/login?x=1",
        Some("app.example.test"),
        "192.0.2.10",
        443,
        Ok("app"),
    ),
    // Upper case, a trailing dot and an internationalized spelling are the
    // gate's own reading.
    (
        "https://APP.Example.TEST./x",
        Some("app.example.test"),
        "192.0.2.10",
        443,
        Ok("app"),
    ),
    (
        "https://bücher.test",
        Some("xn--bcher-kva.test"),
        "192.0.2.10",
        443,
        Ok("app"),
    ),
    (
        "https://BÜCHER.test.:443",
        Some("xn--bcher-kva.test"),
        "192.0.2.10",
        443,
        Ok("app"),
    ),
    // The address alone, on a destination that lists names.
    (
        "192.0.2.10:443",
        None,
        "192.0.2.10",
        443,
        Err("name-required"),
    ),
    ("192.0.2.20:80", None, "192.0.2.20", 80, Ok("plain")),
    ("http://192.0.2.20", None, "192.0.2.20", 80, Ok("plain")),
    (
        "[::ffff:192.0.2.20]:80",
        None,
        "192.0.2.20",
        80,
        Ok("plain"),
    ),
    (
        "sys.example.test:81",
        Some("sys.example.test"),
        "192.0.2.20",
        81,
        Ok("plain"),
    ),
    // Refusals: wrong port, unlisted address, unlisted name.
    (
        "192.0.2.20:82",
        None,
        "192.0.2.20",
        82,
        Err("port-not-listed"),
    ),
    (
        "app.example.test:8443",
        Some("app.example.test"),
        "192.0.2.10",
        8443,
        Err("port-not-listed"),
    ),
    (
        "192.0.2.99:443",
        None,
        "192.0.2.99",
        443,
        Err("address-not-listed"),
    ),
    (
        "wrong.example.test:443",
        Some("wrong.example.test"),
        "192.0.2.99",
        443,
        Err("address-not-listed"),
    ),
    (
        "other.example.test:443",
        Some("other.example.test"),
        "192.0.2.10",
        443,
        Err("name-not-listed"),
    ),
];

/// What the gate itself says for a row, through the connector's `Admit`.
fn gate_says(gate: &Gate, row: &Row) -> Admission {
    let (_, asked, ip, port, _) = row;
    let name = asked.map(name);
    gate.admit(&Candidate {
        addr: SocketAddr::new(ip.parse().expect("ip"), *port),
        name: name.as_ref(),
        source: CandidateSource::Pinned,
        request: None,
    })
}

#[test]
fn check_gives_the_gates_answer_for_every_spelling() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let clock = FixedClock::at(datetime!(2030-01-01 12:00 UTC));
    let pass = loaded(tmp.path(), "2030-01-01T00:00:00Z", "2030-01-02T00:00:00Z");
    let settings = GateSettings::default();
    let real = Gate::bound(pass.clone(), settings, clock.clone());
    let asked = Gate::bound(pass, settings, clock);
    for row in ROWS {
        let (target, _, _, _, expected) = row;
        let answer = check_with(&asked, &pins(), &lookup, &check_args(target));
        match (expected, &answer, gate_says(&real, row)) {
            (Ok(label), Ok(reply), Admission::Allow { destination }) => {
                assert_eq!(destination.as_deref(), Some(*label), "{target}");
                let v = &reply.value;
                assert_eq!(v.verdict, "allowed", "{target}");
                assert_eq!(v.addresses.len(), 1, "{target}");
                assert_eq!(
                    v.addresses[0].destination.as_deref(),
                    Some(*label),
                    "{target}"
                );
            }
            (
                Err(code),
                Err(error),
                Admission::Refuse {
                    code: real_code,
                    message,
                },
            ) => {
                assert_eq!(&real_code, code, "{target}: the gate");
                assert_eq!(error.reason(), *code, "{target}: check");
                assert_eq!(error.exit(), Exit::Refused, "{target}");
                // hallpass's message, the address and the fix are in the answer.
                assert!(
                    error.message().contains(&message_core(&message)),
                    "{target}: {}",
                    error.message()
                );
                assert!(error.fix().is_some(), "{target}");
            }
            (expected, answer, admission) => {
                panic!("{target}: expected {expected:?}, check {answer:?}, gate {admission:?}")
            }
        }
    }
}

/// bn-nto: the verdict is the name's, and a typed spelling the gate would
/// refuse on the wire (`name-not-canonical`, a destination that lists names)
/// is a warning naming the canonical spelling.
#[test]
fn check_warns_when_the_typed_spelling_would_be_refused_on_the_wire() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let clock = FixedClock::at(datetime!(2030-01-01 12:00 UTC));
    let pass = loaded(tmp.path(), "2030-01-01T00:00:00Z", "2030-01-02T00:00:00Z");
    let gate = Gate::bound(pass, GateSettings::default(), clock);
    let warned = |target: &str| {
        let reply = check_with(&gate, &pins(), &lookup, &check_args(target)).expect(target);
        assert_eq!(reply.value.verdict, "allowed", "{target}");
        reply
            .advice
            .iter()
            .find(|a| a.kind == "name-not-canonical")
            .map(|a| a.message.clone())
    };
    let dot = warned("https://APP.Example.TEST./x").expect("trailing dot warned");
    assert!(dot.contains("`app.example.test`"), "{dot}");
    let idn = warned("https://bücher.test").expect("unicode warned");
    assert!(idn.contains("`xn--bcher-kva.test`"), "{idn}");
    assert_eq!(warned("https://APP.example.test/x"), None);
    assert_eq!(warned("https://xn--bcher-kva.test"), None);
    // A destination with no names: nothing to warn about.
    assert_eq!(warned("sys.example.test.:81"), None);
}

/// The part of the gate's one-line message after the fix is cut off.
fn message_core(message: &str) -> String {
    message
        .split_once("; fix: ")
        .map_or(message, |(head, _)| head)
        .to_owned()
}

#[test]
fn a_refusal_names_the_address_the_rule_and_the_fix() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let clock = FixedClock::at(datetime!(2030-01-01 12:00 UTC));
    let pass = loaded(tmp.path(), "2030-01-01T00:00:00Z", "2030-01-02T00:00:00Z");
    let gate = Gate::bound(pass, GateSettings::default(), clock);
    let err = check_with(&gate, &pins(), &lookup, &check_args("192.0.2.99:443")).expect_err("no");
    assert_eq!(err.reason(), "address-not-listed");
    assert!(
        err.message()
            .contains("192.0.2.99:443 refused (address-not-listed)"),
        "{}",
        err.message()
    );
    let err = check_with(
        &gate,
        &pins(),
        &lookup,
        &check_args("other.example.test:443"),
    )
    .expect_err("no");
    assert_eq!(err.reason(), "name-not-listed");
    assert!(
        err.message()
            .contains("192.0.2.10:443 for other.example.test refused"),
        "{}",
        err.message()
    );
    assert!(
        err.message().contains("resolved by pinned"),
        "{}",
        err.message()
    );
}

#[test]
fn an_expired_window_refuses_by_the_injected_clock() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let clock = FixedClock::at(datetime!(2030-01-01 12:00 UTC));
    let pass = loaded(tmp.path(), "2030-01-01T00:00:00Z", "2030-01-02T00:00:00Z");
    let gate = Gate::bound(pass, GateSettings::default(), clock.clone());
    let args = check_args("https://app.example.test");
    assert!(check_with(&gate, &pins(), &lookup, &args).is_ok());

    clock.set(datetime!(2030-01-03 00:00 UTC));
    let err = check_with(&gate, &pins(), &lookup, &args).expect_err("expired");
    assert_eq!((err.exit(), err.reason()), (Exit::Refused, "expired"));

    // The end of the window latched a stop in that gate (D4); a fresh gate
    // reads the clock again.
    clock.set(datetime!(2029-12-31 00:00 UTC));
    let pass = loaded(tmp.path(), "2030-01-01T00:00:00Z", "2030-01-02T00:00:00Z");
    let early = Gate::bound(pass, GateSettings::default(), clock);
    let err = check_with(&early, &pins(), &lookup, &args).expect_err("not yet");
    assert_eq!(err.reason(), "not-yet-valid");
}

#[test]
fn some_refused_addresses_are_skipped_as_the_connector_does() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let clock = FixedClock::at(datetime!(2030-01-01 12:00 UTC));
    let pass = loaded(tmp.path(), "2030-01-01T00:00:00Z", "2030-01-02T00:00:00Z");
    let gate = Gate::bound(pass, GateSettings::default(), clock);
    let both = |asked: &str| -> Result<Vec<IpAddr>, ResolveError> {
        let _ = asked;
        Ok(vec![
            "192.0.2.99".parse().expect("ip"),
            "192.0.2.20".parse().expect("ip"),
        ])
    };
    let reply = check_with(
        &gate,
        &PinTable::new(),
        &both,
        &check_args("multi.example.test:80"),
    )
    .expect("one address is allowed");
    let v = &reply.value;
    assert_eq!(v.resolved_by, "system");
    assert_eq!(
        v.addresses.iter().map(|a| a.allowed).collect::<Vec<_>>(),
        [false, true]
    );
    assert!(
        reply
            .advice
            .iter()
            .any(|a| a.kind == "some-addresses-refused")
    );
}

#[test]
fn an_unpinned_name_that_does_not_resolve_says_to_pin_it() {
    let gate = Gate::unbound(
        GateSettings::default(),
        FixedClock::at(datetime!(2030-01-01 12:00 UTC)),
    );
    let err = check_with(
        &gate,
        &PinTable::new(),
        &lookup,
        &check_args("nowhere.example.test:443"),
    )
    .expect_err("no such name");
    assert_eq!((err.exit(), err.reason()), (Exit::System, "name-not-found"));
    assert_eq!(
        err.fix(),
        Some("teapot hosts add nowhere.example.test=ADDR")
    );
}

#[test]
fn with_no_pass_the_gate_allows_and_says_unbound() {
    let gate = Gate::unbound(
        GateSettings::default(),
        FixedClock::at(datetime!(2030-01-01 12:00 UTC)),
    );
    let reply = check_with(
        &gate,
        &PinTable::new(),
        &lookup,
        &check_args("192.0.2.1:22"),
    )
    .expect("unbound allows");
    assert_eq!(reply.value.verdict, "unbound");
    let required = GateSettings {
        required: true,
        ..GateSettings::default()
    };
    let gate = Gate::unbound(required, FixedClock::at(datetime!(2030-01-01 12:00 UTC)));
    let err = check_with(
        &gate,
        &PinTable::new(),
        &lookup,
        &check_args("192.0.2.1:22"),
    )
    .expect_err("required");
    assert_eq!((err.exit(), err.reason()), (Exit::Refused, "pass-required"));
}

#[test]
fn a_check_never_counts_as_a_refusal_in_the_live_gate() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let clock = FixedClock::at(datetime!(2030-01-01 12:00 UTC));
    let pass = loaded(tmp.path(), "2030-01-01T00:00:00Z", "2030-01-02T00:00:00Z");
    let gate = Gate::bound(pass, GateSettings::default(), clock);
    assert!(check_with(&gate, &pins(), &lookup, &check_args("192.0.2.99:443")).is_err());
    assert!(check_with(&gate, &pins(), &lookup, &check_args("192.0.2.20:80")).is_ok());
    let status = gate.status();
    assert_eq!(
        (status.refusals_total, status.questions, status.off_pass),
        (0, 0, 0)
    );
}

#[test]
fn a_check_follows_a_narrowing_edit_the_gate_applied() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let clock = FixedClock::at(datetime!(2030-01-01 12:00 UTC));
    let base = pass_text(
        "2030-01-01T00:00:00Z",
        "2030-01-02T00:00:00Z",
        DESTINATIONS,
        "",
    );
    let file = write_pass(tmp.path(), "e.pass.toml", &base);
    let gate = Gate::bound(
        hallpass::load(&file).expect("load"),
        GateSettings::default(),
        clock,
    );
    let args = check_args("api.example.test:443");
    assert!(check_with(&gate, &pins(), &lookup, &args).is_ok());
    write_pass(
        tmp.path(),
        "e.pass.toml",
        &base.replace(", \"api.example.test\"", ""),
    );
    let _ = gate.recheck();
    let err = check_with(&gate, &pins(), &lookup, &args).expect_err("narrowed");
    assert_eq!(err.reason(), "name-not-listed");
}

#[test]
fn targets_are_read_strictly() {
    let ok = |text: &str| parse_target(text).expect(text);
    assert_eq!(
        ok("a.test:8080"),
        Target {
            host: "a.test".into(),
            port: 8080
        }
    );
    assert_eq!(
        ok("https://a.test"),
        Target {
            host: "a.test".into(),
            port: 443
        }
    );
    assert_eq!(
        ok("HTTP://a.test/x"),
        Target {
            host: "a.test".into(),
            port: 80
        }
    );
    assert_eq!(
        ok("wss://a.test:9443/ws"),
        Target {
            host: "a.test".into(),
            port: 9443
        }
    );
    assert_eq!(
        ok("[2001:db8::1]:8443"),
        Target {
            host: "2001:db8::1".into(),
            port: 8443
        }
    );
    assert_eq!(
        ok("https://[2001:db8::1]/"),
        Target {
            host: "2001:db8::1".into(),
            port: 443
        }
    );
    for bad in [
        "",
        "a.test",
        "a.test:0",
        "a.test:99999",
        "a.test:http",
        "ftp://a.test",
        "https://user@a.test",
        "2001:db8::1",
        "[2001:db8::1",
        "[2001:db8::1]x",
        "[2001:db8::1]:",
    ] {
        let err = parse_target(bad).expect_err(bad);
        assert_eq!(
            (err.exit(), err.reason()),
            (Exit::Usage, "invalid-target"),
            "{bad}"
        );
    }
    // A host the gate would not read is refused with the reader's reason.
    let gate = Gate::unbound(
        GateSettings::default(),
        FixedClock::at(datetime!(2030-01-01 12:00 UTC)),
    );
    for bad in [
        "*.a.test:443",
        "a b.test:443",
        "a..test:443",
        "a.test..:443",
    ] {
        let err = check_with(&gate, &PinTable::new(), &lookup, &check_args(bad)).expect_err(bad);
        assert_eq!(err.reason(), "invalid-target", "{bad}");
    }
}

#[test]
fn check_through_the_registry_refuses_with_exit_4() {
    let (tmp, dir) = project();
    let file = write_pass(
        tmp.path(),
        "e.pass.toml",
        &open_pass("2099-01-01T00:00:00Z"),
    );
    call(&dir, "pass.attach", json!({"file": file.to_string_lossy()})).expect("attach");
    let err: CommandError =
        call(&dir, "pass.check", json!({"target": "192.0.2.99:443"})).expect_err("refused");
    assert_eq!(
        (err.exit(), err.reason()),
        (Exit::Refused, "address-not-listed")
    );
    assert!(
        err.message().contains("192.0.2.99:443"),
        "{}",
        err.message()
    );
    let ok = call(&dir, "pass.check", json!({"target": "192.0.2.20:80"})).expect("allowed");
    assert_eq!(ok.value["verdict"], "allowed");
    assert_eq!(ok.value["addresses"][0]["destination"], "plain");
}
