//! bn-2pp: a pass, its ledger and its state that teapot wrote through
//! hallpass 0.2.0 in earlier runs are read by a later run with the expected
//! results: the same remaining units, the same refusals, and a new block
//! drawn onto the ledger. hallpass 0.2.0 keeps one state file per pass,
//! `<pass id>.state`, beside `<pass id>.lock`.
//!
//! State written by the vendored hallpass before 0.2.0 (`<pass id>.witness`
//! and its sibling files) is not read: owner decision 2026-11-30, when
//! teapot had no users yet (notes/hallpass-api.md). A ledger with entries
//! and no state file here is refused, and teapot names the hallpass step
//! (`hallpass ledger adopt`), tested below.
//!
//! hallpass's state file records the pass file's path and inode, so the
//! earlier runs are made in each test rather than kept as fixtures.

use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use asupersync::Cx;
use hallpass::{Charge, SpendRequest, StateDir};
use teapot_api::registry::{ErrorClass, Failure};
use teapot_engine::allocator::{
    AllocError, Allocator, COUNTER, Draw, SpendOn, Spender, StateDirSpender,
};
use teapot_engine::clock::SharedClock;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::runtime::{self, RuntimeSettings};
use teapot_engine::stop::StopController;
use teapot_lab::clock::ManualClock;
use time::macros::datetime;

/// The pass file name; the ledger is this plus `.ledger`.
const PASS: &str = "compat.pass.toml";
/// The pass id, so the state is `state/hallpass/compat-1.state`.
const PASS_ID: &str = "compat-1";
/// A pass hallpass refuses to load (a duplicate label).
const INVALID: &str = "invalid.pass.toml";

/// The pass the earlier runs spend against.
const PASS_TEXT: &str = r#"format = 1
id = "compat-1"
name = "hallpass on-disk compatibility"

[approval]
owner = "Owner"
reference = "fixture"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-02T00:00:00Z"
revoked = false

[[destination]]
label = "sink"
address = "192.0.2.20"
protocol = "tcp"
ports = [81]

[[destination]]
label = "named"
address = "192.0.2.30"
protocol = "tcp"
ports = [443]
names = ["app.example.test"]

[ceilings]
requests = 100
"#;

const INVALID_TEXT: &str = r#"format = 1
id = "compat-invalid"
name = "a pass with a duplicate label"

[approval]
owner = "Owner"
reference = "fixture"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-02T00:00:00Z"
revoked = false

[[destination]]
label = "sink"
address = "192.0.2.20"
protocol = "tcp"
ports = [81]

[[destination]]
label = "sink"
address = "192.0.2.21"
protocol = "tcp"
ports = [81]
"#;

fn inside() -> SharedClock {
    ManualClock::new(datetime!(2030-01-01 00:00:00 UTC)).shared()
}

fn after() -> SharedClock {
    ManualClock::new(datetime!(2030-01-03 00:00:00 UTC)).shared()
}

fn private_file(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).expect("write");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

fn private_dir(path: &Path) {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .expect("mkdir");
}

fn gate(pass: &Path, clock: SharedClock) -> Gate {
    load::open(
        Some(&PassLocation {
            path: pass.to_path_buf(),
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: false,
        },
        clock,
    )
}

/// Polls a caller-mode reservation, which never waits.
fn now<F: std::future::Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("a caller-mode reservation waited"),
    }
}

fn with_cx<T>(f: impl FnOnce(&Cx) -> T) -> T {
    let rt = runtime::build(RuntimeSettings::new(1)).expect("runtime");
    rt.runtime.block_on(async move {
        let cx = Cx::current().expect("cx");
        f(&cx)
    })
}

/// One teapot run on the pass at `pass`: an allocator over a gate loaded
/// from it, spending with `spender` on the caller.
struct Run {
    allocator: Allocator,
    _gate: Gate,
}

impl Run {
    fn new(pass: &Path, state: &StateDir) -> Self {
        let clock = inside();
        let gate = gate(pass, clock.clone());
        let stop = StopController::new(gate.clone(), clock.clone());
        let spender: std::sync::Arc<dyn Spender> =
            std::sync::Arc::new(StateDirSpender(state.clone()));
        let allocator = Allocator::with(&gate, &stop, &clock, spender, SpendOn::Caller);
        Self {
            allocator,
            _gate: gate,
        }
    }
}

/// Replaces every whitespace-separated word that is an absolute path (the
/// test's temporary directories differ per run) with `<path>`.
fn without_paths(text: &str) -> String {
    text.split(' ')
        .map(|word| {
            if word.starts_with('/') || word.starts_with("'/") {
                let tail: String = word
                    .chars()
                    .rev()
                    .take_while(|c| matches!(c, '.' | ',' | ';' | ':' | ')'))
                    .collect();
                format!("<path>{}", tail.chars().rev().collect::<String>())
            } else {
                word.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Earlier teapot runs on a new pass in `dir`, through hallpass 0.2.0: one
/// run reserves 1 unit then 12 (two blocks), another tool spends 5 outside
/// teapot's allocator, and a second run reserves 3. Returns the pass path
/// and the state directory.
fn earlier_runs(dir: &Path) -> (PathBuf, StateDir) {
    let pass = dir.join(PASS);
    private_file(&pass, PASS_TEXT.as_bytes());
    private_file(&dir.join(INVALID), INVALID_TEXT.as_bytes());
    let state_dir = dir.join("state").join("hallpass");
    private_dir(&state_dir);
    let state = StateDir::new(state_dir);
    with_cx(|cx| {
        let first = Run::new(&pass, &state);
        drop(now(first.allocator.reserve(cx, Draw::units(1))).expect("1"));
        drop(now(first.allocator.reserve(cx, Draw::units(12))).expect("12"));
        let outside = StateDirSpender(state.clone())
            .spend(
                &pass,
                &SpendRequest::new(Charge::new(COUNTER, 5)).note("an earlier run"),
                inside().now_utc(),
            )
            .expect("spend");
        assert!(outside.refusal.is_none(), "{outside:?}");
        let second = Run::new(&pass, &state);
        drop(now(second.allocator.reserve(cx, Draw::units(3))).expect("3"));
    });
    (pass, state)
}

/// What teapot observes of the pass, ledger and state the earlier runs
/// left, one `key = value` line each. Spends onto the ledger (last).
fn observe(dir: &Path, pass: &Path, state: &StateDir) -> Vec<String> {
    let mut out = Vec::new();
    let mut line = |key: &str, value: String| out.push(format!("{key} = {value}"));

    let loaded = hallpass::load(pass).expect("the pass loads");
    line(
        "tally.spent",
        teapot_lab::ledger::spent(pass, COUNTER)
            .expect("the ledger reads")
            .to_string(),
    );

    // The pass gate, as originated traffic with no name.
    let ask =
        |gate: &Gate, addr: &str| match gate.check_address(addr.parse().expect("addr"), None, None)
        {
            Ok(label) => format!("allowed {label:?}"),
            Err(r) => format!(
                "refused {} | {} | {}",
                r.code.as_str(),
                r.message,
                r.fix.as_deref().unwrap_or("-")
            ),
        };
    let open = gate(pass, inside());
    for addr in [
        "192.0.2.20:81",
        "192.0.2.21:81",
        "192.0.2.20:82",
        "192.0.2.30:443",
    ] {
        line(&format!("gate.{addr}"), ask(&open, addr));
    }
    line(
        "gate.expired.192.0.2.20:81",
        ask(&gate(pass, after()), "192.0.2.20:81"),
    );
    line(
        "gate.invalid.192.0.2.20:81",
        without_paths(&ask(&gate(&dir.join(INVALID), inside()), "192.0.2.20:81")),
    );

    with_cx(|cx| {
        let run = Run::new(pass, state);
        let left = run.allocator.left().expect("metered");
        line("allocator.left", left.to_string());
        let over = now(run.allocator.reserve(cx, Draw::units(left + 1)))
            .expect_err("more than is left must be refused");
        line(
            "allocator.over",
            format!("{:?} | {} | {}", over.class(), over.reason(), over),
        );

        // The spender directly, as the allocator calls it, past the ceiling.
        let refused = StateDirSpender(state.clone())
            .spend(
                pass,
                &SpendRequest::new(Charge::new(COUNTER, left + 1))
                    .note(teapot_engine::allocator::NOTE)
                    .digest(loaded.digest),
                inside().now_utc(),
            )
            .expect("a sure decision");
        let refusal = refused.refusal.as_ref().expect("refused");
        let charge = &refused.charges[0];
        line(
            "spend.over",
            format!(
                "{} | {} | spent {} of {:?}",
                refusal.code.as_str(),
                refusal.message,
                charge.spent,
                charge.total
            ),
        );
        for warning in &refused.warnings {
            line("spend.over.warning", without_paths(warning));
        }

        // A new block onto the earlier runs' ledger, then its own tally.
        let units = now(run.allocator.reserve(cx, Draw::units(1))).expect("one unit");
        drop(units);
        line(
            "allocator.after_draw.left",
            format!("{:?}", run.allocator.left()),
        );
    });
    line(
        "tally.after_draw.spent",
        teapot_lab::ledger::spent(pass, COUNTER)
            .expect("the ledger still reads")
            .to_string(),
    );
    out
}

/// The names in the state directory, sorted.
fn state_files(state: &StateDir) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(state.path().expect("a state directory"))
        .expect("read state")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

#[test]
fn a_later_run_reads_the_pass_ledger_and_state_of_earlier_runs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (pass, state) = earlier_runs(dir.path());
    assert_eq!(
        state_files(&state),
        [format!("{PASS_ID}.lock"), format!("{PASS_ID}.state")],
        "hallpass 0.2.0 keeps one state file per pass"
    );
    let before = std::fs::read_to_string(hallpass::ledger_path(&pass)).expect("ledger");

    let got = observe(dir.path(), &pass, &state);
    let expected: Vec<String> = EXPECTED.lines().map(str::to_owned).collect();
    assert_eq!(got, expected, "observed (left) against expected (right)");

    // The block this run drew is a plain spend line with the keys of the
    // block lines the earlier runs wrote (not a versioned debit), and the
    // earlier lines are kept.
    let keys = |line: &str| -> Vec<String> {
        let value: serde_json::Value = serde_json::from_str(line).expect("a JSON line");
        let mut keys: Vec<String> = value
            .as_object()
            .expect("an object")
            .keys()
            .cloned()
            .collect();
        keys.sort();
        keys
    };
    let after = std::fs::read_to_string(hallpass::ledger_path(&pass)).expect("ledger");
    let old_lines: Vec<&str> = before.lines().collect();
    let new_lines: Vec<&str> = after.lines().collect();
    assert_eq!(
        new_lines[..old_lines.len()],
        old_lines[..],
        "the earlier lines are kept"
    );
    assert_eq!(new_lines.len(), old_lines.len() + 1, "one block drawn");
    assert_eq!(
        keys(new_lines[old_lines.len()]),
        keys(old_lines[old_lines.len() - 1])
    );
    assert_eq!(
        state_files(&state),
        [format!("{PASS_ID}.lock"), format!("{PASS_ID}.state")]
    );
}

/// What [`observe`] sees after [`earlier_runs`]: 10 + 9 + 5 + 7 = 31 spent
/// (two blocks of the first run, the outside spend, the second run's block).
const EXPECTED: &str = "\
tally.spent = 31
gate.192.0.2.20:81 = allowed Some(\"sink\")
gate.192.0.2.21:81 = refused address-not-listed | 192.0.2.21 is not in any destination of this pass; do not touch it. If the owner approved it, they must add it to the pass in writing | if the owner approved it, they add it to the pass in writing; then start teapot again (`teapot pass check` explains a refusal)
gate.192.0.2.20:82 = refused port-not-listed | 192.0.2.20 is listed only as sink (tcp 81), not for tcp port 82; do not touch it. If the owner approved it, they must add it to the pass in writing | if the owner approved it, they add it to the pass in writing; then start teapot again (`teapot pass check` explains a refusal)
gate.192.0.2.30:443 = refused name-required | 192.0.2.30:443/tcp is approved only for named hosts: named (app.example.test). Ask again with the host name the request will carry, and send only that name | address the host by one of the destination's listed names, not by its IP address
gate.expired.192.0.2.20:81 = refused expired | the approval window has ended (valid until 2030-01-02T00:00:00Z); ask the owner for a new written approval and record its window in the pass | the owner gives a new written approval; attach it with `teapot pass attach FILE` and start teapot again
gate.invalid.192.0.2.20:81 = refused pass-invalid | the pass permits nothing until this is fixed: <path> is not a valid pass (1 problem(s)); fix each one, then run `hallpass check` | fix the pass (`hallpass check --pass FILE` lists each problem), then `teapot resume`
allocator.left = 69
allocator.over = Refused | ceiling-reached | spending 70 requests would exceed the ceiling: 31 of 100 already spent, 69 left; stop, or ask the owner to raise the ceiling in writing. Nothing was recorded
spend.over = ceiling-reached | spending 70 requests would exceed the ceiling: 31 of 100 already spent, 69 left; stop, or ask the owner to raise the ceiling in writing. Nothing was recorded | spent 31 of Some(100)
allocator.after_draw.left = Some(69)
tally.after_draw.spent = 37
";

/// A ledger whose state file is not in this state directory (a ledger
/// written by another account, a copy, or state from the hallpass before
/// 0.2.0) is refused before anything is recorded. teapot says why in
/// hallpass's words and names the hallpass step, which teapot never takes
/// itself: `hallpass ledger adopt` (the hallpass command line).
#[test]
fn a_ledger_without_its_state_here_names_the_hallpass_adopt_step() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (pass, _state) = earlier_runs(dir.path());
    let ledger = std::fs::read(hallpass::ledger_path(&pass)).expect("ledger");
    let elsewhere = dir.path().join("other-state").join("hallpass");
    private_dir(&elsewhere);
    let elsewhere = StateDir::new(elsewhere);

    let refused = with_cx(|cx| {
        let run = Run::new(&pass, &elsewhere);
        now(run.allocator.reserve(cx, Draw::one())).expect_err("refused")
    });
    assert!(
        matches!(refused, AllocError::LedgerRecovery { .. }),
        "{refused:?}"
    );
    assert_eq!(refused.class(), ErrorClass::System);
    assert_eq!(refused.reason(), "spend-failed");
    let message = refused.to_string();
    assert!(
        message.starts_with("the request ceiling could not be checked, so nothing was sent"),
        "{message}"
    );
    assert!(
        message.contains("but no witness in this state directory"),
        "hallpass's reason: {message}"
    );
    let fix = refused.fix().expect("a fix");
    assert_eq!(
        fix.as_str(),
        format!("hallpass ledger adopt --pass {} --preview", pass.display())
    );
    assert_eq!(
        std::fs::read(hallpass::ledger_path(&pass)).expect("ledger"),
        ledger,
        "nothing was recorded"
    );
    assert!(
        !state_files(&elsewhere).contains(&format!("{PASS_ID}.state")),
        "no state was started for the refused ledger"
    );
}

/// hallpass 0.2 lets a pass require a target on every debit
/// (`require_target_v1`, a key 0.1 refused as unknown). teapot spends blocks
/// with no target, so under such a pass every metered request is refused and
/// nothing is recorded: it fails closed (notes/hallpass-api.md).
#[test]
fn a_pass_that_requires_a_target_refuses_every_block_spend() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pass = dir.path().join(PASS);
    private_file(
        &pass,
        PASS_TEXT
            .replace(
                "name = \"hallpass on-disk compatibility\"\n",
                "name = \"hallpass on-disk compatibility\"\nrequire_target_v1 = true\n",
            )
            .as_bytes(),
    );
    let state = StateDir::new(dir.path().join("state").join("hallpass"));
    let refused = with_cx(|cx| {
        let run = Run::new(&pass, &state);
        now(run.allocator.reserve(cx, Draw::one())).expect_err("refused")
    });
    assert_eq!(refused.class(), teapot_api::registry::ErrorClass::Refused);
    assert!(
        refused.to_string().contains("Nothing was recorded"),
        "{refused}"
    );
    assert!(refused.to_string().contains("target"), "{refused}");
    assert_eq!(teapot_lab::ledger::spent(&pass, COUNTER), Some(0));
}
