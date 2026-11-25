//! bn-rf42: a pass file, its ledger and its witness written by teapot under
//! the hallpass snapshot df90119 are read by the current build with the same
//! results: the same remaining units, the same refusals, and a new block
//! drawn onto the old ledger.
//!
//! The fixtures in `tests/fixtures/hallpass-df90119/` were made by
//! [`write_df90119_fixtures`] while `vendor/hallpass` was still df90119,
//! through teapot's own allocator (`Allocator::with` and
//! [`StateDirSpender`]): two runs drawing blocks plus one direct spend. The
//! same function then copied them into a new directory and wrote what that
//! build observed ([`observe`]) to `expected.txt`.
//! [`a_df90119_pass_and_ledger_read_the_same_under_this_build`] copies them
//! into a new directory and requires the same observations line by line.
//!
//! At df90119 the generator built its `SpendRequest`s as struct literals; it
//! now uses `SpendRequest::new` with the same values, which is the only
//! change since it ran. Do not regenerate the fixtures with a later snapshot:
//! their point is that an older build wrote them. A difference is either a hallpass change that is
//! named in notes/hallpass-api.md, or an on-disk incompatibility to report.

use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use asupersync::Cx;
use hallpass::StateDir;
use teapot_api::registry::Failure;
use teapot_engine::allocator::{Allocator, COUNTER, Draw, SpendOn, Spender, StateDirSpender};
use teapot_engine::clock::SharedClock;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::runtime::{self, RuntimeSettings};
use teapot_engine::stop::StopController;
use teapot_lab::clock::ManualClock;
use time::macros::datetime;

/// The fixture directory.
const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/hallpass-df90119"
);
/// The pass file name; the ledger is this plus `.ledger`.
const PASS: &str = "compat.pass.toml";
/// The pass id, so the witness is `state/hallpass/compat-1.witness`.
const PASS_ID: &str = "compat-1";
/// A pass hallpass refuses to load (a duplicate label).
const INVALID: &str = "invalid.pass.toml";

/// The pass the fixture ledger spends against.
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
            if word.starts_with('/') {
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

/// Copies the fixtures from `from` into `dir` with the modes hallpass
/// requires (git keeps none of them), and returns the pass path and the
/// state directory.
fn install(from: &Path, dir: &Path) -> (PathBuf, StateDir) {
    let pass = dir.join(PASS);
    for name in [PASS, &format!("{PASS}.ledger"), INVALID] {
        private_file(
            &dir.join(name),
            &std::fs::read(from.join(name)).expect("read fixture"),
        );
    }
    let state = dir.join("state").join("hallpass");
    private_dir(&state);
    let witness = format!("{PASS_ID}.witness");
    private_file(
        &state.join(&witness),
        &std::fs::read(from.join("state").join("hallpass").join(&witness)).expect("witness"),
    );
    (pass, StateDir::new(state))
}

/// What teapot observes of the installed fixtures, one `key = value` line
/// each. Spends onto the ledger (last), so run it on a copy.
fn observe(dir: &Path, pass: &Path, state: &StateDir) -> Vec<String> {
    let mut out = Vec::new();
    let mut line = |key: &str, value: String| out.push(format!("{key} = {value}"));

    let loaded = hallpass::load(pass).expect("the fixture pass loads");
    line("load.digest", loaded.digest.to_string());
    let tally = hallpass::tally(&loaded).expect("the fixture ledger reads");
    line("tally.spent", tally.spent(COUNTER).to_string());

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
                &{
                    let mut request = hallpass::SpendRequest::new(COUNTER, left + 1);
                    request.note = Some(teapot_engine::allocator::NOTE);
                    request.expect_digest = Some(loaded.digest);
                    request
                },
                inside().now_utc(),
            )
            .expect("a sure decision");
        let refusal = refused.refusal.as_ref().expect("refused");
        line(
            "spend.over",
            format!(
                "{} | {} | spent {} of {:?}",
                refusal.code.as_str(),
                refusal.message,
                refused.spent,
                refused.total
            ),
        );
        for warning in &refused.warnings {
            line("spend.over.warning", without_paths(warning));
        }

        // A new block onto the old ledger, then the ledger's own tally.
        let units = now(run.allocator.reserve(cx, Draw::units(1))).expect("one unit");
        drop(units);
        line(
            "allocator.after_draw.left",
            format!("{:?}", run.allocator.left()),
        );
    });
    let after = hallpass::load(pass).expect("load");
    line(
        "tally.after_draw.spent",
        hallpass::tally(&after)
            .expect("the ledger still reads")
            .spent(COUNTER)
            .to_string(),
    );
    out
}

#[test]
fn a_df90119_pass_and_ledger_read_the_same_under_this_build() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (pass, state) = install(Path::new(FIXTURES), dir.path());
    let got = observe(dir.path(), &pass, &state);
    let expected =
        std::fs::read_to_string(Path::new(FIXTURES).join("expected.txt")).expect("expected.txt");
    let expected: Vec<&str> = expected.lines().collect();
    assert_eq!(got, expected, "observed (left) against df90119 (right)");

    // The block this build drew is a plain spend line with the keys of the
    // lines df90119 wrote (not a versioned debit), so a df90119 build can
    // still read and extend the ledger after this one.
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
    let old = std::fs::read_to_string(Path::new(FIXTURES).join(format!("{PASS}.ledger")))
        .expect("fixture ledger");
    let new = std::fs::read_to_string(hallpass::ledger_path(&pass)).expect("ledger");
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    assert_eq!(
        new_lines[..old_lines.len()],
        old_lines[..],
        "the old lines are kept"
    );
    assert_eq!(new_lines.len(), old_lines.len() + 1, "one block drawn");
    assert_eq!(
        keys(new_lines[old_lines.len()]),
        keys(old_lines[old_lines.len() - 1])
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
    let loaded = hallpass::load(&pass).expect("load");
    assert_eq!(hallpass::tally(&loaded).expect("tally").spent(COUNTER), 0);
}

/// Writes the fixtures and `expected.txt` into `$TEAPOT_HALLPASS_FIXTURE_OUT`
/// (an existing empty directory). Meaningful only on the snapshot the
/// fixtures are named after (module docs); run once with
/// `TEAPOT_HALLPASS_FIXTURE_OUT=<dir> cargo nextest run -p teapot-engine
/// --test lab_scripts --run-ignored only write_df90119_fixtures`.
#[test]
#[ignore = "writes fixtures; only on the snapshot they are named after"]
fn write_df90119_fixtures() {
    let out = PathBuf::from(
        std::env::var_os("TEAPOT_HALLPASS_FIXTURE_OUT")
            .expect("set TEAPOT_HALLPASS_FIXTURE_OUT to an empty directory"),
    );
    let made = tempfile::tempdir().expect("tempdir");
    let pass = made.path().join(PASS);
    private_file(&pass, PASS_TEXT.as_bytes());
    let state = StateDir::new(made.path().join("state").join("hallpass"));
    with_cx(|cx| {
        // An earlier run: two reservations, the second past its first block.
        let first = Run::new(&pass, &state);
        drop(now(first.allocator.reserve(cx, Draw::units(1))).expect("1"));
        drop(now(first.allocator.reserve(cx, Draw::units(12))).expect("12"));
        // A spend outside teapot's allocator, as another tool would make.
        let outside = StateDirSpender(state.clone())
            .spend(
                &pass,
                &{
                    let mut request = hallpass::SpendRequest::new(COUNTER, 5);
                    request.note = Some("an earlier run");
                    request
                },
                inside().now_utc(),
            )
            .expect("spend");
        assert!(outside.refusal.is_none(), "{outside:?}");
        // A later run.
        let second = Run::new(&pass, &state);
        drop(now(second.allocator.reserve(cx, Draw::units(3))).expect("3"));
    });
    private_file(&out.join(PASS), PASS_TEXT.as_bytes());
    private_file(&out.join(INVALID), INVALID_TEXT.as_bytes());
    let ledger = format!("{PASS}.ledger");
    private_file(
        &out.join(&ledger),
        &std::fs::read(made.path().join(&ledger)).expect("ledger"),
    );
    let witness = format!("{PASS_ID}.witness");
    private_dir(&out.join("state").join("hallpass"));
    private_file(
        &out.join("state").join("hallpass").join(&witness),
        &std::fs::read(made.path().join("state").join("hallpass").join(&witness)).expect("witness"),
    );

    let copy = tempfile::tempdir().expect("tempdir");
    let (pass, state) = install(&out, copy.path());
    let mut expected = observe(copy.path(), &pass, &state).join("\n");
    expected.push('\n');
    std::fs::write(out.join("expected.txt"), expected).expect("expected.txt");
}
