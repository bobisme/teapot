//! bn-v362f: units are charged to the pass in the directory the engine holds.
//! What is at the old path of a moved project, a copy or nothing, is never
//! charged, and a charge that cannot be recorded gives no unit.

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::time::Duration;

use teapot_store::project::StoreWatch;
use teapot_test_support::facility::{Facility, has};
use time::OffsetDateTime;

use super::*;
use crate::clock::Clock;
use crate::gate::GateSettings;

const PASS: &str = r#"
format = 1
id = "moved"
name = "moved"
[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2030-01-01T00:00:00Z"
valid_until = "2030-01-02T00:00:00Z"
revoked = false
[[destination]]
label = "app"
address = "192.0.2.36"
protocol = "tcp"
ports = 443
[ceilings]
requests = 100
"#;
const FILE: &str = "own.pass.toml";
const LEDGER: &str = "own.pass.toml.ledger";

#[derive(Debug)]
struct Noon;

impl Clock for Noon {
    fn now_utc(&self) -> OffsetDateTime {
        time::macros::datetime!(2030-01-01 12:00 UTC)
    }

    fn monotonic(&self) -> Duration {
        Duration::ZERO
    }
}

/// A project at `p` with a pass in `passes`, whose allocator has drawn once.
struct Rig {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    store: StoreWatch,
    gate: Gate,
    allocator: Allocator,
}

impl Rig {
    /// `via` is the way to the pass inside the project.
    fn new(via: &str, prepare: impl FnOnce(&Path)) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = tmp.path().canonicalize().expect("path");
        let project = base.join("p");
        let store = ProjectDir::new(&project)
            .acquire("one")
            .expect("acquire")
            .store_watch()
            .expect("watch");
        write_pass(&project.join("passes"));
        prepare(&project);
        let clock: SharedClock = Arc::new(Noon);
        let gate = Gate::bound(
            hallpass::load(&project.join(via).join(FILE)).expect("pass"),
            GateSettings::default(),
            clock.clone(),
        );
        gate.read_through(&project, &store).expect("attached");
        let stop = StopController::new(gate.clone(), clock.clone());
        let spender = Arc::new(StateDirSpender(state(&base)));
        let allocator = Allocator::with(&gate, &stop, &clock, spender, SpendOn::Caller);
        let rig = Self {
            _tmp: tmp,
            base,
            store,
            gate,
            allocator,
        };
        rig.meter().fill(1, None).expect("a draw before the move");
        rig
    }

    fn meter(&self) -> &Meter {
        match &*self.allocator.mode {
            Mode::On { meter, .. } => meter,
            Mode::Off(_) => panic!("not metered"),
        }
    }

    /// Moves the project; with `copy`, its passes and ledger are also left at
    /// the old path. Returns where the passes are now.
    fn move_away(&self, copy: bool) -> PathBuf {
        self.move_to("moved", copy)
    }

    fn move_to(&self, name: &str, copy: bool) -> PathBuf {
        let (old, moved) = (self.base.join("p"), self.base.join(name));
        fs::rename(&old, &moved).expect("move");
        if copy {
            write_pass(&old.join("passes"));
            let ledger = moved.join("passes").join(LEDGER);
            fs::copy(ledger, old.join("passes").join(LEDGER)).expect("copy the ledger");
        }
        moved.join("passes")
    }

    fn old_ledger(&self) -> Option<Vec<u8>> {
        fs::read(self.base.join("p/passes").join(LEDGER)).ok()
    }

    /// What hallpass counts for the pass in `dir`, checked with the witness.
    fn spent(&self, dir: &Path) -> u64 {
        hallpass::Hallpass::open(dir.join(FILE))
            .state_dir(state(&self.base))
            .ledger()
            .expect("a ledger that agrees with its witness")
            .tally
            .spent(COUNTER)
    }

    /// Every way to charge is refused, gives no unit and leaves `untouched`
    /// as it is. Returns the first message.
    fn refuses(&self, untouched: &Path) -> String {
        let before = fs::read(untouched).ok();
        let in_hand = self.meter().book().status().in_hand;
        let error = self.meter().fill(50, None).expect_err("no block");
        self.meter().debit("r1", "t", None).expect_err("no debit");
        self.meter()
            .debit_batch(&["r2".to_owned(), "r3".to_owned()], "t", &[None, None])
            .expect_err("no batch");
        assert_eq!(self.meter().book().status().in_hand, in_hand);
        assert!(fs::read(untouched).ok() == before, "the copy was charged");
        let error = error.to_string();
        // skip-guard: text looked for in a message, not a probe of the host
        assert!(!error.contains("/proc/"), "{error}");
        error
    }
}

fn state(base: &Path) -> hallpass::StateDir {
    hallpass::StateDir::new(base.join("state"))
}

fn write_pass(dir: &Path) {
    fs::create_dir_all(dir).expect("directory");
    let path = dir.join(FILE);
    fs::write(&path, PASS).expect("pass");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
}

#[test]
fn a_moved_project_is_charged_where_it_is_and_not_its_copy() {
    for copy in [true, false] {
        let rig = Rig::new("passes", |_| {});
        let before = rig.spent(&rig.base.join("p/passes"));
        let now = rig.move_away(copy);
        let old = rig.old_ledger();
        assert_eq!(old.is_some(), copy);

        rig.meter().fill(20, None).expect("a block");
        let block = rig.spent(&now);
        assert!(block > before, "copy: {copy}");
        rig.meter().debit("r1", "t", None).expect("a debit");
        rig.meter()
            .debit_batch(&["r2".to_owned(), "r3".to_owned()], "t", &[None, None])
            .expect("a batch");
        assert_eq!(rig.spent(&now), block + 3);

        assert!(rig.old_ledger() == old, "what is at the old path changed");
        assert_eq!(rig.base.join("p").exists(), copy);
    }
}

/// The project comes back, or goes on to a third place.
#[test]
fn each_charge_goes_to_where_the_project_is_then() {
    let rig = Rig::new("passes", |_| {});
    rig.move_away(false);
    rig.meter().fill(20, None).expect("moved");
    let third = rig.base.join("third");
    fs::rename(rig.base.join("moved"), &third).expect("move again");
    rig.meter().fill(20, None).expect("moved again");
    let spent = rig.spent(&third.join("passes"));
    fs::rename(&third, rig.base.join("p")).expect("move back");
    rig.meter().fill(20, None).expect("moved back");
    assert!(rig.spent(&rig.base.join("p/passes")) > spent);
}

#[test]
fn a_charge_that_cannot_be_recorded_gives_no_unit() {
    let rig = Rig::new("passes", |_| {});
    let now = rig.move_away(true);
    let old = rig.base.join("p/passes").join(LEDGER);
    // The project's own ledger is gone, then a link to the copy's.
    fs::remove_file(now.join(LEDGER)).expect("remove the ledger");
    rig.refuses(&old);
    symlink(&old, now.join(LEDGER)).expect("link");
    rig.refuses(&old);
    // The project itself is gone, and only the copy is left.
    fs::remove_dir_all(rig.base.join("moved")).expect("remove the project");
    rig.refuses(&old);
}

/// A message, and the command that settles the ledger, name the place where
/// the project is: at the old path they would settle the copy's.
#[test]
fn the_fix_for_a_ledger_names_the_project_and_not_its_copy() {
    let rig = Rig::new("passes", |_| {});
    let now = rig.move_away(true);
    fs::write(now.join(LEDGER), "damaged\n").expect("damage the ledger");
    let error = rig.meter().fill(50, None).expect_err("a damaged ledger");
    let fix = Failure::fix(&error).expect("a fix").to_string();
    let (pass, old) = (now.join(FILE), rig.base.join("p/passes"));
    assert!(fix.contains(pass.to_str().expect("UTF-8")), "{fix}");
    let text = format!("{error} {fix}");
    assert!(!text.contains(old.to_str().expect("UTF-8")), "{text}");
    // skip-guard: text looked for in a message, not a probe of the host
    assert!(!text.contains("/proc/"), "{text}");
}

/// bn-v362f (review cr-3p5pi7, th-1jf49f): hallpass's own warning and error,
/// for a project whose name is shell syntax, hold no word that a shell would
/// split or run.
#[test]
fn advice_for_a_directory_that_needs_quotes_stays_one_word() {
    for name in ["p;touch marker;#", "a b", "it's", "a\nb"] {
        let rig = Rig::new("passes", |_| {});
        let now = rig.move_to(name, false);
        let real = rig.base.join(name);
        let real = real.to_str().expect("UTF-8");
        let meter = rig.meter();
        let shown = |text: &str| {
            let word = teapot_core::shell::word(real);
            assert!(!text.contains(char::is_control), "{text:?}");
            assert!(!text.replace(&word, "").contains(real), "{text}");
            if !real.contains('\n') {
                assert!(text.contains(&word), "{text}");
            }
        };

        let shared = |mode| {
            fs::set_permissions(&now, fs::Permissions::from_mode(mode)).expect("chmod");
        };
        shared(0o770);
        let place = rig.gate.pass_place().expect("a place");
        let request = unit_request(Charge::new(COUNTER, 1), NOTE, None);
        let outcome = meter
            .spender
            .spend(&place.path, &request, meter.clock.now_utc());
        let warnings = meter.named(outcome.expect("charged").warnings);
        let advice = warnings.iter().find(|w| w.contains("chmod go-w"));
        shown(advice.expect("the warning"));
        shared(0o700);

        // The ledger goes back to before a charge its witness has seen.
        let earlier = fs::read(now.join(LEDGER)).expect("ledger");
        meter.debit("r1", "t", None).expect("a debit");
        fs::write(now.join(LEDGER), earlier).expect("roll back");
        let error = meter.debit("r2", "t", None).expect_err("rolled back");
        assert!(
            matches!(error, AllocError::LedgerRecovery { .. }),
            "{error:?}"
        );
        let message = error.to_string();
        assert!(message.contains("hallpass ledger adopt"), "{message}");
        shown(&message);
    }
}

/// bn-v362f (review cr-3p5pi7, th-3a0tgo): a project that moved after the pass
/// was read and the project taken ends the start; it is never charged by the
/// path that leads to a copy now.
#[test]
fn a_move_before_the_pass_is_attached_ends_the_start() {
    for (copy, via) in [(true, "passes"), (false, "passes"), (true, "../outside")] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = tmp.path().canonicalize().expect("path");
        let (project, moved) = (base.join("p"), base.join("moved"));
        let acquired = ProjectDir::new(&project).acquire("one").expect("acquire");
        let store = acquired.store_watch().expect("watch");
        write_pass(&project.join("passes"));
        write_pass(&base.join("outside"));
        let gate = Gate::bound(
            hallpass::load(&project.join(via).join(FILE)).expect("pass"),
            GateSettings::default(),
            Arc::new(Noon),
        );
        fs::rename(&project, &moved).expect("move");
        if copy {
            write_pass(&project.join("passes"));
        }
        let error = gate.read_through(&project, &store).expect_err("no start");
        let text = error.to_string();
        assert!(text.contains("moved while the engine started"), "{text}");
        assert!(text.contains(moved.to_str().expect("UTF-8")), "{text}");
        let error = crate::commands::proxy::engine_error(error.into());
        let fix = error.fix().expect("a fix").to_owned();
        let start = format!("teapot proxy start --project {}", moved.display());
        assert_eq!(fix, start);

        // Back in its place, it starts; so does one with a pass outside.
        if copy {
            fs::remove_dir_all(&project).expect("remove the copy");
        }
        fs::rename(&moved, &project).expect("move back");
        gate.read_through(&project, &store).expect("attached");
        let place = gate.pass_place().expect("a place").path;
        // skip-guard: a path the engine made, not a probe of the host
        assert_eq!(place.starts_with("/proc/self/fd"), via == "passes");
    }
}

/// A project at `p` and an identical copy of it, which change places.
struct Swap {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    store: StoreWatch,
    copy_in_place: bool,
}

impl Swap {
    fn new() -> Self {
        Self::moved_before_the_watch(false)
    }

    /// `moved`: the project is away while the watch is made, and back after.
    fn moved_before_the_watch(moved: bool) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = tmp.path().canonicalize().expect("path");
        let (place, away) = (base.join("p"), base.join("moved"));
        let acquired = ProjectDir::new(&place).acquire("one").expect("acquire");
        if moved {
            fs::rename(&place, &away).expect("away");
        }
        let store = acquired.store_watch().expect("watch");
        if moved {
            fs::rename(&away, &place).expect("back");
        }
        for dir in ["p/passes", "copy/passes", "outside"] {
            write_pass(&base.join(dir));
        }
        for (target, link) in [("p", "alias"), ("p/passes", "deep"), ("alias", "again")] {
            symlink(base.join(target), base.join(link)).expect("link");
        }
        for project in ["p", "copy"] {
            symlink("../outside", base.join(project).join("out")).expect("link");
        }
        Self {
            _tmp: tmp,
            base,
            store,
            copy_in_place: false,
        }
    }

    fn put_copy(&mut self, copy: bool) {
        if copy != self.copy_in_place {
            let (away, back) = if copy {
                ("moved", "copy")
            } else {
                ("copy", "moved")
            };
            let place = self.base.join("p");
            fs::rename(&place, self.base.join(away)).expect("away");
            fs::rename(self.base.join(back), &place).expect("back");
            self.copy_in_place = copy;
        }
    }

    /// Points `alias` at `target`.
    fn turn_alias(&self, target: &str) {
        let alias = self.base.join("alias");
        fs::remove_file(&alias).expect("the old link");
        symlink(self.base.join(target), alias).expect("link");
    }

    fn gate(&self, pass: &str) -> Gate {
        Gate::bound(
            hallpass::load(&self.base.join(pass).join(FILE)).expect("pass"),
            GateSettings::default(),
            Arc::new(Noon),
        )
    }

    fn charge(&self, gate: &Gate, id: &str) {
        let clock: SharedClock = Arc::new(Noon);
        let stop = StopController::new(gate.clone(), clock.clone());
        let spender = Arc::new(StateDirSpender(state(&self.base)));
        let allocator = Allocator::with(gate, &stop, &clock, spender, SpendOn::Caller);
        let Mode::On { meter, .. } = &*allocator.mode else {
            panic!("not metered");
        };
        meter.fill(3, None).expect("a block");
        meter.debit(id, "t", None).expect("a debit");
    }

    /// Attaches with the copy in place for the looks in `copy`, and in place
    /// for good afterwards. Returns the looks there were.
    fn attach(
        &mut self,
        gate: &Gate,
        project: &str,
        copy: std::ops::Range<usize>,
    ) -> (Result<(), crate::gate::load::NotAttached>, usize) {
        let (project, store) = (self.base.join(project), self.store.clone());
        let mut looks = 0;
        self.put_copy(copy.contains(&0));
        let result = gate.read_through_looking(&project, &store, &mut || {
            self.put_copy(copy.contains(&looks));
            looks += 1;
        });
        self.put_copy(true);
        (result, looks)
    }
}

/// bn-v362f (review cr-3p5pi7, th-3a0tgo, round 2): the copy is in the
/// project's place for any run of the looks an attachment takes, and the
/// project for the others. The pass is attached or the start refused; it is
/// never taken for one outside, which would be charged by its path.
#[test]
fn renames_between_any_two_looks_never_make_a_pass_inside_one_outside() {
    // The project and the pass's directory, as an operator may write them.
    renames_between_any_two_looks(&[
        ("p", "p/passes"),
        ("p", "alias/passes"),
        ("p", "again/passes"),
        ("p", "deep"),
        ("p", "p/passes/../passes"),
        ("p", "alias/out"),
        ("alias", "p/passes"),
        ("again", "alias/passes"),
        ("again", "deep"),
    ]);
}

const MOUNTED: &str = "TEAPOT_TEST_MOVED_MOUNTED";

/// The same through a mount of the directory the project is in, which shows
/// the project's place under a path that no link's text leads to.
#[test]
fn a_mount_above_the_project_does_not_hide_that_a_pass_is_inside() {
    if !has(Facility::PidNamespaces) {
        return;
    }
    let role = "allocator::moved_tests::mounted_role";
    let output = teapot_test_support::command("unshare", role)
        .arg("-Urm")
        .arg(teapot_test_support::test_binary())
        .args(["--exact", role, "--nocapture", "--test-threads=1"])
        .env(MOUNTED, "1")
        .output()
        .expect("unshare");
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && said.contains("mounted and renamed"),
        "{said}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn mounted_role() {
    if std::env::var_os(MOUNTED).is_none() {
        return; // skip-guard: a role: runs only when its test sets its variable
    }
    teapot_test_support::exit_with_parent();
    renames_between_any_two_looks(&[
        ("p", "mnt/p/passes"),
        ("p", "mnt/p/passes/../passes"),
        ("alias", "mnt/p/passes"),
    ]);
    a_project_given_through_a_mount_starts();
    a_pass_given_through_a_mount_of_the_project_goes_with_it();
    println!("mounted and renamed");
}

/// Shows the directory `from` at `to` as well.
fn mount(from: &Path, to: &Path) {
    fs::create_dir(to).expect("directory");
    // engine-child: a test runs mount(8), which reads no engine marker.
    // inherited-fds: it ends before the test goes on.
    let status = std::process::Command::new("mount")
        .arg("--bind")
        .args([from, to])
        .status()
        .expect("mount");
    assert!(status.success(), "{status}");
}

fn a_project_given_through_a_mount_starts() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base = tmp.path().canonicalize().expect("path");
    write_pass(&base.join("p/passes"));
    write_pass(&base.join("outside"));
    mount(&base, &base.join("mnt"));
    let project = base.join("mnt/p");
    let acquired = ProjectDir::new(&project).acquire("one").expect("acquire");
    let store = acquired.store_watch().expect("watch");
    for (pass, inside) in [
        ("mnt/p/passes", true),
        ("p/passes", true),
        ("outside", false),
        ("mnt/outside", false),
    ] {
        let gate = Gate::bound(
            hallpass::load(&base.join(pass).join(FILE)).expect("pass"),
            GateSettings::default(),
            Arc::new(Noon),
        );
        gate.read_through(&project, &store).expect("in its place");
        let place = gate.pass_place().expect("a place").path;
        assert_eq!(place != base.join(pass).join(FILE), inside, "{pass}");
    }
}

/// It counts as outside and is charged by its path, which leads to the
/// project's own ledger, moved or not.
fn a_pass_given_through_a_mount_of_the_project_goes_with_it() {
    let rig = Rig::new("../view/passes", |project| {
        mount(project, &project.with_file_name("view"));
    });
    let given = rig.base.join("p/../view/passes").join(FILE);
    assert_eq!(rig.gate.pass_place().expect("a place").path, given);
    let own = rig.move_away(true).join(LEDGER);
    let (before, copy) = (fs::read(&own).expect("ledger"), rig.old_ledger());
    assert_eq!(copy.as_ref(), Some(&before));
    rig.meter().fill(20, None).expect("a block");
    assert!(fs::read(&own).expect("ledger") != before);
    assert!(rig.old_ledger() == copy, "the copy was charged");
}

fn renames_between_any_two_looks(cases: &[(&str, &str)]) {
    let cases = cases.iter().flat_map(|case| [(case, false), (case, true)]);
    for (&(project, pass), moved) in cases {
        let mut swap = Swap::moved_before_the_watch(moved);
        if pass.starts_with("mnt/") {
            mount(&swap.base, &swap.base.join("mnt"));
        }
        let gate = swap.gate(pass);
        let (result, looks) = swap.attach(&gate, project, 0..0);
        result.expect("nothing moved while it looked");
        let (mut attached, mut refused) = (0, 0);
        for from in 0..looks {
            for to in from + 1..=looks {
                swap.put_copy(false);
                let gate = swap.gate(pass);
                match swap.attach(&gate, project, from..to).0 {
                    Ok(()) => {
                        let place = gate.pass_place().expect("a place").path;
                        // `out` leads out of the project by its own link.
                        let outside = place.starts_with(swap.base.join("outside"));
                        // skip-guard: a path the engine made, not a probe of the host
                        let held = place.starts_with("/proc/self/fd");
                        let right = if pass == "alias/out" { outside } else { held };
                        assert!(right, "{project} {pass} {from}..{to}: {}", place.display());
                        attached += 1;
                    }
                    Err(error) => {
                        assert!(to == looks, "{pass} {from}..{to}: {error}");
                        refused += 1;
                    }
                }
            }
        }
        // Refused exactly where the last look finds the project gone.
        assert_eq!(refused, looks, "{project} {pass}");
        assert_eq!(attached, looks * (looks - 1) / 2, "{project} {pass}");
    }
}

/// The reviewer's renames, then a charge: the copy's ledger stays as it is and
/// the project's own is charged.
#[test]
fn a_copy_there_for_the_first_look_and_after_the_last_is_not_charged() {
    for pass in ["p/passes", "alias/passes"] {
        let mut swap = Swap::new();
        // Both have the same ledger to begin with.
        swap.charge(&swap.gate("p/passes"), "r1");
        let first = fs::read(swap.base.join("p/passes").join(LEDGER)).expect("ledger");
        fs::write(swap.base.join("copy/passes").join(LEDGER), &first).expect("copy");

        let gate = swap.gate(pass);
        let looks = {
            let counted = swap.gate(pass);
            swap.attach(&counted, "p", 0..0).1
        };
        swap.put_copy(false);
        swap.attach(&gate, "p", 0..looks - 1).0.expect("attached");
        assert!(swap.copy_in_place);
        swap.charge(&gate, "r2");
        let ledger = |dir: &str| fs::read(swap.base.join(dir).join("passes").join(LEDGER));
        assert!(
            ledger("p").expect("the copy's") == first,
            "the copy was charged"
        );
        assert!(ledger("moved").expect("the project's") != first);
    }
}

/// bn-v362f (review cr-3p5pi7, th-1526gx): the project is given by a link, and
/// the link leads to the directory of a pass outside for any run of the looks.
/// The pass stays outside and its own ledger is charged, or the start is
/// refused, whether or not the project has the same pass and ledger.
#[test]
fn a_project_link_turned_to_a_pass_outside_does_not_make_it_inside() {
    for (pass, same_inside) in [
        ("outside", false),
        ("outside", true),
        ("alias/../outside", false),
        ("alias/../outside", true),
    ] {
        let swap = Swap::new();
        swap.charge(&swap.gate("outside"), "r1");
        if same_inside {
            write_pass(&swap.base.join("p"));
            fs::copy(
                swap.base.join("outside").join(LEDGER),
                swap.base.join("p").join(LEDGER),
            )
            .expect("ledger");
        }
        let ledger = |dir: &str| fs::read(swap.base.join(dir).join(LEDGER)).ok();
        let first = ledger("outside").expect("a ledger");

        // Attaches with the link turned for the looks in `turned`.
        let attach = |turned: std::ops::Range<usize>| {
            let gate = swap.gate(pass);
            let mut looks = 0;
            let result =
                gate.read_through_looking(&swap.base.join("alias"), &swap.store, &mut || {
                    let turn = turned.contains(&looks);
                    swap.turn_alias(if turn { "outside" } else { "p" });
                    looks += 1;
                });
            swap.turn_alias("p");
            (gate, result, looks)
        };
        let looks = attach(0..0).2;
        for from in 0..looks {
            for to in from + 1..=looks {
                let (gate, result, _) = attach(from..to);
                // Refused exactly where the last look finds another directory.
                assert_eq!(
                    result.is_ok(),
                    to < looks,
                    "{pass} {from}..{to}: {result:?}"
                );
                if result.is_ok() {
                    let place = gate.pass_place().expect("a place").path;
                    assert_eq!(place, swap.base.join(pass).join(FILE), "{from}..{to}");
                }
            }
        }
        let (gate, result, _) = attach(0..looks - 1);
        result.expect("the link is back");
        swap.charge(&gate, "r2");
        assert!(ledger("outside").expect("a ledger") != first);
        assert_eq!(ledger("p"), same_inside.then_some(first), "{pass}");
    }
}

/// bn-v362f (review cr-3p5pi7, th-2fphbt): the project was at the path of a
/// pass outside when its place was recorded, and is back. The start ends,
/// whether or not the project has the same pass.
#[test]
fn a_place_recorded_while_the_project_was_elsewhere_ends_the_start() {
    for same_inside in [false, true] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = tmp.path().canonicalize().expect("path");
        let (project, outside) = (base.join("p"), base.join("outside"));
        let acquired = ProjectDir::new(&outside).acquire("one").expect("acquire");
        fs::rename(&outside, &project).expect("back");
        let store = acquired.store_watch().expect("watch");
        write_pass(&outside);
        if same_inside {
            write_pass(&project);
        }
        symlink(&project, base.join("alias")).expect("link");
        for given in ["p", "alias"] {
            let gate = Gate::bound(
                hallpass::load(&outside.join(FILE)).expect("pass"),
                GateSettings::default(),
                Arc::new(Noon),
            );
            let error = gate.read_through(&base.join(given), &store);
            let text = error.expect_err("no start").to_string();
            assert!(text.contains("and is back"), "{text}");
        }
    }
}

/// The directory above the project gets another name: before the start that
/// changes nothing, and during it the start ends, though the path given leads
/// to the project all the time.
#[test]
fn a_parent_renamed_before_the_start_is_no_move_and_one_during_it_is() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base = tmp.path().canonicalize().expect("path");
    write_pass(&base.join("first/p/passes"));
    fs::rename(base.join("first"), base.join("up")).expect("rename");
    let link = base.join("link");
    symlink("up", &link).expect("link");
    let project = link.join("p");
    let acquired = ProjectDir::new(&project).acquire("one").expect("acquire");
    let store = acquired.store_watch().expect("watch");
    let gate = Gate::bound(
        hallpass::load(&base.join("up/p/passes").join(FILE)).expect("pass"),
        GateSettings::default(),
        Arc::new(Noon),
    );
    gate.read_through(&project, &store).expect("in its place");
    let place = gate.pass_place().expect("a place").path;
    // skip-guard: a path the engine made, not a probe of the host
    assert!(place.starts_with("/proc/self/fd"), "{}", place.display());

    fs::rename(base.join("up"), base.join("new")).expect("rename");
    fs::remove_file(&link).expect("the old link");
    symlink("new", &link).expect("link");
    let error = gate.read_through(&project, &store).expect_err("no start");
    let text = error.to_string();
    assert!(text.contains("another name now"), "{text}");
}

/// What is inside and what is not, with nothing moved.
#[test]
fn a_pass_is_attached_when_its_path_leads_through_the_project() {
    let swap = Swap::new();
    let project = swap.base.join("p");
    for (project_as, pass, attached) in [
        ("p", "p/passes", true),
        ("alias", "alias/passes", true),
        ("alias", "p/passes", true),
        ("again", "alias/passes", true),
        ("p", "alias/passes", true),
        ("p", "deep", true),
        ("p", "outside/../p/passes", true),
        ("p", "p/out", true),
        ("p", "outside", false),
        ("alias", "outside", false),
        ("p", "p/../outside", false),
        ("p", "alias/../outside", false),
        // Named like the project, and not it.
        ("p", "copy/passes", false),
    ] {
        let gate = swap.gate(pass);
        gate.read_through(&swap.base.join(project_as), &swap.store)
            .expect("told");
        let place = gate.pass_place().expect("a place");
        let given = swap.base.join(pass).join(FILE);
        assert_eq!(place.path != given, attached, "{project_as} {pass}");
        let same = |a: &Path, b: &Path| {
            assert_eq!(
                a.canonicalize().expect("path"),
                b.canonicalize().expect("path"),
                "{pass}"
            );
        };
        same(&place.path, &given);
    }
    Gate::unbound(GateSettings::default(), Arc::new(Noon))
        .read_through(&project, &swap.store)
        .expect("no pass");
}

/// What cannot be examined is neither "outside" nor "moved".
#[test]
fn a_project_that_cannot_be_examined_ends_the_start_and_is_not_called_moved() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base = tmp.path().canonicalize().expect("path");
    let project = base.join("up/p");
    fs::create_dir(base.join("up")).expect("directory");
    let acquired = ProjectDir::new(&project).acquire("one").expect("acquire");
    let store = acquired.store_watch().expect("watch");
    write_pass(&project.join("passes"));
    let gate = Gate::bound(
        hallpass::load(&project.join("passes").join(FILE)).expect("pass"),
        GateSettings::default(),
        Arc::new(Noon),
    );
    // A link that leads to itself: an error that is not "nothing is there",
    // also for root.
    fs::rename(base.join("up"), base.join("away")).expect("move");
    symlink("up", base.join("up")).expect("link");
    let text = gate.read_through(&project, &store).expect_err("no start");
    let text = text.to_string();
    assert!(text.contains("could not be checked"), "{text}");
    assert!(!text.contains("moved"), "{text}");
}

/// hallpass's advice about the directory names it as the operator does, moved
/// or not.
#[test]
fn a_warning_names_the_directory_and_not_the_handle() {
    let rig = Rig::new("passes", |_| {});
    for moved in [false, true] {
        let dir = if moved {
            rig.move_away(false)
        } else {
            rig.base.join("p/passes")
        };
        let held = rig.gate.pass_place().expect("a place").path;
        let held = held.parent().expect("a directory").display();
        let named = rig.meter().named(vec![format!("run chmod go-w {held}")]);
        assert_eq!(named, [format!("run chmod go-w {}", dir.display())]);
    }
}

/// A link inside the project that names its old place leads to the copy.
#[test]
fn a_link_to_the_old_place_is_not_charged() {
    let rig = Rig::new("current", |project| {
        symlink(project.join("passes"), project.join("current")).expect("link");
    });
    rig.move_away(true);
    symlink("passes", rig.base.join("p/current")).expect("the copy's link");
    let error = rig.refuses(&rig.base.join("p/passes").join(LEDGER));
    assert!(error.contains("was moved"), "{error}");
}

/// A pass outside the project is charged by its path, as before.
#[test]
fn a_pass_outside_the_project_stays_where_it_is() {
    let rig = Rig::new("../outside", |project| {
        write_pass(&project.with_file_name("outside"));
    });
    rig.move_away(false);
    fs::create_dir(rig.base.join("p")).expect("something at the old path");
    let outside = rig.base.join("outside");
    let before = rig.spent(&outside);
    rig.meter().fill(20, None).expect("a block");
    assert!(rig.spent(&outside) > before);
}

/// The units left at the end are noted for the pass where the project is, so
/// the next engine there has them, and one with a copy's pass does not.
#[test]
fn units_left_in_a_moved_project_are_found_by_its_next_engine() {
    let rig = Rig::new("passes", |_| {});
    let now = rig.move_away(true);
    let unused = rig.allocator.unused_at_stop().expect("metered");
    assert!(unused > 0);
    let start = rig.gate.start_pass().expect("pass");
    let noted_for = rig.gate.pass_place().expect("a place").shown;
    stranded::write(&rig.store.held(), &noted_for, &start.pass.id, unused).expect("note");
    let project = ProjectDir::new(rig.base.join("moved"));
    let read = |pass: &Path| stranded::read(&project, &pass.join(FILE), "moved");
    assert_eq!(read(&now), unused);
    assert_eq!(read(&rig.base.join("p/passes")), 0);
}

/// bn-b6wxg: with no engine, `jobs lookup` and `requests lookup` read the
/// pass at the path recorded with the charge, which may be a copy at a moved
/// project's old place. hallpass's witness decides what they believe: a copy
/// that holds every charge answers as the project's own ledger does, and one
/// that is behind answers nothing, not even for a charge it holds.
#[test]
fn a_lookup_at_the_old_path_believes_a_copy_only_while_it_holds_every_charge() {
    use super::evidence::Evidence;
    let rig = Rig::new("passes", |_| {});
    rig.meter().debit("before", "t", None).expect("a debit");
    let recorded = rig.base.join("p/passes").join(FILE);
    let now = rig.move_away(true);
    let spender = StateDirSpender(state(&rig.base));
    let receipts = Evidence::Local(&spender);
    let look = |path: &Path, reference: &str| {
        let pass = receipts.load(path, "moved").expect("the pass loads");
        assert_eq!(pass.id(), "moved");
        let debits = receipts.ledger(&pass).map(|ledger| ledger.debits.len());
        let found = receipts.receipt(&pass, reference);
        (
            debits.ok(),
            found.ok().map(|found| format!("{:?}", found.matches)),
        )
    };

    let copy = look(&recorded, "before");
    assert!(
        copy.0.is_some_and(|n| n > 0) && copy.1.is_some(),
        "{copy:?}"
    );
    assert_eq!(copy, look(&now.join(FILE), "before"), "not behind");

    rig.meter().debit("after", "t", None).expect("a debit");
    for reference in ["before", "after"] {
        assert_eq!(look(&recorded, reference), (None, None), "{reference}");
        let own = look(&now.join(FILE), reference);
        assert!(own.0.is_some() && own.1.is_some(), "{reference}: {own:?}");
    }

    // Nothing is left there.
    fs::remove_dir_all(rig.base.join("p")).expect("remove the copy");
    assert!(receipts.load(&recorded, "moved").is_err());

    // bn-37n0h: the project's own pass answers then, but no other pass does.
    let project = ProjectDir::new(rig.base.join("moved"));
    let config = format!("[pass]\npath = \"passes/{FILE}\"\n");
    fs::write(project.config_path(), config).expect("config");
    let receipts = Evidence::offline(&spender, Some(&project));
    let pass = receipts.load(&recorded, "moved").expect("the own pass");
    assert_eq!(pass.path(), Some(now.join(FILE).as_path()));
    let found = receipts.receipt(&pass, "after").expect("a receipt");
    assert_eq!(found.matches.len(), 1);
    assert!(receipts.load(&recorded, "another").is_err());
}
