//! Tests of `doctor`: each check's ok, warn and fail paths over temporary
//! directories and a fake machine, the handler's exit codes, and that the
//! command changes nothing on disk.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};
use teapot_api::registry::{CommandLine, Exit};
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;
use time::{Duration, OffsetDateTime};

use super::*;
use crate::ca::authority::{CaStore, CaSubject, CertificateAuthority as Authority, ROOT_VALIDITY};
use crate::ca::mint::RingKeys;
use crate::ca::old_root;
use crate::ca::serial::OsRandom;
use crate::clock::Clock;
use crate::commands::projects::tests::call;

const GOOD_PASS: &str = r#"
format = 1
id = "acme-2026-11"
name = "Example voice edge"

[approval]
owner = "Pat Owner, Example Corp"
reference = "email of 2026-11-18"
operator = "Sam Tester"
valid_from = 2026-11-20T08:00:00Z
valid_until = "2026-11-20T18:00:00+01:00"
revoked = false

[[destination]]
label = "web"
network = "2001:db8::/120"
protocol = "tcp"
ports = 443

[ceilings]
requests = 500
"#;

/// A machine whose answers the test chooses.
#[derive(Clone)]
struct Fake {
    os: &'static str,
    kernel: Option<&'static str>,
    free: u64,
    nofile: u64,
}

impl Default for Fake {
    fn default() -> Self {
        Self {
            os: "linux",
            kernel: Some("6.8.0-45-generic"),
            free: 500 * 1024 * MIB,
            nofile: 1_048_576,
        }
    }
}

impl System for Fake {
    fn os(&self) -> &str {
        self.os
    }
    fn kernel(&self) -> Option<String> {
        self.kernel.map(str::to_owned)
    }
    fn free_bytes(&self, _path: &Path) -> io::Result<u64> {
        Ok(self.free)
    }
    fn nofile_soft(&self) -> u64 {
        self.nofile
    }
    fn version_of(&self, exe: &Path, limits: &ProbeLimits) -> Result<String, String> {
        RealSystem.version_of(exe, limits)
    }
}

#[derive(Debug)]
struct Clockwork(OffsetDateTime);

impl Clock for Clockwork {
    fn now_utc(&self) -> OffsetDateTime {
        self.0
    }
    fn monotonic(&self) -> std::time::Duration {
        std::time::Duration::ZERO
    }
}

/// A private world: HOME and every XDG variable inside one temporary
/// directory, PATH empty.
struct World {
    tmp: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        // The temporary directory is created 0700 already.
        fs::create_dir(tmp.path().join("bin")).expect("bin");
        Self { tmp }
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn env(&self) -> Env {
        Env::new()
            .with("HOME", self.root())
            .with("PATH", self.root().join("bin"))
    }

    fn cx(&self) -> DoctorCx {
        DoctorCx {
            env: self.env(),
            cwd: self.root().to_owned(),
            project: None,
            pass: None,
            clock: SystemClock::shared(),
            reactor: ReactorSource::Probe {
                platform_reactor: true,
            },
            engine: None,
            ca_store: None,
            system: Box::new(Fake::default()),
            probe: ProbeLimits::default(),
        }
    }

    /// A project under the world, created.
    fn project(&self) -> (DoctorCx, ProjectDir) {
        let root = self.root().join("acme");
        let dir = ProjectDir::new(&root);
        drop(dir.acquire("doctor-test").expect("project"));
        let mut cx = self.cx();
        cx.project = Some(root);
        (cx, dir)
    }

    fn ca_dir(&self) -> PathBuf {
        self.root().join(".local/share/teapot/ca")
    }
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

fn run(check: &dyn Check, cx: &DoctorCx) -> Outcome {
    check.run(cx)
}

#[track_caller]
fn assert_status(outcome: &Outcome, status: CheckStatus) {
    assert_eq!(outcome.status, status, "{outcome:?}");
    if status == CheckStatus::Ok {
        assert_eq!(outcome.fix, None, "an ok has no fix: {outcome:?}");
    } else {
        assert!(outcome.fix.is_some(), "a {status:?} has a fix: {outcome:?}");
    }
    assert!(!outcome.detail.contains('\n'), "one line: {outcome:?}");
}

// ---- platform --------------------------------------------------------------

#[test]
fn platform_ok_on_a_new_linux_kernel() {
    let world = World::new();
    let outcome = run(&Platform, &world.cx());
    assert_status(&outcome, CheckStatus::Ok);
    assert!(outcome.detail.contains("6.8.0-45-generic"), "{outcome:?}");
}

#[test]
fn platform_warns_for_another_os_an_old_kernel_and_an_unreadable_one() {
    let world = World::new();
    for fake in [
        Fake {
            os: "macos",
            ..Fake::default()
        },
        Fake {
            kernel: Some("4.19.0"),
            ..Fake::default()
        },
        Fake {
            kernel: Some("custom"),
            ..Fake::default()
        },
        Fake {
            kernel: None,
            ..Fake::default()
        },
    ] {
        let mut cx = world.cx();
        cx.system = Box::new(fake);
        assert_status(&run(&Platform, &cx), CheckStatus::Warn);
    }
}

#[test]
fn kernel_releases_parse() {
    assert_eq!(parse_kernel("6.8.0-45-generic"), Some((6, 8)));
    assert_eq!(parse_kernel("5.4"), Some((5, 4)));
    assert_eq!(parse_kernel("6.12.1+deb13"), Some((6, 12)));
    assert_eq!(parse_kernel("x.y"), None);
    assert_eq!(parse_kernel(""), None);
}

// ---- reactor ---------------------------------------------------------------

#[test]
fn reactor_passes_normally_and_fails_without_the_platform_reactor() {
    let world = World::new();
    let ok = run(&Reactor, &world.cx());
    assert_status(&ok, CheckStatus::Ok);
    assert!(
        ok.detail.contains("epoll") || ok.detail.contains("io_uring"),
        "{ok:?}"
    );

    let mut cx = world.cx();
    cx.reactor = ReactorSource::Probe {
        platform_reactor: false,
    };
    let fail = run(&Reactor, &cx);
    assert_status(&fail, CheckStatus::Fail);
    assert!(fail.detail.contains("timer fallback"), "{fail:?}");
    assert!(fail.detail.contains("selection fallback"), "{fail:?}");
}

#[test]
fn reactor_verdicts_for_every_backend() {
    use asupersync::runtime::reactor::IoReactorBackend as B;
    for (backend, status) in [
        (B::Epoll, CheckStatus::Ok),
        (B::IoUring, CheckStatus::Ok),
        (B::Kqueue, CheckStatus::Warn),
        (B::Injected, CheckStatus::Warn),
        (B::Unavailable, CheckStatus::Fail),
    ] {
        let report = runtime::check_reactor(backend, Some("FeatureDisabled".to_owned()));
        let outcome = reactor_outcome(report);
        assert_status(&outcome, status);
    }
}

#[test]
fn a_running_engines_own_reactor_report_is_used() {
    let world = World::new();
    let mut cx = world.cx();
    let report =
        runtime::check_reactor(asupersync::runtime::reactor::IoReactorBackend::Epoll, None)
            .expect("epoll");
    cx.reactor = ReactorSource::Running(report);
    assert_status(&run(&Reactor, &cx), CheckStatus::Ok);
}

// ---- directories -----------------------------------------------------------

#[test]
fn directories_that_do_not_exist_yet_are_fine() {
    let world = World::new();
    let outcome = run(&Directories, &world.cx());
    assert_status(&outcome, CheckStatus::Warn);
    // The runtime directory falls back under state without XDG_RUNTIME_DIR;
    // that is the one warning, and the missing directories are not.
    assert!(outcome.detail.contains("XDG_RUNTIME_DIR"), "{outcome:?}");
    assert!(outcome.detail.contains("does not exist yet"), "{outcome:?}");

    let mut cx = world.cx();
    cx.env = cx.env.with("XDG_RUNTIME_DIR", world.root().join("run"));
    assert_status(&run(&Directories, &cx), CheckStatus::Ok);
}

#[test]
fn a_runtime_directory_too_long_for_the_socket_fails_with_a_fix() {
    let world = World::new();
    let mut cx = world.cx();
    // teapot/<32 hex>/control.sock adds 52 bytes, so 56 more is over 107.
    let long = world.root().join("r".repeat(56));
    cx.env = cx.env.with("XDG_RUNTIME_DIR", &long);
    let outcome = run(&Directories, &cx);
    assert_status(&outcome, CheckStatus::Fail);
    assert!(outcome.detail.contains("107"), "{outcome:?}");
    assert!(
        outcome
            .fix
            .as_deref()
            .is_some_and(|f| f.contains("XDG_RUNTIME_DIR")),
        "{outcome:?}"
    );
}

#[test]
fn directories_warn_when_wide_and_fail_when_others_can_write() {
    let world = World::new();
    let mut cx = world.cx();
    cx.env = cx.env.with("XDG_RUNTIME_DIR", world.root().join("run"));
    let data = world.root().join(".local/share/teapot");
    fs::create_dir_all(&data).expect("data");

    chmod(&data, 0o755);
    let wide = run(&Directories, &cx);
    assert_status(&wide, CheckStatus::Warn);
    assert!(wide.detail.contains("0755"), "{wide:?}");
    assert!(
        wide.fix
            .as_deref()
            .is_some_and(|f| f.starts_with("chmod 700"))
    );

    chmod(&data, 0o777);
    let open = run(&Directories, &cx);
    assert_status(&open, CheckStatus::Fail);
    assert!(open.detail.contains("0777"), "{open:?}");

    chmod(&data, 0o700);
    assert_status(&run(&Directories, &cx), CheckStatus::Ok);
}

#[test]
fn a_symlinked_or_foreign_directory_fails() {
    let world = World::new();
    let mut cx = world.cx();
    cx.env = cx.env.with("XDG_RUNTIME_DIR", world.root().join("run"));
    let real = world.root().join("elsewhere");
    fs::create_dir(&real).expect("real");
    fs::create_dir_all(world.root().join(".local/share")).expect("share");
    symlink(&real, world.root().join(".local/share/teapot")).expect("link");
    let outcome = run(&Directories, &cx);
    assert_status(&outcome, CheckStatus::Fail);
    assert!(outcome.detail.contains("symbolic link"), "{outcome:?}");

    // An owner other than this process's: ask for a different uid.
    // skip-guard: test data: this user's uid, to name another
    let me = rustix::process::getuid().as_raw();
    let found = directory("data", &real, me.wrapping_add(1), Privacy::Shared);
    assert_status(&found, CheckStatus::Fail);
    assert!(found.detail.contains("belongs to uid"), "{found:?}");
}

#[test]
fn a_project_store_other_users_can_read_fails() {
    let world = World::new();
    let (mut cx, dir) = world.project();
    cx.env = cx.env.with("XDG_RUNTIME_DIR", world.root().join("run"));
    assert_status(&run(&Directories, &cx), CheckStatus::Ok);
    chmod(dir.store(), 0o755);
    let outcome = run(&Directories, &cx);
    assert_status(&outcome, CheckStatus::Fail);
    assert!(outcome.detail.contains("project"), "{outcome:?}");
    chmod(dir.store(), 0o700);
}

// ---- config ----------------------------------------------------------------

#[test]
fn config_is_ok_without_a_project_and_with_the_default_file() {
    let world = World::new();
    assert_status(&run(&ConfigFile, &world.cx()), CheckStatus::Ok);
    let (cx, _dir) = world.project();
    assert_status(&run(&ConfigFile, &cx), CheckStatus::Ok);
}

#[test]
fn config_fails_for_syntax_unknown_keys_and_ranges() {
    let world = World::new();
    let (cx, dir) = world.project();
    let path = dir.config_path();
    for (text, mention) in [
        ("[proxy\nworkers = 2", "config.toml"),
        ("[nonsense]\nx = 1\n", "nonsense"),
        ("[proxy]\nworkers = 0\n", "workers"),
        ("[proxy]\nmax-connections = 0\n", "max-connections"),
        ("[budget]\nwarn-percent = 10\n", "warn-percent"),
    ] {
        fs::write(&path, text).expect("write");
        let outcome = run(&ConfigFile, &cx);
        assert_status(&outcome, CheckStatus::Fail);
        assert!(outcome.detail.contains(mention), "{text:?}: {outcome:?}");
        assert!(
            outcome
                .fix
                .as_deref()
                .is_some_and(|f| f.contains("config reload")),
            "{outcome:?}"
        );
    }
    fs::write(&path, "[proxy]\nworkers = 2\n").expect("write");
    assert_status(&run(&ConfigFile, &cx), CheckStatus::Ok);
}

// ---- database --------------------------------------------------------------

#[test]
fn database_ok_without_and_with_a_project_and_fails_when_damaged() {
    let world = World::new();
    assert_status(&run(&Database, &world.cx()), CheckStatus::Ok);
    let (cx, dir) = world.project();
    let ok = run(&Database, &cx);
    assert_status(&ok, CheckStatus::Ok);
    assert!(ok.detail.contains("schema version"), "{ok:?}");

    fs::write(dir.db_path(), b"this is not a database at all, just text").expect("damage");
    chmod(&dir.db_path(), 0o600);
    let fail = run(&Database, &cx);
    assert_status(&fail, CheckStatus::Fail);
    assert_eq!(fail.fix.as_deref(), Some("teapot projects verify"));
}

// ---- CA --------------------------------------------------------------------

fn make_ca(world: &World, now: OffsetDateTime) -> Authority {
    let store = CaStore::at(world.ca_dir());
    store
        .regenerate(
            &CaSubject::new("tester"),
            &RingKeys::ed25519(),
            &OsRandom,
            now,
        )
        .expect("ca")
}

/// A fixed "now" (the engine never reads the wall clock, tests included).
fn base_time() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_795_000_000).expect("timestamp")
}

fn clock_at(at: OffsetDateTime) -> SharedClock {
    Arc::new(Clockwork(at))
}

#[test]
fn ca_absent_is_ok_and_a_fresh_one_is_ok() {
    let world = World::new();
    let absent = run(&CertificateAuthority, &world.cx());
    assert_status(&absent, CheckStatus::Ok);
    assert!(absent.detail.contains("no CA"), "{absent:?}");

    let now = base_time();
    let ca = make_ca(&world, now);
    let mut cx = world.cx();
    cx.clock = clock_at(now);
    let ok = run(&CertificateAuthority, &cx);
    assert_status(&ok, CheckStatus::Ok);
    assert!(ok.detail.contains("days"), "{ok:?}");
    assert_eq!(ca.not_after().date(), (now + ROOT_VALIDITY).date());
}

/// The `ca` row and whether `doctor` fails, for the root in `world` at `now`.
fn ca_row(world: &World, now: OffsetDateTime) -> (DoctorCheck, bool) {
    let mut cx = world.cx();
    cx.clock = clock_at(now);
    let rows = run_checks(&cx, &[&CertificateAuthority]);
    let row = rows[0].clone();
    (row, reply(rows).gate.is_some())
}

#[test]
fn a_p256_root_is_ok_with_a_note_and_a_new_root_has_none() {
    let old = World::new();
    let store = CaStore::at(old.ca_dir());
    old_root::install(&store);
    let before = old_root::files(store.dir());
    let (row, failed) = ca_row(&old, old_root::MADE);
    assert_eq!((row.status, row.ok, failed), (CheckStatus::Ok, true, false));
    assert_eq!(row.key_type.as_deref(), Some("ecdsa-p256"));
    assert_eq!(row.fix, None, "information has no fix");
    for part in [
        "its key is ECDSA P-256",
        "New roots use ECDSA P-384",
        "`teapot ca regenerate`",
        "on each device remove the old root and install the new one",
    ] {
        assert!(row.detail.contains(part), "{part}: {}", row.detail);
    }
    assert_eq!(old_root::files(store.dir()), before);

    let new = World::new();
    CaStore::at(new.ca_dir())
        .regenerate(
            &CaSubject::new("tester"),
            &RingKeys::production_root(),
            &OsRandom,
            base_time(),
        )
        .expect("ca");
    let (row, failed) = ca_row(&new, base_time());
    assert_eq!((row.status, failed), (CheckStatus::Ok, false));
    assert_eq!(row.key_type.as_deref(), Some("ecdsa-p384"));
    assert!(row.detail.ends_with("its key is ECDSA P-384"), "{row:?}");
}

#[test]
fn an_expiring_or_expired_root_still_names_its_key_and_no_root_names_none() {
    let world = World::new();
    let (row, _) = ca_row(&world, old_root::MADE);
    assert_eq!(row.key_type, None);
    old_root::install(&CaStore::at(world.ca_dir()));
    for (days, status) in [
        (3 * 365 - 10, CheckStatus::Warn),
        (4 * 365, CheckStatus::Fail),
    ] {
        let (row, _) = ca_row(&world, old_root::MADE + Duration::days(days));
        assert_eq!(row.status, status);
        assert_eq!(row.key_type.as_deref(), Some("ecdsa-p256"));
    }
}

#[test]
fn ca_warns_near_expiry_and_fails_once_expired() {
    let world = World::new();
    let now = base_time();
    make_ca(&world, now);
    let mut cx = world.cx();

    cx.clock = clock_at(now + ROOT_VALIDITY - Duration::days(10));
    let near = run(&CertificateAuthority, &cx);
    assert_status(&near, CheckStatus::Warn);
    assert!(near.detail.contains("days left"), "{near:?}");

    cx.clock = clock_at(now + ROOT_VALIDITY - Duration::days(40));
    assert_status(&run(&CertificateAuthority, &cx), CheckStatus::Ok);

    cx.clock = clock_at(now + ROOT_VALIDITY + Duration::days(3));
    let expired = run(&CertificateAuthority, &cx);
    assert_status(&expired, CheckStatus::Fail);
    assert!(expired.detail.contains("expired"), "{expired:?}");
    assert_eq!(expired.fix.as_deref(), Some("teapot ca regenerate"));
}

#[test]
fn ca_with_an_unsafe_key_mode_or_a_damaged_file_fails() {
    let world = World::new();
    let now = base_time();
    make_ca(&world, now);
    let mut cx = world.cx();
    cx.clock = clock_at(now);
    let key = CaStore::at(world.ca_dir()).key_path();

    chmod(&key, 0o644);
    let loose = run(&CertificateAuthority, &cx);
    assert_status(&loose, CheckStatus::Fail);
    assert_eq!(loose.fix.as_deref(), Some("teapot ca show"));

    chmod(&key, 0o600);
    assert_status(&run(&CertificateAuthority, &cx), CheckStatus::Ok);

    fs::write(CaStore::at(world.ca_dir()).cert_path(), "not a certificate").expect("damage");
    assert_status(&run(&CertificateAuthority, &cx), CheckStatus::Fail);

    // One of the pair missing is not "no CA yet".
    fs::remove_file(&key).expect("remove");
    assert_status(&run(&CertificateAuthority, &cx), CheckStatus::Fail);
}

// ---- engine ----------------------------------------------------------------

#[test]
fn engine_check_with_no_project_no_engine_and_inside_an_engine() {
    let world = World::new();
    assert_status(&run(&EngineState, &world.cx()), CheckStatus::Ok);
    let (mut cx, _dir) = world.project();
    let none = run(&EngineState, &cx);
    assert_status(&none, CheckStatus::Ok);
    assert!(none.detail.contains("no engine runs"), "{none:?}");

    cx.engine = Some(EngineSelf {
        pid: 4242,
        instance: "abc".to_owned(),
        lua: None,
        socks: (
            "127.0.0.1:8080".parse().expect("listener"),
            SocksDispatch::Auto,
        ),
        pass: None,
        project_id: "00".repeat(16),
    });
    let inside = run(&EngineState, &cx);
    assert_status(&inside, CheckStatus::Ok);
    assert!(inside.detail.contains("4242"), "{inside:?}");
}

#[test]
fn socks_check_reports_live_modes_and_non_loopback_exposure() {
    let world = World::new();
    let mut cx = world.cx();
    let planned = run(&Socks, &cx);
    assert_status(&planned, CheckStatus::Ok);
    assert!(planned.detail.contains("next start on 127.0.0.1"));

    cx.engine = Some(EngineSelf {
        pid: 4242,
        instance: "abc".to_owned(),
        lua: None,
        socks: ("[::1]:8080".parse().expect("listener"), SocksDispatch::Only),
        pass: None,
        project_id: "00".repeat(16),
    });
    let ipv6 = run(&Socks, &cx);
    assert_status(&ipv6, CheckStatus::Ok);
    assert!(ipv6.detail.contains("SOCKS5 only (socks5h://[::1]:8080)"));

    let engine = cx.engine.as_mut().expect("engine");
    engine.socks = (
        "0.0.0.0:8080".parse().expect("listener"),
        SocksDispatch::Auto,
    );
    let exposed = run(&Socks, &cx);
    assert_status(&exposed, CheckStatus::Warn);
    assert!(exposed.detail.contains("no authentication"));
    assert!(exposed.detail.contains("non-loopback bind"));
    assert!(exposed.fix.expect("fix").contains("--listen 127.0.0.1:0"));
}

#[test]
fn an_engine_that_holds_the_lock_without_a_socket_fails() {
    let world = World::new();
    let (mut cx, dir) = world.project();
    cx.env = cx.env.with("XDG_RUNTIME_DIR", world.root().join("run"));
    // Hold the lock as an engine would, without ever binding its socket.
    let lock = EngineLock::acquire(&dir.lock_path(), "instance-1").expect("lock");
    let outcome = run(&EngineState, &cx);
    assert_status(&outcome, CheckStatus::Fail);
    assert!(outcome.detail.contains("control socket"), "{outcome:?}");
    assert!(
        outcome.detail.contains(&std::process::id().to_string()),
        "{outcome:?}"
    );
    drop(lock);
    assert_status(&run(&EngineState, &cx), CheckStatus::Ok);
}

/// bn-3n727: with the lock file gone, or all of `.teapot/`, the lock on the
/// project directory still says that the project is held.
#[test]
fn a_held_project_without_its_lock_file_fails() {
    let world = World::new();
    let (mut cx, dir) = world.project();
    cx.env = cx.env.with("XDG_RUNTIME_DIR", world.root().join("run"));
    let held = dir.acquire("instance-1").expect("project");
    fs::remove_file(dir.lock_path()).expect("the lock file");
    let outcome = run(&EngineState, &cx);
    assert_status(&outcome, CheckStatus::Fail);
    assert!(outcome.detail.contains("holds this project"), "{outcome:?}");
    fs::rename(dir.store(), world.root().join("moved")).expect("rename");
    assert_status(&run(&EngineState, &cx), CheckStatus::Fail);
    drop(held);
    assert_status(&run(&EngineState, &cx), CheckStatus::Ok);
}

// ---- pass ------------------------------------------------------------------

fn write_pass(path: &Path, text: &str, file_mode: u32) {
    fs::write(path, text).expect("pass");
    chmod(path, file_mode);
}

#[test]
fn pass_is_ok_when_none_is_configured_and_warns_when_one_is_required() {
    let world = World::new();
    assert_status(&run(&PassFile, &world.cx()), CheckStatus::Ok);

    let (cx, dir) = world.project();
    fs::write(dir.config_path(), "[pass]\nrequired = true\n").expect("config");
    let outcome = run(&PassFile, &cx);
    assert_status(&outcome, CheckStatus::Warn);
    assert!(outcome.detail.contains("required"), "{outcome:?}");
}

#[test]
fn a_loadable_pass_is_ok_from_the_flag_the_environment_and_the_config() {
    let world = World::new();
    let pass = world.root().join("pass.toml");
    write_pass(&pass, GOOD_PASS, 0o600);

    let mut cx = world.cx();
    cx.pass = Some(pass.clone());
    let flag = run(&PassFile, &cx);
    assert_status(&flag, CheckStatus::Ok);
    assert!(flag.detail.contains("flag"), "{flag:?}");

    let mut cx = world.cx();
    cx.env = cx.env.with("TEAPOT_PASS", &pass);
    assert_status(&run(&PassFile, &cx), CheckStatus::Ok);

    let (cx, dir) = world.project();
    fs::write(
        dir.config_path(),
        format!("[pass]\npath = {:?}\n", pass.display().to_string()),
    )
    .expect("config");
    let configured = run(&PassFile, &cx);
    assert_status(&configured, CheckStatus::Ok);
    assert!(configured.detail.contains("config"), "{configured:?}");

    let mut cx = world.cx();
    cx.engine = Some(EngineSelf {
        pid: 4242,
        instance: "abc".to_owned(),
        lua: None,
        socks: (
            "127.0.0.1:8080".parse().expect("listener"),
            SocksDispatch::Auto,
        ),
        pass: Some(pass),
        project_id: "00".repeat(16),
    });
    let running = run(&PassFile, &cx);
    assert_status(&running, CheckStatus::Ok);
    assert!(
        running.detail.contains("bound to the running engine"),
        "{running:?}"
    );
}

#[test]
fn a_pass_that_does_not_load_fails_with_hallpass_own_words() {
    let world = World::new();
    let mut cx = world.cx();

    cx.pass = Some(world.root().join("missing.toml"));
    assert_status(&run(&PassFile, &cx), CheckStatus::Fail);

    let loose = world.root().join("loose.toml");
    write_pass(&loose, GOOD_PASS, 0o666);
    cx.pass = Some(loose.clone());
    let insecure = run(&PassFile, &cx);
    assert_status(&insecure, CheckStatus::Fail);
    let expected = hallpass::load(&loose).expect_err("insecure").to_string();
    assert_eq!(insecure.detail, one_line(&expected));

    let bad = world.root().join("bad.toml");
    write_pass(&bad, "format = 1\n", 0o600);
    cx.pass = Some(bad.clone());
    let invalid = run(&PassFile, &cx);
    assert_status(&invalid, CheckStatus::Fail);
    let expected = hallpass::load(&bad).expect_err("invalid").to_string();
    assert_eq!(invalid.detail, one_line(&expected));
    assert!(
        invalid
            .fix
            .as_deref()
            .is_some_and(|f| f.starts_with("teapot pass check")),
        "{invalid:?}"
    );
}

// ---- disk ------------------------------------------------------------------

#[test]
fn disk_ok_warn_and_fail_against_the_budget() {
    let world = World::new();
    let (mut cx, dir) = world.project();
    fs::write(
        dir.config_path(),
        "[budget]\nmax-store-mib = 2048\nmin-free-mib = 1024\n",
    )
    .expect("config");
    let at = |free_mib: u64| Fake {
        free: free_mib * MIB,
        ..Fake::default()
    };

    cx.system = Box::new(at(10_000));
    let ok = run(&Disk, &cx);
    assert_status(&ok, CheckStatus::Ok);
    assert!(ok.detail.contains("10000 MiB free"), "{ok:?}");

    cx.system = Box::new(at(2000));
    let warn = run(&Disk, &cx);
    assert_status(&warn, CheckStatus::Warn);
    assert!(warn.detail.contains("could not grow"), "{warn:?}");

    cx.system = Box::new(at(500));
    let fail = run(&Disk, &cx);
    assert_status(&fail, CheckStatus::Fail);
    assert!(fail.detail.contains("capture would stop"), "{fail:?}");
}

#[test]
fn disk_measures_the_nearest_existing_directory_without_a_project() {
    let world = World::new();
    assert_status(&run(&Disk, &world.cx()), CheckStatus::Ok);
    let nearest = nearest_existing(&world.root().join("a/b/c"));
    assert_eq!(nearest, world.root());
}

// ---- playpen ---------------------------------------------------------------

fn fake_playpen(world: &World, script: &str) {
    let path = world.root().join("bin/playpen");
    fs::write(&path, script).expect("script");
    chmod(&path, 0o755);
}

#[test]
fn playpen_missing_warns_present_reports_its_version_and_a_broken_one_warns() {
    let world = World::new();
    let missing = run(&Playpen, &world.cx());
    assert_status(&missing, CheckStatus::Warn);
    assert!(missing.detail.contains("not on PATH"), "{missing:?}");

    fake_playpen(&world, "#!/bin/sh\necho 'playpen 0.3.1 (abc123)'\n");
    let ok = run(&Playpen, &world.cx());
    assert_status(&ok, CheckStatus::Ok);
    assert!(ok.detail.contains("playpen 0.3.1"), "{ok:?}");
    assert!(ok.detail.contains("bin/playpen"), "{ok:?}");

    fake_playpen(&world, "#!/bin/sh\nexit 3\n");
    assert_status(&run(&Playpen, &world.cx()), CheckStatus::Warn);

    // Not executable: not found.
    chmod(&world.root().join("bin/playpen"), 0o644);
    assert_status(&run(&Playpen, &world.cx()), CheckStatus::Warn);
}

#[test]
fn playpen_is_not_applicable_off_linux() {
    let world = World::new();
    let mut cx = world.cx();
    cx.system = Box::new(Fake {
        os: "macos",
        ..Fake::default()
    });
    assert_status(&run(&Playpen, &cx), CheckStatus::Ok);
}

// ---- file descriptors ------------------------------------------------------

#[test]
fn the_descriptor_limit_is_measured_against_the_connection_cap() {
    let world = World::new();
    let (mut cx, dir) = world.project();
    fs::write(dir.config_path(), "[proxy]\nmax-connections = 1000\n").expect("config");
    let limit = |nofile: u64| Fake {
        nofile,
        ..Fake::default()
    };

    cx.system = Box::new(limit(65_536));
    assert_status(&run(&Descriptors, &cx), CheckStatus::Ok);

    cx.system = Box::new(limit(1500));
    let warn = run(&Descriptors, &cx);
    assert_status(&warn, CheckStatus::Warn);
    assert!(warn.detail.contains("1000"), "{warn:?}");

    cx.system = Box::new(limit(256));
    let fail = run(&Descriptors, &cx);
    assert_status(&fail, CheckStatus::Fail);
    assert!(
        fail.fix.as_deref().is_some_and(|f| f.contains("ulimit -n")),
        "{fail:?}"
    );

    cx.system = Box::new(limit(u64::MAX));
    assert_status(&run(&Descriptors, &cx), CheckStatus::Ok);
}

// ---- the command -----------------------------------------------------------

#[test]
fn every_check_has_a_distinct_name_and_the_ids_are_the_documented_ones() {
    let ids: Vec<&str> = CHECKS.iter().map(|c| c.id()).collect();
    assert_eq!(
        ids,
        [
            "platform",
            "reactor",
            "directories",
            "config",
            "database",
            "ca",
            "engine",
            "socks5",
            "pass",
            "disk",
            "playpen",
            "fds",
            "browser",
            "browser-sandbox"
        ]
    );
}

#[test]
fn json_lists_every_check_with_ok_status_and_detail() {
    let world = World::new();
    let (cx, _dir) = world.project();
    let reply = reply(run_checks(&cx, CHECKS));
    let value = serde_json::to_value(&reply.value).expect("json");
    let Value::Array(checks) = value else {
        panic!("a list: {value}");
    };
    assert_eq!(checks.len(), CHECKS.len());
    for check in &checks {
        assert!(check["id"].is_string(), "{check}");
        assert!(check["ok"].is_boolean(), "{check}");
        assert!(check["detail"].is_string(), "{check}");
        assert!(["ok", "warn", "fail"].contains(&check["status"].as_str().expect("status")));
    }
}

#[test]
fn the_reply_is_a_failed_gate_exactly_when_a_check_failed() {
    let check = |id: &str, status| DoctorCheck {
        id: id.to_owned(),
        status,
        ok: status != CheckStatus::Fail,
        detail: "d".to_owned(),
        fix: (status != CheckStatus::Ok).then(|| CommandLine::fixed("teapot ca regenerate")),
        key_type: None,
        target: None,
    };
    let clean = reply(vec![
        check("a", CheckStatus::Ok),
        check("b", CheckStatus::Warn),
    ]);
    assert!(clean.gate.is_none());
    let failed = reply(vec![
        check("a", CheckStatus::Ok),
        check("b", CheckStatus::Fail),
    ]);
    let gate = failed.gate.expect("gate");
    assert_eq!(gate.reason, "checks-failed");
    assert!(gate.message.contains('b'), "{}", gate.message);
    assert!(
        failed.advice.iter().any(|a| a.kind == "next"),
        "{:?}",
        failed.advice
    );
}

#[test]
fn the_registered_command_exits_0_when_nothing_failed_and_3_when_a_check_did() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("acme");
    call(&dir, "projects.init", json!({})).expect("init");

    // The limits of the machine running the test are not under its control
    // (a low `ulimit -n` only warns), so only the exit class is asserted.
    let envelope = call(&dir, "doctor", json!({})).expect("doctor");
    assert_eq!(envelope.exit, Exit::Success, "{:?}", envelope.value);
    assert_eq!(envelope.key, "checks");
    assert_eq!(envelope.value.as_array().map(Vec::len), Some(CHECKS.len()));

    fs::write(dir.join(".teapot/config.toml"), "[proxy]\nworkers = 0\n").expect("config");
    let envelope = call(&dir, "doctor", json!({})).expect("doctor still answers");
    assert_eq!(envelope.exit, Exit::GateFailed);
    let config = envelope
        .value
        .as_array()
        .and_then(|a| a.iter().find(|c| c["id"] == "config"))
        .expect("config check");
    assert_eq!(config["status"], "fail");
    assert_eq!(config["ok"], false);
    assert!(
        envelope.advice.iter().any(|a| a.kind == "gate-failed"),
        "{:?}",
        envelope.advice
    );
}

/// Path, kind, mode, size and modification time of everything under `root`.
fn listing(root: &Path) -> BTreeMap<PathBuf, (bool, u32, u64, Option<std::time::SystemTime>)> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read_dir").flatten() {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).expect("meta");
            let mtime = meta.modified().ok();
            out.insert(
                path.clone(),
                (
                    meta.is_dir(),
                    meta.permissions().mode() & 0o7777,
                    meta.len(),
                    mtime,
                ),
            );
            if meta.is_dir() {
                stack.push(path);
            }
        }
    }
    out
}

#[test]
fn doctor_changes_nothing_on_disk() {
    let world = World::new();
    let (mut cx, dir) = world.project();
    // A CA, a pass, a damaged config and a loose directory: findings of every
    // kind, none of them repaired.
    make_ca(&world, base_time());
    let pass = world.root().join("pass.toml");
    write_pass(&pass, GOOD_PASS, 0o600);
    cx.pass = Some(pass);
    fs::write(dir.config_path(), "[proxy]\nworkers = 0\n").expect("config");
    chmod(&world.root().join(".local/share/teapot/ca"), 0o755);

    let before = listing(world.root());
    let results = reply(run_checks(&cx, CHECKS));
    assert!(results.gate.is_some(), "a failing check was exercised");
    let after = listing(world.root());
    assert_eq!(before, after, "doctor must change nothing");
}
