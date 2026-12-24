//! `teapot ca show|export|install|regenerate` as the built binary runs them
//! (bn-p77), with no engine and a CA directory injected through the child's
//! environment (`XDG_DATA_HOME`, `HOME`), never the real one.
//!
//! A terminal cannot be faked here, so the typed confirmation itself is tested
//! at the registry level in `teapot-engine`; these tests check what happens
//! off a terminal: level 3 is refused (exit 4), level 2 needs `--yes` (exit 1).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use teapot_engine::ca::authority::{CaStore, CaSubject};
use teapot_engine::ca::mint::RingKeys;
use teapot_engine::ca::serial::OsRandom;
use teapot_engine::clock::{Clock as _, SystemClock};

/// A temporary home: the child sees only this.
struct Home(tempfile::TempDir);

impl Home {
    fn new() -> Self {
        Self(tempfile::tempdir().expect("tempdir"))
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    fn ca_dir(&self) -> std::path::PathBuf {
        self.path().join("data/teapot/ca")
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin") // skip-guard: test data: a path given to the code under test, never looked up here
            .env("HOME", self.path())
            .env("XDG_DATA_HOME", self.path().join("data"))
            .env("XDG_STATE_HOME", self.path().join("state"))
            .env("XDG_RUNTIME_DIR", self.path().join("run"))
            .env("USER", "tester")
            .env("TERM", "xterm")
            .current_dir(self.path())
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs")
    }

    fn json(&self, args: &[&str]) -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
        serde_json::from_slice(&out.stdout).expect("json envelope")
    }
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("exited normally")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("meta").permissions().mode() & 0o7777
}

/// Creates the CA the way a first `ca regenerate --yes` does.
fn with_ca() -> Home {
    let home = Home::new();
    let out = home.run(&["ca", "regenerate", "--yes"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    home
}

fn key_body(home: &Home) -> String {
    fs::read_to_string(home.ca_dir().join("teapot-ca.key"))
        .expect("key")
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect()
}

#[test]
fn show_without_a_ca_is_exit_2_with_a_fix_and_creates_nothing() {
    let home = Home::new();
    let out = home.run(&["ca", "show"]);
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    assert_eq!(stdout(&out), "");
    assert!(
        stderr(&out).contains("teapot ca regenerate"),
        "{}",
        stderr(&out)
    );
    assert!(!home.ca_dir().exists());
}

#[test]
fn regenerate_needs_yes_off_a_terminal_and_dry_run_changes_nothing() {
    let home = Home::new();
    let out = home.run(&["ca", "regenerate"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    assert!(stderr(&out).contains("--yes"), "{}", stderr(&out));
    assert!(!home.ca_dir().exists(), "nothing was created");

    let dry = home.run(&["ca", "regenerate", "--dry-run", "--json"]);
    assert_eq!(code(&dry), 0, "{}", stderr(&dry));
    let value: Value = serde_json::from_slice(&dry.stdout).expect("json");
    assert_eq!(value["regenerated"]["dry_run"], true);
    assert!(!home.ca_dir().exists(), "a dry run creates nothing");
}

#[test]
fn regenerate_creates_then_replaces_the_ca() {
    let home = with_ca();
    let key = home.ca_dir().join("teapot-ca.key");
    assert_eq!(mode(&key), 0o600);
    assert_eq!(mode(&home.ca_dir()), 0o700);
    let first = home.json(&["ca", "show"]);
    assert_eq!(first["ca"]["safe"], true);
    assert_eq!(first["ca"]["usable"], true);
    let before = first["ca"]["fingerprint_sha256"]
        .as_str()
        .expect("fp")
        .to_owned();

    let dry = home.json(&["ca", "regenerate", "--dry-run"]);
    assert_eq!(
        dry["regenerated"]["previous"]["fingerprint_sha256"],
        before.as_str()
    );
    assert_eq!(
        home.json(&["ca", "show"])["ca"]["fingerprint_sha256"],
        before.as_str(),
        "the dry run changed nothing"
    );

    let replaced = home.json(&["ca", "regenerate", "--yes"]);
    let after = replaced["regenerated"]["current"]["fingerprint_sha256"]
        .as_str()
        .expect("fp");
    assert_ne!(after, before);
    assert_eq!(
        replaced["regenerated"]["previous"]["fingerprint_sha256"],
        before.as_str()
    );
    assert_eq!(
        home.json(&["ca", "show"])["ca"]["fingerprint_sha256"],
        after
    );
}

#[test]
fn show_text_output_names_the_fingerprint_and_not_the_key() {
    let home = with_ca();
    let out = home.run(&["ca", "show"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    let fp = home.json(&["ca", "show"])["ca"]["fingerprint_sha256"]
        .as_str()
        .expect("fp")
        .to_owned();
    assert!(text.contains(&fp), "{text}");
    assert!(!text.contains(&key_body(&home)));
    assert!(!text.contains("PRIVATE KEY"));
}

#[test]
fn export_prints_or_writes_the_certificate_and_never_the_key() {
    let home = with_ca();
    let stored = fs::read_to_string(home.ca_dir().join("teapot-ca.pem")).expect("cert");

    let value = home.json(&["ca", "export"]);
    assert_eq!(value["export"]["pem"], stored.as_str());
    let out = home.run(&["ca", "export"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(!stdout(&out).contains(&key_body(&home)));
    assert!(!stdout(&out).contains("PRIVATE KEY"));

    let pem = home.path().join("out.pem");
    home.json(&["ca", "export", pem.to_str().expect("utf-8")]);
    assert_eq!(fs::read_to_string(&pem).expect("pem"), stored);

    let der = home.path().join("out.der");
    home.json(&["ca", "export", der.to_str().expect("utf-8"), "--der"]);
    let bytes = fs::read(&der).expect("der");
    assert_eq!(bytes[0], 0x30, "a DER SEQUENCE");
    // A DER certificate is one SEQUENCE spanning the whole file.
    assert!(bytes.len() > 300 && !bytes.starts_with(b"-----"));
}

#[test]
fn export_with_key_off_a_terminal_is_refused_and_writes_nothing() {
    let home = with_ca();
    let key_out = home.path().join("exported.key");
    let key_arg = key_out.to_str().expect("utf-8");
    for extra in [&[][..], &["--yes"][..]] {
        let mut args = vec!["ca", "export", "--with-key", "--key-out", key_arg];
        args.extend_from_slice(extra);
        let out = home.run(&args);
        assert_eq!(code(&out), 4, "{args:?}: {}", stderr(&out));
        assert_eq!(stdout(&out), "", "{args:?}");
        assert!(!key_out.exists(), "{args:?} wrote the key");
        assert!(!stderr(&out).contains(&key_body(&home)));
    }
}

#[test]
fn install_prints_the_steps_and_changes_nothing_in_home() {
    let home = with_ca();
    let tree = || {
        let mut all = Vec::new();
        let mut stack = vec![home.path().to_owned()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(dir).expect("dir") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    stack.push(path.clone());
                }
                all.push(path);
            }
        }
        all.sort();
        all
    };
    let before = tree();
    let value = home.json(&["ca", "install", "--platform", "linux"]);
    assert_eq!(value["install"]["performed"], false);
    let commands = value["install"]["targets"].to_string();
    let cert = home.ca_dir().join("teapot-ca.pem");
    assert!(
        commands.contains(cert.to_str().expect("utf-8")),
        "{commands}"
    );
    assert!(commands.contains("certutil"));

    let text = home.run(&["ca", "install", "--platform", "macos"]);
    assert_eq!(code(&text), 0, "{}", stderr(&text));
    assert!(
        stdout(&text).contains("security add-trusted-cert"),
        "{}",
        stdout(&text)
    );
    assert_eq!(tree(), before, "no file was created or changed");
}

#[test]
fn an_unsafe_key_mode_shows_as_unsafe() {
    let home = with_ca();
    let key = home.ca_dir().join("teapot-ca.key");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).expect("chmod");
    let value = home.json(&["ca", "show"]);
    assert_eq!(value["ca"]["safe"], false);
    assert_eq!(value["ca"]["usable"], false);
}

/// Starts an engine for a project in `home`, runs `during`, and stops it.
fn with_engine(home: &Home, during: impl FnOnce()) {
    let run = home.path().join("run");
    fs::create_dir_all(&run).expect("run directory");
    fs::set_permissions(&run, fs::Permissions::from_mode(0o700)).expect("chmod");
    let project = home.path().join("p");
    let project = project.to_str().expect("utf-8");
    let out = home.run(&[
        "--project",
        project,
        "proxy",
        "start",
        "--detach",
        "--listen",
        "127.0.0.1:0",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    during();
    let out = home.run(&["--project", project, "proxy", "stop"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    teapot_test_support::procs::wait_none_left(home.path(), std::time::Duration::from_secs(60))
        .expect("the engine is gone");
}

#[test]
fn the_first_engine_start_makes_a_p384_root() {
    let home = Home::new();
    with_engine(&home, || {
        assert_eq!(home.json(&["ca", "show"])["ca"]["key_type"], "ecdsa-p384");
    });
}

/// A root made before new roots were P-384. (Made here and not read from the
/// engine's fixture, because the binary reads the real clock.)
#[test]
fn an_engine_keeps_a_p256_root_and_only_regenerate_replaces_it() {
    let home = Home::new();
    let store = CaStore::at(home.ca_dir());
    store
        .regenerate(
            &CaSubject::new("tester"),
            &RingKeys::ecdsa_p256(),
            &OsRandom,
            SystemClock::shared().now_utc(),
        )
        .expect("P-256 root");
    let files = || {
        [store.key_path(), store.cert_path()].map(|path| {
            let meta = fs::metadata(&path).expect("meta");
            (
                fs::read(&path).expect("read"),
                meta.permissions().mode(),
                meta.modified().expect("mtime"),
            )
        })
    };
    let before = files();
    with_engine(&home, || {
        assert_eq!(home.json(&["ca", "show"])["ca"]["key_type"], "ecdsa-p256");
        // `json` asserts that doctor exits 0.
        let doctor = home.json(&["doctor"]);
        let row = doctor["checks"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["id"] == "ca"))
            .expect("the ca check");
        assert_eq!(row["status"], "ok", "{row}");
        assert_eq!(row["key_type"], "ecdsa-p256", "{row}");
        let text = stdout(&home.run(&["ca", "show"]));
        assert!(text.contains("ecdsa-p256"), "{text}");
    });
    assert_eq!(files(), before, "an engine start and stop changed the root");

    let replaced = home.json(&["ca", "regenerate", "--yes"]);
    assert_eq!(home.json(&["ca", "show"])["ca"]["key_type"], "ecdsa-p384");
    let retired = replaced["regenerated"]["retired_certificate"]
        .as_str()
        .expect("the old certificate is kept");
    assert_eq!(fs::read(retired).expect("retired"), before[1].0);
}
