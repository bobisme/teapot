//! bn-bze7: `teapot oob serve --domain`, the built binary on loopback: the
//! flags under `--domain` need their partners, a key others can read is
//! refused with the fix, and a serve with `--https` prints the domain and
//! the listener. No `--dns` here: its delegation check would ask the
//! system resolver (crates/teapot-oob/tests/domain.rs tests it with an
//! injected one).

use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::exit_codes::{code, stderr};

struct World {
    tmp: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        Self {
            tmp: tempfile::tempdir().expect("tempdir"),
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args)
            .args(["--data", &self.tmp.path().join("oob").display().to_string()])
            .env("HOME", self.tmp.path())
            .env("XDG_STATE_HOME", self.tmp.path().join("state"))
            .env("XDG_RUNTIME_DIR", self.tmp.path().join("run"))
            .env_remove("TEAPOT_FORMAT")
            .env_remove("NO_COLOR")
            .stdin(Stdio::null());
        cmd
    }

    fn run(&self, args: &[&str]) -> std::process::Output {
        self.command(args).output().expect("teapot runs")
    }

    /// A certificate for `*.oob.test` and its key as PEM files.
    fn cert(&self, key_mode: u32) -> (PathBuf, PathBuf) {
        write_cert(self.tmp.path(), key_mode)
    }
}

fn write_cert(dir: &Path, key_mode: u32) -> (PathBuf, PathBuf) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    let cert = rcgen::CertificateParams::new(vec!["*.oob.test".to_owned()])
        .expect("params")
        .self_signed(&key)
        .expect("cert");
    let (c, k) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&c, cert.pem()).expect("cert");
    std::fs::write(&k, key.serialize_pem()).expect("key");
    std::fs::set_permissions(&k, std::fs::Permissions::from_mode(key_mode)).expect("mode");
    (c, k)
}

const BASE: [&str; 6] = [
    "oob",
    "serve",
    "--http",
    "127.0.0.1:0",
    "--api",
    "127.0.0.1:0",
];

fn with(extra: &[&str]) -> Vec<String> {
    BASE.iter().chain(extra).map(|s| (*s).to_owned()).collect()
}

#[test]
fn a_key_others_can_read_is_refused_with_the_fix() {
    let w = World::new();
    let (cert, key) = w.cert(0o644);
    let (cert, key) = (cert.display().to_string(), key.display().to_string());
    let args = with(&[
        "--domain",
        "oob.test",
        "--https",
        "127.0.0.1:0",
        "--https-cert",
        &cert,
        "--https-key",
        &key,
    ]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = w.run(&args);
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("oob-https-cert"), "{err}");
    assert!(err.contains(&format!("chmod 600 {key}")), "{err}");
}

#[test]
fn the_flags_under_domain_need_their_partners() {
    let w = World::new();
    for extra in [
        &["--dns", "127.0.0.1:0"][..],
        &["--domain", "oob.test", "--ns", "ns1.oob.test"],
        &["--domain", "oob.test", "--public-ip", "192.0.2.1"],
        &["--domain", "oob.test", "--https", "127.0.0.1:0"],
        &["--domain", "oob.test", "--https-key", "k.pem"],
        &["--domain", "not a name"],
        // --dns needs --ns and --public-ip: refused before any lookup.
        &["--domain", "oob.test", "--dns", "127.0.0.1:0"],
        &[
            "--domain",
            "oob.test",
            "--dns",
            "127.0.0.1:0",
            "--ns",
            "ns1.oob.test",
        ],
    ] {
        let args = with(extra);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = w.run(&args);
        assert_eq!(code(&out), 1, "{extra:?}: {}", stderr(&out));
    }
}

#[test]
fn serve_with_https_prints_the_domain_and_its_listener() {
    let w = World::new();
    let (cert, key) = w.cert(0o600);
    let (cert, key) = (cert.display().to_string(), key.display().to_string());
    let mut args = vec!["--json".to_owned()];
    args.extend(with(&[
        "--domain",
        "OOB.test",
        "--https",
        "127.0.0.1:0",
        "--https-cert",
        &cert,
        "--https-key",
        &key,
    ]));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut child = w
        .command(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("serve runs");
    let mut line = String::new();
    BufReader::new(child.stdout.take().expect("stdout"))
        .read_line(&mut line)
        .expect("the start line");
    let _ = child.kill();
    let _ = child.wait();
    let value: Value = serde_json::from_str(&line).expect("json");
    assert_eq!(value["domain"], "oob.test");
    assert_eq!(value["https"]["class"], "loopback");
    assert!(
        value["https"]["addr"]
            .as_str()
            .is_some_and(|a| a.starts_with("127.0.0.1:"))
    );
    assert_eq!(value["dns"], Value::Null);
    assert_eq!(value["delegation"], Value::Null);
}
