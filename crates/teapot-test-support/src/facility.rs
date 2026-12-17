//! bn-1ct1r: a test that needs something of the host (a real `sshd`,
//! unprivileged user namespaces, `curl`, a pseudo-terminal, an IPv6
//! loopback, ...) says so here, and nowhere else.
//!
//! - [`has`] runs the facility's own probe (cached per process) and
//!   answers whether the test may go on.
//! - [`needs`] takes a probe the test ran itself (an `Sshd::start`, a
//!   Chromium discovery) and gives back its value when it worked.
//!
//! When the facility is missing:
//!
//! - by default (a local run) one line on stderr, `SKIPPED-ENV <test>:
//!   needs <facility>: <why>`, a line in the skip log, and the caller returns
//!   (or leaves out that one case);
//! - with [`REQUIRE_ENV`] at `1` (CI) or [`BROWSER_TESTS_ENV`] set (`just
//!   browser-tests`) the test FAILS with the reason, so a runner that lost a
//!   facility goes red instead of passing what it never ran;
//! - except a facility named in [`ALLOW_ENV`] (`cargo`): it skips even
//!   then. CI names each one it cannot provide there, with its reason, in one
//!   list. The list never applies under `just browser-tests`, nor to a client
//!   of a qualification suite ([`needs_for_qualification`]: the HTTP/1.1 and
//!   HTTP/2 client matrices), which also fails when the suite's own switch is
//!   set.
//!
//! The skip log ([`LOG_ENV`], set by `just test`) gets one line per skip:
//! `<facility>\t<test>\t<why>`; `just check` counts them
//! (`scripts/test-skips.sh`). A test may hide a facility from its probe
//! with [`HIDE_ENV`] (`<name>,...`), which is how the skip and the failure are
//! shown to work (`tests/facility.rs`).
//!
//! A guard (`tests/skip_guard.rs`) fails on a skip written any other way:
//! a print that says "skip", or a `return` right after a probe.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// `1`: a missing facility fails the test (CI sets it).
pub const REQUIRE_ENV: &str = "TEAPOT_REQUIRE_ALL_TESTS";
/// Set by `just browser-tests`: there, too, a missing facility fails.
pub const BROWSER_TESTS_ENV: &str = "TEAPOT_BROWSER_TESTS";
/// Facility names, comma-separated, that may skip even when required.
pub const ALLOW_ENV: &str = "TEAPOT_ALLOW_MISSING";
/// Facility names, comma-separated, whose probe reports them missing.
pub const HIDE_ENV: &str = "TEAPOT_TEST_HIDE_FACILITY";
/// A file each skip appends one line to.
pub const LOG_ENV: &str = "TEAPOT_SKIP_LOG";
/// The prefix of the one stderr line of a skip.
pub const SKIP_LINE: &str = "SKIPPED-ENV";

/// Something of the host a test needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Facility {
    /// OpenSSH's `sshd`, `ssh`, `ssh-keygen` and `script` (the real-sshd tests).
    Sshd,
    /// `unshare`, `ip` and unprivileged user and network namespaces with a
    /// dummy link.
    NetNamespaces,
    /// `unshare -Urnpm --fork --mount-proc`: user, network, PID and mount
    /// namespaces (the interop lab).
    PidNamespaces,
    /// `script(1)`, for a pseudo-terminal.
    Pty,
    /// `curl`.
    Curl,
    /// `curl` built with HTTP/2.
    CurlHttp2,
    /// `python3`.
    Python3,
    /// Python's `requests`.
    PythonRequests,
    /// Python's `httpx` and `h2`.
    PythonHttpx,
    /// `node` (with `node:http2`).
    Node,
    /// `bun`.
    Bun,
    /// `bash`.
    Bash,
    /// `zsh`.
    Zsh,
    /// `fish`.
    Fish,
    /// `/usr/bin/flock`.
    Flock,
    /// A socket at `[::1]`.
    Ipv6Loopback,
    /// `pidfd_open` on this process.
    Pidfd,
    /// SIGINT is not ignored in this process (a shell's background job
    /// without job control ignores it, and children inherit that).
    Sigint,
    /// OpenSSL and the NSS tools (`certutil`), for the trust-store tests.
    TrustStoreTools,
    /// A display (`DISPLAY` or `WAYLAND_DISPLAY`) for a headed browser.
    Display,
    /// A Chromium teapot's discovery finds.
    Chromium,
    /// A working `playpen`.
    Playpen,
    /// Cargo (the test binary's `CARGO`): an archive-only CI slice has none.
    Cargo,
    /// A test user that is not root and does not own `/` (root owns `/` and
    /// `/usr`, and passes every permission check; in a user namespace the
    /// test user can own `/`).
    NotRoot,
    /// The test runs under cargo-nextest (`NEXTEST` set): one process per
    /// test, each the leader of its process group.
    Nextest,
    /// `perl` (the nextest setup script probes pidfd with it).
    Perl,
}

impl Facility {
    /// Every facility, for the guard and the docs.
    pub const ALL: [Self; 26] = [
        Self::Sshd,
        Self::NetNamespaces,
        Self::PidNamespaces,
        Self::Pty,
        Self::Curl,
        Self::CurlHttp2,
        Self::Python3,
        Self::PythonRequests,
        Self::PythonHttpx,
        Self::Node,
        Self::Bun,
        Self::Bash,
        Self::Zsh,
        Self::Fish,
        Self::Flock,
        Self::Ipv6Loopback,
        Self::Pidfd,
        Self::Sigint,
        Self::TrustStoreTools,
        Self::Display,
        Self::Chromium,
        Self::Playpen,
        Self::Cargo,
        Self::NotRoot,
        Self::Nextest,
        Self::Perl,
    ];

    /// The name [`ALLOW_ENV`], [`HIDE_ENV`] and the skip line use.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sshd => "sshd",
            Self::NetNamespaces => "netns",
            Self::PidNamespaces => "pidns",
            Self::Pty => "pty",
            Self::Curl => "curl",
            Self::CurlHttp2 => "curl-http2",
            Self::Python3 => "python3",
            Self::PythonRequests => "python-requests",
            Self::PythonHttpx => "python-httpx",
            Self::Node => "node",
            Self::Bun => "bun",
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
            Self::Flock => "flock",
            Self::Ipv6Loopback => "ipv6",
            Self::Pidfd => "pidfd",
            Self::Sigint => "sigint",
            Self::TrustStoreTools => "trust-store-tools",
            Self::Display => "display",
            Self::Chromium => "chromium",
            Self::Playpen => "playpen",
            Self::Cargo => "cargo",
            Self::NotRoot => "not-root",
            Self::Nextest => "nextest",
            Self::Perl => "perl",
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// Whether `facility` is here, by its own probe; when it is not, the skip or
/// the failure of the module docs. The probe runs once per process.
///
/// # Panics
///
/// When the facility is missing and required (the module docs), or when it
/// has no probe of its own ([`Facility::Pidfd`], [`Facility::TrustStoreTools`],
/// [`Facility::Chromium`], [`Facility::Playpen`], [`Facility::Cargo`]: the test
/// probes and calls [`needs`]).
#[must_use]
#[track_caller]
pub fn has(facility: Facility) -> bool {
    needs(facility, probe(facility).map(|_| ())).is_some()
}

/// What [`has`] found: the program's path for [`Facility::Pty`],
/// [`Facility::Sshd`] (`sshd`'s), [`Facility::Bash`], [`Facility::Zsh`],
/// [`Facility::Fish`] and [`Facility::Playpen`], else nothing.
///
/// # Panics
///
/// As [`has`].
#[must_use]
#[track_caller]
pub fn find(facility: Facility) -> Option<PathBuf> {
    needs(facility, probe(facility)).map(Option::unwrap_or_default)
}

/// `probe`'s value when it worked and `facility` is not hidden; else the
/// skip (`None`) or the failure of the module docs.
///
/// # Panics
///
/// When the facility is missing and required.
#[must_use]
#[track_caller]
pub fn needs<T>(facility: Facility, probe: Result<T, String>) -> Option<T> {
    decide(facility, probe, Strict::No)
}

/// [`needs`] for a client of a qualification suite (review th-2a5mjo).
///
/// Its result is evidence that every client was checked, so a missing client
/// fails wherever a missing facility fails ([`required`]) and also when the
/// suite's own switch `suite_env` is set (its older "require all" variable,
/// such as `TEAPOT_HTTP2_INTEROP_REQUIRE_ALL`, which keeps its meaning).
/// [`ALLOW_ENV`] never lets it skip.
///
/// # Panics
///
/// When the facility is missing and required.
#[must_use]
#[track_caller]
pub fn needs_for_qualification<T>(
    suite_env: &str,
    facility: Facility,
    probe: Result<T, String>,
) -> Option<T> {
    decide(facility, probe, Strict::Suite(suite_env))
}

/// Whether a qualification suite with switch `suite_env` requires every
/// client here: [`required`], or the switch is set.
#[must_use]
pub fn qualifying(suite_env: &str) -> bool {
    required() || std::env::var_os(suite_env).is_some()
}

#[derive(Clone, Copy)]
enum Strict<'a> {
    No,
    Suite(&'a str),
}

#[track_caller]
fn decide<T>(facility: Facility, probe: Result<T, String>, strict: Strict<'_>) -> Option<T> {
    let why = if hidden(facility) {
        format!("hidden by {HIDE_ENV}")
    } else {
        match probe {
            Ok(value) => return Some(value),
            Err(why) => why,
        }
    };
    let name = facility.name();
    let test = std::thread::current()
        .name()
        .unwrap_or("<unnamed test>")
        .to_owned();
    let fails = match strict {
        Strict::No => required() && !allowed(name),
        Strict::Suite(suite) => qualifying(suite),
    };
    if let Strict::Suite(suite) = strict {
        assert!(
            !fails,
            "{test} needs {name}, which is missing here: {why}. A qualification suite requires \
             every client under {REQUIRE_ENV}=1, {BROWSER_TESTS_ENV} or {suite}; {ALLOW_ENV} does not apply"
        );
    }
    assert!(
        !fails,
        "{test} needs {name}, which is missing here: {why}. {REQUIRE_ENV}=1 (or {BROWSER_TESTS_ENV}) \
         makes that a failure: provide it, or name it in {ALLOW_ENV} with a reason"
    );
    eprintln!("{SKIP_LINE} {test}: needs {name}: {why}");
    if let Some(log) = std::env::var_os(LOG_ENV) {
        // One write per line, appended: lines of parallel tests do not mix.
        let line = format!("{name}\t{test}\t{}\n", why.replace(['\n', '\t'], " "));
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
        {
            let _ = file.write_all(line.as_bytes());
        }
    }
    None
}

/// Whether a missing facility fails the test here.
#[must_use]
pub fn required() -> bool {
    std::env::var(REQUIRE_ENV).is_ok_and(|v| v == "1")
        || std::env::var_os(BROWSER_TESTS_ENV).is_some()
}

/// Whether `name` may skip although required: listed in [`ALLOW_ENV`], and
/// not under `just browser-tests`, where every skip fails.
fn allowed(name: &str) -> bool {
    std::env::var_os(BROWSER_TESTS_ENV).is_none() && listed(ALLOW_ENV, name)
}

fn listed(var: &str, name: &str) -> bool {
    std::env::var(var).is_ok_and(|v| v.split(',').any(|n| n.trim() == name))
}

fn hidden(facility: Facility) -> bool {
    listed(HIDE_ENV, facility.name())
}

/// The facility's own probe, cached per process, with no skip or failure:
/// what [`has`] and [`find`] look at, for a test that probes as part of a
/// fixture and gives the fixture's result to [`needs`].
///
/// # Errors
///
/// Why the facility is not here.
///
/// # Panics
///
/// For a facility with no probe of its own (see [`has`]).
pub fn probe(facility: Facility) -> Result<Option<PathBuf>, String> {
    static CACHE: [OnceLock<Result<Option<PathBuf>, String>>; Facility::ALL.len()] =
        [const { OnceLock::new() }; Facility::ALL.len()];
    CACHE[facility.index()]
        .get_or_init(|| run_probe(facility))
        .clone()
}

/// The first of `paths` that exists.
fn first_of(paths: &[&str]) -> Option<PathBuf> {
    paths
        .iter()
        .map(Path::new)
        .find(|p| p.exists())
        .map(Path::to_path_buf)
}

/// `program args` runs and exits 0; `Err` says why not.
fn runs(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{program} is not installed ({e})"))?;
    if !out.status.success() {
        return Err(format!(
            "{program} {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn run_probe(facility: Facility) -> Result<Option<PathBuf>, String> {
    match facility {
        Facility::Sshd => {
            // Arch has sshd in /usr/bin, Debian and Ubuntu in /usr/sbin.
            let sshd = first_of(&["/usr/sbin/sshd", "/usr/bin/sshd"])
                .ok_or("no sshd in /usr/sbin or /usr/bin (openssh-server)")?;
            for tool in ["/usr/bin/ssh", "/usr/bin/ssh-keygen", "/usr/bin/script"] {
                if !Path::new(tool).exists() {
                    return Err(format!("{tool} is not installed"));
                }
            }
            Ok(Some(sshd))
        }
        Facility::NetNamespaces => {
            for tool in ["unshare", "ip"] {
                runs(tool, &["-V"])?;
            }
            runs(
                "unshare",
                &["-Urn", "ip", "link", "add", "d0", "type", "dummy"],
            )
            .map_err(|_| {
                "unprivileged user and network namespaces with a dummy link are refused".to_owned()
            })?;
            Ok(None)
        }
        Facility::PidNamespaces => {
            for tool in ["unshare", "ip"] {
                runs(tool, &["-V"])?;
            }
            runs("unshare", &["-Urnpm", "--fork", "--mount-proc", "true"]).map_err(|_| {
                "unprivileged user, network, PID and mount namespaces are refused".to_owned()
            })?;
            Ok(None)
        }
        Facility::Pty => first_of(&["/usr/bin/script", "/bin/script"])
            .map(Some)
            .ok_or_else(|| "no `script` program for a pseudo-terminal".to_owned()),
        Facility::Curl => runs("curl", &["--version"]).map(|_| None),
        Facility::CurlHttp2 => {
            let text = runs("curl", &["--version"])?;
            if text.lines().any(|l| l.contains("HTTP2")) {
                Ok(None)
            } else {
                Err("curl is installed without HTTP/2 support".to_owned())
            }
        }
        Facility::Python3 => runs("python3", &["-I", "-c", "import urllib.request"]).map(|_| None),
        Facility::PythonRequests => runs("python3", &["-I", "-c", "import requests"]).map(|_| None),
        Facility::PythonHttpx => runs("python3", &["-I", "-c", "import httpx, h2"]).map(|_| None),
        Facility::Node => runs("node", &["-e", "require('node:http2')"]).map(|_| None),
        Facility::Bun => runs("bun", &["--version"]).map(|_| None),
        Facility::Bash => shell("bash", &["--norc", "--noprofile"]),
        Facility::Zsh => shell("zsh", &["-f"]),
        Facility::Fish => shell("fish", &["--no-config"]),
        Facility::Perl => runs("perl", &["-v"]).map(|_| None),
        Facility::Flock => first_of(&["/usr/bin/flock"])
            .map(Some)
            .ok_or_else(|| "no /usr/bin/flock".to_owned()),
        Facility::Ipv6Loopback => std::net::TcpListener::bind("[::1]:0")
            .map(|_| None)
            .map_err(|e| format!("no IPv6 loopback here ({e})")),
        Facility::Sigint => {
            let ignored = std::fs::read_to_string("/proc/self/status")
                .ok()
                .and_then(|status| {
                    status
                        .lines()
                        .find_map(|line| line.strip_prefix("SigIgn:"))
                        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
                })
                .is_some_and(|mask| mask & 0b10 != 0);
            if ignored {
                Err(
                    "SIGINT is ignored in this process (a background job without job control)"
                        .to_owned(),
                )
            } else {
                Ok(None)
            }
        }
        Facility::Display => {
            if std::env::var_os("DISPLAY").is_some()
                || std::env::var_os("WAYLAND_DISPLAY").is_some()
            {
                Ok(None)
            } else {
                Err("no DISPLAY or WAYLAND_DISPLAY for a headed browser".to_owned())
            }
        }
        Facility::NotRoot | Facility::Nextest => process_probe(facility),
        Facility::Playpen => playpen(),
        Facility::Pidfd | Facility::TrustStoreTools | Facility::Chromium | Facility::Cargo => {
            panic!(
                "{} has no probe of its own: probe it in the test and call facility::needs",
                facility.name()
            )
        }
    }
}

/// The probes of the test process itself.
fn process_probe(facility: Facility) -> Result<Option<PathBuf>, String> {
    use std::os::unix::fs::MetadataExt as _;
    let me = rustix::process::getuid();
    let (here, why) = match facility {
        Facility::NotRoot => {
            let root_owner = std::fs::symlink_metadata("/").map(|m| m.uid());
            (
                !me.is_root() && root_owner.is_ok_and(|o| o != me.as_raw()),
                "the tests run as root, or as the owner of /",
            )
        }
        _ => (
            std::env::var_os("NEXTEST").is_some(),
            "not run by cargo-nextest (NEXTEST is not set)",
        ),
    };
    if here { Ok(None) } else { Err(why.to_owned()) }
}

/// A shell that runs `-c true` with `quiet`: its path in `PATH`.
fn shell(name: &str, quiet: &[&str]) -> Result<Option<PathBuf>, String> {
    let mut args = quiet.to_vec();
    args.extend(["-c", "true"]);
    runs(name, &args)?;
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
        .map(Some)
        .ok_or_else(|| format!("{name} runs but is not a file in PATH"))
}

/// `TEAPOT_PLAYPEN`, when its `doctor` passes.
fn playpen() -> Result<Option<PathBuf>, String> {
    let program =
        std::env::var_os("TEAPOT_PLAYPEN").ok_or_else(|| "TEAPOT_PLAYPEN is not set".to_owned())?;
    let name = program.to_string_lossy().into_owned();
    runs(&name, &["doctor", "--format", "json"])
        .map(|_| Some(PathBuf::from(&program)))
        .map_err(|_| format!("{name} doctor fails"))
}
