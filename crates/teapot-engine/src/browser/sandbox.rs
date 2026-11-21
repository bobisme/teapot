//! The browser's sandbox, as `/proc` shows it.
//!
//! A renderer is a descendant of the browser process whose command line
//! holds `--type=renderer`. Its `Seccomp:` line in `/proc/<pid>/status` is
//! 2 (a filter) when Chromium's sandbox is on (plan 9.1; spike 5 item 3).
//! Descendants are found through the parent links of `/proc/<pid>/stat`, as
//! this process's PID namespace numbers them; the renderers' own nested
//! namespaces do not hide them from it.
//!
//! When the sandbox cannot start, Chromium prints `No usable sandbox!` and
//! exits: [`sandbox_refused`] recognises that.
//!
//! Owner: bn-1a5.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use teapot_api::commands::browser::{Renderer, SandboxReport};

use crate::clock::Clock;

/// How long a renderer seen without its filter (seccomp mode 0) is re-read
/// before the browser is ended.
///
/// A renderer is forked from the zygote and
/// installs its filter within milliseconds of starting; one read of `/proc`
/// can land in that window (bn-1nz3). Three seconds is far more than that
/// takes, yet short enough that a renderer that really runs without a filter
/// ends the browser soon.
pub const SETTLE: Duration = Duration::from_secs(3);

/// How often `/proc` is re-read while settling.
pub const RECHECK: Duration = Duration::from_millis(50);

/// How a bounded check ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settled {
    /// The last reading.
    pub report: SandboxReport,
    /// Whether the check passed: at least one renderer (when one is
    /// required) and every renderer read under a filter.
    pub passed: bool,
    /// How long the check re-read before it ended (by the clock it was
    /// given).
    pub waited: Duration,
}

/// Reads the renderers under `root` until every one shows its filter, for at
/// most `bound`.
///
/// A renderer at mode 0 is read again after `RECHECK`; one that has exited,
/// or whose pid is now another program's, drops out of the next reading and
/// is not a failure. With `need_one`, a reading with no renderer at all is
/// not a pass either (the browser has no page yet, or it is not visible).
/// Time is the engine's `clock`; `sleep` pauses for the given time, so a test
/// can run it in virtual time.
pub fn settle(
    procfs: &Path,
    root: u32,
    need_one: bool,
    bound: Duration,
    clock: &dyn Clock,
    sleep: &mut dyn FnMut(Duration),
) -> Settled {
    let began = clock.monotonic();
    loop {
        let report = report(renderers_in(procfs, root));
        let waited = clock.monotonic().saturating_sub(began);
        let passed = if need_one {
            report.verified
        } else {
            !any_unsandboxed(&report.renderers)
        };
        if passed || waited >= bound {
            return Settled {
                report,
                passed,
                waited,
            };
        }
        sleep(RECHECK);
    }
}

/// What Chromium prints when it cannot start its sandbox.
pub const NO_SANDBOX_MARKERS: &[&str] = &[
    "No usable sandbox",
    "The SUID sandbox helper binary was found, but is not configured correctly",
    "Failed to move to new namespace",
];

/// The fix to give when the sandbox cannot start. teapot does not offer to
/// turn it off.
pub const SANDBOX_FIX: &str = "let the browser start its sandbox: allow unprivileged user namespaces for it (on Ubuntu 23.10+ an AppArmor profile for this browser, or sysctl kernel.apparmor_restrict_unprivileged_userns=0; elsewhere sysctl kernel.unprivileged_userns_clone=1), or use a browser whose setuid chrome-sandbox helper is installed; teapot never runs a browser with its sandbox off";

/// The fix when some renderers have the filter and one still has none: user
/// namespaces and seccomp evidently work here, so no system setting is the
/// cause.
pub const SANDBOX_PARTIAL_FIX: &str = "the browser's sandbox does work here (other renderers have the seccomp filter), so do not change system settings; run the command again, and if it keeps ending this way report it with this message: a renderer that stays without the filter is a browser fault, and teapot ended the browser on purpose";

/// The fix for a browser that ended with a renderer without its filter:
/// [`SANDBOX_FIX`] when no renderer has a filter (the sandbox is not
/// working), [`SANDBOX_PARTIAL_FIX`] when some do.
#[must_use]
pub fn sandbox_off_fix(report: &SandboxReport) -> &'static str {
    if report.renderers.iter().any(|r| r.seccomp == 2) {
        SANDBOX_PARTIAL_FIX
    } else {
        SANDBOX_FIX
    }
}

/// Whether the browser's standard error says its sandbox could not start.
#[must_use]
pub fn sandbox_refused(stderr: &str) -> bool {
    NO_SANDBOX_MARKERS.iter().any(|m| stderr.contains(m))
}

fn parent_of(stat: &str) -> Option<u32> {
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// Every descendant of `root`, from `/proc`.
#[must_use]
pub fn descendants(root: u32) -> Vec<u32> {
    descendants_in(Path::new("/proc"), root)
}

/// Every descendant of `root`, from the procfs mounted at `procfs`.
#[must_use]
pub fn descendants_in(procfs: &Path, root: u32) -> Vec<u32> {
    let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let Ok(entries) = fs::read_dir(procfs) else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if let Some(ppid) = fs::read_to_string(entry.path().join("stat"))
            .ok()
            .and_then(|s| parent_of(&s))
        {
            children.entry(ppid).or_default().push(pid);
        }
    }
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(pid) = stack.pop() {
        for &child in children.get(&pid).map_or(&[][..], Vec::as_slice) {
            if !out.contains(&child) {
                out.push(child);
                stack.push(child);
            }
        }
    }
    out
}

/// The `Seccomp:` mode in a `/proc/<pid>/status` text.
#[must_use]
pub fn seccomp_mode(status: &str) -> Option<u8> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Seccomp:"))
        .and_then(|v| v.trim().parse().ok())
}

/// The renderers under `root` and their seccomp modes.
#[must_use]
pub fn renderers(root: u32) -> Vec<Renderer> {
    renderers_in(Path::new("/proc"), root)
}

/// The renderers under `root` and their seccomp modes, from the procfs at
/// `procfs`.
///
/// Each call reads everything again: a process that has exited, or
/// whose pid another program now holds, is not a renderer in this reading.
#[must_use]
pub fn renderers_in(procfs: &Path, root: u32) -> Vec<Renderer> {
    descendants_in(procfs, root)
        .into_iter()
        .filter_map(|pid| {
            let dir = procfs.join(pid.to_string());
            let cmdline = fs::read(dir.join("cmdline")).ok()?;
            // Zygote children rewrite their title: the arguments may be one
            // string separated by spaces rather than NUL-separated.
            let is_renderer = cmdline
                .split(|b| *b == 0 || *b == b' ')
                .any(|arg| arg == b"--type=renderer");
            if !is_renderer {
                return None;
            }
            let status = fs::read_to_string(dir.join("status")).ok()?;
            Some(Renderer {
                pid,
                seccomp: seccomp_mode(&status)?,
            })
        })
        .collect()
}

/// The report for the renderers seen.
#[must_use]
pub fn report(renderers: Vec<Renderer>) -> SandboxReport {
    let verified = !renderers.is_empty() && renderers.iter().all(|r| r.seccomp == 2);
    let detail = if renderers.is_empty() {
        "no renderer was seen, so the sandbox was not verified".to_owned()
    } else if verified {
        format!(
            "{} renderer(s), every one under seccomp mode 2 (filter)",
            renderers.len()
        )
    } else {
        let off: Vec<String> = renderers
            .iter()
            .filter(|r| r.seccomp != 2)
            .map(|r| format!("pid {} mode {}", r.pid, r.seccomp))
            .collect();
        format!("renderer(s) without the seccomp filter: {}", off.join(", "))
    };
    SandboxReport {
        verified,
        renderers,
        detail,
    }
}

/// Whether a renderer runs without the filter: the sandbox is off.
#[must_use]
pub fn any_unsandboxed(renderers: &[Renderer]) -> bool {
    renderers.iter().any(|r| r.seccomp != 2)
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};

    use super::*;

    #[test]
    fn seccomp_and_parent_are_parsed() {
        assert_eq!(
            seccomp_mode("Name:\tchrome\nSeccomp:\t2\nSeccomp_filters:\t1\n"),
            Some(2)
        );
        assert_eq!(seccomp_mode("Name:\tx\n"), None);
        assert_eq!(parent_of("7 (a) b) S 42 7 7"), Some(42));
    }

    #[test]
    fn descendants_of_a_real_process_tree() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "sleep 30 & wait"])
            .stdin(Stdio::null())
            .spawn()
            .expect("sh");
        let me = std::process::id();
        // The sleep appears once the shell has forked it.
        let mut found = Vec::new();
        for _ in 0..200 {
            found = descendants(me);
            if found.len() >= 2 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(found.contains(&child.id()), "{found:?}");
        assert!(found.len() >= 2, "{found:?}");
        // Neither is a renderer.
        assert_eq!(renderers(me), []);
        for pid in descendants(child.id()) {
            if let Some(pid) = i32::try_from(pid)
                .ok()
                .and_then(rustix::process::Pid::from_raw)
            {
                let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    /// A clock that only moves when the test's `sleep` moves it.
    #[derive(Debug, Default)]
    struct Virtual(std::sync::Mutex<Duration>);

    impl Virtual {
        fn advance(&self, by: Duration) {
            *self.0.lock().expect("lock") += by;
        }
    }

    impl Clock for Virtual {
        fn now_utc(&self) -> time::OffsetDateTime {
            // A fixed date: this clock never reads the system's.
            time::OffsetDateTime::from_unix_timestamp(0).expect("date")
        }
        fn monotonic(&self) -> Duration {
            *self.0.lock().expect("lock")
        }
    }

    const BROWSER: u32 = 100;

    /// A process in a fake procfs: parent, command line, seccomp mode.
    fn put(procfs: &Path, pid: u32, parent: u32, cmdline: &str, mode: u8) {
        let dir = procfs.join(pid.to_string());
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("stat"), format!("{pid} (chrome) S {parent} 1 1\n")).expect("stat");
        fs::write(dir.join("cmdline"), cmdline.replace(' ', "\0")).expect("cmdline");
        fs::write(
            dir.join("status"),
            format!("Name:\tchrome\nSeccomp:\t{mode}\n"),
        )
        .expect("status");
    }

    fn renderer(procfs: &Path, pid: u32, mode: u8) {
        put(
            procfs,
            pid,
            BROWSER,
            "/chrome --type=renderer --lang=en",
            mode,
        );
    }

    fn run(procfs: &Path, need_one: bool, mut on_sleep: impl FnMut(u32)) -> Settled {
        let clock = Virtual::default();
        let mut sleeps = 0;
        settle(procfs, BROWSER, need_one, SETTLE, &clock, &mut |d| {
            sleeps += 1;
            clock.advance(d);
            on_sleep(sleeps);
        })
    }

    #[test]
    fn a_renderer_that_gets_its_filter_within_the_bound_passes() {
        let tmp = tempfile::tempdir().expect("tmp");
        let p = tmp.path();
        put(p, BROWSER, 1, "/chrome --remote-debugging-pipe", 0);
        renderer(p, 101, 2);
        renderer(p, 102, 0);
        let got = run(p, true, |n| {
            if n == 3 {
                renderer(p, 102, 2);
            }
        });
        assert!(got.passed, "{got:?}");
        assert!(got.report.verified);
        assert_eq!(got.waited, RECHECK * 3);
    }

    #[test]
    fn a_renderer_that_stays_at_mode_0_fails_after_the_bound() {
        let tmp = tempfile::tempdir().expect("tmp");
        let p = tmp.path();
        put(p, BROWSER, 1, "/chrome", 0);
        renderer(p, 101, 2);
        renderer(p, 102, 0);
        let got = run(p, true, |_| {});
        assert!(!got.passed, "{got:?}");
        assert!(
            got.waited >= SETTLE && got.waited < SETTLE + RECHECK,
            "{got:?}"
        );
        assert!(got.report.detail.contains("pid 102 mode 0"), "{got:?}");
        // Another renderer is filtered, so the fix is not about sysctls.
        assert_eq!(sandbox_off_fix(&got.report), SANDBOX_PARTIAL_FIX);
        // With nothing filtered the sandbox is not working at all.
        fs::remove_dir_all(p.join("101")).expect("rm");
        let all_off = run(p, true, |_| {});
        assert_eq!(sandbox_off_fix(&all_off.report), SANDBOX_FIX);
    }

    #[test]
    fn a_renderer_that_exits_while_re_read_is_not_a_failure() {
        let tmp = tempfile::tempdir().expect("tmp");
        let p = tmp.path();
        put(p, BROWSER, 1, "/chrome", 0);
        renderer(p, 101, 2);
        renderer(p, 102, 0);
        let got = run(p, true, |n| {
            if n == 2 {
                fs::remove_dir_all(p.join("102")).expect("rm");
            }
        });
        assert!(got.passed, "{got:?}");
        assert_eq!(
            got.report.renderers,
            vec![Renderer {
                pid: 101,
                seccomp: 2
            }]
        );
    }

    #[test]
    fn a_pid_reused_by_a_program_that_is_not_a_renderer_is_not_judged() {
        let tmp = tempfile::tempdir().expect("tmp");
        let p = tmp.path();
        put(p, BROWSER, 1, "/chrome", 0);
        renderer(p, 101, 2);
        renderer(p, 102, 0);
        let got = run(p, true, |n| {
            if n == 2 {
                // Pid 102 is now a program with no renderer flag, mode 0.
                put(p, 102, BROWSER, "/usr/bin/other --type=gpu-process", 0);
            }
        });
        assert!(got.passed, "{got:?}");
        assert_eq!(got.report.renderers.len(), 1);
    }

    #[test]
    fn no_renderer_at_all_is_not_a_pass_when_one_is_needed() {
        let tmp = tempfile::tempdir().expect("tmp");
        let p = tmp.path();
        put(p, BROWSER, 1, "/chrome", 0);
        let got = run(p, true, |_| {});
        assert!(!got.passed, "{got:?}");
        // A renderer appearing later, with its filter, passes.
        let later = run(p, true, |n| {
            if n == 5 {
                renderer(p, 101, 2);
            }
        });
        assert!(later.passed, "{later:?}");
        // When none is needed (a headed browser still starting), nothing
        // seen passes at once.
        assert!(run(p, false, |_| {}).passed);
    }

    #[test]
    fn reports() {
        assert!(!report(Vec::new()).verified);
        let ok = report(vec![Renderer { pid: 1, seccomp: 2 }]);
        assert!(ok.verified, "{ok:?}");
        let off = report(vec![
            Renderer { pid: 1, seccomp: 2 },
            Renderer { pid: 2, seccomp: 0 },
        ]);
        assert!(!off.verified);
        assert!(off.detail.contains("pid 2 mode 0"), "{}", off.detail);
        assert!(any_unsandboxed(&off.renderers));
        assert!(sandbox_refused(
            "[1:1:FATAL:zygote_host_impl_linux.cc(127)] No usable sandbox! Update your kernel"
        ));
    }
}
