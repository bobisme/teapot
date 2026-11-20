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

use teapot_api::commands::browser::{Renderer, SandboxReport};

/// What Chromium prints when it cannot start its sandbox.
pub const NO_SANDBOX_MARKERS: &[&str] = &[
    "No usable sandbox",
    "The SUID sandbox helper binary was found, but is not configured correctly",
    "Failed to move to new namespace",
];

/// The fix to give when the sandbox cannot start. teapot does not offer to
/// turn it off.
pub const SANDBOX_FIX: &str = "let the browser start its sandbox: allow unprivileged user namespaces for it (on Ubuntu 23.10+ an AppArmor profile for this browser, or sysctl kernel.apparmor_restrict_unprivileged_userns=0; elsewhere sysctl kernel.unprivileged_userns_clone=1), or use a browser whose setuid chrome-sandbox helper is installed; teapot never runs a browser with its sandbox off";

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
    let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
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
    descendants(root)
        .into_iter()
        .filter_map(|pid| {
            let cmdline = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
            // Zygote children rewrite their title: the arguments may be one
            // string separated by spaces rather than NUL-separated.
            let is_renderer = cmdline
                .split(|b| *b == 0 || *b == b' ')
                .any(|arg| arg == b"--type=renderer");
            if !is_renderer {
                return None;
            }
            let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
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
