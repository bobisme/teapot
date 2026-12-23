#![allow(
    unsafe_code,
    reason = "bn-rjsa0: the one exemption; see the module docs, \"Inherited descriptors\""
)]
//! What a child process must not inherit from an engine (bn-3mc2).
//!
//! A detached engine (bn-mnt4) is started with things that belong to it
//! alone: [`ENGINE_LOG_ENV`] (the name of its log, which also says "my
//! standard input is my liveness lock"), [`DETACHED_ENV`] ("I run the engine
//! in the foreground of my own process group"), [`INSTANCE_ENV`] (the instance
//! ID its starter knows it by, bn-2dth0) and, when the TUI started it,
//! [`TUI_STARTED_ENV`]. A child teapot that inherits them takes itself for
//! that engine: it looks for the lock on its standard input and fails closed
//! when it is not there, so the child never starts. A child that inherits a
//! standard input that is the lock file also keeps the engine's lock held
//! after the engine has gone.
//!
//! It sits in the bottom crate so that the API, the store, the engine and the
//! CLI all reach it; it only sets up a [`Command`], it runs nothing.
//!
//! **Every place teapot starts a program that is not its own engine goes
//! through one of the two functions here.** `crates/teapot/tests/cli/
//! child_spawns.rs` fails on a file that starts a process and does neither.
//!
//! - [`without_engine_markers`]: removes these variables. For a child
//!   whose standard input is its own already (a pipe, or the caller's
//!   terminal).
//! - [`plain_child`]: that, and a `/dev/null` standard input. For a probe or
//!   a program that reads nothing.
//!
//! Two places set the markers on purpose and never come through here: the
//! start of a background engine (`DetachLog::apply`, `proxy start --detach`
//! and `demo --detach`), and the launcher's start of playpen, whose inner
//! engine is the engine the markers are for (it inherits them and, as the
//! lock holder is the launcher's wrapper, its standard input as well).
//!
//! # Inherited descriptors (bn-rjsa0)
//!
//! A descriptor the user's shell or a wrapper left open without
//! `FD_CLOEXEC` (a lock, a log, a socket) is inherited by teapot and, with
//! no more, by every program teapot starts. In a long-lived child (an ssh
//! and the `ControlMaster` it forks, a detached engine, playpen, a browser)
//! it then outlives teapot: a lock stays held, and whatever the descriptor
//! grants leaks. [`no_inherited_fds`] marks every descriptor above standard
//! error close-on-exec in the child, just before it runs its program.
//! Nothing teapot passes on purpose is above 2: a detached engine's lock is
//! its standard input, ssh opens its log pipe as `/proc/<teapot pid>/fd/<n>`,
//! and the browser's shell moves its `DevTools` pipes to 3 and 4 itself.
//!
//! Every place teapot starts a program calls it, or says with an
//! `inherited-fds:` comment why it does not (`teapot run --` and `teapot
//! debug sibling --` run the user's own program, which may need the user's
//! descriptors). `crates/teapot/tests/cli/child_spawns.rs` checks the count.
//!
//! **This module is the only place teapot may use `unsafe`**: the workspace
//! denies it, and this file alone allows it, for the one `pre_exec` and the
//! one system call below. Do not add other unsafe code here.

use std::io;
use std::os::unix::process::CommandExt as _;
use std::process::{Command, Stdio};

/// The name of a detached engine's own log; see the module docs.
pub const ENGINE_LOG_ENV: &str = "TEAPOT_ENGINE_LOG";

/// Set in the environment of the background process `--detach` starts.
pub const DETACHED_ENV: &str = "TEAPOT_DETACHED";

/// Set for an engine the TUI started in the background.
pub const TUI_STARTED_ENV: &str = "TEAPOT_STARTED_BY_TUI";

/// bn-2dth0: the instance ID the process that starts a detached engine chose
/// for it, so that it knows its own engine when one answers. An engine takes
/// it only together with [`DETACHED_ENV`].
pub const INSTANCE_ENV: &str = "TEAPOT_ENGINE_INSTANCE";

/// The variables an engine's child must not inherit.
pub const ENGINE_MARKERS: [&str; 4] = [ENGINE_LOG_ENV, DETACHED_ENV, TUI_STARTED_ENV, INSTANCE_ENV];

/// Removes [`ENGINE_MARKERS`] from `command`'s environment, for the child
/// only. Leaves its standard input as it is.
pub fn without_engine_markers(command: &mut Command) -> &mut Command {
    for name in ENGINE_MARKERS {
        command.env_remove(name);
    }
    command
}

/// [`without_engine_markers`], and a `/dev/null` standard input: the child
/// holds no file of the engine's (the lock, in particular).
pub fn plain_child(command: &mut Command) -> &mut Command {
    without_engine_markers(command).stdin(Stdio::null())
}

/// Marks every descriptor above standard error close-on-exec in the child
/// that runs `command` (module docs, "Inherited descriptors").
///
/// The program gets standard input, output and error, and nothing else of
/// teapot's or of what started teapot.
///
/// It marks rather than closes, so a descriptor the standard library still
/// uses in the child (its exec error pipe) works until the exec. It fails
/// closed: when the kernel cannot mark them (`close_range` is Linux 5.11 and
/// later; an older one says `ENOSYS`), the spawn fails with that error.
pub fn no_inherited_fds(command: &mut Command) -> &mut Command {
    // SAFETY: `pre_exec` runs the closure in the child, after fork and
    // before exec, where only async-signal-safe work is sound. The closure
    // makes one system call and reads errno: it allocates nothing, takes no
    // lock and touches no memory another thread of the parent could hold.
    unsafe { command.pre_exec(mark_inherited_close_on_exec) }
}

/// `close_range(3, ~0, CLOSE_RANGE_CLOEXEC)`.
fn mark_inherited_close_on_exec() -> io::Result<()> {
    let first = libc::c_long::from(3_u32);
    let last = libc::c_long::from(libc::c_uint::MAX);
    let flags = libc::c_long::from(libc::CLOSE_RANGE_CLOEXEC);
    // SAFETY: a raw system call with three integer arguments, no pointer.
    // With `CLOSE_RANGE_CLOEXEC` it closes nothing; it sets `FD_CLOEXEC` on
    // the descriptors in the range. It is async-signal-safe.
    let done = unsafe { libc::syscall(libc::SYS_close_range, first, last, flags) };
    if done == 0 {
        Ok(())
    } else {
        // `last_os_error` reads errno into a value; it does not allocate.
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt as _;

    /// Prints what a child sees: the variables, and where its
    /// standard input points.
    const PROBE: &str = r#"echo "log=${TEAPOT_ENGINE_LOG-unset}"
echo "detached=${TEAPOT_DETACHED-unset}"
echo "tui=${TEAPOT_STARTED_BY_TUI-unset}"
echo "instance=${TEAPOT_ENGINE_INSTANCE-unset}"
echo "stdin=$(readlink /proc/$$/fd/0)""#;

    fn probe(command: &mut Command) -> String {
        let out = command
            .args(["-c", PROBE])
            .output()
            .expect("sh runs and prints");
        assert!(out.status.success(), "{:?}", out.status.signal());
        String::from_utf8(out.stdout).expect("utf-8")
    }

    fn with_markers(command: &mut Command) -> &mut Command {
        command
            .env(ENGINE_LOG_ENV, "engine-1-0000000000000000.log")
            .env(DETACHED_ENV, "1")
            .env(TUI_STARTED_ENV, "1")
            .env(INSTANCE_ENV, "0123")
    }

    /// A file of the test's, open without `FD_CLOEXEC`, as a descriptor a
    /// shell leaves open; and its path.
    fn inheritable_file() -> (tempfile::TempDir, std::fs::File, String) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("inherited.marker");
        let file = std::fs::File::create(&path).expect("created");
        rustix::io::fcntl_setfd(&file, rustix::io::FdFlags::empty()).expect("cloexec cleared");
        // The real path, as `/proc` shows it: `TMPDIR` may be a link.
        let path = path.canonicalize().expect("real path");
        let path = path.to_str().expect("utf-8").to_owned();
        (dir, file, path)
    }

    /// The child's descriptors above 2, from `ls -l /proc/self/fd/`: each
    /// number and what it points to, but for the directory `ls` reads.
    fn descriptors_above_2(command: &mut Command) -> Vec<(u32, String)> {
        let out = command
            .args(["-l", "/proc/self/fd/"])
            .stdin(Stdio::null())
            .output()
            .expect("ls runs");
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout)
            .expect("utf-8")
            .lines()
            .filter_map(|line| {
                let (left, to) = line.split_once(" -> ")?;
                let fd: u32 = left.rsplit(' ').next()?.parse().ok()?;
                Some((fd, to.to_owned()))
            })
            .filter(|(fd, to)| *fd > 2 && !to.starts_with("/proc/")) // skip-guard: test data: a path given to the code under test, never looked up here
            .collect()
    }

    #[test]
    fn a_descriptor_left_open_reaches_a_child_without_the_function() {
        let (_dir, _file, path) = inheritable_file();
        let seen = descriptors_above_2(&mut Command::new("ls"));
        assert!(seen.iter().any(|(_, to)| *to == path), "{seen:?}");
    }

    #[test]
    fn a_child_has_no_descriptor_above_2_that_the_parent_left_open() {
        let (_dir, _file, path) = inheritable_file();
        let mut command = Command::new("ls");
        let seen = descriptors_above_2(no_inherited_fds(&mut command));
        assert_eq!(seen, Vec::<(u32, String)>::new(), "{path}");
    }

    #[test]
    fn a_child_keeps_its_standard_streams() {
        let (_dir, _file, _path) = inheritable_file();
        let mut command = Command::new("sh");
        let out = no_inherited_fds(&mut command)
            .args(["-c", "read line; echo \"got $line\"; echo err >&2"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write as _;
                child.stdin.take().expect("stdin").write_all(b"in\n")?;
                child.wait_with_output()
            })
            .expect("sh runs");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "got in\n");
        assert_eq!(String::from_utf8_lossy(&out.stderr), "err\n");
    }

    #[test]
    fn the_markers_would_reach_a_child_without_the_functions() {
        let mut command = Command::new("sh");
        let seen = probe(with_markers(&mut command));
        assert!(seen.contains("log=engine-1-0000000000000000.log"), "{seen}");
        assert!(
            seen.contains("detached=1") && seen.contains("tui=1") && seen.contains("instance=0123"),
            "{seen}"
        );
    }

    #[test]
    fn a_child_gets_none_of_the_markers() {
        let mut command = Command::new("sh");
        let seen = probe(without_engine_markers(with_markers(&mut command)));
        assert!(
            seen.contains("log=unset\ndetached=unset\ntui=unset\ninstance=unset\n"),
            "{seen}"
        );
    }
}
