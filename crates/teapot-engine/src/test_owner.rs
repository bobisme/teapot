//! A test-only owner watch (bn-1zne): every `teapot` process a test starts
//! ends when that test's process does, even when the test was killed with
//! `SIGKILL` and no `Drop` guard ran.
//!
//! The tests run the real binary. `proxy start --detach` (and `demo
//! --detach`, and every command that starts an engine for itself) puts the
//! engine in a process group of its own and returns, so the engine outlives
//! the test unless something stops it. Before this, only the tests' `Drop`
//! guards did; a nextest timeout, a `SIGKILL` or a panic that skips `Drop`
//! left the engine running.
//!
//! [`TEST_OWNER_ENV`] names the owner:
//! - a process id: that process;
//! - [`PROCESS_GROUP`] (`pgid`): the leader of this process's group when the
//!   process starts. Nextest runs each test as the leader of its own process
//!   group, and `.config/nextest.toml` sets this value for every test, so a
//!   `teapot` the test starts (directly or through `sh`) names the test.
//!
//! What honours it:
//! - [`watch`], called first by `main` of the `teapot` binary. It fails
//!   closed: a process that has a test owner but cannot watch it refuses to
//!   run (one line on stderr, exit 1, before any work), so nothing leaks.
//!   - The variable set but not resolvable (malformed, 0, or `pgid` where
//!     this process's group cannot be read): refuse.
//!   - The owner is watched with a pidfd, and only with one: it names the
//!     process itself and turns readable when it exits, a zombie included.
//!     `pidfd_open` failing with `ESRCH`: the owner is gone. Failing
//!     otherwise (Linux before 5.3, no descriptors left, a seccomp filter,
//!     not Linux): refuse. The nextest setup script sets no owner there.
//!   - Against an id reused before the pidfd was opened, the owner's start
//!     time (`/proc/<pid>/stat` field 22, read as bytes) is read before and
//!     after the open: gone only when both reads parse and differ, or the
//!     read after shows a zombie. Any other result trusts the pidfd.
//!   - When the owner ends, the process sends itself `SIGTERM` (an engine
//!     shuts down as on any `SIGTERM`: lock released, socket removed) and
//!     exits after [`GRACE`] if it is still running.
//!
//!   A detached engine that refuses exits before it answers, so `proxy
//!   start --detach` fails and shows its startup log.
//! - [`bind`], called where a process starts a child in a new process group
//!   (the detached engine): the child gets the owner as a process id, so it
//!   names the test, not its own new group.
//!
//! [`FAULT_ENV`] forces the refusals for the tests.
//!
//! Only debug builds (the ones the tests run) honour the variables: a
//! release build ignores them. With [`TEST_OWNER_ENV`] unset nothing
//! changes, and nothing sets it but the test configuration.

use std::os::fd::OwnedFd;
use std::process::Command;
use std::time::Duration;

use rustix::io::Errno;
use teapot_core::dirs::Env;

/// The variable that names the owner (see the module docs).
pub const TEST_OWNER_ENV: &str = "TEAPOT_TEST_OWNER";

/// The value of [`TEST_OWNER_ENV`] that means "the leader of my process
/// group".
pub const PROCESS_GROUP: &str = "pgid";

/// Test faults (debug builds, with [`TEST_OWNER_ENV`] set only).
///
/// `no-pidfd` makes `pidfd_open` fail with `ENOSYS`; `unresolvable` makes
/// the owner unresolvable. Prefixed `detached:`, only the detached engine
/// (marked `TEAPOT_DETACHED`) gets the fault, not the command that starts
/// it.
pub const FAULT_ENV: &str = "TEAPOT_TEST_OWNER_FAULT";

/// How long a process whose owner ended may take to shut down after its
/// `SIGTERM` before it exits anyway.
pub const GRACE: Duration = Duration::from_secs(10);

/// The exit status after [`GRACE`].
const EXIT_OWNER_GONE: i32 = 1;

/// The exit status of a process that cannot watch its owner.
const EXIT_UNWATCHABLE: i32 = 1;

/// The owner the environment names, resolved to a process id.
///
/// `Ok(None)` when the variable is unset, or in a release build.
///
/// # Errors
///
/// The variable set but malformed, 0, or `pgid` where this process's group
/// cannot be read (no procfs, or a pid namespace without the group's
/// leader); or [`FAULT_ENV`] asks for it.
pub fn owner(env: &Env) -> Result<Option<u32>, String> {
    if !cfg!(debug_assertions) {
        return Ok(None);
    }
    let Some(raw) = env.get(TEST_OWNER_ENV) else {
        return Ok(None);
    };
    if fault(env) == Fault::Unresolvable {
        return Err(format!("{FAULT_ENV} asks for it"));
    }
    let bad = || format!("{} is not a pid or {PROCESS_GROUP}", raw.display());
    let value = raw.to_str().ok_or_else(bad)?;
    if value == PROCESS_GROUP {
        return process_group().map(Some);
    }
    match value.parse::<u32>() {
        Ok(pid) if pid > 0 => Ok(Some(pid)),
        _ => Err(bad()),
    }
}

/// This process's group.
#[cfg(target_os = "linux")]
fn process_group() -> Result<u32, String> {
    // Read from /proc, not getpgid(2): rustix asserts a non-zero answer.
    let stat = std::fs::read("/proc/self/stat")
        .map_err(|e| format!("cannot read this process's group: {e}"))?;
    let group = Stat::parse(&stat)
        .ok_or("this process's stat does not parse")?
        .group;
    if group == 0 {
        // A pid namespace that does not hold the group's leader.
        return Err("this process's group leader is not visible".into());
    }
    Ok(group)
}

/// This process's group.
#[cfg(not(target_os = "linux"))]
fn process_group() -> Result<u32, String> {
    u32::try_from(rustix::process::getpgrp().as_raw_nonzero().get()).map_err(|e| e.to_string())
}

/// Gives `command` (a child about to leave this process group) the owner as
/// a process id.
///
/// Unset: removed, so an ambient value never reaches the child. Set but
/// unresolvable: left as inherited, so the child refuses too (the process
/// calling this already refused in [`watch`]); never dropped.
pub fn bind(command: &mut Command, env: &Env) {
    match owner(env) {
        Ok(Some(pid)) => {
            command.env(TEST_OWNER_ENV, pid.to_string());
        }
        Ok(None) => {
            command.env_remove(TEST_OWNER_ENV);
        }
        Err(_) => {}
    }
}

/// Ends this process when its owner ends (see the module docs).
///
/// Does nothing when the variable is unset, or when this process is its own
/// owner (the leader of its own group, such as a TUI on a terminal of its
/// own). Exits at once when the owner cannot be resolved or watched.
pub fn watch(env: &Env) {
    let owner = match owner(env) {
        Ok(Some(owner)) => owner,
        Ok(None) => return,
        Err(why) => refuse(&format!("the owner cannot be resolved ({why})")),
    };
    if owner == std::process::id() {
        return;
    }
    let open: PidfdOpener = match fault(env) {
        Fault::NoPidfd => no_pidfd,
        Fault::None | Fault::Unresolvable => open_pidfd,
    };
    let fd = match begin(owner, &read_stat, &open) {
        Begin::Refuse(why) => refuse(&format!("pidfd unavailable ({why})")),
        Begin::Gone => None,
        Begin::Watch(fd) => Some(fd),
    };
    let watcher = std::thread::Builder::new()
        .name("teapot-test-owner".into())
        .spawn(move || {
            if let Some(fd) = fd {
                wait_exit(&fd);
            }
            end();
        });
    if let Err(error) = watcher {
        refuse(&format!("the owner cannot be watched ({error})"));
    }
}

/// Whether this system can open a pidfd (on this process).
///
/// That is the watch's one requirement. The tests that need a pidfd skip without one, as the nextest
/// setup script (`scripts/nextest-test-owner.sh`) then sets no owner.
#[must_use]
pub fn pidfd_supported() -> bool {
    open_pidfd(std::process::id()).is_ok()
}

/// One line on stderr, then exit 1: the owner cannot be watched.
fn refuse(why: &str) -> ! {
    eprintln!("teapot: {TEST_OWNER_ENV} set but {why}; refusing to run");
    // A detached engine's standard error is masked on a thread: let it
    // pass the line on before the exit (bn-4u95v).
    crate::obs::stderr_mask::finish();
    std::process::exit(EXIT_UNWATCHABLE);
}

/// Opens a pidfd.
type PidfdOpener = fn(u32) -> Result<OwnedFd, Errno>;

/// [`Fault::NoPidfd`]'s opener.
const fn no_pidfd(_: u32) -> Result<OwnedFd, Errno> {
    Err(Errno::NOSYS)
}

/// A test fault ([`FAULT_ENV`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    NoPidfd,
    Unresolvable,
}

fn fault(env: &Env) -> Fault {
    let Some(value) = env.get(FAULT_ENV).and_then(|v| v.to_str()) else {
        return Fault::None;
    };
    let value = match value.strip_prefix("detached:") {
        Some(rest) if env.get(crate::commands::proxy::DETACHED_ENV).is_some() => rest,
        Some(_) => return Fault::None,
        None => value,
    };
    match value {
        "no-pidfd" => Fault::NoPidfd,
        "unresolvable" => Fault::Unresolvable,
        _ => Fault::None,
    }
}

/// How the owner is watched, as found when the watch started.
#[derive(Debug)]
enum Begin {
    /// The owner is gone already (no such process, a zombie, or its id now
    /// names a later process).
    Gone,
    /// The owner runs: this pidfd turns readable when it exits.
    Watch(OwnedFd),
    /// No pidfd, for this reason: the owner cannot be watched.
    Refuse(String),
}

/// Opens the owner's pidfd, with its start time read before and after as a
/// guard against a reused id. `read` reads a `/proc/<pid>/stat`, `open`
/// opens a pidfd (both injectable for the tests).
fn begin(
    pid: u32,
    read: &dyn Fn(u32) -> std::io::Result<Vec<u8>>,
    open: &dyn Fn(u32) -> Result<OwnedFd, Errno>,
) -> Begin {
    let stat = |pid| read(pid).ok().and_then(|bytes| Stat::parse(&bytes));
    let before = stat(pid);
    let fd = match open(pid) {
        Ok(fd) => fd,
        Err(Errno::SRCH) => return Begin::Gone,
        Err(error) => return Begin::Refuse(error.to_string()),
    };
    if let Some(after) = stat(pid) {
        if is_dead(after.state) {
            return Begin::Gone;
        }
        if before.is_some_and(|before| before.started != after.started) {
            return Begin::Gone;
        }
    }
    // Any other read result (unreadable, missing, not parsable): the pidfd
    // decides.
    Begin::Watch(fd)
}

/// A zombie or a dead process.
const fn is_dead(state: u8) -> bool {
    matches!(state, b'Z' | b'X' | b'x')
}

/// Reads `/proc/<pid>/stat` as bytes.
fn read_stat(pid: u32) -> std::io::Result<Vec<u8>> {
    std::fs::read(format!("/proc/{pid}/stat"))
}

/// `pidfd_open(pid)`; `ENOSYS` where there is no such call.
fn open_pidfd(pid: u32) -> Result<OwnedFd, Errno> {
    let pid = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .ok_or(Errno::SRCH)?;
    #[cfg(target_os = "linux")]
    {
        rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        Err(Errno::NOSYS)
    }
}

/// Returns once `fd` (a pidfd) turns readable: its process exited. A failed
/// wait is tried again: it never means gone, nor unwatched.
fn wait_exit(fd: &OwnedFd) {
    use rustix::event::{PollFd, PollFlags, poll};
    loop {
        let mut fds = [PollFd::new(fd, PollFlags::IN)];
        match poll(&mut fds, None) {
            Ok(n) if n > 0 => return,
            Ok(_) | Err(Errno::INTR) => {}
            Err(_) => std::thread::sleep(Duration::from_millis(250)),
        }
    }
}

/// The fields of a `/proc/<pid>/stat` line the watch reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    /// Field 3, the state letter (`R`, `S`, `Z`, ...).
    pub state: u8,
    /// Field 5, the process group.
    pub group: u32,
    /// Field 22, the start time (clock ticks after boot).
    pub started: u64,
}

impl Stat {
    /// Parses a `/proc/<pid>/stat` line as bytes. The command name (field
    /// 2) may hold any bytes, `)`, spaces and invalid UTF-8 included, so it
    /// is never decoded: the fields start after the LAST `)`.
    #[must_use]
    pub fn parse(line: &[u8]) -> Option<Self> {
        let close = line.iter().rposition(|&b| b == b')')?;
        let rest = std::str::from_utf8(line.get(close + 1..)?).ok()?;
        // Index 0 is field 3 (state), 2 is field 5, 19 is field 22.
        let fields: Vec<&str> = rest.split_ascii_whitespace().collect();
        let state = *fields.first()?.as_bytes().first()?;
        Some(Self {
            state,
            group: fields.get(2)?.parse().ok()?,
            started: fields.get(19)?.parse().ok()?,
        })
    }
}

/// `SIGTERM` to this process (its ordinary shutdown), then an exit after
/// [`GRACE`].
fn end() {
    let me = rustix::process::getpid();
    let _ = rustix::process::kill_process(me, rustix::process::Signal::TERM);
    std::thread::sleep(GRACE);
    std::process::exit(EXIT_OWNER_GONE);
}

#[cfg(test)]
mod tests {
    use teapot_test_support::facility::{Facility, needs};

    use super::*;

    /// Whether a pidfd opens here: a facility of the host (bn-1ct1r).
    fn pidfd_here() -> bool {
        let found = if pidfd_supported() {
            Ok(())
        } else {
            Err(
                "pidfd_open is unavailable here (Linux 5.3+, not blocked by seccomp, needed)"
                    .to_owned(),
            )
        };
        needs(Facility::Pidfd, found).is_some()
    }

    fn with_owner(value: &str) -> Env {
        Env::new().with(TEST_OWNER_ENV, value)
    }

    fn group() -> u32 {
        u32::try_from(rustix::process::getpgrp().as_raw_nonzero().get()).expect("group")
    }

    #[test]
    fn no_variable_no_owner() {
        assert_eq!(owner(&Env::new()), Ok(None));
        let fault_only = Env::new().with(FAULT_ENV, "unresolvable");
        assert_eq!(owner(&fault_only), Ok(None));
    }

    #[test]
    fn a_pid_is_the_owner_and_junk_is_an_error_not_no_owner() {
        assert_eq!(owner(&with_owner("4242")), Ok(Some(4242)));
        for bad in ["", "0", "-1", "x", "12:34", "pgid "] {
            assert!(owner(&with_owner(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn pgid_is_this_process_group_and_the_fault_makes_it_unresolvable() {
        assert_eq!(owner(&with_owner(PROCESS_GROUP)), Ok(Some(group())));
        let faulted = with_owner(PROCESS_GROUP).with(FAULT_ENV, "unresolvable");
        assert!(owner(&faulted).is_err());
        let explicit = with_owner("4242").with(FAULT_ENV, "unresolvable");
        assert!(owner(&explicit).is_err());
    }

    /// What `bind` did to the variable.
    #[derive(Debug, PartialEq, Eq)]
    enum Bound {
        Untouched,
        Removed,
        Set(String),
    }

    fn bound(env: &Env) -> Bound {
        let mut command = Command::new("true");
        bind(&mut command, env);
        match command.get_envs().find(|(k, _)| *k == TEST_OWNER_ENV) {
            None => Bound::Untouched,
            Some((_, None)) => Bound::Removed,
            Some((_, Some(v))) => Bound::Set(v.to_string_lossy().into_owned()),
        }
    }

    #[test]
    fn bind_resolves_strips_an_unset_value_and_never_drops_a_set_one() {
        assert_eq!(
            bound(&with_owner(PROCESS_GROUP)),
            Bound::Set(group().to_string())
        );
        assert_eq!(bound(&Env::new()), Bound::Removed);
        assert_eq!(bound(&with_owner("junk")), Bound::Untouched);
        let faulted = with_owner(PROCESS_GROUP).with(FAULT_ENV, "unresolvable");
        assert_eq!(bound(&faulted), Bound::Untouched);
    }

    #[test]
    fn faults_apply_where_asked() {
        let env = |v: &str| Env::new().with(FAULT_ENV, v);
        let detached = |v: &str| env(v).with(crate::commands::proxy::DETACHED_ENV, "1");
        assert_eq!(fault(&Env::new()), Fault::None);
        assert_eq!(fault(&env("no-pidfd")), Fault::NoPidfd);
        assert_eq!(fault(&env("unresolvable")), Fault::Unresolvable);
        assert_eq!(fault(&env("junk")), Fault::None);
        assert_eq!(fault(&env("detached:no-pidfd")), Fault::None);
        assert_eq!(fault(&detached("detached:no-pidfd")), Fault::NoPidfd);
        assert_eq!(
            fault(&detached("detached:unresolvable")),
            Fault::Unresolvable
        );
    }

    /// A stat line for state `state` and start time `started`.
    fn stat_line(state: char, started: u64) -> Vec<u8> {
        let middle: Vec<String> = (6..=21).map(|i| i.to_string()).collect();
        format!("7 (owner) {state} 1 5 {} {started} 0\n", middle.join(" ")).into_bytes()
    }

    fn sleeper() -> std::process::Child {
        Command::new("sleep").arg("60").spawn().expect("sleep")
    }

    fn unreadable(_: u32) -> std::io::Result<Vec<u8>> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }

    /// True when `fd` is readable now (its process exited).
    fn readable(fd: &OwnedFd) -> bool {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        let mut fds = [PollFd::new(fd, PollFlags::IN)];
        let zero = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        poll(&mut fds, Some(&zero)).expect("poll") > 0
    }

    #[test]
    fn the_test_stat_line_parses() {
        let stat = Stat::parse(&stat_line('S', 99)).expect("parses");
        assert_eq!((stat.state, stat.group, stat.started), (b'S', 5, 99));
    }

    /// No pidfd, whatever the stat says: refuse. ESRCH: gone.
    #[test]
    fn no_pidfd_refuses_and_esrch_is_gone() {
        type Reader = fn(u32) -> std::io::Result<Vec<u8>>;
        let me = std::process::id();
        let readers: [Reader; 2] = [read_stat, unreadable];
        for errno in [Errno::NOSYS, Errno::MFILE, Errno::PERM] {
            let fail = move |_| Err(errno);
            for read in readers {
                let begun = begin(me, &read, &fail);
                let Begin::Refuse(why) = begun else {
                    panic!("{errno}: {begun:?}");
                };
                assert_eq!(why, errno.to_string());
            }
        }
        let srch = |_| Err(Errno::SRCH);
        assert!(matches!(begin(me, &read_stat, &srch), Begin::Gone));
    }

    /// hidepid, a root-owned owner, no procfs: unreadable never means gone.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_unreadable_stat_of_a_live_owner_is_watched_not_ended() {
        if !pidfd_here() {
            return;
        }
        let mut child = sleeper();
        let begun = begin(child.id(), &unreadable, &open_pidfd);
        let Begin::Watch(fd) = begun else {
            panic!("{begun:?}");
        };
        assert!(!readable(&fd), "the live owner reads as exited");
        child.kill().expect("kill");
        child.wait().expect("reap");
        wait_exit(&fd);
    }

    /// The reuse guard: gone only when both reads parse and differ, or the
    /// read after the open shows a zombie; anything else trusts the pidfd.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_reuse_guard_around_the_open() {
        type Read = std::io::Result<Vec<u8>>;
        if !pidfd_here() {
            return;
        }
        let mut child = sleeper();
        let pid = child.id();
        let sequence = |first: Read, second: Read| {
            let reads = std::cell::RefCell::new(vec![second, first]);
            begin(
                pid,
                &move |_| reads.borrow_mut().pop().expect("two reads"),
                &open_pidfd,
            )
        };
        let missing = || Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        let denied = || Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        let gone: [(Read, Read); 3] = [
            (Ok(stat_line('S', 100)), Ok(stat_line('S', 101))),
            (Ok(stat_line('S', 100)), Ok(stat_line('Z', 100))),
            (denied(), Ok(stat_line('Z', 100))),
        ];
        for (first, second) in gone {
            let begun = sequence(first, second);
            assert!(matches!(begun, Begin::Gone), "{begun:?}");
        }
        let watched: [(Read, Read); 6] = [
            (Ok(stat_line('S', 100)), Ok(stat_line('S', 100))),
            (Ok(stat_line('S', 100)), missing()),
            (Ok(stat_line('S', 100)), denied()),
            (Ok(stat_line('S', 100)), Ok(b"junk".to_vec())),
            (missing(), Ok(stat_line('S', 101))),
            (denied(), denied()),
        ];
        for (first, second) in watched {
            let begun = sequence(first, second);
            assert!(matches!(begun, Begin::Watch(_)), "{begun:?}");
        }
        child.kill().expect("kill");
        child.wait().expect("reap");
    }

    /// A real owner that exits and stays unreaped (a zombie): the pidfd
    /// sees it, and so does a watch that starts then.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_real_zombie_owner_is_gone() {
        if !pidfd_here() {
            return;
        }
        let mut child = sleeper();
        let pid = child.id();
        let begun = begin(pid, &read_stat, &open_pidfd);
        let Begin::Watch(fd) = begun else {
            panic!("{begun:?}");
        };
        child.kill().expect("kill");
        wait_exit(&fd);
        let zombie = begin(pid, &read_stat, &open_pidfd);
        child.wait().expect("reap");
        assert!(matches!(zombie, Begin::Gone), "{zombie:?}");
        assert!(matches!(begin(pid, &read_stat, &open_pidfd), Begin::Gone));
    }

    #[test]
    fn a_command_name_with_spaces_parens_and_bad_utf8_parses() {
        let middle: Vec<String> = (4..=21).map(|i| i.to_string()).collect();
        let mut line = b"12 (a) b\xff\xfe )x) R ".to_vec();
        line.extend_from_slice(format!("{} 777 23 24\n", middle.join(" ")).as_bytes());
        assert!(std::str::from_utf8(&line).is_err());
        assert_eq!(
            Stat::parse(&line),
            Some(Stat {
                state: b'R',
                group: 5,
                started: 777
            })
        );
        for bad in [&b""[..], b"12 (x", b"12 (x) R 4 5", b"12 (x) \xff 4 5"] {
            assert_eq!(Stat::parse(bad), None, "{bad:?}");
        }
    }
}
