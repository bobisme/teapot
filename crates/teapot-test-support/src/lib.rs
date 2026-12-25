//! Support shared by the workspace's test binaries (bn-2sce). A
//! dev-dependency only: no product crate depends on it.
//!
//! # A role ends with its test
//!
//! Many tests run their own test binary again as a child, a *role*: an
//! `#[ignore]`d or env-gated test picked with `--exact <name>`, started
//! directly or through `sh`, `script(1)`, `timeout` or `unshare`. A role must
//! never outlive the test that started it. A nextest timeout, a ctrl-c, a
//! `SIGKILL` or a panic that skips `Drop` leaves nothing to reap it, and it
//! would keep its ports, files and locks.
//!
//! - The launcher binds the role: [`PARENT_ENV`] is `<pid>:<role>`, the
//!   launcher's pid and the role's test name. [`role_command`] and
//!   [`command`] build the `Command` with it set; [`binding`] is the value,
//!   for a shell script that starts the role.
//! - The role calls [`exit_with_parent`] as soon as it knows it is one.
//!   - Unset: no launcher bound it (a role run by hand). No watch.
//!   - `<role>` is not one of this process's own arguments: the value was
//!     inherited from a role further up, not given to this one (a role that
//!     playpen starts inside its pid namespace, where the pid means
//!     nothing). No watch.
//!   - Otherwise the role is bound, and it fails closed: one line on stderr
//!     and exit status 1, before any work, when the value does not parse,
//!     the launcher is gone, it is not an ancestor of this process, or it
//!     cannot be watched.
//!   - The watch: a pidfd on the launcher, then a check that the launcher is
//!     an ancestor of this process (so the pidfd names it, not a later
//!     process that reused its id), then a thread that waits on the pidfd
//!     and ends the process, status 1, the moment the launcher exits.
//!
//! A pidfd, not a poll of `getppid()` (bn-3dwx's watch, which this one
//! replaces): a role is not always its launcher's child (`script(1)` forks
//! the shell that runs it, `timeout` forks it, a shell may fork), so the
//! parent pid does not name the test, and a pidfd watches the launcher
//! whatever runs in between. It also wakes once, when the launcher exits:
//! no poll interval and no wakeups. It needs Linux 5.3 or later; elsewhere
//! a bound role refuses to run.
//!
//! # A child's output after it exits (bn-16vk)
//!
//! [`pipe::PipeReader`] reads a child's piped stdout on a thread. After the
//! child exits, call [`pipe::PipeReader::drain`] before the last read of the
//! text: the child is gone, but the thread may not have taken its last bytes
//! yet. [`pipe::join_within`] is the same wait for a reader a test wrote
//! itself. See the module docs.
//!
//! A test that reacts to output as it arrives uses [`pipe::ChunkReader`]
//! (bytes) or [`pipe::LineReader`] (lines, for a child that prints a `READY`
//! line or a frame per line): `recv_until` waits for the next one against a
//! deadline (once it has passed, nothing is returned, even a queued item),
//! and `drain` takes the rest, bounded, after the child is gone. A
//! `LineReader` cuts a line at a cap and stops at a cap on all its text, so a
//! child that never stops writing cannot grow memory. Do not write a
//! `BufReader::lines` thread that sends `String`s down a channel (bn-3m07e).
//! `ChunkReader`, `PipeReader` and `read_all` stop at the same budget
//! (bn-wy4s4).
//!
//! # A read that waits for a peer has a bound (bn-wy4s4)
//!
//! A test reads a child's pipe through [`pipe::LineReader`] or
//! [`pipe::ChunkReader`] (or [`pipe::first_line`], [`pipe::read_all`] and
//! [`pipe::PipeReader`]), and a socket through [`sock::bounded`], never with a
//! bare `BufReader` or `read_line` that waits as long as the peer is silent.
//! A first line is `LineReader::expect_line`. A socket's bound is one deadline
//! for all the reads and writes through the wrapper (`sock::Bounded`), not a
//! timeout per read, which a peer that sends a byte at a time never trips.
//! So a test sets no `set_read_timeout` on a TCP or Unix socket of its own
//! (bn-2x8ek), and a helper that reads a socket takes `&mut Bounded<..>`, so
//! the compiler asks every caller
//! to bound the stream. A connection that serves many requests calls
//! `restart` before each; a stand-in that polls with a short read timeout to
//! look at a stop flag is the one case `sock` does not serve.
//! The line and text readers decode lossily (a byte that is not UTF-8 becomes
//! U+FFFD), so a `contains` check can match malformed output; read bytes with
//! `ChunkReader` to reject it.
//!
//! # A holder that exits (bn-7v4mk)
//!
//! A test that asserts on a lock, socket or file after it stops a product
//! waits for the holder's exit with [`procs::wait_gone`], never for a scan of
//! `/proc/*/cmdline` to come up empty: an ending process reads an empty
//! command line while it still holds its locks. See the module docs.
//!
//! One scan serves every test that looks for the processes of its own
//! directory (bn-e09fy): [`procs::mentioning`], [`procs::kill_mentioning`]
//! and [`procs::wait_none_left`], which waits on the pids the scan saw.
//!
//! # A test that needs something of the host (bn-1ct1r)
//!
//! A test that needs a real `sshd`, user namespaces, `curl`, a
//! pseudo-terminal or another facility of the host asks [`facility::has`]
//! or [`facility::needs`]: a local run without it skips with one
//! `SKIPPED-ENV` line, and with `TEAPOT_REQUIRE_ALL_TESTS=1` (CI) the test
//! fails. No test prints its own skip line or returns early after a probe
//! of its own (`tests/skip_guard.rs`). See the module docs.
//!
//! # A port that refuses
//!
//! [`refused::RefusedPort`]: a loopback port nothing listens on and nothing
//! else can take, for a test that expects a refused connection (bn-7cy2);
//! [`refused::refusable_listener`] and [`refused::RefusedPort::replacing`] for
//! a peer that serves for a while and then dies (bn-2wsm).
//!
//! # Ports (bn-sby1)
//!
//! A test never finds a free port and binds it later, and never passes a
//! port number it chose in advance to something that binds it: another
//! process can take the port in between, and a parallel check fails with
//! "address in use". Bind port 0 once and keep the socket.
//!
//! - A server a test writes: bind port 0, read the address, serve on that
//!   listener.
//! - A product the test starts: give it port 0 and read the address it
//!   reports (`--listen 127.0.0.1:0`, `proxy.port = 0`, an address with no
//!   port).
//! - A port that must refuse, or that code must not bind:
//!   [`refused::RefusedPort::on`], held for the test.
//! - UDP and TCP on one port: [`pair::udp_tcp_pair`].
//! - One port at two loopback addresses (a peer at `127.0.0.1:P` and a
//!   listener at `127.0.0.2:P` the pass does not list): [`pair::beside`] or
//!   [`pair::tcp_beside`] (bn-2a1jg). Bind the `127.0.0.2` side to port 0
//!   first, then give the other side its number. Never read a port at one
//!   address and bind it at the other: the testbed's callbacks leave
//!   `127.0.0.2` ports in `TIME_WAIT`, and the bind fails.
//! - An IPv6 socket and a client at another family on its port (an
//!   `IPV6_V6ONLY` test: a socket on `[::]:P`, an IPv4 client at
//!   `127.0.0.1:P`): the kernel counts a v6-only socket and an IPv4 socket
//!   as different ports, so another process can hold `127.0.0.1:P` and
//!   answer the client. Hold the IPv4 side first with [`pair::beside`], so
//!   the test owns what answers there (bn-35axj).
//! - Something that cannot bind port 0 (OpenSSH's `sshd`): it is handed the
//!   bound socket (`sshd -i`).
//! - A server at `127.0.0.1:P` that the test reaches by the name
//!   `localhost` (bn-yi2fj): the product resolves `localhost` to `::1` first
//!   on a normal Linux host, and another process can listen at `[::1]:P`.
//!   Every shared helper that starts such a server (`Testbed`,
//!   [`shadow::tcp_v4_shadowed`], [`refused::refusable_listener`],
//!   [`refused::RefusedPort`]) holds `[::1]:P` for as long as its handle
//!   lives. A test that binds its own `TcpListener` on `127.0.0.1` and dials
//!   it by name uses [`shadow::tcp_v4_shadowed`]. See the module docs of
//!   [`shadow`].

pub mod facility;
pub mod pair;
pub mod pipe;
pub mod printed;
pub mod procs;
pub mod refused;
pub mod shadow;
pub mod sock;
pub mod tls_signatures;

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Once;
use std::time::Duration;

/// How long a test waits for something that always comes when the code is
/// right (bn-1x3bv): 30 s, sized for a machine under parallel checks. A
/// passing run never waits it out, so its length costs nothing.
///
/// Not for a wait whose length is what the test checks, nor for one that a
/// passing run waits out. When the test says that one thing ends a wait (a
/// stop, a closed gate), keep the product's own limits longer than this
/// guard: otherwise the limit ends the wait and hides that the thing did not.
pub const HANG_GUARD: Duration = Duration::from_secs(30);

/// The variable by which a launcher binds a role: `<launcher pid>:<role>`.
pub const PARENT_ENV: &str = "TEAPOT_ROLE_PARENT";

/// The exit status of a bound role whose launcher ended or cannot be
/// watched.
pub const EXIT_UNWATCHED: i32 = 1;

/// How many ancestors are looked at, at most, for the launcher.
const MAX_DEPTH: usize = 64;

/// The value of [`PARENT_ENV`] that binds role `role` to this process.
#[must_use]
pub fn binding(role: &str) -> String {
    binding_for(std::process::id(), role)
}

/// The value of [`PARENT_ENV`] that binds role `role` to process `pid`. Only
/// the tests of the watch bind a role to anything but its launcher.
#[must_use]
pub fn binding_for(pid: u32, role: &str) -> String {
    format!("{pid}:{role}")
}

/// This test binary.
///
/// # Panics
///
/// When the path of the running executable cannot be read.
#[must_use]
pub fn test_binary() -> PathBuf {
    std::env::current_exe().expect("the path of this test binary")
}

/// A command that runs `program`, which starts this test binary as role
/// `role` (through `sh`, `script(1)` or `unshare`, say), with the role bound
/// to this process.
#[must_use]
pub fn command(program: impl AsRef<OsStr>, role: &str) -> Command {
    let mut command = Command::new(program);
    command.env(PARENT_ENV, binding(role));
    command
}

/// A command that runs this test binary as role `role` (`--exact <role>`),
/// bound to this process. The caller adds `--ignored` for an ignored role,
/// and any other argument.
#[must_use]
pub fn role_command(role: &str) -> Command {
    let mut command = command(test_binary(), role);
    command.args(["--exact", role]);
    command
}

/// Ends this process when the launcher that bound it ends (see the crate
/// docs). Call it in the role, after the check that says this process is
/// the role and before any work. Later calls do nothing.
pub fn exit_with_parent() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let Some(value) = std::env::var_os(PARENT_ENV) else {
            return;
        };
        let (pid, role) = match parse(&value) {
            Ok(bound) => bound,
            Err(why) => refuse(&value, &why),
        };
        if !std::env::args_os()
            .skip(1)
            .any(|arg| arg.as_os_str() == OsStr::new(&role))
        {
            return;
        }
        if let Err(why) = watch(pid, role) {
            refuse(&value, &why);
        }
    });
}

/// Parses a value of [`PARENT_ENV`] into the launcher's pid and the role.
///
/// # Errors
///
/// Not `<pid>:<role>` with a pid above 0 and a role name.
pub fn parse(value: &OsStr) -> Result<(u32, String), String> {
    let text = value.to_str().ok_or("not UTF-8")?;
    let (pid, role) = text.split_once(':').ok_or("not <pid>:<role>")?;
    let pid: u32 = pid
        .parse()
        .ok()
        .filter(|&pid| pid > 0)
        .ok_or("the pid is not a number above 0")?;
    if role.is_empty() {
        return Err("no role".into());
    }
    Ok((pid, role.to_owned()))
}

/// One line on stderr, then exit: a bound role that cannot watch its
/// launcher does not run.
fn refuse(value: &OsString, why: &str) -> ! {
    say(&format!("{PARENT_ENV}={}: {why}; exiting", value.display()));
    std::process::exit(EXIT_UNWATCHED);
}

/// One line on stderr, if it can be written. Not `eprintln!`, which panics
/// when stderr is a pipe whose reader died (the killed launcher's, often):
/// the watch would end there instead of the process.
fn say(line: &str) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// Starts the watch of `pid` (see the crate docs).
#[cfg(target_os = "linux")]
fn watch(pid: u32, role: String) -> Result<(), String> {
    use rustix::io::Errno;
    use rustix::process::{Pid, PidfdFlags, pidfd_open};
    let raw = i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or("the pid is out of range")?;
    let fd = pidfd_open(raw, PidfdFlags::empty()).map_err(|e| match e {
        Errno::SRCH => "the launcher is gone".to_owned(),
        e => format!("no pidfd on the launcher ({e})"),
    })?;
    // After the open: an ancestor now is the process the pidfd names.
    if !is_ancestor(pid)? {
        return Err(format!(
            "process {pid} is not an ancestor of this one (gone, or not the launcher)"
        ));
    }
    std::thread::Builder::new()
        .name("exit-with-parent".into())
        .spawn(move || {
            let why = match wait_exit(&fd) {
                Ok(()) => format!("its launcher {pid} ended"),
                Err(e) => format!("the watch of its launcher {pid} failed ({e})"),
            };
            say(&format!("{role}: {why}; exiting"));
            std::process::exit(EXIT_UNWATCHED);
        })
        .map_err(|e| format!("no watch thread ({e})"))?;
    Ok(())
}

/// Without Linux there is no pidfd: a bound role refuses to run.
#[cfg(not(target_os = "linux"))]
fn watch(_pid: u32, _role: String) -> Result<(), String> {
    Err("the watch needs a pidfd (Linux)".into())
}

/// Returns once the pidfd `fd` is readable: its process exited.
#[cfg(target_os = "linux")]
fn wait_exit(fd: &std::os::fd::OwnedFd) -> Result<(), rustix::io::Errno> {
    use rustix::event::{PollFd, PollFlags, poll};
    loop {
        let mut fds = [PollFd::new(fd, PollFlags::IN)];
        match poll(&mut fds, None) {
            Ok(n) if n > 0 => return Ok(()),
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e),
        }
    }
}

/// True when `pid` is this process's parent, or its parent's, and so on.
#[cfg(target_os = "linux")]
fn is_ancestor(pid: u32) -> Result<bool, String> {
    let mut at = std::os::unix::process::parent_id();
    for _ in 0..MAX_DEPTH {
        if at == pid {
            return Ok(true);
        }
        // 0: the parent is outside this pid namespace.
        if at <= 1 {
            return Ok(false);
        }
        let stat = std::fs::read(format!("/proc/{at}/stat"))
            .map_err(|e| format!("cannot read /proc/{at}/stat ({e})"))?;
        at = parent_in_stat(&stat).ok_or_else(|| format!("/proc/{at}/stat does not parse"))?;
    }
    Ok(false)
}

/// The parent pid (field 4) of a `/proc/<pid>/stat` line. The command name
/// (field 2) may hold any bytes, `)` and spaces included, so the fields
/// start after the last `)`.
#[must_use]
pub fn parent_in_stat(stat: &[u8]) -> Option<u32> {
    let close = stat.iter().rposition(|&b| b == b')')?;
    let rest = std::str::from_utf8(stat.get(close + 1..)?).ok()?;
    rest.split_ascii_whitespace().nth(1)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_binding_parses_and_junk_does_not() {
        let value = binding_for(42, "kill::role_engine");
        assert_eq!(
            parse(OsStr::new(&value)),
            Ok((42, "kill::role_engine".to_owned()))
        );
        for bad in [
            "", "1", "x:role", "0:role", "-1:role", "1:", ":role", " 1:role",
        ] {
            assert!(parse(OsStr::new(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_parent_is_read_after_the_last_parenthesis() {
        assert_eq!(parent_in_stat(b"12 (a) b) c) S 34 12 12 0"), Some(34));
        assert_eq!(parent_in_stat(b"12 (sh) R 1 1 1"), Some(1));
        for bad in [&b""[..], b"12 (x", b"12 (x) S", b"12 (x) S y"] {
            assert_eq!(parent_in_stat(bad), None, "{bad:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_ancestors_are_found_and_others_are_not() {
        assert_eq!(is_ancestor(std::os::unix::process::parent_id()), Ok(true));
        let mut other = Command::new("sleep").arg("30").spawn().expect("sleep");
        assert_eq!(is_ancestor(other.id()), Ok(false));
        assert_eq!(is_ancestor(std::process::id()), Ok(false));
        other.kill().expect("kill");
        other.wait().expect("reap");
    }
}
