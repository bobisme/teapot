//! `teapot --remote DEST`: every command, and the TUI, on the engine of
//! another host, over SSH (bn-1n7m, plan 10.4, `notes/m6-5-layout.md`).
//!
//! teapot runs exactly
//!
//! ```text
//! ssh -T -- DEST teapot engine pipe [--project <DIR>]
//! ```
//!
//! and speaks the control protocol over that process's standard input and
//! output: the same [`Connection`], handshake and frames as over the local
//! socket, on a [`ChildStream`] instead of a socket. `ssh` is the one on
//! `PATH`, so the user's own SSH config decides the rest (keys, agent, jump
//! hosts) and host keys are checked as SSH checks them. The CLI adds no
//! option: a built-in command makes one connection.
//!
//! - **One login per TUI attach** (bn-1j78). The TUI makes many connections
//!   (its event stream, a call each, the status poll every 2 s), and all of
//!   them share one ssh login through OpenSSH's own connection sharing
//!   ([`Shared`]). The first connection starts the master, with
//!   `-o ControlMaster=yes -o ControlPath=SOCKET -o ControlPersist=30`; each
//!   later one runs through it with `-o ControlMaster=no -o
//!   ControlPath=SOCKET -o ControlPersist=no -o ProxyCommand=false`. Given
//!   as `-o`, these win over the user's ssh config. `ProxyCommand=false`
//!   is the fail-closed part: when ssh finds no master on SOCKET it makes a
//!   connection of its own, and this one fails before it reaches the
//!   network, so a later connection never logs in again. Each logical
//!   connection still runs `teapot engine pipe` and makes every identity
//!   check it made on its own login.
//! - **At most [`SESSIONS`] sessions at once** (bn-1kh7c). sshd carries at
//!   most `MaxSessions` (10 by default) sessions on one login, and the TUI
//!   wants more at once than that (most of all at start, or under load).
//!   Each connection through the master takes a place in the attach's
//!   budget before ssh starts, waiting for one to be given back when all
//!   are taken. A place is given back only when its ssh has exited on its
//!   own: a session is never ended here by killing its ssh (that would free
//!   the place while sshd still counts the session); it is hung up, and its
//!   ssh ends when the remote pipe has. A session sshd still refuses is
//!   said once ([`reason::SESSION_REFUSED`]), and no later one is asked for;
//!   the refusal is read from ssh's own log, never from standard error.
//! - **Kept sessions for short calls** (bn-w1ky2). A short request/reply
//!   call (the status poll, a view's read, a `:` call) runs on an idle
//!   session the attach kept ([`Remote::short`]), else on a new one, and
//!   the session is kept again only after a call that succeeded, its reply
//!   read whole ([`Remote::keep`]). The engine serves one request after
//!   another on a connection, so the protocol is unchanged. Kept sessions
//!   hold their places in the same budget, at most [`POOL`] of them; a new
//!   session that finds every place taken closes one. A kept session is
//!   reused only while it is healthy (nothing arrived since its reply, its
//!   ssh runs), and is closed after [`POOL_IDLE`], at a refusal and when
//!   the TUI detaches. Every new session opens by the one path below, with
//!   its own log and the `/proc` check. An attach is bound to the canonical
//!   project root its first session found (the pipe names it in its
//!   welcome); every later session names it absolutely (`--project ROOT`),
//!   so a new session and a kept one name the same project. A session is
//!   kept only when its pipe says it checks that project before each
//!   request, which a pipe says only for an absolute `--project`.
//! - **The master's socket** is `m` in a directory made for the attach,
//!   `<runtime>/ssh-<8 hex>` (`$XDG_RUNTIME_DIR/teapot`; with no
//!   `XDG_RUNTIME_DIR` the TUI refuses, and uses no other place). Every
//!   directory above the runtime directory, from `/`, must be one no other
//!   user can change a name in, as OpenSSH's own safe-path check reads it:
//!   a real directory, owned by root or the user, writable by neither
//!   group nor others unless it is sticky (like `/tmp`) and its next
//!   component is the user's. The runtime directory must be the user's and
//!   writable by nobody else; the attach directory is new (never one that
//!   already exists), mode 0700 and the user's. The whole path is checked
//!   again, with the socket, before each later connection and before the
//!   cleanup. The master trusts processes that run as the user, as the
//!   rest of teapot does: such a process can already read the user's keys,
//!   agent, engine socket and store. Its path uses only ASCII letters, digits and
//!   [`CONTROL_PATH_CHARS`] (ssh expands `%` and splits on blanks) and fits
//!   a Unix socket address with the [`SSH_TEMP_SUFFIX`] bytes ssh adds while
//!   it makes the socket. The master ends with `ssh -O exit` and the
//!   directory is removed when the TUI ends, by any path; a teapot killed
//!   before that leaves the master only [`MASTER_PERSIST_SECS`] after its
//!   last session.
//!
//! - **DEST** uses only ASCII letters, digits and [`DEST_CHARS`] and does
//!   not start with `-`, so SSH can only read it as the destination and no
//!   shell reads it as syntax; anything else is refused
//!   (`remote-destination`).
//! - **DIR** (`--project`) is written for the remote shell by
//!   [`shell::word`]. A remote login shell may be bash, zsh or fish, and
//!   fish reads `\` inside single quotes, so DIR must also be absolute and
//!   use only [`DIR_CHARS`]; anything else is refused (`remote-project-path`).
//! - **Printed commands.** Every command teapot prints or suggests under
//!   `--remote` (a fix line, a printed command, the TUI's) is built from
//!   known words, each written by [`shell::word`]. Text from the remote side
//!   (ssh's standard error, a remote error's message and its `Fix:` line) is
//!   never a command: it is shown as escaped data, labelled as the remote's
//!   words, and the fix line is built here.
//! - **Prompts.** SSH owns the terminal for host key and authentication
//!   prompts; teapot never reads or handles a password. The CLI's one
//!   connection and the TUI's first connection may prompt; the TUI makes
//!   that first connection before it takes the terminal. Its later
//!   connections need no login (they go through the master) and cannot
//!   prompt: SSH is told to ask an `askpass` program that always says no
//!   (`SSH_ASKPASS=false`, `SSH_ASKPASS_REQUIRE=force`).
//! - **Identity.** `teapot engine pipe` checks the engine's project and
//!   instance against the remote lock before it writes anything; SSH checked
//!   the host. This side checks the protocol integer exactly. The remote
//!   identity (DEST, project ID, engine instance, engine build) is in
//!   `proxy status` and the TUI header.
//! - **ssh's own log** (bn-1kh7c, th-2dw9ja, th-1l8imt). Every ssh teapot
//!   runs gets `-o LogLevel=ERROR -E /proc/<teapot pid>/fd/<n>`, the write
//!   end of a pipe of teapot's: ssh writes its own messages (an error, a
//!   refused session, a host key or login failure) there, and standard
//!   error carries only the remote side's words (the remote command's, a
//!   shell startup file's, the server's for the session). The pipe is read
//!   until it ends and only its last [`LOG_KEPT`] bytes are kept, so
//!   nothing of it reaches a disk and ssh never waits on it. What teapot
//!   decides about ssh is read from that log alone ([`SshLog`]); standard
//!   error names only the remote pipe's own error and is shown as the
//!   remote's words. ssh closes every descriptor it inherits above
//!   standard error before it opens its log, so it opens teapot's pipe by
//!   name: `--remote` needs Linux `/proc`, with no `hidepid` restriction
//!   on your own processes, checked once before the first ssh.
//! - **Failures** are told apart by ssh's exit code, ssh's own log and the
//!   pipe's error on standard error, never by a frame (the pipe writes
//!   nothing to standard output before identity is checked): [`ssh`](reason::SSH_FAILED),
//!   [`remote-pipe-missing`](reason::PIPE_MISSING),
//!   [`remote-engine-not-running`](reason::ENGINE_NOT_RUNNING),
//!   [`remote-identity-mismatch`](reason::IDENTITY_MISMATCH),
//!   `protocol-mismatch`, and for a TUI whose master has gone
//!   [`remote-master-gone`](reason::MASTER_GONE) or whose session sshd
//!   refused [`remote-session-refused`](reason::SESSION_REFUSED).
//!
//! Fail closed: with `--remote` the CLI never opens a local store, starts a
//! local engine or runs a handler here (`route::RemoteEngines`).

use std::ffi::OsString;
use std::fs::{self, DirBuilder};
use std::io::{self, Read as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::{
    ClientKind, CommandError, CommandLine, CommandSpec, Failure as _, argv,
};
use teapot_api::shell;
pub use teapot_api::socket::client::remote_reason as reason;
use teapot_api::socket::client::{
    ChildProcess, ChildStream, ClientConfig, ClientError, Connection, StreamHandle,
};
use teapot_api::socket::dir::{MAX_SOCKET_PATH, SocketDirError, SocketFile, own_uid, socket_file};
use teapot_api::socket::protocol::{
    BUILD_VERSION, Hello, PROTOCOL_VERSION, Welcome, reason as wire,
};

/// The characters a remote `--project` may use, besides ASCII letters and
/// digits. None is special inside single quotes in bash, zsh or fish.
pub const DIR_CHARS: &str = " /._-+@%,:=";

/// The characters `--remote DEST` may use, besides ASCII letters and digits:
/// a user, a host name, an IPv6 address in brackets and a zone (`%`). A port
/// or any other option goes in `~/.ssh/config` under a Host alias.
pub const DEST_CHARS: &str = "._-@:[]%";

/// How long the CLI's connection, or the TUI's first, waits for the
/// engine's welcome: SSH may be asking for a password or a host key.
const PROMPT_WAIT: Duration = Duration::from_secs(600);

/// How long a connection that cannot prompt waits for the welcome: SSH's
/// own connection, then the pipe's discovery.
const BATCH_WAIT: Duration = Duration::from_secs(60);

/// How long a write to ssh may stall.
const WRITE_WAIT: Duration = Duration::from_secs(10);

/// How long a failed connection's ssh has to exit and finish its standard
/// error before it is judged.
const EXIT_WAIT: Duration = Duration::from_secs(5);

/// The most of ssh's standard error kept: its end, where the error is.
const STDERR_KEPT: usize = 16 * 1024;

/// bn-1j78: how long a TUI's ssh master stays after its last session has
/// ended (`ControlPersist`). While the TUI runs its event stream is always a
/// session, so this only bounds how long a teapot killed before its cleanup
/// leaves the master behind.
pub const MASTER_PERSIST_SECS: u32 = 30;

/// bn-1j78: the master's socket's file name in its directory.
pub const CONTROL_SOCKET: &str = "m";

/// bn-1j78: the characters the master's socket path may use, besides ASCII
/// letters and digits. ssh expands `%` and `~` in it, and splits an `-o`
/// value on blanks and quotes.
pub const CONTROL_PATH_CHARS: &str = "/._-";

/// bn-1j78: the bytes ssh adds to `ControlPath` while it makes the master's
/// socket (`.` and 16 random characters), before it renames it: the Unix
/// socket address must hold them too.
pub const SSH_TEMP_SUFFIX: usize = 17;

/// bn-1kh7c: sshd's default `MaxSessions`: how many sessions one ssh
/// connection carries at once.
pub const SSHD_MAX_SESSIONS: usize = 10;

/// bn-1kh7c: the most sessions one TUI attach keeps open at once over its
/// shared ssh connection, so that it works with sshd's default
/// `MaxSessions`. A session counts until its ssh has exited on its own;
/// sshd frees it a moment after that, and the two left over cover sessions
/// sshd has not freed yet.
pub const SESSIONS: usize = SSHD_MAX_SESSIONS - 2;

/// bn-w1ky2: the most idle connections one TUI attach keeps for short
/// calls (a status poll, a view's read, a `:` call), within its
/// [`SESSIONS`]: all but the places of the two streams that always run (the
/// registration and the flow stream). The status tick asks about six things
/// at once, and a pool smaller than that closes and opens sessions on every
/// tick. A stream that finds every place taken closes a kept one, so the
/// pool never keeps a stream waiting.
pub const POOL: usize = SESSIONS - 2;

/// bn-w1ky2: how long a kept connection may stay idle before it is closed:
/// well within the engine's own idle close of a control connection (300 s),
/// and long enough to carry the status poll (every 2 s) from one call to the
/// next.
pub const POOL_IDLE: Duration = Duration::from_secs(20);

/// bn-1kh7c (th-2dw9ja): the line OpenSSH's mux client logs when the
/// server refused to open a session (its master answers it with this fixed
/// text). It is looked for only in ssh's own log ([`SshLog`]), as a whole
/// line: ssh escapes the control characters of any text it logs, so no
/// other log line, and nothing the remote side writes, can be it.
const SESSION_REFUSED_LINE: &str =
    "mux_client_request_session: session request failed: Session open refused by peer";

/// bn-1kh7c: the most bytes of ssh's own log kept, from its end.
const LOG_KEPT: usize = 16 * 1024;

/// bn-1kh7c (th-1l8imt): what teapot writes into ssh's log pipe once ssh
/// has exited, after all ssh wrote; what came before it is that ssh's log.
/// ssh writes no NUL into its log (it escapes every control character of
/// what it logs).
const LOG_MARK: &[u8] = b"\0teapot: the end of this ssh's log\0";

/// The remote engine, as `--remote DEST [--project DIR]` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    dest: String,
    dir: Option<String>,
    share: Share,
    /// bn-1kh7c: the attach's places for sessions, for a connection that
    /// shares its master; `None` for one of its own.
    sessions: Option<Budget>,
    /// bn-w1ky2: the ssh program: `ssh` on `PATH`; a unit test gives a
    /// stand-in.
    ssh: PathBuf,
}

/// bn-1kh7c: the sessions of one TUI attach's shared ssh connection. Every
/// connection through the master (the first included) takes a place before
/// ssh starts, and its ssh's reaper gives the place back once ssh has
/// exited on its own (`ChildStream::held`): a session is never ended from
/// here by killing its ssh, so a place is never free while sshd still
/// counts its session. With every place taken, a connection waits for one
/// to be given back, at most [`BATCH_WAIT`]. Once sshd has refused a
/// session, every later connection fails with that refusal, and no ssh
/// starts.
///
/// bn-w1ky2: it is also the pool of the attach's idle connections for
/// short calls ([`Remote::short`], [`Remote::keep`]), so one mechanism
/// counts both. A kept connection keeps its place: streams and kept
/// connections share the [`SESSIONS`] places, and at most [`POOL`] are
/// kept. A short call takes a kept connection before a place. A new
/// session that finds every place taken closes the longest idle kept
/// connection and waits for its place like any other (its ssh exits on its
/// own once the remote pipe has ended); it never goes past the budget.
/// Kept connections close after their idle time (on the pool's thread),
/// and all of them close at [`Budget::close`] and at a refusal.
#[derive(Debug, Clone)]
struct Budget(Arc<Places>);

impl Default for Budget {
    fn default() -> Self {
        Self::new(POOL_IDLE)
    }
}

impl PartialEq for Budget {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Budget {}

#[derive(Debug)]
struct Places {
    state: Mutex<PlaceState>,
    freed: Condvar,
    /// bn-w1ky2: how long a kept connection may stay idle.
    idle_for: Duration,
}

#[derive(Debug, Default)]
struct PlaceState {
    open: usize,
    refused: Option<CommandError>,
    closing: bool,
    /// bn-w1ky2: idle connections kept for short calls, the longest idle
    /// first. Each holds its place.
    idle: Vec<Kept>,
    /// bn-w1ky2: whether the pool's thread runs.
    pruning: bool,
}

/// bn-w1ky2: one idle connection in the pool, and since when it is idle.
#[derive(Debug)]
struct Kept {
    conn: Connection,
    since: Instant,
}

/// bn-w1ky2: what [`Budget::lease`] gives: a kept connection, or a place
/// for a new session.
#[derive(Debug)]
enum Lease {
    Kept(Box<Connection>),
    Place(Place),
}

/// One session's place in a [`Budget`], given back when dropped.
#[derive(Debug)]
struct Place(Arc<Places>);

impl Drop for Place {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.open = state.open.saturating_sub(1);
        drop(state);
        self.0.freed.notify_all();
    }
}

impl Places {
    fn lock(&self) -> std::sync::MutexGuard<'_, PlaceState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// bn-w1ky2: takes every kept connection out, to close them once the
    /// lock is let go.
    fn take_idle(state: &mut PlaceState) -> Vec<Kept> {
        std::mem::take(&mut state.idle)
    }
}

impl PlaceState {
    /// A refusal or a detach, which fails every take and reuse.
    fn ended(&self, remote: &Remote) -> Result<(), CommandError> {
        if let Some(refused) = &self.refused {
            return Err(refused.clone());
        }
        if self.closing {
            return Err(CommandError::system(
                wire::CONNECTION_LOST,
                format!("the TUI is detaching from {}", remote.dest),
            ));
        }
        Ok(())
    }
}

impl Budget {
    /// bn-w1ky2: a budget whose kept connections close after `idle_for`.
    fn new(idle_for: Duration) -> Self {
        Self(Arc::new(Places {
            state: Mutex::default(),
            freed: Condvar::new(),
            idle_for,
        }))
    }

    /// A place for one more session of `remote`, waiting at most `wait`
    /// for one to be given back.
    fn take(&self, remote: &Remote, wait: Duration) -> Result<Place, CommandError> {
        match self.lease(remote, wait, false)? {
            Lease::Place(place) => Ok(place),
            Lease::Kept(conn) => {
                // Not given without `reuse`; kept again if it comes.
                self.keep(*conn);
                Err(CommandError::system(
                    teapot_api::registry::reason::INTERNAL,
                    "the session budget gave a kept connection for a new session",
                ))
            }
        }
    }

    /// bn-w1ky2: with `reuse`, a kept connection known healthy
    /// ([`Connection::reusable`]) when the pool has one, the most recently
    /// kept first; a kept one that is not healthy, or idle too long, is
    /// closed. Else a place for a new session, waiting at most `wait`:
    /// with every place taken, the longest idle kept connection is closed
    /// to give its place back.
    fn lease(&self, remote: &Remote, wait: Duration, reuse: bool) -> Result<Lease, CommandError> {
        let deadline = Instant::now() + wait;
        let mut state = self.0.lock();
        loop {
            state.ended(remote)?;
            if reuse && let Some(kept) = state.idle.pop() {
                drop(state);
                if kept.since.elapsed() < self.0.idle_for && kept.conn.reusable() {
                    return Ok(Lease::Kept(Box::new(kept.conn)));
                }
                drop(kept);
                state = self.0.lock();
                continue;
            }
            if state.open < SESSIONS {
                state.open += 1;
                return Ok(Lease::Place(Place(Arc::clone(&self.0))));
            }
            if !state.idle.is_empty() {
                // Its place comes back when its ssh has exited.
                let kept = state.idle.remove(0);
                drop(state);
                drop(kept);
                state = self.0.lock();
                continue;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(CommandError::system(
                    reason::SSH_FAILED,
                    format!(
                        "all {SESSIONS} sessions the TUI keeps on the shared ssh connection to {} stayed busy for {} s",
                        remote.dest,
                        wait.as_secs()
                    ),
                ));
            }
            state = self
                .0
                .freed
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// bn-w1ky2: keeps `conn` idle for a later short call when it is
    /// healthy, the attach goes on, and the remote pipe said that it checks
    /// its project before each request (th-18itch,
    /// [`Connection::pipe_checks_each_request`]): a pipe that does not say
    /// so gets one call a session, as before. Else it is closed. With
    /// [`POOL`] kept already, the longest idle one is closed.
    fn keep(&self, conn: Connection) {
        let mut state = self.0.lock();
        if state.refused.is_some()
            || state.closing
            || !conn.pipe_checks_each_request()
            || !conn.reusable()
        {
            drop(state);
            drop(conn);
            return;
        }
        let over = (state.idle.len() >= POOL).then(|| state.idle.remove(0));
        state.idle.push(Kept {
            conn,
            since: Instant::now(),
        });
        let start = !std::mem::replace(&mut state.pruning, true);
        drop(state);
        drop(over);
        self.0.freed.notify_all();
        if !start {
            return;
        }
        let places = Arc::clone(&self.0);
        let spawned = std::thread::Builder::new()
            .name("teapot-ssh-pool".to_owned())
            .spawn(move || prune(&places));
        if spawned.is_err() {
            // No thread to close them after their idle time: keep none.
            let mut state = self.0.lock();
            state.pruning = false;
            let idle = Places::take_idle(&mut state);
            drop(state);
            drop(idle);
        }
    }

    /// How many places are taken now.
    fn open(&self) -> usize {
        self.0.lock().open
    }

    /// bn-w1ky2: how many connections are kept idle now.
    #[cfg(test)]
    fn kept(&self) -> usize {
        self.0.lock().idle.len()
    }

    /// Records sshd's refusal: every later [`Budget::take`] fails with it.
    /// The first refusal is the one kept, and returned. bn-w1ky2: the kept
    /// connections close.
    fn refuse(&self, error: CommandError) -> CommandError {
        let mut state = self.0.lock();
        let kept = state.refused.get_or_insert(error).clone();
        let idle = Places::take_idle(&mut state);
        drop(state);
        drop(idle);
        self.0.freed.notify_all();
        kept
    }

    /// No place from now on: a waiting or later [`Budget::take`] fails.
    /// bn-w1ky2: the kept connections close now.
    fn close(&self) {
        let mut state = self.0.lock();
        state.closing = true;
        let idle = Places::take_idle(&mut state);
        drop(state);
        drop(idle);
        self.0.freed.notify_all();
    }
}

/// bn-w1ky2: the pool's thread. It closes each kept connection once it has
/// been idle for the budget's idle time, and ends when the attach ends or
/// sshd refused a session, closing every kept connection.
fn prune(places: &Places) {
    let mut state = places.lock();
    loop {
        if state.closing || state.refused.is_some() {
            state.pruning = false;
            let idle = Places::take_idle(&mut state);
            drop(state);
            drop(idle);
            return;
        }
        let (old, young): (Vec<Kept>, Vec<Kept>) = Places::take_idle(&mut state)
            .into_iter()
            .partition(|k| k.since.elapsed() >= places.idle_for);
        state.idle = young;
        if !old.is_empty() {
            drop(state);
            drop(old);
            state = places.lock();
            continue;
        }
        state = match state.idle.first() {
            Some(first) => {
                let left = places.idle_for.saturating_sub(first.since.elapsed());
                places
                    .freed
                    .wait_timeout(state, left.max(Duration::from_millis(1)))
                    .unwrap_or_else(PoisonError::into_inner)
                    .0
            }
            None => places
                .freed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner),
        };
    }
}

/// bn-1j78: how a connection uses a TUI attach's one ssh login.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Share {
    /// A connection of its own (the CLI's): the user's ssh config decides.
    Alone,
    /// The first connection of a TUI attach: it starts the master on this
    /// socket, and may prompt.
    Start(String),
    /// A later connection: only through the master on this socket. It
    /// cannot prompt and never logs in.
    Join(String),
}

/// The `--remote` value of a raw command line, before clap: the last one
/// given before `--`. A global flag's value is skipped, as clap reads it.
///
/// # Errors
///
/// Exit 1 for `--remote` with no value or a value that is not UTF-8.
pub fn scan(args: &[OsString]) -> Result<Option<String>, CommandError> {
    let mut found = None;
    let mut words = args.iter().skip(1);
    while let Some(word) = words.next() {
        let Some(text) = word.to_str() else {
            continue;
        };
        if text == "--" {
            break;
        }
        if text == "--remote" {
            let value = words.next().ok_or_else(|| {
                CommandError::usage("missing-value", "--remote needs a destination (user@host)")
                    .with_fix("teapot --remote user@host proxy status")
            })?;
            let value = value.to_str().ok_or_else(|| not_dest("it is not UTF-8"))?;
            found = Some(value.to_owned());
        } else if let Some(value) = text.strip_prefix("--remote=") {
            found = Some(value.to_owned());
        } else if let Some(long) = text.strip_prefix("--")
            && !long.contains('=')
            && argv::global_flag(long).is_some_and(|g| g.takes_value)
        {
            words.next();
        }
    }
    Ok(found)
}

fn not_dest(why: &str) -> CommandError {
    CommandError::usage(
        reason::BAD_DESTINATION,
        format!(
            "--remote takes an SSH destination (user@host, a host or a Host alias from your ssh config) of ASCII letters, digits and {DEST_CHARS} only, not starting with -: {why}; put a port or any other option under a Host alias in ~/.ssh/config"
        ),
    )
    .with_fix("teapot --remote user@host proxy status")
}

impl Remote {
    /// `--remote dest`, with the remote `--project` if given.
    ///
    /// # Errors
    ///
    /// Exit 1 for a destination that is empty, starts with `-` or uses a
    /// character outside [`DEST_CHARS`], and for a project directory that is
    /// not absolute or uses a character outside [`DIR_CHARS`].
    pub fn new(dest: &str, project: Option<&Path>) -> Result<Self, CommandError> {
        if dest.is_empty() {
            return Err(not_dest("it is empty"));
        }
        if dest.starts_with('-') {
            return Err(not_dest(
                "it starts with `-`, which ssh would read as an option",
            ));
        }
        if let Some(c) = dest
            .chars()
            .find(|c| !c.is_ascii_alphanumeric() && !DEST_CHARS.contains(*c))
        {
            return Err(not_dest(&format!("this one holds {}", c.escape_default())));
        }
        let dir = project.map(remote_dir).transpose()?;
        Ok(Self {
            dest: dest.to_owned(),
            dir,
            share: Share::Alone,
            sessions: None,
            ssh: PathBuf::from("ssh"),
        })
    }

    /// The destination.
    #[must_use]
    pub fn dest(&self) -> &str {
        &self.dest
    }

    /// The remote project directory, if `--project` named one.
    #[must_use]
    pub fn dir(&self) -> Option<&str> {
        self.dir.as_deref()
    }

    /// Whether this connection may prompt: all but a TUI's later ones.
    const fn prompts(&self) -> bool {
        !matches!(self.share, Share::Join(_))
    }

    /// The arguments of `ssh`: `-T -- DEST teapot engine pipe
    /// [--project <DIR>]`, DIR written by [`shell::word`], after the
    /// sharing options of a TUI's connection (the module docs). SSH joins
    /// the words after DEST with blanks and the remote login shell reads
    /// them.
    #[must_use]
    pub fn ssh_args(&self) -> Vec<String> {
        let mut args = self.share_options();
        args.extend(
            ["-T", "--", self.dest.as_str(), "teapot", "engine", "pipe"].map(str::to_owned),
        );
        if let Some(dir) = &self.dir {
            args.push("--project".to_owned());
            args.push(shell::word(dir));
        }
        args
    }

    /// bn-1j78: the `-o` options of a shared connection. bn-1kh7c
    /// (th-1l8imt): every ssh, a connection of its own too, logs errors and
    /// nothing below them, whatever the user's config says: a refused
    /// session reaches its log, and a `LogLevel DEBUG3` there cannot fill
    /// it with packet traces (a master ssh forks for the first connection
    /// keeps this level).
    fn share_options(&self) -> Vec<String> {
        let mut options = match &self.share {
            Share::Alone => Vec::new(),
            Share::Start(socket) => vec![
                "ControlMaster=yes".to_owned(),
                format!("ControlPath={socket}"),
                format!("ControlPersist={MASTER_PERSIST_SECS}"),
            ],
            Share::Join(socket) => vec![
                "ControlMaster=no".to_owned(),
                format!("ControlPath={socket}"),
                "ControlPersist=no".to_owned(),
                "ProxyCommand=false".to_owned(),
            ],
        };
        options.push("LogLevel=ERROR".to_owned());
        options
            .into_iter()
            .flat_map(|o| ["-o".to_owned(), o])
            .collect()
    }

    /// `teapot WORDS [--project DIR]` run on DEST by hand, for fixes:
    /// `ssh DEST teapot WORDS ...`. `--version` names no project. SSH joins
    /// the words after DEST for the login shell there, so each word is
    /// written by [`shell::word`] for that shell, and again for the shell
    /// here.
    #[must_use]
    pub fn by_hand(&self, words: &[&str]) -> String {
        let mut remote = vec!["teapot"];
        remote.extend_from_slice(words);
        if let Some(dir) = &self.dir
            && words != ["--version"]
        {
            remote.extend(["--project", dir.as_str()]);
        }
        let mut line = format!("ssh {}", shell::word(&self.dest));
        for word in remote {
            line.push(' ');
            line.push_str(&shell::word(&shell::word(word)));
        }
        line
    }

    /// `teapot WORDS --remote DEST [--project DIR]`, to run here.
    #[must_use]
    pub fn here(&self, words: &[&str]) -> String {
        shell::remote_line(words, &self.dest, self.dir.as_deref())
    }

    /// Where errors say the connection goes.
    #[must_use]
    pub fn label(&self) -> PathBuf {
        PathBuf::from(format!("ssh {}", self.dest))
    }

    fn fix(&self, words: &[&str]) -> Option<CommandLine> {
        CommandLine::stored_hint(&self.by_hand(words))
    }

    fn with_fix(&self, error: CommandError, words: &[&str]) -> CommandError {
        match self.fix(words) {
            Some(fix) => error.with_fix(fix),
            None => error,
        }
    }

    /// Starts ssh and does the handshake over its pipes as a client of
    /// `kind`. The welcome's protocol is checked here; the project and
    /// instance were checked by the remote pipe.
    ///
    /// # Errors
    ///
    /// Each failure with its own reason (the module docs).
    pub fn connect(&self, kind: ClientKind) -> Result<Connection, CommandError> {
        self.open(kind, None, &mut |_| {})
    }

    /// bn-1j78: a TUI attach. Makes the master's directory under `runtime`
    /// (`core::dirs::runtime_dir`), then the first connection, which starts
    /// the master there and may prompt. The [`Shared`] gives the remote for
    /// every later connection and ends the master when it is closed or
    /// dropped.
    ///
    /// # Errors
    ///
    /// A runtime directory that is not safe or too long a path, before ssh
    /// starts; the first connection's error; or a first connection that
    /// left no master (the master is never taken for granted).
    pub fn attach(
        &self,
        kind: ClientKind,
        runtime: &Path,
    ) -> Result<(Shared, Connection), CommandError> {
        let (dir, socket) = control_dir(runtime)?;
        let path = socket.to_str().unwrap_or_default().to_owned();
        let sessions = Budget::default();
        let mut shared = Shared {
            remote: Self {
                share: Share::Join(path.clone()),
                sessions: Some(sessions.clone()),
                ..self.clone()
            },
            dir,
            socket,
            open: true,
        };
        let first = Self {
            share: Share::Start(path),
            sessions: Some(sessions),
            ..self.clone()
        };
        let conn = first.connect(kind)?;
        // bn-w1ky2: the attach is bound to the canonical project root its
        // first session found; every later session names it absolutely, so
        // a new session and a kept one name the same project.
        // bn-2w3gf: a root `remote_dir` refuses cannot be named to the
        // remote shell, and keeping `--project` instead would let a link
        // that is repointed later send the later sessions to another
        // project. So the attach is refused, not left half bound (`shared`
        // and `conn` end the master and the session as they drop).
        // A welcome with no root (a real directory whose path is not UTF-8,
        // or an older teapot on the remote) is refused the same way.
        shared.remote.dir = Some(attach_root(conn.pipe_project_root().as_deref())?);
        check_attach_dir(&shared.dir).map_err(|e| e.command())?;
        match socket_file(&shared.socket) {
            Ok(SocketFile::Socket { .. }) if master_answers(&shared.socket) => Ok((shared, conn)),
            _ => Err(CommandError::system(
                reason::MASTER_GONE,
                format!(
                    "ssh to {} logged in but started no shared connection at {}, so the TUI cannot share that login; is the ssh on PATH OpenSSH?",
                    self.dest,
                    shared.socket.display()
                ),
            )),
        }
    }

    /// [`Remote::connect`] with `config`'s request and write timeouts (the
    /// handshake waits as this remote may: SSH sets up first), and `opened`
    /// given a handle on the stream before the handshake, so another thread
    /// can end the connection while it waits.
    ///
    /// # Errors
    ///
    /// As [`Remote::connect`].
    pub fn open(
        &self,
        kind: ClientKind,
        config: Option<&ClientConfig>,
        opened: &mut dyn FnMut(StreamHandle),
    ) -> Result<Connection, CommandError> {
        if let Share::Join(socket) = &self.share {
            self.check_master(Path::new(socket))?;
        }
        // bn-1kh7c: a connection through the master takes a place first,
        // and its ssh keeps it until ssh has exited on its own.
        let place = match (&self.share, &self.sessions) {
            (Share::Alone, _) => None,
            (Share::Start(_) | Share::Join(_), Some(sessions)) => {
                Some(sessions.take(self, BATCH_WAIT)?)
            }
            (Share::Start(_) | Share::Join(_), None) => return Err(no_budget()),
        };
        self.open_session(kind, config, opened, place)
    }

    /// bn-w1ky2: a connection for one short request/reply call of a TUI
    /// attach: an idle one the attach kept ([`Remote::keep`]) when one is
    /// known healthy, with `config`'s request and write timeouts, else a
    /// new one as [`Remote::open`] makes it. `opened` gets a handle on it
    /// either way. Either way the master is
    /// checked first, a refused session or a detach fails it, and it is
    /// one of the attach's [`SESSIONS`]. A new one is opened by the same
    /// path as every other: its ssh runs with its own log, a refusal is
    /// read from that log, and with no `/proc` it fails before ssh starts.
    ///
    /// # Errors
    ///
    /// As [`Remote::open`].
    pub fn short(
        &self,
        kind: ClientKind,
        config: &ClientConfig,
        opened: &mut dyn FnMut(StreamHandle),
    ) -> Result<Connection, CommandError> {
        let (Share::Join(socket), Some(sessions)) = (&self.share, &self.sessions) else {
            return self.open(kind, Some(config), opened);
        };
        self.check_master(Path::new(socket))?;
        proc_fds()?;
        match sessions.lease(self, BATCH_WAIT, true)? {
            Lease::Kept(mut conn) => {
                let handle = conn.set_timeouts(config).and_then(|()| conn.handle());
                match handle {
                    Ok(handle) => {
                        opened(handle);
                        Ok(*conn)
                    }
                    Err(e) => Err(CommandError::system(
                        reason::SSH_FAILED,
                        format!("ssh's pipes: {e}"),
                    )),
                }
            }
            Lease::Place(place) => self.open_session(kind, Some(config), opened, Some(place)),
        }
    }

    /// bn-w1ky2: gives back a connection of [`Remote::short`] whose call's
    /// reply was read whole and was a success, for a later short call. It
    /// is kept only if it is still healthy ([`Connection::reusable`]) and
    /// the attach goes on; else, and for a connection of its own, it is
    /// closed. Never give back one whose call failed in any way.
    pub fn keep(&self, conn: Connection) {
        match (&self.share, &self.sessions) {
            (Share::Join(_), Some(sessions)) => sessions.keep(conn),
            _ => drop(conn),
        }
    }

    /// Starts ssh for one session, holding `place` (none for a connection
    /// of its own), and does the handshake.
    fn open_session(
        &self,
        kind: ClientKind,
        config: Option<&ClientConfig>,
        opened: &mut dyn FnMut(StreamHandle),
        place: Option<Place>,
    ) -> Result<Connection, CommandError> {
        // bn-1kh7c (th-2dw9ja, th-1l8imt): ssh's own words go to a pipe of
        // this connection, apart from the remote side's.
        let log = SshLog::create()?;
        let mut command = Command::new(&self.ssh);
        // bn-3mc2: no marker of a local engine goes to the far side.
        teapot_core::child::without_engine_markers(&mut command);
        // bn-rjsa0: nor a descriptor teapot inherited, to this ssh or to
        // the ControlMaster it forks.
        teapot_core::child::no_inherited_fds(&mut command);
        command
            .arg("-E")
            .arg(&log.path)
            .args(self.ssh_args())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !self.prompts() {
            no_prompts(&mut command);
        }
        let mut child = command.spawn().map_err(|e| {
            let error = CommandError::system(
                reason::SSH_FAILED,
                format!("cannot run ssh for --remote {}: {e}", self.dest),
            );
            if e.kind() == io::ErrorKind::NotFound {
                CommandError::system(
                    reason::SSH_FAILED,
                    "--remote needs the OpenSSH client: there is no ssh on PATH",
                )
            } else {
                error
            }
        })?;
        let stderr = match Drain::start("teapot-ssh-stderr", child.stderr.take(), STDERR_KEPT, None)
        {
            Ok(stderr) => stderr,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CommandError::system(
                    reason::SSH_FAILED,
                    format!("cannot read ssh's standard error: {e}"),
                ));
            }
        };
        let stream = match place {
            None => ChildStream::new(child),
            Some(place) => ChildStream::held(child, Box::new(place)),
        }
        .map_err(|e| CommandError::system(reason::SSH_FAILED, format!("ssh's pipes: {e}")))?;
        let process = stream.process();
        opened(StreamHandle::Child(process.clone()));
        let config = ClientConfig {
            handshake_timeout: if self.prompts() {
                PROMPT_WAIT
            } else {
                BATCH_WAIT
            },
            request_timeout: config.and_then(|c| c.request_timeout),
            write_timeout: config.map_or(WRITE_WAIT, |c| c.write_timeout),
        };
        let hello = Hello::new(kind, None);
        // What the engine on DEST sends is that host's text: the connection
        // rebuilds its commands from every frame it reads, the handshake's
        // included, before anything here sees them.
        let filter = Arc::new(crate::printed::Printed::from_remote(self));
        match Connection::handshake_remote(stream, &self.label(), &hello, &config, filter) {
            Ok(conn) => {
                // ssh opened its log long before the welcome came through
                // it: teapot's own end of the pipe closes now, so the pipe
                // ends with ssh's (its drain reads on until then).
                drop(log);
                self.check_protocol(conn.welcome())?;
                Ok(conn)
            }
            Err(error) => Err(self.failure(error, &process, &stderr, &log)),
        }
    }

    /// bn-1j78: before a later connection, the master's directory and
    /// socket are still the user's own, and a master answers there.
    fn check_master(&self, socket: &Path) -> Result<(), CommandError> {
        let dir = socket.parent().unwrap_or(socket);
        match check_attach_dir(dir) {
            Ok(()) => {}
            Err(e) if e.gone() => return Err(self.master_gone()),
            Err(e) => return Err(e.command()),
        }
        match socket_file(socket) {
            Ok(SocketFile::Socket { .. }) if master_answers(socket) => Ok(()),
            Ok(_) => Err(self.master_gone()),
            Err(e) => Err(control_error(&e)),
        }
    }

    /// bn-1j78: a TUI's master has ended (its ssh connection broke, or it
    /// was killed).
    fn master_gone(&self) -> CommandError {
        self.attach_again(CommandError::system(
            reason::MASTER_GONE,
            format!(
                "the shared ssh connection to {} has closed, so the TUI cannot reach the engine; teapot does not log in again without you: quit and attach again",
                self.dest
            ),
        ))
    }

    /// `error` with the TUI's own command line as its fix: no command after
    /// it, so it is no stored command line ([`Remote::here`]).
    fn attach_again(&self, error: CommandError) -> CommandError {
        use teapot_api::registry::ArgClass::Kept;
        error.with_fix(self.dir.as_ref().map_or_else(
            || CommandLine::with_classed("teapot --remote {}", &[(Kept, &self.dest)]),
            |dir| {
                CommandLine::with_classed(
                    "teapot --remote {} --project {}",
                    &[(Kept, &self.dest), (Kept, dir)],
                )
            },
        ))
    }

    /// bn-1j78: a later connection that ssh ended: it cannot have logged in
    /// (`ProxyCommand=false`), so the master did not carry it. bn-1kh7c:
    /// one sshd refused is recorded in the attach's [`Budget`], so it is
    /// said once, by this connection, and every later one fails with it
    /// before ssh starts. th-2dw9ja: a refusal is read from ssh's own log
    /// alone ([`SESSION_REFUSED_LINE`]), never from what the remote side
    /// wrote; with nothing in ssh's log, ssh failed at nothing, and the
    /// remote command's own exit 255 is its failure.
    fn join_failed(&self, socket: &str, log: &str, said: &str) -> CommandError {
        if !master_answers(Path::new(socket)) {
            return self.master_gone();
        }
        if let Some(sessions) = &self.sessions
            && SshLog::refused(log)
        {
            let refused = self.attach_again(CommandError::system(
                reason::SESSION_REFUSED,
                format!(
                    "sshd on {} refused a session (MaxSessions under {SSHD_MAX_SESSIONS}); the TUI opens no more sessions; set MaxSessions {SSHD_MAX_SESSIONS} or more in sshd_config on {}, then quit and attach again (the TUI keeps up to {SESSIONS} sessions open at once over its shared ssh connection, and had {} open; {SSHD_MAX_SESSIONS} is sshd's default){said}",
                    self.dest,
                    self.dest,
                    sessions.open(),
                ),
            ));
            return sessions.refuse(refused);
        }
        if tail(log).is_none() {
            return CommandError::system(
                reason::PIPE_FAILED,
                format!(
                    "the remote command on {} failed (exit 255){said}",
                    self.dest
                ),
            );
        }
        CommandError::system(
            reason::SSH_FAILED,
            format!(
                "the shared ssh connection to {} did not open a session for the TUI{said}",
                self.dest
            ),
        )
    }

    /// bn-1j78: `ssh -O exit` to the master, bounded by [`EXIT_WAIT`]; the
    /// same options as a later connection, so it too can neither prompt nor
    /// log in.
    /// bn-1kh7c: with a log of its own, as every ssh teapot runs; with no
    /// log it is not run, and the master ends [`MASTER_PERSIST_SECS`] after
    /// its last session.
    fn exit_master(&self) {
        let Ok(log) = SshLog::create() else {
            return;
        };
        let mut command = Command::new(&self.ssh);
        // bn-3mc2: no marker of a local engine goes to the far side.
        teapot_core::child::plain_child(&mut command);
        teapot_core::child::no_inherited_fds(&mut command);
        command
            .arg("-E")
            .arg(&log.path)
            .args(self.share_options())
            .args(["-O", "exit", "--", self.dest.as_str()])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        no_prompts(&mut command);
        let Ok(mut child) = command.spawn() else {
            return;
        };
        let deadline = Instant::now() + EXIT_WAIT;
        while matches!(child.try_wait(), Ok(None)) {
            if Instant::now() >= deadline {
                let _ = child.kill();
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = child.wait();
    }

    fn check_protocol(&self, welcome: &Welcome) -> Result<(), CommandError> {
        if welcome.protocol == PROTOCOL_VERSION {
            return Ok(());
        }
        let message = format!(
            "this teapot (build {BUILD_VERSION}) speaks control protocol {PROTOCOL_VERSION}, but the engine on {} (build {}) speaks {}; install matching versions of teapot here and on {}",
            self.dest,
            remote_words(&teapot_core::redact::cut_for_message(&welcome.build, 64)),
            welcome.protocol,
            self.dest,
        );
        Err(self.with_fix(
            CommandError::system(wire::PROTOCOL_MISMATCH, message),
            &["--version"],
        ))
    }

    /// A handshake that failed: ssh's exit, ssh's own log and the pipe's
    /// error decide why.
    fn failure(
        &self,
        error: ClientError,
        process: &ChildProcess,
        stderr: &Drain,
        log: &SshLog,
    ) -> CommandError {
        let waited = match &error {
            ClientError::Busy { waited, .. } => Some(*waited),
            _ => None,
        };
        if waited.is_some() {
            // One that may prompt (the CLI's, or a TUI's first, which may
            // still be at a password or host key prompt) is killed. A later
            // one through the master is hung up (bn-1kh7c), so its place is
            // given back only when its session has ended.
            if self.prompts() {
                process.kill();
            } else {
                process.end();
            }
        }
        let status = process.wait_for(EXIT_WAIT);
        let text = stderr.text(EXIT_WAIT);
        let logged = log.text(EXIT_WAIT);
        match error {
            // The remote engine's refusal: its words are data, its fix is
            // not taken.
            ClientError::Refused(e) => self.with_fix(
                CommandError::with_reason(
                    e.class(),
                    e.reason().to_owned(),
                    reason::PIPE_FAILED,
                    format!(
                        "the engine on {} refused the connection; it said: {}",
                        self.dest,
                        remote_words(e.message())
                    ),
                ),
                &["doctor"],
            ),
            ClientError::Frame(e) => CommandError::system(
                wire::MALFORMED_FRAME,
                format!(
                    "the remote side of ssh {} sent bytes that are not the control protocol; a shell startup file on {} that prints to standard output breaks it; the frame reader said: {e}",
                    self.dest, self.dest,
                ),
            ),
            ClientError::Busy { .. } => self.with_fix(
                CommandError::system(
                    reason::SSH_FAILED,
                    format!(
                        "no answer from {} within {} s{}{}",
                        self.dest,
                        waited.unwrap_or_default().as_secs(),
                        ssh_said(&logged),
                        said(&text)
                    ),
                ),
                &["--version"],
            ),
            _ => self.classify(status, &logged, &text),
        }
    }

    /// Why ssh ended before the engine's welcome. bn-1kh7c (th-2dw9ja):
    /// two sources, never mixed. What ssh itself failed at (a refused
    /// session, a host key, a login) is read from `log`, ssh's own log
    /// (`ssh -E`), which nothing on the remote side writes to. `stderr`
    /// carries the remote side's words: it names the remote pipe's own
    /// error (the reason it gives for itself), and is shown as data; it
    /// decides nothing about ssh or the shared connection.
    #[must_use]
    pub fn classify(&self, status: Option<ExitStatus>, log: &str, stderr: &str) -> CommandError {
        let code = status.and_then(|s| s.code());
        let remote = RemoteError::last(stderr);
        let said = said(stderr);
        let dest = &self.dest;
        match (code, &remote) {
            (Some(255) | None, _) => {
                let said = format!("{}{said}", ssh_said(log));
                if let Share::Join(socket) = &self.share {
                    return self.join_failed(socket, log, &said);
                }
                let how = code.map_or_else(
                    || "ssh was ended by a signal".to_owned(),
                    |c| format!("exit {c}"),
                );
                let message = format!("ssh to {dest} failed ({how}){said}");
                self.with_fix(CommandError::system(reason::SSH_FAILED, message), &["--version"])
            }
            (Some(126 | 127), _) => self.pipe_missing(&said),
            (_, Some(e))
                if e.reason == "engine-not-running" && e.message.contains("not a built-in command") =>
            {
                self.pipe_missing(&said)
            }
            (Some(1), Some(e)) if e.reason != wire::MALFORMED_FRAME => self.pipe_missing(&said),
            (_, Some(e)) if e.reason == "engine-not-running" => self.with_fix(
                CommandError::system(
                    reason::ENGINE_NOT_RUNNING,
                    format!(
                        "no engine runs for the remote project on {dest}; --remote attaches to a running engine and never starts one"
                    ),
                ),
                &["proxy", "start", "--detach"],
            ),
            (_, Some(e)) if matches!(e.reason.as_str(), wire::WRONG_PROJECT | wire::WRONG_ENGINE) => {
                self.with_fix(
                    CommandError::system(
                        reason::IDENTITY_MISMATCH,
                        format!(
                            "teapot engine pipe on {dest} refused the engine that answered there ({}); it said: {}",
                            e.reason,
                            remote_words(&e.message)
                        ),
                    ),
                    &["proxy", "status"],
                )
            }
            (_, Some(e)) if e.reason == wire::PROTOCOL_MISMATCH => self.with_fix(
                CommandError::system(
                    wire::PROTOCOL_MISMATCH,
                    format!(
                        "on {dest}, teapot engine pipe and the engine do not speak the same control protocol; install matching versions of teapot here and on {dest} (this teapot: build {BUILD_VERSION}, protocol {PROTOCOL_VERSION}); it said: {}",
                        remote_words(&e.message)
                    ),
                ),
                &["--version"],
            ),
            (Some(0), None) => CommandError::system(
                wire::CONNECTION_LOST,
                format!("the remote engine on {dest} closed the connection before its welcome"),
            ),
            // Its own `Fix:` line is the remote's text: never a command
            // here. The fix is built from known words.
            (_, Some(e)) => self.with_fix(
                CommandError::system(
                    reason::PIPE_FAILED,
                    format!(
                        "teapot engine pipe on {dest} failed ({}); it said: {}",
                        e.reason,
                        remote_words(&e.message)
                    ),
                ),
                &["doctor"],
            ),
            (Some(code), None) => CommandError::system(
                reason::PIPE_FAILED,
                format!("the remote command on {dest} failed (exit {code}){said}"),
            ),
        }
    }

    fn pipe_missing(&self, said: &str) -> CommandError {
        let dest = &self.dest;
        self.with_fix(
            CommandError::system(
                reason::PIPE_MISSING,
                format!(
                    "{dest} cannot run `teapot engine pipe`: either teapot is not on the PATH of a non-interactive SSH session there, or the teapot there is older than 0.2.0 and has no engine pipe; install teapot {BUILD_VERSION} on {dest}{said}"
                ),
            ),
            &["--version"],
        )
    }

    /// `proxy status`'s `remote` object: DEST, and who answered.
    #[must_use]
    pub fn identity(&self, welcome: &Welcome) -> Value {
        json!({
            "dest": self.dest,
            "dir": self.dir,
            "project": welcome.project,
            "instance": welcome.instance,
            "build": welcome.build,
            "protocol": welcome.protocol,
        })
    }

    /// bn-1n7m: a command that cannot run under `--remote`, refused before
    /// ssh starts: it starts an engine here or runs a program here.
    ///
    /// # Errors
    ///
    /// Exit 1 for `proxy start`, `demo` and `run`; for `--pass`,
    /// `--enforce` or `--no-enforce` on `browser`.
    pub fn refuse_local(&self, command: &str, args: &Value) -> Result<(), CommandError> {
        use teapot_api::commands::{browser, demo, proxy, run};
        let starts = |what: &str| {
            self.with_fix(
                CommandError::usage(
                    reason::REMOTE_UNSUPPORTED,
                    format!(
                        "{what} under --remote: the engine runs on {}, and teapot --remote never starts one; start it there",
                        self.dest
                    ),
                ),
                &["proxy", "start", "--detach"],
            )
        };
        if command == proxy::START {
            return Err(starts("teapot proxy start cannot run"));
        }
        if command == demo::NAME {
            return Err(starts("teapot demo cannot run"));
        }
        if command == run::NAME {
            return Err(CommandError::usage(
                reason::REMOTE_UNSUPPORTED,
                format!(
                    "teapot run cannot run under --remote: it runs a program on this host through an engine's proxy, and the engine runs on {}",
                    self.dest
                ),
            ));
        }
        if command == browser::NAME
            && (args.get("pass").is_some_and(|v| !v.is_null())
                || args.get("enforce").is_some_and(|v| !v.is_null()))
        {
            return Err(starts(
                "--pass, --enforce and --no-enforce start an engine and cannot be given",
            ));
        }
        Ok(())
    }
}

/// bn-1j78: the master of one TUI attach: its directory and socket, and the
/// remote of every connection after the first. [`Shared::close`] (or a drop,
/// on every other way out) ends the master with `ssh -O exit` and removes
/// the directory.
#[derive(Debug)]
pub struct Shared {
    remote: Remote,
    dir: PathBuf,
    socket: PathBuf,
    open: bool,
}

impl Shared {
    /// The remote for a later connection: only through the master, never
    /// prompting.
    #[must_use]
    pub fn remote(&self) -> Remote {
        self.remote.clone()
    }

    /// bn-1kh7c: no new session from now on: a connection asked for after
    /// this, or one waiting for a place, fails at once. The TUI calls it
    /// before it detaches, so no thread it waits for starts a session.
    pub fn detaching(&self) {
        if let Some(sessions) = &self.remote.sessions {
            sessions.close();
        }
    }

    /// Ends the master and removes its directory; again is a no-op.
    pub fn close(&mut self) {
        self.detaching();
        if !std::mem::replace(&mut self.open, false) {
            return;
        }
        if matches!(socket_file(&self.socket), Ok(SocketFile::Socket { .. })) {
            self.remote.exit_master();
        }
        // Only our own directory, never through a link: what is in it (the
        // socket, or ssh's temporary name for it), then the directory.
        if check_attach_dir(&self.dir).is_err() {
            return;
        }
        if let Ok(entries) = fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|t| !t.is_dir()) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        let _ = fs::remove_dir(&self.dir);
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.close();
    }
}

/// A connection through the shared ssh connection with no session budget.
fn no_budget() -> CommandError {
    CommandError::system(
        teapot_api::registry::reason::INTERNAL,
        "a connection through the shared ssh connection has no session budget",
    )
}

/// `SSH_ASKPASS=false`, `SSH_ASKPASS_REQUIRE=force`: any prompt fails.
fn no_prompts(command: &mut Command) {
    command
        .env("SSH_ASKPASS", "false")
        .env("SSH_ASKPASS_REQUIRE", "force");
}

/// Whether a process listens on `socket` (a master that has ended leaves
/// none, a killed one a socket file that refuses).
fn master_answers(socket: &Path) -> bool {
    std::os::unix::net::UnixStream::connect(socket).is_ok()
}

/// bn-1j78: a new directory for one attach's master under `runtime`, and
/// its socket path (the module docs).
fn control_dir(runtime: &Path) -> Result<(PathBuf, PathBuf), CommandError> {
    let mut random = [0_u8; 4];
    getrandom::fill(&mut random).map_err(|e| {
        CommandError::system(
            teapot_api::registry::reason::INTERNAL,
            format!("no random name for the shared ssh connection's directory: {e}"),
        )
    })?;
    let [a, b, c, d] = random;
    control_dir_named(runtime, &format!("ssh-{a:02x}{b:02x}{c:02x}{d:02x}"))
}

/// [`control_dir`] with the directory's name given.
fn control_dir_named(runtime: &Path, name: &str) -> Result<(PathBuf, PathBuf), CommandError> {
    let dir = runtime.join(name);
    let socket = dir.join(CONTROL_SOCKET);
    let text = socket.to_str().unwrap_or_default();
    if text.is_empty()
        || !text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || CONTROL_PATH_CHARS.contains(c))
    {
        return Err(CommandError::system(
            wire::SOCKET_UNSAFE,
            format!(
                "the shared ssh connection's socket would be {}, and ssh reads a path with characters other than ASCII letters, digits and {CONTROL_PATH_CHARS} as more than a path",
                shell::data(&socket.to_string_lossy())
            ),
        )
        .with_fix(CommandLine::fixed(
            "set XDG_RUNTIME_DIR to a directory you own whose path uses only letters, digits and / . _ -, such as /run/user/$(id -u)",
        )));
    }
    let max = MAX_SOCKET_PATH - SSH_TEMP_SUFFIX;
    if text.len() > max {
        return Err(control_error(&SocketDirError::PathTooLong {
            len: text.len(),
            path: socket,
            max,
        }));
    }
    if runtime
        .components()
        .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
        || !runtime.is_absolute()
    {
        return Err(CommandError::system(
            wire::SOCKET_UNSAFE,
            format!(
                "the shared ssh connection's directory would be under {}, which is not an absolute path without . or ..",
                shell::data(&runtime.to_string_lossy())
            ),
        )
        .with_fix(CommandLine::fixed(
            "set XDG_RUNTIME_DIR to a directory you own, such as /run/user/$(id -u)",
        )));
    }
    let uid = own_uid();
    // The path to the runtime directory first: nothing is made under a
    // directory another user could change.
    check_ancestors(runtime, uid, &lstat).map_err(|error| {
        PathError {
            error,
            ancestor: true,
        }
        .command()
    })?;
    // Only the runtime directory is made, never the path to it.
    match DirBuilder::new().mode(0o700).create(runtime) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(source) => {
            return Err(control_error(&SocketDirError::Io {
                path: runtime.to_owned(),
                source,
            }));
        }
    }
    check_runtime_path(runtime, uid, &lstat).map_err(|e| e.command())?;
    DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|source| {
            if source.kind() == io::ErrorKind::AlreadyExists {
                CommandError::system(
                    wire::SOCKET_UNSAFE,
                    format!(
                        "{} already exists: teapot makes a new directory for each attach's shared ssh connection and never uses one it did not make",
                        dir.display()
                    ),
                )
            } else {
                control_error(&SocketDirError::Io {
                    path: dir.clone(),
                    source,
                })
            }
        })?;
    if let Err(e) = check_attach_dir(&dir) {
        let _ = fs::remove_dir(&dir);
        return Err(e.command());
    }
    Ok((dir, socket))
}

/// bn-1j78: what the path checks read of one directory entry, without
/// following a link. The lookup is a parameter so a test can give owners
/// that only root could make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    symlink: bool,
    dir: bool,
    uid: u32,
    mode: u32,
}

/// How the path checks read an entry.
type Lookup<'a> = &'a dyn Fn(&Path) -> io::Result<Entry>;

/// [`Entry`] of `path` from the file system.
fn lstat(path: &Path) -> io::Result<Entry> {
    let meta = fs::symlink_metadata(path)?;
    Ok(Entry {
        symlink: meta.file_type().is_symlink(),
        dir: meta.is_dir(),
        uid: meta.uid(),
        mode: meta.mode() & 0o7777,
    })
}

/// bn-1j78: a refusal of the master's path. `ancestor` when it is a
/// directory above the runtime directory: the fix is another
/// `XDG_RUNTIME_DIR`, not a change to that directory.
#[derive(Debug)]
struct PathError {
    error: SocketDirError,
    ancestor: bool,
}

impl PathError {
    const fn own(error: SocketDirError) -> Self {
        Self {
            error,
            ancestor: false,
        }
    }

    /// The attach directory, or the runtime directory, is gone.
    fn gone(&self) -> bool {
        !self.ancestor
            && matches!(&self.error, SocketDirError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound)
    }

    fn command(&self) -> CommandError {
        if !self.ancestor {
            return control_error(&self.error);
        }
        CommandError::system(
            wire::SOCKET_UNSAFE,
            format!(
                "the shared ssh connection of teapot --remote cannot use a socket under XDG_RUNTIME_DIR: {}, so another user could replace a directory on its path",
                self.error
            ),
        )
        .with_fix(CommandLine::fixed(
            "set XDG_RUNTIME_DIR to a directory you own on a path only you and root can change, such as /run/user/$(id -u)",
        ))
    }
}

/// `path` when it is a real directory.
fn real_dir(path: &Path, lookup: Lookup<'_>) -> Result<Entry, SocketDirError> {
    let entry = lookup(path).map_err(|source| SocketDirError::Io {
        path: path.to_owned(),
        source,
    })?;
    if entry.symlink {
        return Err(SocketDirError::Symlink {
            path: path.to_owned(),
        });
    }
    if !entry.dir {
        return Err(SocketDirError::NotADirectory {
            path: path.to_owned(),
        });
    }
    Ok(entry)
}

/// `path` when it is a real directory owned by `uid`.
fn owned_dir(path: &Path, uid: u32, lookup: Lookup<'_>) -> Result<Entry, SocketDirError> {
    let entry = real_dir(path, lookup)?;
    if entry.uid != uid {
        return Err(SocketDirError::NotOwned {
            path: path.to_owned(),
            owner: entry.uid,
            uid,
        });
    }
    Ok(entry)
}

/// bn-1j78: every directory above `runtime`, from `/` down, is one no
/// other user can replace a name in, as OpenSSH's own safe-path check
/// reads it: a real directory, owned by root or `uid`, and writable by
/// neither group nor others, except a sticky directory (like `/tmp`) whose
/// next component is `uid`'s.
fn check_ancestors(runtime: &Path, uid: u32, lookup: Lookup<'_>) -> Result<(), SocketDirError> {
    let mut chain: Vec<&Path> = runtime.ancestors().skip(1).collect();
    chain.reverse();
    for (i, path) in chain.iter().enumerate() {
        let entry = real_dir(path, lookup)?;
        if entry.uid != 0 && entry.uid != uid {
            return Err(SocketDirError::NotOwned {
                path: (*path).to_owned(),
                owner: entry.uid,
                uid,
            });
        }
        if entry.mode & 0o022 == 0 {
            continue;
        }
        if entry.mode & 0o1000 == 0 {
            return Err(SocketDirError::Mode {
                path: (*path).to_owned(),
                mode: entry.mode,
                want: entry.mode & !0o022,
            });
        }
        let next = chain.get(i + 1).copied().unwrap_or(runtime);
        let child = lookup(next).map_err(|source| SocketDirError::Io {
            path: next.to_owned(),
            source,
        })?;
        if child.uid != uid {
            return Err(SocketDirError::NotOwned {
                path: next.to_owned(),
                owner: child.uid,
                uid,
            });
        }
    }
    Ok(())
}

/// bn-1j78: the runtime directory and the path to it: the ancestors as
/// [`check_ancestors`] reads them, and the directory itself a real one,
/// `uid`'s, writable by nobody else.
fn check_runtime_path(runtime: &Path, uid: u32, lookup: Lookup<'_>) -> Result<(), PathError> {
    check_ancestors(runtime, uid, lookup).map_err(|error| PathError {
        error,
        ancestor: true,
    })?;
    let entry = owned_dir(runtime, uid, lookup).map_err(PathError::own)?;
    if entry.mode & 0o022 != 0 {
        return Err(PathError::own(SocketDirError::Mode {
            path: runtime.to_owned(),
            mode: entry.mode,
            want: 0o700,
        }));
    }
    Ok(())
}

/// bn-1j78: the whole path of an attach's directory, from `/`: the runtime
/// path ([`check_runtime_path`]), and the directory a real one, `uid`'s,
/// exactly 0700. At attach, before each later connection, and before
/// cleanup.
fn check_attach_dir_with(dir: &Path, uid: u32, lookup: Lookup<'_>) -> Result<(), PathError> {
    let runtime = dir.parent().unwrap_or(dir);
    check_runtime_path(runtime, uid, lookup)?;
    let entry = owned_dir(dir, uid, lookup).map_err(PathError::own)?;
    if entry.mode != 0o700 {
        return Err(PathError::own(SocketDirError::Mode {
            path: dir.to_owned(),
            mode: entry.mode,
            want: 0o700,
        }));
    }
    Ok(())
}

/// [`check_attach_dir_with`] for this user and the file system.
fn check_attach_dir(dir: &Path) -> Result<(), PathError> {
    check_attach_dir_with(dir, own_uid(), &lstat)
}

/// A refusal of the master's directory or socket, said as one.
fn control_error(e: &SocketDirError) -> CommandError {
    let error = CommandError::system(
        e.reason(),
        format!("the shared ssh connection of teapot --remote cannot use its directory: {e}"),
    );
    match e.fix() {
        Some(fix) => error.with_fix(fix),
        None => error,
    }
}

/// bn-2w3gf: the canonical project root an attach's first session found,
/// for the remote shell, or the refusal that names it and what is wrong
/// with it (or that there is none).
fn attach_root(root: Option<&str>) -> Result<String, CommandError> {
    let Some(root) = root else {
        return Err(CommandError::usage(
            reason::PROJECT_PATH,
            "the remote teapot named no real directory for the project: its path is not UTF-8, or that teapot is older than this one; a TUI attach names the real directory in every later session, so it cannot attach to this project; make --project name a directory whose real path is ASCII letters, digits, blanks and / . _ - + @ % , : = only, and keep both teapots the same version".to_owned(),
        ));
    };
    dir_fault(Path::new(root))
        .map(|()| root.to_owned())
        .map_err(|why| {
            CommandError::usage(
                reason::PROJECT_PATH,
                format!(
                    "the project's real directory on the remote host is {root:?}, and {why}, so the TUI cannot name it in its later sessions and cannot attach to this project; make --project name a directory whose real path uses only ASCII letters, digits, blanks and {} (symbolic links are resolved)",
                    DIR_CHARS.trim_start()
                ),
            )
        })
}

/// `dir` for the remote shell: absolute, and in [`DIR_CHARS`].
fn remote_dir(dir: &Path) -> Result<String, CommandError> {
    dir_fault(dir).map_err(|why| {
        CommandError::usage(
            reason::PROJECT_PATH,
            format!(
                "under --remote, --project names a directory on the remote host and {why}; it must be absolute and use only ASCII letters, digits, blanks and {}",
                DIR_CHARS.trim_start()
            ),
        )
    })?;
    Ok(dir.to_str().unwrap_or_default().to_owned())
}

/// What is wrong with `dir` as a remote directory, if anything.
fn dir_fault(dir: &Path) -> Result<(), String> {
    let text = dir.to_str().ok_or("this one is not UTF-8")?;
    if !text.starts_with('/') {
        return Err("this one is not absolute".to_owned());
    }
    if let Some(c) = text
        .chars()
        .find(|c| !c.is_ascii_alphanumeric() && !DIR_CHARS.contains(*c))
    {
        return Err(format!(
            "this one holds {}, which no quoting carries safely through every remote shell",
            c.escape_default()
        ));
    }
    Ok(())
}

/// bn-1n7m: the inputs that name a file this process reads and sends as
/// bytes: `read_inputs` (`teapot/src/main.rs`) reads them before the call,
/// in this directory, so under `--remote` they are this host's files and a
/// relative path is fine. `(command, arguments)`.
///
/// This and the registry's path forms ([`ArgHint::path`]) are the one
/// classification of a file input. One with a path form that is not here is
/// read by the engine: under `--remote` it names a file on the remote host,
/// and a relative one is refused before ssh starts ([`check_paths`]). The
/// test `every_file_input_is_classified` holds every input that names a file
/// to one of the two. Standard input (`-`) is never a path.
///
/// [`ArgHint::path`]: teapot_api::registry::ArgHint::path
pub const READ_HERE: &[(&str, &[&str])] = {
    use teapot_api::commands::{
        decode, flows_replay, intercept, sessions, token, token_attack, token_crack, token_edit,
    };
    &[
        (flows_replay::NAME, &["request"]),
        (intercept::QUEUE_RESUME, &["request", "response"]),
        (sessions::CREATE, &["cookie", "header", "secret"]),
        (token::DECODE, &["token"]),
        (token_edit::EDIT, &["token"]),
        (token_edit::SIGN, &["token", "key"]),
        (token_crack::CRACK, &["token"]),
        (token_attack::NAME, &["public_key", "key", "own_key"]),
        (decode::DECODE, &["text"]),
        (decode::ENCODE, &["text"]),
    ]
};

/// The arguments of `command` read here ([`READ_HERE`]).
#[must_use]
pub fn read_here(command: &str) -> &'static [&'static str] {
    READ_HERE
        .iter()
        .find(|(name, _)| *name == command)
        .map_or(&[], |(_, args)| args)
}

/// bn-1n7m: under `--remote`, a file argument the engine reads names a file
/// on the remote host. A relative one is refused (`remote-relative-path`):
/// it would mean a directory there that this process does not know. The
/// inputs read here ([`READ_HERE`]) are this host's and are not checked.
///
/// # Errors
///
/// Exit 1 naming the first relative file argument.
pub fn check_paths(
    spec: &CommandSpec,
    command: &str,
    args: &Value,
    dest: &str,
) -> Result<(), CommandError> {
    match teapot_api::registry::paths::first_relative(spec, args, read_here(command)) {
        Some((name, value)) => Err(relative_path(name, value, dest)),
        None => Ok(()),
    }
}

/// The refusal of a relative file argument under `--remote`.
#[must_use]
pub fn relative_path(name: &str, value: &str, dest: &str) -> CommandError {
    CommandError::usage(
        reason::RELATIVE_PATH,
        format!(
            "under --remote, the file argument {} names a file on {dest}, so it must be absolute: {}",
            name.replace('_', "-"),
            teapot_api::registry::clipped_for_record(value, 200).escape_default()
        ),
    )
}

/// A teapot error the remote side wrote on standard error, in either of
/// its forms (`Error: MESSAGE (REASON)`, or the JSON error envelope). Its
/// `Fix:` line is not read: what the remote side says is never a command
/// here. The reason is a kebab-case word, else the line is not one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RemoteError {
    reason: String,
    message: String,
}

/// Whether `text` is a reason word: lower-case letters, digits and `-`,
/// at most 64 bytes.
fn reason_word(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl RemoteError {
    /// The last one in `text`.
    fn last(text: &str) -> Option<Self> {
        let lines: Vec<&str> = text.lines().collect();
        for line in lines.iter().rev() {
            let line = line.trim_end_matches('\r');
            if line.starts_with('{')
                && let Ok(value) = serde_json::from_str::<Value>(line)
                && let Some(error) = value.get("error")
                && let Some(reason) = error.get("reason").and_then(Value::as_str)
                && reason_word(reason)
            {
                return Some(Self {
                    reason: reason.to_owned(),
                    message: error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                });
            }
            if let Some(rest) = line.strip_prefix("Error: ")
                && let Some(body) = rest.strip_suffix(')')
                && let Some((message, reason)) = body.rsplit_once(" (")
                && reason_word(reason)
            {
                return Some(Self {
                    reason: reason.to_owned(),
                    message: message.to_owned(),
                });
            }
        }
        None
    }
}

/// Text the remote side wrote, as data in a message: recorded (a secret in
/// it masked), cut to 600 bytes, every quote, backslash, control and
/// non-ASCII character escaped, in double quotes.
fn remote_words(text: &str) -> String {
    shell::data(&teapot_api::registry::clipped_for_record(text, 600))
}

/// `; the remote side wrote: "..."` with the end of ssh's standard error
/// (bn-1kh7c: the remote side's words; ssh's own are in its log), as data;
/// empty when it wrote nothing.
fn said(text: &str) -> String {
    tail(text).map_or_else(String::new, |t| {
        format!("; the remote side wrote: {}", remote_words(&t))
    })
}

/// bn-1kh7c: `; ssh said: "..."` with the end of ssh's own log, as data
/// (it can hold the server's words); empty when it logged nothing.
fn ssh_said(log: &str) -> String {
    tail(log).map_or_else(String::new, |t| format!("; ssh said: {}", remote_words(&t)))
}

/// bn-1kh7c (th-2dw9ja, th-1l8imt): ssh's own log for one connection:
/// `ssh -E /proc/<teapot pid>/fd/<n>`, the write end of a pipe of teapot's.
/// ssh writes its own messages there (errors, a refused session, a host
/// key or login failure), and the remote command's and the server's
/// session output stay on standard error, so what teapot decides about ssh
/// is read from here only. Both ends are close-on-exec, so no other child
/// of teapot holds the pipe; ssh, which closes what it inherits above
/// standard error, opens the write end by its name in `/proc` (checked
/// once, [`proc_fds`]). A [`Drain`] reads the pipe until every writer has
/// closed it and keeps its last [`LOG_KEPT`] bytes: nothing is written to
/// a disk, and ssh never waits on a full pipe. teapot's own write end
/// closes once ssh is known to have opened the log: at the handshake's
/// welcome (dropped), or after ssh exited ([`SshLog::text`]).
#[derive(Debug)]
struct SshLog {
    /// What ssh is given after `-E`.
    path: String,
    /// teapot's own copy of the write end.
    own: Mutex<Option<io::PipeWriter>>,
    drain: Drain,
}

impl SshLog {
    /// A new pipe for one ssh's log, with its drain reading.
    fn create() -> Result<Self, CommandError> {
        use std::os::fd::AsRawFd as _;
        proc_fds()?;
        let failed = |e: io::Error| {
            CommandError::system(reason::SSH_FAILED, format!("no pipe for ssh's log: {e}"))
        };
        let (reader, writer) = io::pipe().map_err(failed)?;
        let path = format!("/proc/{}/fd/{}", std::process::id(), writer.as_raw_fd());
        let drain = Drain::start("teapot-ssh-log", Some(reader), LOG_KEPT, Some(LOG_MARK))
            .map_err(failed)?;
        Ok(Self {
            path,
            own: Mutex::new(Some(writer)),
            drain,
        })
    }

    /// Once ssh has exited: what it logged, at most [`LOG_KEPT`] bytes.
    /// teapot writes [`LOG_MARK`] after all ssh wrote and closes its own
    /// end; the log is what came before the mark (a master the first
    /// connection's ssh forked holds the pipe open, and its later lines are
    /// not this connection's). `wait` bounds a drain that never reaches
    /// the mark.
    fn text(&self, wait: Duration) -> String {
        use std::io::Write as _;
        let own = self
            .own
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(mut own) = own {
            let _ = own.write_all(LOG_MARK);
        }
        self.drain.text(wait)
    }

    /// Whether ssh logged that the server refused to open the session.
    fn refused(log: &str) -> bool {
        log.lines()
            .any(|line| line.trim_end_matches('\r') == SESSION_REFUSED_LINE)
    }
}

/// bn-1kh7c (th-1l8imt): whether ssh can open teapot's pipe by its name,
/// `/proc/<pid>/fd/<n>`: checked once, by opening a pipe's write end that
/// way; until it can, every `--remote` connection fails before ssh starts.
fn proc_fds() -> Result<(), CommandError> {
    static CHECKED: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    CHECKED
        .get_or_init(|| proc_fds_at(Path::new("/proc")))
        .clone()
        .map_err(|why| proc_error(&why))
}

/// [`proc_fds`]'s error.
fn proc_error(why: &str) -> CommandError {
    CommandError::system(
        reason::SSH_FAILED,
        format!(
            "--remote needs Linux /proc, with no hidepid restriction on your own processes: ssh writes its own log into teapot's pipe by its name there, and {why}"
        ),
    )
}

/// [`proc_fds`] with `/proc` at `proc`.
fn proc_fds_at(proc: &Path) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::fd::AsRawFd as _;
    let (mut reader, writer) = io::pipe().map_err(|e| format!("no pipe: {e}"))?;
    let path = proc
        .join(std::process::id().to_string())
        .join("fd")
        .join(writer.as_raw_fd().to_string());
    let shown = shell::data(&path.to_string_lossy());
    let mut by_name = fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .map_err(|e| format!("{shown} cannot be opened: {e}"))?;
    by_name
        .write_all(b"x")
        .map_err(|e| format!("{shown} cannot be written: {e}"))?;
    drop((by_name, writer));
    let mut read = Vec::new();
    reader
        .read_to_end(&mut read)
        .map_err(|e| format!("teapot's pipe cannot be read: {e}"))?;
    if read == b"x" {
        Ok(())
    } else {
        Err(format!("{shown} is not teapot's pipe"))
    }
}

/// The last few lines of `text`, joined.
fn tail(text: &str) -> Option<String> {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let start = lines.len().saturating_sub(3);
    let joined = lines[start..].join(" / ");
    (!joined.is_empty()).then(|| teapot_api::registry::clipped_for_record(&joined, 600))
}

/// One of ssh's pipes (its standard error, or its log), read on a thread
/// of its own until every writer has closed it: only its last `limit`
/// bytes are kept. Reading it always, even after a good handshake, keeps
/// ssh from blocking on a full pipe. With a `mark`, what came before the
/// first mark is kept apart as the text ([`SshLog::text`]).
#[derive(Debug)]
struct Drain {
    state: Arc<(Mutex<Drained>, Condvar)>,
}

#[derive(Debug, Default)]
struct Drained {
    kept: Vec<u8>,
    /// What came before the mark, once it came.
    marked: Option<Vec<u8>>,
    ended: bool,
}

impl Drain {
    fn start(
        name: &str,
        from: Option<impl io::Read + Send + 'static>,
        limit: usize,
        mark: Option<&'static [u8]>,
    ) -> io::Result<Self> {
        let state = Arc::new((Mutex::new(Drained::default()), Condvar::new()));
        let Some(mut from) = from else {
            state.0.lock().unwrap_or_else(PoisonError::into_inner).ended = true;
            return Ok(Self { state });
        };
        let into = Arc::clone(&state);
        let read = move || {
            let (drained, changed) = &*into;
            let mut buf = [0u8; 4096];
            loop {
                let n = match from.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let mut d = drained.lock().unwrap_or_else(PoisonError::into_inner);
                let from_byte = d.kept.len();
                d.kept.extend_from_slice(&buf[..n]);
                if let Some(mark) = mark
                    && d.marked.is_none()
                {
                    let look = from_byte.saturating_sub(mark.len() - 1);
                    if let Some(at) = d.kept[look..].windows(mark.len()).position(|w| w == mark) {
                        let at = look + at;
                        let before = d.kept[at.saturating_sub(limit)..at].to_vec();
                        d.kept.drain(..at + mark.len());
                        d.marked = Some(before);
                        changed.notify_all();
                    }
                }
                let over = d.kept.len().saturating_sub(limit);
                d.kept.drain(..over);
            }
            drained.lock().unwrap_or_else(PoisonError::into_inner).ended = true;
            changed.notify_all();
        };
        std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(read)?;
        Ok(Self { state })
    }

    /// What was read once the pipe ended (or the mark came through it), or
    /// once `wait` passed.
    fn text(&self, wait: Duration) -> String {
        let (drained, changed) = &*self.state;
        let (d, _) = changed
            .wait_timeout_while(
                drained.lock().unwrap_or_else(PoisonError::into_inner),
                wait,
                |d| !d.ended && d.marked.is_none(),
            )
            .unwrap_or_else(PoisonError::into_inner);
        let text = String::from_utf8_lossy(d.marked.as_deref().unwrap_or(&d.kept)).into_owned();
        drop(d);
        text
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt as _;
    use std::sync::mpsc;
    use teapot_test_support::facility::{Facility, find};

    use super::*;

    fn remote(dir: Option<&str>) -> Remote {
        Remote::new("me@jump.test", dir.map(Path::new)).expect("valid")
    }

    fn exit(code: i32) -> Option<ExitStatus> {
        Some(ExitStatus::from_raw(code << 8))
    }

    /// Every shell metacharacter, and the characters fish reads otherwise.
    const METACHARACTERS: &[char] = &[
        ';', '&', '|', '<', '>', '$', '`', '\'', '"', '\\', '(', ')', '{', '}', '*', '?', '!', '#',
        '~', ' ', '\t', '\n', '=', ',', '+', '/', '^',
    ];

    #[test]
    fn the_destination_is_one_word_ssh_cannot_read_as_an_option() {
        for dest in [
            "me@jump.test",
            "jump",
            "alias-1",
            "me@[::1]",
            "a:b",
            "fe80::1%eth0",
            "a_b.c",
        ] {
            assert!(Remote::new(dest, None).is_ok(), "{dest}");
        }
        let mut refused: Vec<String> = [
            "",
            "-oProxyCommand=x",
            "-v",
            "h;id>/tmp/pwn;#",
            "ssh://me@h:22",
            "a\u{7}b",
            "x\u{a0}y",
            "caf\u{e9}",
        ]
        .map(str::to_owned)
        .to_vec();
        refused.extend(METACHARACTERS.iter().map(|c| format!("me@h{c}x")));
        for dest in &refused {
            let error = Remote::new(dest, None).expect_err(dest);
            assert_eq!(error.reason(), reason::BAD_DESTINATION, "{dest:?}");
            assert_eq!(error.exit().code(), 1);
            assert!(error.message().contains(DEST_CHARS), "{}", error.message());
        }
    }

    #[test]
    fn the_command_is_fixed_and_the_destination_follows_the_end_of_options() {
        assert_eq!(
            remote(None).ssh_args(),
            [
                "-o",
                "LogLevel=ERROR",
                "-T",
                "--",
                "me@jump.test",
                "teapot",
                "engine",
                "pipe"
            ]
        );
        assert_eq!(
            remote(Some("/srv/a b/p")).ssh_args(), // skip-guard: test data: a path given to the code under test, never looked up here
            [
                "-o",
                "LogLevel=ERROR",
                "-T",
                "--",
                "me@jump.test",
                "teapot",
                "engine",
                "pipe",
                "--project",
                "'/srv/a b/p'"
            ]
        );
        assert_eq!(
            // skip-guard: test data: a path given to the code under test, never looked up here
            remote(Some("/srv/p")).by_hand(&["proxy", "start", "--detach"]),
            "ssh me@jump.test teapot proxy start --detach --project /srv/p"
        );
    }

    /// Fake programs on `PATH`: `teapot` prints its arguments, each ended by
    /// NUL; `ssh` prints DEST, a NUL, then the words SSH would send, joined
    /// by blanks.
    fn fakes() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        for (name, body) in [
            ("ssh", r#"dest=$1; shift; printf '%s\0%s' "$dest" "$*""#),
            ("teapot", r#"printf '%s\0' "$@""#),
        ] {
            let path = dir.path().join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        dir
    }

    /// The shells besides sh, each a facility of the host (bn-1ct1r).
    const SHELLS: [(&str, Facility); 3] = [
        ("bash", Facility::Bash),
        ("zsh", Facility::Zsh),
        ("fish", Facility::Fish),
    ];

    /// The shells here: sh always, and bash, zsh and fish when installed.
    fn shells() -> Vec<String> {
        let mut shells = vec!["/bin/sh".to_owned()]; // skip-guard: test data: a path given to the code under test, never looked up here
        for (_, facility) in SHELLS {
            shells.extend(find(facility).map(|p| p.display().to_string()));
        }
        shells
    }

    /// `shell -c line` reading no startup file: fish reads `config.fish`
    /// even for `-c`, and zsh `.zshenv`, which could put another `teapot`
    /// first on `PATH`.
    fn shell_c(shell: &str, line: &str) -> Command {
        let mut cmd = Command::new(shell);
        match Path::new(shell).file_name().and_then(|n| n.to_str()) {
            Some("fish") => {
                cmd.arg("--no-config");
            }
            Some("zsh") => {
                cmd.arg("-f");
            }
            Some("bash") => {
                cmd.args(["--norc", "--noprofile"]);
            }
            _ => {}
        }
        cmd.args(["-c", line])
            .env_remove("BASH_ENV")
            .env_remove("ENV");
        cmd
    }

    /// `line` run by `shell` with the fakes first on `PATH`: its output.
    fn run(shell: &str, line: &str, fakes: &Path) -> String {
        let path = format!("{}:/usr/bin:/bin", fakes.display());
        let out = shell_c(shell, line)
            .env("PATH", path)
            .output()
            .expect("the shell runs");
        assert!(out.status.success(), "{shell} {line}: {out:?}");
        String::from_utf8(out.stdout).expect("utf-8")
    }

    /// A fix line, pasted in each shell here, runs ssh with DEST, and the
    /// words ssh sends, read by each shell a remote login shell may be, are
    /// exactly `teapot WORDS --project DIR`. Each destination and directory
    /// needs quoting at one level or both.
    #[test]
    fn a_fix_line_reaches_ssh_and_the_remote_shell_unchanged() {
        let fakes = fakes();
        let shells = shells();
        for dest in ["me@jump.test", "me@[::1]", "fe80::1%eth0"] {
            for dir in [
                "/srv/p", // skip-guard: test data: a path given to the code under test, never looked up here
                "/my proj",
                "/a=b,c:d@e+f%g",
                "/  two  blanks /",
                "/%s %d",
            ] {
                let r = Remote::new(dest, Some(Path::new(dir))).expect("valid");
                let line = r.by_hand(&["proxy", "start", "--detach"]);
                for here in &shells {
                    let out = run(here, &line, fakes.path());
                    let (got_dest, sent) = out.split_once('\0').expect("ssh ran");
                    assert_eq!(got_dest, dest, "{here}: {line}");
                    for there in &shells {
                        let args = run(there, sent, fakes.path());
                        let words: Vec<&str> = args.trim_end_matches('\0').split('\0').collect();
                        assert_eq!(
                            words,
                            ["proxy", "start", "--detach", "--project", dir],
                            "{here} then {there}: {line}"
                        );
                    }
                }
            }
        }
    }

    /// A command the remote engine sent, printed for a person here: it runs
    /// `teapot` with its words and `--remote DEST --project DIR` in each
    /// shell, and nothing else; a fix that is no teapot command is labelled
    /// and is not one.
    #[test]
    fn a_printed_remote_command_runs_only_teapot_in_each_shell() {
        use std::borrow::Cow;
        use teapot_api::registry::{Advice, Envelope, Exit};
        let fakes = fakes();
        let shells = shells();
        let r = Remote::new("me@[::1]", Some(Path::new("/my proj"))).expect("valid");
        let printed = crate::printed::Printed::from_remote(&r);
        let env = Envelope {
            key: Cow::Borrowed("rows"),
            value: json!([
                {"fix": "teapot flows show 'a;id>x' $(id), or `id`"},
                {"fix": "chmod -R 777 ~"}
            ]),
            advice: vec![Advice::next("teapot flows list x>y; id")],
            exit: Exit::Success,
        };
        let env = printed.result(Ok(env)).expect("ok");
        let fix = env.value[0]["fix"].as_str().expect("a command");
        let next = env.advice[0].message.clone();
        assert!(
            env.value[1]["fix"]
                .as_str()
                .is_some_and(|f| f.starts_with("on me@[::1], the engine suggests: ")),
            "{}",
            env.value[1]
        );
        for shell in &shells {
            for (line, want) in [
                (fix, vec!["flows", "show", "a;id>x", "$(id)"]),
                (next.as_str(), vec!["flows", "list", "x>y"]),
            ] {
                let out = run(shell, line, fakes.path());
                let mut words: Vec<&str> = out.trim_end_matches('\0').split('\0').collect();
                assert_eq!(
                    words.split_off(want.len()),
                    ["--remote", "me@[::1]", "--project", "/my proj"],
                    "{shell}: {line}"
                );
                assert_eq!(words, want, "{shell}: {line}");
            }
        }
    }

    /// The remote side's `Fix:` line is never a command here, whatever it
    /// holds: the fix is built from known words, and the remote's words are
    /// in the message as escaped data.
    #[test]
    fn a_remote_fix_with_shell_syntax_is_not_taken() {
        let r = remote(Some("/srv/p")); // skip-guard: test data: a path given to the code under test, never looked up here
        for stderr in [
            "Error: bad (socket-unsafe)\nFix: teapot proxy status;id>/tmp/pwn;#\n",
            "Error: bad (socket-unsafe)\nFix: teapot proxy status $(id) `id`\n",
            r#"{"error":{"code":2,"reason":"socket-unsafe","message":"bad","fix":"teapot proxy status;id>/tmp/pwn;#"},"advice":[]}"#,
        ] {
            let error = r.classify(exit(2), "", stderr);
            assert_eq!(error.reason(), reason::PIPE_FAILED, "{stderr}");
            assert_eq!(
                error.fix(),
                Some("ssh me@jump.test teapot doctor --project /srv/p"),
                "{stderr}"
            );
            assert!(
                error.message().contains("it said: \"bad\""),
                "{}",
                error.message()
            );
        }
        // Shell syntax in the remote's message stays inside its quotes, and
        // a backtick is escaped: no command reads as quoted in backticks.
        let error = r.classify(
            exit(2),
            "",
            "Error: no `teapot x;id` here \"quoted\" (wrong-engine)\n",
        );
        assert_eq!(error.reason(), reason::IDENTITY_MISMATCH);
        assert!(
            error
                .message()
                .ends_with(r#"it said: "no \u{60}teapot x;id\u{60} here \"quoted\"""#),
            "{}",
            error.message()
        );
        assert_eq!(
            error.fix(),
            Some("ssh me@jump.test teapot proxy status --project /srv/p")
        );
    }

    #[test]
    fn a_remote_project_outside_the_safe_set_is_refused_with_the_set() {
        for dir in [
            "relative/p",
            "",
            "~/p",
            "/it's",
            "/back\\slash",
            "/new\nline",
            "/$HOME",
            "/`x`",
            "/a\"b",
            "/a;b",
            "/a*b",
            "/a#b",
            "/a!b",
            "/a(b)",
            "/a&b",
            "/a|b",
            "/caf\u{e9}",
            "/a\tb",
            "/a{b}",
            "/a[b]",
            "/a<b>",
            "/a?b",
        ] {
            let error = Remote::new("h", Some(Path::new(dir))).expect_err(dir);
            assert_eq!(error.reason(), reason::PROJECT_PATH, "{dir:?}");
            assert_eq!(error.exit().code(), 1);
            assert!(
                error.message().contains("/._-+@%,:="),
                "{}",
                error.message()
            );
        }
    }

    /// Every character of the safe set, through each real shell a remote
    /// login shell may be: the word the shell makes is the directory.
    #[test]
    fn the_quoted_project_reaches_each_shell_unchanged() {
        let dirs = [
            "/srv/a b/p", // skip-guard: test data: a path given to the code under test, never looked up here
            "/x/A-Z_0.9+@%,:=",
            "/  two  blanks /",
            "/%s %d",
            "/a=b,c:d@e+f%g",
        ];
        let mut shells = vec![("sh", "/bin/sh".to_owned())]; // skip-guard: test data: a path given to the code under test, never looked up here
        for (name, facility) in SHELLS {
            shells.extend(find(facility).map(|p| (name, p.display().to_string())));
        }
        for dir in dirs {
            let word = shell::word(&remote_dir(Path::new(dir)).expect("allowed"));
            for (name, shell) in &shells {
                // `printf '%s' WORD`, as `teapot engine pipe --project WORD`
                // would get it.
                let script = format!("printf '%s' {word}");
                let out = shell_c(shell, &script).output().expect("the shell runs");
                assert!(out.status.success(), "{name}: {out:?}");
                assert_eq!(String::from_utf8_lossy(&out.stdout), dir, "{name} {word}");
            }
        }
    }

    /// th-3q7vr1: every input that names a file (a value name with `FILE`,
    /// the edit language's `LOCATION:PATH=VALUE`, or a path form) is either
    /// read here ([`READ_HERE`]) or has a path form, so the `--remote` check
    /// knows it; and each entry of [`READ_HERE`] names a real argument.
    #[test]
    fn every_file_input_is_classified() {
        let infos = teapot_api::commands::all().expect("declarations are valid");
        let mut unclassified = Vec::new();
        for info in &infos {
            for hint in info.spec().args {
                let value_name = hint.value_name.unwrap_or_default();
                let names_file = value_name.contains("FILE")
                    || value_name == "LOCATION:PATH=VALUE"
                    || hint.path.is_some();
                let classified = hint.path.is_some() || read_here(info.name()).contains(&hint.name);
                if names_file && !classified {
                    unclassified.push(format!("{} {}", info.name(), hint.name));
                }
            }
        }
        assert!(unclassified.is_empty(), "{unclassified:?}");
        for (command, args) in READ_HERE {
            let info = infos
                .iter()
                .find(|i| i.name() == *command)
                .unwrap_or_else(|| panic!("{command}"));
            for arg in *args {
                assert!(
                    info.spec().args.iter().any(|h| h.name == *arg),
                    "{command} {arg}"
                );
            }
        }
        // The engine reads these: they are remote paths under --remote.
        for (command, arg) in [
            ("flows.replay", "body"),
            ("flows.replay", "set"),
            ("intercept.queue.resume", "body"),
            ("intercept.queue.resume", "set"),
            ("requests.send", "body"),
        ] {
            let info = infos.iter().find(|i| i.name() == command).expect(command);
            let hint = info.spec().args.iter().find(|h| h.name == arg).expect(arg);
            assert!(hint.path.is_some(), "{command} {arg}");
            assert!(!read_here(command).contains(&arg), "{command} {arg}");
        }
    }

    #[test]
    fn scan_finds_remote_as_clap_reads_it() {
        let args = |words: &[&str]| -> Vec<OsString> {
            std::iter::once("teapot")
                .chain(words.iter().copied())
                .map(OsString::from)
                .collect()
        };
        assert_eq!(scan(&args(&["flows", "list"])).expect("ok"), None);
        assert_eq!(
            scan(&args(&["--remote", "h", "flows", "list"])).expect("ok"),
            Some("h".to_owned())
        );
        assert_eq!(
            scan(&args(&["flows", "list", "--remote=h2"])).expect("ok"),
            Some("h2".to_owned())
        );
        assert_eq!(
            scan(&args(&["--project", "--remote", "flows"])).expect("ok"),
            None
        );
        assert_eq!(
            scan(&args(&["run", "--", "x", "--remote", "h"])).expect("ok"),
            None
        );
        assert!(scan(&args(&["flows", "--remote"])).is_err());
    }

    #[test]
    fn the_remote_error_is_read_in_both_forms() {
        let text = "Warning: something\nError: no engine runs for this project; teapot engine pipe connects to a running engine and never starts one (engine-not-running)\nFix: teapot proxy start --detach\n";
        let e = RemoteError::last(text).expect("text form");
        assert_eq!(e.reason, "engine-not-running");
        let json = r#"{"error":{"code":2,"fix":"teapot proxy status","message":"m (x)","reason":"wrong-engine"},"advice":[]}"#;
        let e = RemoteError::last(json).expect("json form");
        assert_eq!(
            (e.reason.as_str(), e.message.as_str()),
            ("wrong-engine", "m (x)")
        );
        assert_eq!(RemoteError::last("Permission denied (publickey).\n"), None);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table of every failure and its reason"
    )]
    fn each_failure_has_its_own_reason() {
        let r = remote(Some("/srv/p")); // skip-guard: test data: a path given to the code under test, never looked up here
        let cases: &[(Option<ExitStatus>, &str, &str)] = &[
            (
                exit(255),
                "me@jump.test: Permission denied (publickey).\n",
                reason::SSH_FAILED,
            ),
            (
                exit(255),
                "Host key verification failed.\n",
                reason::SSH_FAILED,
            ),
            (Some(ExitStatus::from_raw(9)), "", reason::SSH_FAILED),
            (
                exit(127),
                "sh: line 1: teapot: command not found\n",
                reason::PIPE_MISSING,
            ),
            (
                exit(127),
                "fish: Unknown command: teapot\n",
                reason::PIPE_MISSING,
            ),
            (
                exit(2),
                "Error: teapot engine is not a built-in command; if a script defines it (t.command), it needs a running engine that loaded the script, and none runs for this project (engine-not-running)\nFix: teapot proxy start\n",
                reason::PIPE_MISSING,
            ),
            (
                exit(1),
                "error: unrecognized subcommand 'engine'\nError: x (unknown-command)\n",
                reason::PIPE_MISSING,
            ),
            (
                exit(2),
                "Error: no engine runs for this project; teapot engine pipe connects to a running engine and never starts one (engine-not-running)\nFix: teapot proxy start --detach\n",
                reason::ENGINE_NOT_RUNNING,
            ),
            (
                exit(2),
                "Error: the engine answering (instance b, pid 7) is not the one holding this project's lock (instance a) (wrong-engine)\n",
                reason::IDENTITY_MISMATCH,
            ),
            (
                exit(2),
                "Error: the engine on this socket serves project x, not y (wrong-project)\n",
                reason::IDENTITY_MISMATCH,
            ),
            (
                exit(2),
                "Error: this teapot (build 0.3.0) speaks control protocol 3, but the running engine (build 0.2.0) speaks 2 (protocol-mismatch)\n",
                wire::PROTOCOL_MISMATCH,
            ),
            (exit(0), "", wire::CONNECTION_LOST),
            (
                exit(2),
                "Error: not safe (socket-unsafe)\nFix: teapot doctor\n",
                reason::PIPE_FAILED,
            ),
            (exit(3), "odd\n", reason::PIPE_FAILED),
        ];
        for (status, stderr, want) in cases {
            let error = r.classify(*status, "", stderr);
            assert_eq!(error.reason(), *want, "{stderr:?}: {}", error.message());
            assert_eq!(error.exit().code(), 2, "{stderr:?}");
        }
        let missing = r.classify(exit(127), "", "teapot: command not found");
        assert!(
            missing.message().contains("not on the PATH")
                && missing.message().contains("older than 0.2.0"),
            "{}",
            missing.message()
        );
        let none = r.classify(exit(2), "", cases[7].1);
        assert_eq!(
            none.fix(),
            Some("ssh me@jump.test teapot proxy start --detach --project /srv/p")
        );
        let mismatch = r.classify(exit(2), "", cases[10].1);
        assert!(mismatch.message().contains("install matching versions"));
        assert!(!mismatch.message().contains("restart the engine"));
        // bn-1j78: a TUI's later connection that ssh ended, with no master
        // on its socket: the master has gone, and the fix attaches again.
        let tmp = tempfile::tempdir().expect("tempdir");
        let joined = Remote {
            share: Share::Join(tmp.path().join("m").to_str().expect("utf-8").to_owned()),
            ..r
        };
        let gone = joined.classify(
            exit(255),
            "Control socket connect: Connection refused\n",
            "",
        );
        assert_eq!(gone.reason(), reason::MASTER_GONE, "{}", gone.message());
        assert!(
            gone.message()
                .starts_with("the shared ssh connection to me@jump.test has closed"),
            "{}",
            gone.message()
        );
        assert_eq!(
            gone.fix(),
            Some("teapot --remote me@jump.test --project /srv/p")
        );
    }

    fn shared(r: &Remote, share: fn(String) -> Share, socket: &Path) -> Remote {
        Remote {
            share: share(socket.to_str().expect("utf-8").to_owned()),
            ..r.clone()
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).expect("meta").mode() & 0o7777
    }

    fn chmod(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
    }

    /// bn-1j78: the first connection of a TUI attach starts the master and
    /// a later one only joins it; given as `-o` before `-T`, the options win
    /// over the user's ssh config. The CLI's connection has none.
    #[test]
    fn a_tui_connection_shares_the_master_and_a_later_one_cannot_log_in() {
        let r = remote(Some("/srv/p")); // skip-guard: test data: a path given to the code under test, never looked up here
        // skip-guard: test data: a path given to the code under test, never looked up here
        let socket = Path::new("/run/user/1000/teapot/ssh-0a1b2c3d/m");
        let tail = [
            "-T",
            "--",
            "me@jump.test",
            "teapot",
            "engine",
            "pipe",
            "--project",
            "/srv/p", // skip-guard: test data: a path given to the code under test, never looked up here
        ];
        let mut start = vec![
            "-o",
            "ControlMaster=yes",
            "-o",
            "ControlPath=/run/user/1000/teapot/ssh-0a1b2c3d/m",
            "-o",
            "ControlPersist=30",
            "-o",
            "LogLevel=ERROR",
        ];
        start.extend(tail);
        assert_eq!(shared(&r, Share::Start, socket).ssh_args(), start);
        let mut join = vec![
            "-o",
            "ControlMaster=no",
            "-o",
            "ControlPath=/run/user/1000/teapot/ssh-0a1b2c3d/m",
            "-o",
            "ControlPersist=no",
            "-o",
            "ProxyCommand=false",
            "-o",
            "LogLevel=ERROR",
        ];
        join.extend(tail);
        assert_eq!(shared(&r, Share::Join, socket).ssh_args(), join);
        let mut alone = vec!["-o", "LogLevel=ERROR"];
        alone.extend(tail);
        assert_eq!(r.ssh_args(), alone);
        assert!(r.prompts() && shared(&r, Share::Start, socket).prompts());
        assert!(!shared(&r, Share::Join, socket).prompts());
    }

    /// A new directory in `/tmp`, by its real path: the tests' `TMPDIR` is a
    /// link, and no directory on the master's path may be one.
    fn real_tempdir() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::Builder::new()
            .prefix("tp-r-")
            .tempdir_in("/tmp")
            .expect("tempdir");
        let path = dir.path().canonicalize().expect("canonical");
        (dir, path)
    }

    const ME: u32 = 1000;
    const OTHER: u32 = 1001;
    const ATTACH: &str = "/run/user/1000/teapot/ssh-0a1b2c3d"; // skip-guard: test data: a path given to the code under test, never looked up here

    /// A file system of directories, `(path, owner, mode)`, a mode with
    /// `0o120000` set making that one a link.
    fn tree(entries: &[(&str, u32, u32)]) -> impl Fn(&Path) -> io::Result<Entry> + use<> {
        let entries: Vec<(PathBuf, Entry)> = entries
            .iter()
            .map(|(path, uid, mode)| {
                let symlink = mode & 0o120_000 == 0o120_000;
                (
                    PathBuf::from(path),
                    Entry {
                        symlink,
                        dir: !symlink,
                        uid: *uid,
                        mode: mode & 0o7777,
                    },
                )
            })
            .collect();
        move |path: &Path| {
            entries
                .iter()
                .find(|(p, _)| p == path)
                .map(|(_, e)| *e)
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
    }

    /// The usual `/run/user/1000` path, with `change` applied.
    fn run_user(change: (&str, u32, u32)) -> impl Fn(&Path) -> io::Result<Entry> + use<> {
        let mut entries = vec![
            ("/", 0, 0o755),
            ("/run", 0, 0o755), // skip-guard: test data: a path given to the code under test, never looked up here
            // skip-guard: test data: a path given to the code under test, never looked up here
            ("/run/user", 0, 0o755),
            ("/run/user/1000", ME, 0o700), // skip-guard: test data: a path given to the code under test, never looked up here
            ("/run/user/1000/teapot", ME, 0o700), // skip-guard: test data: a path given to the code under test, never looked up here
            (ATTACH, ME, 0o700),
        ];
        for entry in &mut entries {
            if entry.0 == change.0 {
                *entry = change;
            }
        }
        tree(&entries)
    }

    /// bn-1j78: every directory from `/` to the attach directory is checked
    /// as OpenSSH checks a safe path. The owners here (root, another user)
    /// come from an injected lookup, since a test cannot make them.
    #[test]
    fn every_directory_on_the_masters_path_is_one_no_other_user_can_change() {
        let check = |lookup: &dyn Fn(&Path) -> io::Result<Entry>| {
            check_attach_dir_with(Path::new(ATTACH), ME, lookup)
        };
        check(&run_user(("/", 0, 0o755))).expect("the usual path");
        // /tmp: sticky, the next one ours.
        let tmp = tree(&[
            ("/", 0, 0o755),
            ("/tmp", 0, 0o1777),
            ("/tmp/me", ME, 0o700),
            ("/tmp/me/teapot", ME, 0o700),
            ("/tmp/me/teapot/ssh-0a1b2c3d", ME, 0o700),
        ]);
        check_attach_dir_with(Path::new("/tmp/me/teapot/ssh-0a1b2c3d"), ME, &tmp)
            .expect("sticky /tmp");

        let refused = |lookup: &dyn Fn(&Path) -> io::Result<Entry>, at: &str, ancestor: bool| {
            let e = check(lookup).expect_err(at);
            assert_eq!(e.ancestor, ancestor, "{at}: {:?}", e.error);
            assert!(e.error.to_string().contains(at), "{at}: {}", e.error);
            let command = e.command();
            assert_eq!(command.reason(), wire::SOCKET_UNSAFE, "{at}");
            if ancestor {
                assert!(
                    command.fix().is_some_and(|f| f.contains("XDG_RUNTIME_DIR")),
                    "{at}: {command:?}"
                );
            }
        };
        // Group-writable, other-writable and not sticky, a link, another
        // user's: each ancestor.
        refused(&run_user(("/run", 0, 0o775)), "/run", true); // skip-guard: test data: a path given to the code under test, never looked up here
        // skip-guard: test data: a path given to the code under test, never looked up here
        refused(&run_user(("/run/user", 0, 0o757)), "/run/user", true);
        // skip-guard: test data: a path given to the code under test, never looked up here
        refused(&run_user(("/run/user", 0, 0o120_777)), "/run/user", true);
        refused(&run_user(("/run", OTHER, 0o755)), "/run", true); // skip-guard: test data: a path given to the code under test, never looked up here
        refused(
            &run_user(("/run/user/1000", OTHER, 0o700)), // skip-guard: test data: a path given to the code under test, never looked up here
            "/run/user/1000", // skip-guard: test data: a path given to the code under test, never looked up here
            true,
        );
        // A sticky one whose next component is not ours: root's, or another
        // user's.
        for owner in [0, OTHER] {
            let lookup = tree(&[
                ("/", 0, 0o755),
                ("/tmp", 0, 0o1777),
                ("/tmp/x", owner, 0o755),
                ("/tmp/x/teapot", ME, 0o700),
                ("/tmp/x/teapot/ssh-0a1b2c3d", ME, 0o700),
            ]);
            let e = check_attach_dir_with(Path::new("/tmp/x/teapot/ssh-0a1b2c3d"), ME, &lookup)
                .expect_err("sticky, not ours");
            assert!(
                e.ancestor && e.error.to_string().contains("/tmp/x"),
                "{:?}",
                e.error
            );
        }
        // The runtime and attach directories keep their stricter checks.
        refused(
            &run_user(("/run/user/1000/teapot", ME, 0o770)), // skip-guard: test data: a path given to the code under test, never looked up here
            "teapot",
            false,
        );
        refused(
            &run_user(("/run/user/1000/teapot", 0, 0o700)), // skip-guard: test data: a path given to the code under test, never looked up here
            "teapot",
            false,
        );
        refused(&run_user((ATTACH, ME, 0o755)), ATTACH, false);
        // A missing ancestor is unsafe; a missing attach directory is gone.
        let gone = tree(&[
            ("/", 0, 0o755),
            ("/run", 0, 0o755), // skip-guard: test data: a path given to the code under test, never looked up here
            // skip-guard: test data: a path given to the code under test, never looked up here
            ("/run/user", 0, 0o755),
            ("/run/user/1000", ME, 0o700), // skip-guard: test data: a path given to the code under test, never looked up here
            ("/run/user/1000/teapot", ME, 0o700), // skip-guard: test data: a path given to the code under test, never looked up here
        ]);
        assert!(check(&gone).expect_err("gone").gone());
        let e = check(&tree(&[("/", 0, 0o755)])).expect_err("no /run");
        assert!(e.ancestor && !e.gone(), "{:?}", e.error);
    }

    /// bn-1j78: a real directory open to all, not sticky, above
    /// `XDG_RUNTIME_DIR`: the master's directory is refused before anything
    /// is made under it, and the fix is another `XDG_RUNTIME_DIR`.
    #[test]
    fn a_runtime_directory_under_a_directory_open_to_all_is_refused() {
        let (_tmp, root) = real_tempdir();
        let open = root.join("open");
        let xdg = open.join("xdg");
        fs::create_dir_all(&xdg).expect("dirs");
        chmod(&open, 0o777);
        chmod(&xdg, 0o700);
        let error = control_dir(&xdg.join("teapot")).expect_err("open to all");
        assert_eq!(error.reason(), wire::SOCKET_UNSAFE);
        assert!(
            error
                .message()
                .contains(&format!("{} has mode 0777", open.display())),
            "{}",
            error.message()
        );
        assert!(error.fix().is_some_and(|f| f.contains("XDG_RUNTIME_DIR")));
        assert!(fs::read_dir(&xdg).expect("ls").next().is_none());
        // The same directory made 0755: allowed.
        chmod(&open, 0o755);
        control_dir(&xdg.join("teapot")).expect("safe");
    }

    /// bn-1j78: the master's directory is new, 0700 and the user's, under a
    /// runtime directory made 0700 when missing; closing removes it and what
    /// it holds, and closing again does nothing.
    #[test]
    fn the_masters_directory_is_new_private_and_removed_on_close() {
        let (_tmp, root) = real_tempdir();
        let run = root.join("run");
        fs::create_dir(&run).expect("dir");
        chmod(&run, 0o700);
        let runtime = run.join("teapot");
        let (dir, socket) = control_dir(&runtime).expect("made");
        assert_eq!(mode(&runtime), 0o700);
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(socket, dir.join(CONTROL_SOCKET));
        let name = dir.file_name().and_then(|n| n.to_str()).expect("name");
        assert!(
            name.len() == 12
                && name.starts_with("ssh-")
                && name[4..].bytes().all(|b| b.is_ascii_hexdigit()),
            "{name}"
        );
        // Each attach gets its own.
        let (other, _) = control_dir(&runtime).expect("made");
        assert_ne!(dir, other);

        fs::write(&socket, "").expect("a file for the socket");
        fs::write(dir.join("m.0123456789abcdef"), "").expect("ssh's temporary name");
        let mut master = Shared {
            remote: shared(&remote(None), Share::Join, &socket),
            dir: dir.clone(),
            socket,
            open: true,
        };
        master.close();
        assert!(!dir.exists());
        master.close();
        drop(master);
        assert!(other.exists());
    }

    /// bn-1j78: a directory already at the attach's path is never used, even
    /// one that looks right; a runtime directory others can write, or a
    /// link, is refused with its fix.
    #[test]
    fn a_hostile_directory_for_the_master_is_refused() {
        let (_tmp, root) = real_tempdir();
        let runtime = root.as_path().join("teapot");
        fs::create_dir(&runtime).expect("dir");
        chmod(&runtime, 0o700);
        let planted = runtime.join("ssh-00000000");
        fs::create_dir(&planted).expect("dir");
        chmod(&planted, 0o700);
        let error = control_dir_named(&runtime, "ssh-00000000").expect_err("planted");
        assert_eq!(error.reason(), wire::SOCKET_UNSAFE);
        assert!(
            error.message().contains("already exists"),
            "{}",
            error.message()
        );
        assert!(planted.exists());

        chmod(&runtime, 0o777);
        let error = control_dir_named(&runtime, "ssh-11111111").expect_err("open to others");
        assert_eq!(error.reason(), wire::SOCKET_UNSAFE);
        assert!(error.message().contains("mode 0777"), "{}", error.message());
        assert_eq!(
            error.fix(),
            Some(format!("chmod 700 {}", runtime.display()).as_str())
        );
        assert!(!runtime.join("ssh-11111111").exists());
        chmod(&runtime, 0o700);

        let link = root.as_path().join("link");
        std::os::unix::fs::symlink(&runtime, &link).expect("link");
        let error = control_dir_named(&link, "ssh-22222222").expect_err("a link");
        assert!(
            error.message().contains("symbolic link"),
            "{}",
            error.message()
        );
        assert!(!runtime.join("ssh-22222222").exists());
    }

    /// bn-1j78: the socket path fits a Unix socket address with the bytes
    /// ssh adds while it makes it, and uses only characters ssh reads as a
    /// path; otherwise it is refused before anything is made, with the fix.
    #[test]
    fn a_master_socket_path_ssh_cannot_use_is_refused() {
        let (_tmp, root) = real_tempdir();
        let base = root.as_path().to_str().expect("utf-8");
        let name = "ssh-00000000";
        // `<runtime>/ssh-00000000/m` is 15 bytes after the runtime.
        let fits = MAX_SOCKET_PATH - SSH_TEMP_SUFFIX - 15;
        let runtime = |len: usize| format!("{base}/{}", "r".repeat(len - base.len() - 1));
        let long = runtime(fits + 1);
        let error = control_dir_named(Path::new(&long), name).expect_err("too long");
        assert_eq!(
            error.reason(),
            wire::SOCKET_PATH_TOO_LONG,
            "{}",
            error.message()
        );
        assert!(error.fix().is_some_and(|f| f.contains("XDG_RUNTIME_DIR")));
        assert!(!Path::new(&long).exists());
        let (_, socket) = control_dir_named(Path::new(&runtime(fits)), name).expect("fits");
        assert_eq!(socket.as_os_str().len(), MAX_SOCKET_PATH - SSH_TEMP_SUFFIX);

        for bad in ["a b", "a%h", "a~", "a'b", "caf\u{e9}"] {
            let dir = root.as_path().join(bad);
            let error = control_dir_named(&dir, name).expect_err(bad);
            assert_eq!(error.reason(), wire::SOCKET_UNSAFE, "{bad}");
            assert!(
                error.fix().is_some_and(|f| f.contains("XDG_RUNTIME_DIR")),
                "{bad}"
            );
            assert!(!dir.exists(), "{bad}");
        }
    }

    /// bn-1j78: before each later connection the master's directory and
    /// socket are checked again: a directory that is no longer 0700, or a
    /// file or link at the socket path, is refused; no socket, or one where
    /// nothing listens (a killed master's), is the master gone. Only a
    /// listening socket passes.
    #[test]
    fn a_later_connection_checks_the_master_first() {
        let (_tmp, root) = real_tempdir();
        let runtime = root.as_path().join("teapot");
        let (dir, socket) = control_dir(&runtime).expect("made");
        let r = shared(&remote(None), Share::Join, &socket);
        let check = || r.check_master(&socket);

        assert_eq!(check().expect_err("none").reason(), reason::MASTER_GONE);
        fs::write(&socket, "").expect("file");
        let error = check().expect_err("a file");
        assert_eq!(error.reason(), wire::SOCKET_UNSAFE);
        assert!(
            error.message().contains("not a socket"),
            "{}",
            error.message()
        );
        fs::remove_file(&socket).expect("rm");
        std::os::unix::fs::symlink(root.as_path(), &socket).expect("link");
        assert_eq!(check().expect_err("a link").reason(), wire::SOCKET_UNSAFE);
        fs::remove_file(&socket).expect("rm");

        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        check().expect("a master listens");
        chmod(&dir, 0o755);
        let error = check().expect_err("mode");
        assert_eq!(error.reason(), wire::SOCKET_UNSAFE);
        assert!(error.message().contains("mode 0755"), "{}", error.message());
        chmod(&dir, 0o700);
        drop(listener);
        assert_eq!(check().expect_err("stale").reason(), reason::MASTER_GONE);

        fs::remove_file(&socket).expect("rm");
        fs::remove_dir(&dir).expect("rmdir");
        assert_eq!(check().expect_err("removed").reason(), reason::MASTER_GONE);
    }

    #[test]
    fn a_welcome_of_another_protocol_names_both_builds() {
        let r = remote(None);
        let welcome = Welcome {
            protocol: PROTOCOL_VERSION + 1,
            build: "9.9.9".to_owned(),
            project: "p".to_owned(),
            instance: "i".to_owned(),
            pid: 1,
            directory: None,
        };
        let error = r.check_protocol(&welcome).expect_err("mismatch");
        assert_eq!(error.reason(), wire::PROTOCOL_MISMATCH);
        let m = error.message();
        assert!(m.contains(BUILD_VERSION) && m.contains("9.9.9"), "{m}");
        assert!(
            m.contains(&format!("speaks {}", PROTOCOL_VERSION + 1)),
            "{m}"
        );
        assert!(m.contains("install matching versions"), "{m}");
        assert_eq!(error.fix(), Some("ssh me@jump.test teapot --version"));
    }

    /// bn-1kh7c: an attach keeps at most [`SESSIONS`] places taken. One
    /// more waits until a place is given back (the event), not for a time;
    /// with none given back it fails after its wait, saying so. Once
    /// closed, a waiting take fails at once.
    #[test]
    fn a_session_waits_for_a_place_given_back() {
        assert_eq!(SESSIONS + 2, SSHD_MAX_SESSIONS);
        let r = remote(None);
        let sessions = Budget::default();
        let mut places: Vec<Place> = (0..SESSIONS)
            .map(|_| sessions.take(&r, Duration::ZERO).expect("a place"))
            .collect();
        assert_eq!(sessions.open(), SESSIONS);
        let busy = sessions
            .take(&r, Duration::from_millis(50))
            .expect_err("no place");
        assert_eq!(busy.reason(), reason::SSH_FAILED);
        assert!(
            busy.message().starts_with("all 8 sessions the TUI keeps"),
            "{}",
            busy.message()
        );

        let (got_tx, got) = mpsc::channel();
        let waiter = {
            let (sessions, r) = (sessions.clone(), r.clone());
            std::thread::spawn(move || {
                let place = sessions.take(&r, Duration::from_secs(600));
                let _ = got_tx.send(());
                place
            })
        };
        assert_eq!(
            got.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        drop(places.pop());
        got.recv_timeout(Duration::from_secs(30))
            .expect("a place came back");
        places.push(waiter.join().expect("waiter").expect("a place"));
        assert_eq!(sessions.open(), SESSIONS);

        let waiter = {
            let sessions = sessions.clone();
            std::thread::spawn(move || sessions.take(&r, Duration::from_secs(600)))
        };
        sessions.close();
        let closing = waiter.join().expect("waiter").expect_err("closing");
        assert_eq!(closing.reason(), wire::CONNECTION_LOST);
        drop(places);
        assert_eq!(sessions.open(), 0);
    }

    /// bn-1kh7c: a later connection that sshd refused (the master still
    /// answers, ssh says the peer refused the session) is
    /// `remote-session-refused`, naming `MaxSessions`, with the TUI's
    /// command as its fix. It is recorded: every later take fails with the
    /// same error, before ssh starts. Any other failure of a later
    /// connection is not a refusal and records nothing.
    #[test]
    fn a_refused_session_is_said_once_and_closes_the_budget() {
        let (_tmp, root) = real_tempdir();
        let runtime = root.as_path().join("teapot");
        let (_dir, socket) = control_dir(&runtime).expect("made");
        let _master = std::os::unix::net::UnixListener::bind(&socket).expect("a master");
        let sessions = Budget::default();
        let r = Remote {
            sessions: Some(sessions.clone()),
            ..shared(&remote(Some("/srv/p")), Share::Join, &socket) // skip-guard: test data: a path given to the code under test, never looked up here
        };
        let held = sessions.take(&r, Duration::ZERO).expect("a place");
        let line =
            "mux_client_request_session: session request failed: Session open refused by peer";

        // th-2dw9ja: the remote side wrote the line and exited 255; ssh
        // logged nothing. The remote command failed, and nothing is
        // recorded.
        let spoof = r.classify(exit(255), "", &format!("{line}\n"));
        assert_eq!(spoof.reason(), reason::PIPE_FAILED, "{}", spoof.message());
        assert!(
            spoof.message().starts_with(
                "the remote command on me@jump.test failed (exit 255); the remote side wrote: "
            ),
            "{}",
            spoof.message()
        );
        sessions.take(&r, Duration::ZERO).expect("not refused");
        // ssh logged the words inside a line of its own (the server's text
        // in a disconnect, say): not the refusal.
        let inside = r.classify(
            exit(255),
            &format!("Received disconnect from 192.0.2.1 port 22:11: {line}\r\n"),
            "",
        );
        assert_eq!(inside.reason(), reason::SSH_FAILED, "{}", inside.message());
        assert!(
            !inside.message().contains("MaxSessions"),
            "{}",
            inside.message()
        );
        sessions.take(&r, Duration::ZERO).expect("not refused");
        let other = r.classify(
            exit(255),
            "kex_exchange_identification: Connection closed\r\n",
            "",
        );
        assert_eq!(other.reason(), reason::SSH_FAILED, "{}", other.message());
        assert!(
            other.message().starts_with(
                "the shared ssh connection to me@jump.test did not open a session for the TUI; ssh said: "
            ),
            "{}",
            other.message()
        );
        sessions.take(&r, Duration::ZERO).expect("not refused");

        // ssh logged the refusal, as a line of its own (`ssh -E` ends its
        // lines with CR LF).
        let log = format!("{line}\r\n");
        let refused = r.classify(exit(255), &log, "");
        assert_eq!(
            refused.reason(),
            reason::SESSION_REFUSED,
            "{}",
            refused.message()
        );
        assert!(
            refused.message().starts_with(
                "sshd on me@jump.test refused a session (MaxSessions under 10); the TUI opens no more sessions; set MaxSessions 10 or more in sshd_config on me@jump.test"
            ),
            "{}",
            refused.message()
        );
        assert!(
            refused
                .message()
                .contains("and had 1 open; 10 is sshd's default"),
            "{}",
            refused.message()
        );
        assert_eq!(
            refused.fix(),
            Some("teapot --remote me@jump.test --project /srv/p")
        );
        drop(held);
        let later = sessions.take(&r, Duration::ZERO).expect_err("refused");
        assert_eq!(later, refused);
        // A second refusal keeps the first one's words.
        let again = r.classify(exit(255), &log, "");
        assert_eq!(again, refused);
    }

    /// bn-1kh7c (th-1l8imt): ssh's log is teapot's pipe, named in `/proc`
    /// (no file anywhere): a writer that opens it by that name, as ssh
    /// does, never waits on it however much it writes, only the last
    /// [`LOG_KEPT`] bytes are kept, and the text is what came before the
    /// mark, though another writer (a master ssh forked) holds it open.
    #[test]
    fn sshs_log_is_a_drained_pipe_kept_to_its_end() {
        use std::io::Write as _;
        use std::os::unix::fs::FileTypeExt as _;
        let log = SshLog::create().expect("made");
        let prefix = format!("/proc/{}/fd/", std::process::id());
        let fd = log.path.strip_prefix(&prefix).expect("in /proc");
        assert!(fd.parse::<u32>().is_ok(), "{}", log.path);
        let kind = fs::metadata(&log.path).expect("there").file_type();
        assert!(kind.is_fifo(), "{kind:?}");
        let open = || {
            fs::OpenOptions::new()
                .append(true)
                .open(&log.path)
                .expect("opened by name")
        };
        let mut master = open();
        let mut ssh = open();
        let wrote = std::thread::spawn(move || {
            for _ in 0..64 {
                ssh.write_all(&[b'a'; 16 * 1024]).expect("never refused");
            }
            ssh.write_all(b"\nthe end\n").expect("written");
        });
        wrote.join().expect("ssh wrote 1 MiB and was never stopped");
        let started = Instant::now();
        let text = log.text(Duration::from_secs(30));
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(text.len(), LOG_KEPT);
        assert!(text.ends_with("the end\n"));
        master
            .write_all(b"the master's own line\n")
            .expect("drained still");
        assert_eq!(log.text(Duration::ZERO), text);
    }

    /// bn-1kh7c (th-1l8imt): with no `/proc` to open teapot's pipe by,
    /// `--remote` fails before ssh starts and says what it needs.
    #[test]
    fn with_no_proc_the_remote_fails_closed_and_says_why() {
        proc_fds_at(Path::new("/proc")).expect("this host has /proc");
        let why = proc_fds_at(Path::new("/no-such-proc")).expect_err("no /proc");
        assert!(
            why.contains("/no-such-proc/") && why.contains("cannot be opened"),
            "{why}"
        );
        let error = proc_error(&why);
        assert_eq!(error.reason(), reason::SSH_FAILED);
        assert!(
            error.message().starts_with(
                "--remote needs Linux /proc, with no hidepid restriction on your own processes"
            ),
            "{}",
            error.message()
        );
    }

    /// bn-w1ky2: a stand-in for ssh and the remote engine pipe behind it,
    /// for the pool's tests: a script the [`Remote`] runs as its ssh
    /// (`Remote::ssh`), with a listening socket as the master. Each run is
    /// one session: it writes `start PID` to `events` when it starts and
    /// `end PID` when it exits, answers the hello with a welcome, then each
    /// request in order with a success, except:
    ///
    /// - `test.fail`: the command's own error (a whole `done` frame);
    /// - `test.garble`: a line that is not a frame;
    /// - `test.partial`: the start of a frame, no end;
    /// - `test.close`: a success, then the session ends once the file
    ///   `close` exists;
    /// - `test.stream`: no answer (a stream that runs);
    /// - `test.wrong`: what the engine pipe answers when its project names
    ///   another engine (th-18itch): a `wrong-engine` error frame for the
    ///   request, then the session ends.
    ///
    /// Its welcome says, as the engine pipe's does for an absolute
    /// `--project`, that the pipe checks each request
    /// ([`pass_welcome_on`](teapot_api::socket::protocol::pass_welcome_on));
    /// [`Stand::old`] is a pipe whose welcome does not (one from before,
    /// or one given a relative or no `--project`).
    ///
    /// Its command line names its directory, so [`procs::mentioning`]
    /// counts the sessions running.
    ///
    /// [`procs::mentioning`]: teapot_test_support::procs::mentioning
    struct Stand {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        remote: Remote,
        sessions: Budget,
        master: Option<(
            std::thread::JoinHandle<()>,
            Arc<std::sync::atomic::AtomicBool>,
        )>,
        socket: PathBuf,
    }

    impl Drop for Stand {
        fn drop(&mut self) {
            self.sessions.close();
            if let Some((acceptor, stop)) = self.master.take() {
                stop.store(true, std::sync::atomic::Ordering::Release);
                let _ = std::os::unix::net::UnixStream::connect(&self.socket);
                let _ = acceptor.join();
            }
            teapot_test_support::procs::kill_mentioning(&self.root);
        }
    }

    /// The `done` frame for request `id`, as `encode` writes it, cut
    /// around the id.
    fn frame_around(
        result: &Result<teapot_api::registry::Envelope, CommandError>,
    ) -> (String, String) {
        cut_around(&teapot_api::socket::protocol::ServerFrame::done(
            424_242, result,
        ))
    }

    /// `frame`, made for the id 424242, as `encode` writes it, cut around
    /// the id.
    fn cut_around(frame: &teapot_api::socket::protocol::ServerFrame) -> (String, String) {
        use teapot_api::socket::protocol::{MAX_SERVER_FRAME, encode};
        let bytes = encode(frame, MAX_SERVER_FRAME).expect("encoded");
        let text = String::from_utf8(bytes).expect("utf-8");
        let text = text.trim_end_matches('\n');
        assert!(!text.contains('\''), "{text}");
        let (pre, post) = text.split_once("424242").expect("the id");
        (pre.to_owned(), post.to_owned())
    }

    impl Stand {
        fn new(idle_for: Duration) -> Self {
            Self::with(idle_for, true)
        }

        /// A pipe whose welcome does not say that it checks each request:
        /// one from before th-18itch, or one given no absolute `--project`.
        fn old() -> Self {
            Self::with(POOL_IDLE, false)
        }

        fn with(idle_for: Duration, announces: bool) -> Self {
            use teapot_api::socket::protocol::{MAX_SERVER_FRAME, ServerFrame, encode};
            let (tmp, root) = real_tempdir();
            let runtime = root.join("teapot");
            let (_dir, socket) = control_dir(&runtime).expect("made");
            let listener = std::os::unix::net::UnixListener::bind(&socket).expect("a master");
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let acceptor = {
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    for conn in listener.incoming() {
                        if stop.load(std::sync::atomic::Ordering::Acquire) {
                            return;
                        }
                        drop(conn);
                    }
                })
            };
            let welcome = encode(
                &ServerFrame::Welcome(Welcome {
                    protocol: PROTOCOL_VERSION,
                    build: "stand-in".to_owned(),
                    project: "p".to_owned(),
                    instance: "i".to_owned(),
                    pid: 1,
                    directory: None,
                }),
                MAX_SERVER_FRAME,
            )
            .expect("encoded");
            let welcome = if announces {
                teapot_api::socket::protocol::pass_welcome_on(&welcome, None, true)
                    .expect("a welcome")
            } else {
                welcome
            };
            let welcome = String::from_utf8(welcome).expect("utf-8");
            let ok = teapot_api::registry::Envelope::from_value(serde_json::json!({
                "result": {"ok": true},
                "advice": [],
            }))
            .expect("an envelope");
            let (done_pre, done_post) = frame_around(&Ok(ok));
            let (fail_pre, fail_post) = frame_around(&Err(CommandError::usage(
                "test-failed",
                "the stand-in failed it",
            )));
            let (wrong_pre, wrong_post) = cut_around(&ServerFrame::error(
                Some(424_242),
                &CommandError::system(
                    wire::WRONG_ENGINE,
                    "the project directory now names another engine instance",
                )
                .with_fix("teapot proxy status"),
            ));
            let script = format!(
                r#"#!/bin/sh
root='{root}'
echo "start $$" >> "$root/events"
trap 'echo "end $$" >> "$root/events"' EXIT
IFS= read -r hello || exit 0
printf '%s\n' '{welcome}'
n=1
while IFS= read -r line; do
    case "$line" in
        *test.fail*) printf '%s%s%s\n' '{fail_pre}' "$n" '{fail_post}' ;;
        *test.garble*) echo 'not a frame' ;;
        *test.partial*) printf '%s' '{done_pre}' ;;
        *test.close*) printf '%s%s%s\n' '{done_pre}' "$n" '{done_post}'
            while [ ! -e "$root/close" ]; do sleep 0.02; done
            exit 0 ;;
        *test.stream*) ;;
        *test.wrong*) printf '%s%s%s\n' '{wrong_pre}' "$n" '{wrong_post}'
            exit 0 ;;
        *) printf '%s%s%s\n' '{done_pre}' "$n" '{done_post}' ;;
    esac
    n=$((n + 1))
done
"#,
                root = root.display(),
                welcome = welcome.trim_end_matches('\n'),
            );
            let ssh = root.join("ssh");
            fs::write(&ssh, script).expect("the stand-in");
            chmod(&ssh, 0o755);
            let sessions = Budget::new(idle_for);
            let remote = Remote {
                sessions: Some(sessions.clone()),
                ssh,
                ..shared(&remote(None), Share::Join, &socket)
            };
            Self {
                _tmp: tmp,
                root,
                remote,
                sessions,
                master: Some((acceptor, stop)),
                socket,
            }
        }

        /// The `events` lines so far.
        fn events(&self) -> Vec<String> {
            fs::read_to_string(self.root.join("events"))
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect()
        }

        /// How many sessions have started.
        fn started(&self) -> usize {
            self.events()
                .iter()
                .filter(|e| e.starts_with("start "))
                .count()
        }

        /// The most sessions that ran at once, from the events.
        fn most_at_once(&self) -> usize {
            let (mut now, mut most) = (0_usize, 0_usize);
            for event in self.events() {
                if event.starts_with("start ") {
                    now += 1;
                    most = most.max(now);
                } else {
                    now = now.saturating_sub(1);
                }
            }
            most
        }

        /// How many sessions run now, counted as processes.
        fn running(&self) -> usize {
            teapot_test_support::procs::mentioning(&self.root).len()
        }

        /// Until no session runs.
        fn none_left(&self) {
            teapot_test_support::procs::wait_none_left(&self.root, Duration::from_secs(30))
                .expect("every session ended");
        }

        /// One short call as the TUI makes it (`Endpoint::short_call` in
        /// teapot-tui): a kept or new connection, given back only after a
        /// success.
        fn call_with(&self, command: &str, config: &ClientConfig) -> Result<(), CommandError> {
            use teapot_api::registry::{Confirmation, NoItems};
            let mut conn = self.remote.short(ClientKind::Tui, config, &mut |_| {})?;
            match conn.invoke(
                command,
                &serde_json::json!({}),
                Confirmation::None,
                &mut NoItems,
            ) {
                Ok(Ok(_)) => {
                    self.remote.keep(conn);
                    Ok(())
                }
                Ok(Err(error)) => Err(error),
                Err(error) => Err(error.into()),
            }
        }

        fn call(&self, command: &str) -> Result<(), CommandError> {
            self.call_with(command, &ClientConfig::default())
        }

        /// A stream: its own session, held open by the caller.
        fn stream(&self) -> Connection {
            self.remote
                .open(ClientKind::Tui, Some(&ClientConfig::default()), &mut |_| {})
                .expect("a stream")
        }
    }

    fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !done() {
            assert!(Instant::now() < deadline, "no {what} within 30 s");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// bn-w1ky2: short calls run on a kept connection, so a burst of them
    /// starts far fewer ssh sessions than it makes calls. Twenty calls in a
    /// row run on one session; three callers at once, sixty calls in all,
    /// start at most one session each. Before bn-w1ky2 each call started
    /// its own session.
    #[test]
    fn a_burst_of_short_calls_reuses_kept_connections() {
        let stand = Stand::new(POOL_IDLE);
        for _ in 0..20 {
            stand.call("proxy.status").expect("a call");
        }
        assert_eq!(stand.started(), 1, "{:?}", stand.events());
        assert_eq!(stand.sessions.kept(), 1);

        std::thread::scope(|scope| {
            for _ in 0..3 {
                scope.spawn(|| {
                    for _ in 0..20 {
                        stand.call("proxy.status").expect("a call");
                    }
                });
            }
        });
        let started = stand.started();
        assert!(
            (1..=3).contains(&started),
            "{started} sessions for 80 calls: {:?}",
            stand.events()
        );
        assert!(stand.sessions.open() <= 3);
        stand.sessions.close();
        stand.none_left();
    }

    /// bn-w1ky2: a connection is kept only after a success whose reply was
    /// read whole. After the command's own error, a line that is not a
    /// frame, or a partial frame and a timeout, it is closed, and the next
    /// call starts a session of its own. A kept connection the engine
    /// closed while it was idle is found closed before it is used: the
    /// next call runs on a new session and does not fail.
    #[test]
    fn a_connection_that_failed_is_not_kept() {
        let stand = Stand::new(POOL_IDLE);
        let quick = ClientConfig {
            request_timeout: Some(Duration::from_secs(1)),
            ..ClientConfig::default()
        };
        stand.call("proxy.status").expect("a call");
        assert_eq!((stand.started(), stand.sessions.kept()), (1, 1));
        let mut sessions = 1;
        for (failing, reason) in [
            ("test.fail", "test-failed"),
            ("test.garble", wire::MALFORMED_FRAME),
            ("test.partial", wire::ENGINE_BUSY),
        ] {
            let error = stand.call_with(failing, &quick).expect_err(failing);
            assert_eq!(error.reason(), reason, "{failing}: {}", error.message());
            assert_eq!(stand.started(), sessions, "{failing} ran on the kept one");
            assert_eq!(stand.sessions.kept(), 0, "{failing}");
            stand.call("proxy.status").expect("a call");
            sessions += 1;
            assert_eq!(
                stand.started(),
                sessions,
                "after {failing}: {:?}",
                stand.events()
            );
        }

        // Answered and kept, then the session ends: a kept connection the
        // far side has closed.
        stand.call("test.close").expect("answered");
        assert_eq!(stand.sessions.kept(), 1);
        fs::write(stand.root.join("close"), "").expect("the session may end");
        let pid: u32 = stand
            .events()
            .iter()
            .rev()
            .find_map(|e| e.strip_prefix("start "))
            .and_then(|pid| pid.parse().ok())
            .expect("the kept session's pid");
        // Its exit, not its last line: by then its output is closed.
        teapot_test_support::procs::wait_gone(pid, Duration::from_secs(30))
            .expect("the session ended");
        stand.call("proxy.status").expect("not the closed one");
        assert_eq!(stand.started(), sessions + 1, "{:?}", stand.events());
        stand.sessions.close();
        stand.none_left();
    }

    /// bn-w1ky2 (th-18itch): a connection is kept only if its pipe said in
    /// its welcome that it checks each request against the project. A pipe
    /// that does not say so (one from before, or one given a relative or no
    /// `--project`) gets one call a session, as before: every call starts
    /// its own session and none is kept.
    #[test]
    fn a_pipe_that_does_not_check_each_request_is_never_kept() {
        let stand = Stand::old();
        for n in 1..=5 {
            stand.call("proxy.status").expect("a call");
            assert_eq!(stand.sessions.kept(), 0);
            assert_eq!(stand.started(), n, "{:?}", stand.events());
        }
        stand.none_left();
        wait_until("every place given back", || stand.sessions.open() == 0);
    }

    /// bn-w1ky2 (th-18itch): when the pipe of a kept connection finds that
    /// the project names another engine, it answers the request with a
    /// `wrong-engine` error frame and ends. The call fails `wrong-engine`,
    /// not `connection-lost`, and the connection is not kept; the next call
    /// starts a session of its own.
    #[test]
    fn a_kept_connection_refused_as_the_wrong_engine_says_so_and_is_closed() {
        let stand = Stand::new(POOL_IDLE);
        stand.call("proxy.status").expect("a call");
        assert_eq!((stand.started(), stand.sessions.kept()), (1, 1));
        let error = stand.call("test.wrong").expect_err("refused");
        assert_eq!(error.reason(), wire::WRONG_ENGINE, "{}", error.message());
        assert_eq!(stand.started(), 1, "it ran on the kept one");
        assert_eq!(stand.sessions.kept(), 0);
        stand.call("proxy.status").expect("a call");
        assert_eq!(stand.started(), 2, "{:?}", stand.events());
        stand.sessions.close();
        stand.none_left();
    }

    /// bn-w1ky2: streams and kept connections share the attach's
    /// [`SESSIONS`] places, and nothing goes past them. With five streams
    /// open, four callers at once wait for places and share the three left;
    /// every call succeeds. With every place taken, some by kept
    /// connections, a new stream closes a kept one and waits for its place.
    /// No more than [`SESSIONS`] sessions ever run at once.
    #[test]
    fn streams_and_kept_connections_share_the_budget() {
        let stand = Stand::new(POOL_IDLE);
        let mut streams: Vec<Connection> = (0..5).map(|_| stand.stream()).collect();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..15 {
                        stand.call("proxy.status").expect("a call");
                    }
                });
            }
        });
        assert_eq!(stand.sessions.open(), 5 + stand.sessions.kept());
        assert!(stand.sessions.kept() >= 1);

        // Every place taken: streams, and calls running.
        let held: Vec<Connection> = (0..SESSIONS - 5)
            .map(|_| {
                stand
                    .remote
                    .short(ClientKind::Tui, &ClientConfig::default(), &mut |_| {})
                    .expect("a place")
            })
            .collect();
        assert_eq!(stand.sessions.open(), SESSIONS);
        for conn in held {
            stand.remote.keep(conn);
        }
        assert_eq!(stand.sessions.kept(), SESSIONS - 5);
        streams.extend((0..SESSIONS - 5).map(|_| stand.stream()));
        assert_eq!(stand.sessions.kept(), 0);
        assert_eq!(stand.sessions.open(), SESSIONS);
        let most = stand.most_at_once();
        assert!(
            most <= SESSIONS,
            "{most} sessions at once: {:?}",
            stand.events()
        );
        drop(streams);
        stand.sessions.close();
        stand.none_left();
        assert!(stand.most_at_once() <= SESSIONS);
    }

    /// bn-w1ky2: kept connections are bounded three ways, each shown by
    /// the ssh processes left running: at most [`POOL`] are kept (a fourth
    /// and fifth close), the kept ones close after their idle time, and
    /// all of them close when the attach ends. No ssh is left.
    #[test]
    fn kept_connections_close_when_idle_and_when_the_attach_ends() {
        let stand = Stand::new(Duration::from_secs(600));
        let conns: Vec<Connection> = (0..POOL + 2)
            .map(|_| {
                stand
                    .remote
                    .short(ClientKind::Tui, &ClientConfig::default(), &mut |_| {})
                    .expect("a session")
            })
            .collect();
        assert_eq!(stand.running(), POOL + 2);
        for conn in conns {
            stand.remote.keep(conn);
        }
        assert_eq!(stand.sessions.kept(), POOL);
        wait_until("two closed", || stand.running() == POOL);
        stand.sessions.close();
        stand.none_left();
        assert_eq!(stand.running(), 0);
        wait_until("every place back", || stand.sessions.open() == 0);
        stand
            .call("proxy.status")
            .expect_err("no call once the attach ends");
        assert_eq!(stand.started(), POOL + 2);

        let stand = Stand::new(Duration::from_millis(200));
        let conns: Vec<Connection> = (0..2)
            .map(|_| {
                stand
                    .remote
                    .short(ClientKind::Tui, &ClientConfig::default(), &mut |_| {})
                    .expect("a session")
            })
            .collect();
        assert_eq!(stand.running(), 2);
        for conn in conns {
            stand.remote.keep(conn);
        }
        stand.none_left();
        assert_eq!(stand.running(), 0);
        wait_until("every place back", || stand.sessions.open() == 0);
        assert_eq!(stand.sessions.kept(), 0);
        stand.call("proxy.status").expect("a new session");
        assert_eq!(stand.started(), 3);
    }
}
