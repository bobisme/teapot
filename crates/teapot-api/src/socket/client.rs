//! Socket client on plain std. Live but unresponsive is "busy", never
//! "absent".
//!
//! Owner: bn-2rt.
//!
//! The CLI is a short-lived process that sends one request and exits, so the
//! client is a blocking `std::os::unix::net::UnixStream` with read and write
//! timeouts: no runtime to build, no worker threads to start, nothing to
//! shut down. Linking teapot-api links asupersync, but nothing of it runs
//! unless a runtime is built, which the client never does.
//!
//! ```text
//! let mut conn = Connection::connect(paths.socket(), &Hello::new(ClientKind::Cli, Some(id)), &ClientConfig::default())?;
//! check_welcome(conn.welcome(), &key, Some(&holder.instance))?;   // discovery does this
//! let envelope = conn.invoke("flows.list", &json!({}), Confirmation::None, &mut items)?;
//! ```
//!
//! bn-1qi wraps a [`Connection`] as its `Backend` (`route.rs`).
//!
//! bn-1n7m: a connection runs over a [`Stream`]: the engine's Unix socket,
//! or the standard input and output of a child process that carries the
//! same bytes (`ssh -T -- DEST teapot engine pipe`, `teapot --remote`). The
//! handshake and every frame are the same code for both.

use std::io::{self, Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde_json::Value;
use thiserror::Error;

use super::handshake::HandshakeError;
use super::protocol::{
    ClientFrame, FrameDecoder, FrameError, Hello, MAX_CLIENT_FRAME, MAX_SERVER_FRAME, RequestFrame,
    ServerFrame, Welcome, decode, encode, gap_advice, reason, result_from_body,
};
use crate::registry::{CommandError, Confirmation, Envelope, ItemSink};

/// bn-1n7m: why a connection over SSH (`teapot --remote DEST`) failed, or
/// why the CLI refused a command under it.
pub mod remote_reason {
    /// ssh could not reach DEST, verify its host key or log in, or was
    /// ended.
    pub const SSH_FAILED: &str = "ssh-failed";
    /// DEST cannot run `teapot engine pipe`: no teapot on its PATH, or one
    /// older than the pipe.
    pub const PIPE_MISSING: &str = "remote-pipe-missing";
    /// No engine runs for the remote project.
    pub const ENGINE_NOT_RUNNING: &str = "remote-engine-not-running";
    /// The remote pipe refused the engine that answered (another project
    /// or instance than its lock names).
    pub const IDENTITY_MISMATCH: &str = "remote-identity-mismatch";
    /// The remote pipe failed for another reason, named in the message.
    pub const PIPE_FAILED: &str = "remote-pipe-failed";
    /// `--remote`'s value is not one SSH destination.
    pub const BAD_DESTINATION: &str = "remote-destination";
    /// A remote `--project` that cannot be quoted safely for every shell.
    pub const PROJECT_PATH: &str = "remote-project-path";
    /// A relative file argument, which would name a file on DEST.
    pub const RELATIVE_PATH: &str = "remote-relative-path";
    /// A command that runs here or starts an engine.
    pub const REMOTE_UNSUPPORTED: &str = "remote-unsupported";
    /// bn-1j78: the ssh master a TUI attach shares has ended, so its later
    /// connections fail rather than log in again.
    pub const MASTER_GONE: &str = "remote-master-gone";
    /// bn-1kh7c: sshd on DEST refused a session of a TUI's shared ssh
    /// connection (its `MaxSessions` is below what the TUI keeps open), so
    /// the TUI opens no later one.
    pub const SESSION_REFUSED: &str = "remote-session-refused";
}

/// bn-1n7m: what a connection does with what an engine on another host sends.
///
/// Under `teapot --remote` the commands in a reply, an error and an item are
/// that host's text, and the filter writes them again from known words
/// (`teapot::printed`) before the caller sees them. A connection to another
/// host has one from the moment it is made ([`Connection::handshake_remote`]),
/// and [`Connection::read`] applies it to every frame, whatever path reads
/// the frame: the handshake, a reply, an item of a stream, or the error an
/// engine sent before it closed the connection.
pub trait ReplyFilter: Send + Sync + std::fmt::Debug {
    /// A command's reply.
    fn reply(&self, reply: Envelope) -> Envelope;
    /// The engine's error: a command's, or a refusal of the connection or of
    /// a request.
    fn error(&self, error: CommandError) -> CommandError;
    /// One item of a streaming command.
    fn item(&self, item: Value) -> Value;
}

/// bn-1n7m: where a connection's engine runs, which decides how
/// [`Connection::read`] takes what it sends. Set when the connection is
/// made, never changed.
#[derive(Debug, Clone)]
enum Origin {
    /// This host's engine, over its control socket.
    Local,
    /// An engine on another host: all it sends is that host's text.
    Remote(Arc<dyn ReplyFilter>),
}

/// bn-1n7m: one frame from the engine, as this client takes it. Only
/// [`Connection::read`] makes one: a reply or an error comes out of a frame
/// only there, through the connection's [`Origin`].
enum Answer {
    /// The handshake's answer, and the frame's bytes (for a relay).
    Welcome { welcome: Welcome, raw: Vec<u8> },
    /// One item of a streaming request.
    Item { id: u64, item: Value },
    /// Items the engine dropped for this client.
    Gap { id: u64, dropped: u64 },
    /// A request's reply or the command's error.
    Done {
        id: u64,
        result: Result<Envelope, CommandError>,
    },
    /// The engine refused the connection or a request (an `error` frame).
    Refused(ClientError),
}

impl Answer {
    const fn name(&self) -> &'static str {
        match self {
            Self::Welcome { .. } => "welcome",
            Self::Item { .. } => "item",
            Self::Gap { .. } => "gap",
            Self::Done { .. } => "done",
            Self::Refused(_) => "error",
        }
    }
}

/// Timeouts of the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    /// Time for the engine to answer the hello. An engine that accepts the
    /// connection but does not answer in this time is reported busy.
    pub handshake_timeout: Duration,
    /// Time a request may go without any frame from the engine; `None`
    /// waits as long as the command runs (`flows tail`, `scan --wait`).
    pub request_timeout: Option<Duration>,
    /// Time a write to the engine may stall.
    pub write_timeout: Duration,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(3),
            request_timeout: None,
            write_timeout: Duration::from_secs(10),
        }
    }
}

/// Connecting to the engine or talking to it failed.
#[derive(Debug, Error)]
pub enum ClientError {
    /// The socket could not be connected to.
    #[error("cannot connect to the engine's control socket {}: {source}", path.display())]
    Connect {
        /// The socket.
        path: PathBuf,
        /// The error (`NotFound`, `ConnectionRefused`, ...).
        source: io::Error,
    },
    /// The engine accepted the connection but did not answer in time.
    #[error(
        "the engine is busy or unresponsive: no answer on {} within {} ms",
        path.display(), waited.as_millis()
    )]
    Busy {
        /// The socket.
        path: PathBuf,
        /// How long the client waited.
        waited: Duration,
    },
    /// bn-2dth0: the engine welcomed the connection, then did not take or
    /// answer a request in time. It is slow or stuck, not gone.
    #[error("{}", timed_out_text(command, *waited, *sent))]
    TimedOut {
        /// The command asked for.
        command: String,
        /// How long the client waited.
        waited: Duration,
        /// Whether the whole request was sent, so the command may have run.
        /// The engine never runs a request it has only a part of.
        sent: bool,
    },
    /// The handshake failed the client's checks.
    #[error(transparent)]
    Handshake(#[from] HandshakeError),
    /// The engine refused the connection or the request with an error frame.
    #[error("{0}")]
    Refused(CommandError),
    /// The engine sent bytes that are not a frame.
    #[error("the engine sent a bad frame: {0}")]
    Frame(#[from] FrameError),
    /// The engine sent a frame that does not belong here.
    #[error("the engine broke the protocol: {0}")]
    Protocol(String),
    /// The connection closed before the reply.
    #[error("the engine closed the control connection before replying")]
    Closed,
    /// The sink of a streaming command closed; the request was cancelled by
    /// closing the connection.
    #[error("the receiver of the stream has gone; the command was cancelled")]
    StreamClosed,
    /// A read or write failed.
    #[error("control connection: {0}")]
    Io(#[from] io::Error),
}

impl From<ClientError> for CommandError {
    fn from(error: ClientError) -> Self {
        let message = error.to_string();
        match error {
            ClientError::Refused(e) => e,
            ClientError::Handshake(e) => e.into(),
            ClientError::Connect { .. } => {
                Self::system(reason::ENGINE_UNREACHABLE, message).with_fix("teapot proxy status")
            }
            ClientError::Busy { .. } | ClientError::TimedOut { .. } => {
                Self::system(reason::ENGINE_BUSY, message).with_fix("teapot proxy status")
            }
            ClientError::Frame(_) | ClientError::Protocol(_) => {
                Self::system(reason::MALFORMED_FRAME, message)
            }
            ClientError::StreamClosed => Self::system("stream-closed", message),
            ClientError::Closed | ClientError::Io(_) => {
                Self::system(reason::CONNECTION_LOST, message)
            }
        }
    }
}

/// The words of [`ClientError::TimedOut`].
fn timed_out_text(command: &str, waited: Duration, sent: bool) -> String {
    let ms = waited.as_millis();
    if sent {
        format!(
            "the engine is busy or unresponsive: no answer to {command} within {ms} ms; the request was sent, so its outcome is unknown (it may have run, or may still run)"
        )
    } else {
        format!(
            "the engine is busy or unresponsive: it did not take the whole {command} request within {ms} ms, so the command did not run"
        )
    }
}

/// bn-1n7m: what a [`Connection`] runs over.
#[derive(Debug)]
pub enum Stream {
    /// The engine's control socket.
    Unix(UnixStream),
    /// A child process's standard input and output.
    Child(ChildStream),
}

impl From<UnixStream> for Stream {
    fn from(stream: UnixStream) -> Self {
        Self::Unix(stream)
    }
}

impl From<ChildStream> for Stream {
    fn from(stream: ChildStream) -> Self {
        Self::Child(stream)
    }
}

impl Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Unix(s) => s.read(buf),
            Self::Child(s) => s.read(buf),
        }
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Unix(s) => s.write(buf),
            Self::Child(s) => s.write(buf),
        }
    }

    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Unix(s) => s.set_read_timeout(timeout),
            Self::Child(s) => {
                s.read_timeout = timeout;
                Ok(())
            }
        }
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Unix(s) => s.set_write_timeout(timeout),
            Self::Child(s) => {
                s.write_timeout = timeout;
                Ok(())
            }
        }
    }

    fn read_timeout(&self) -> io::Result<Option<Duration>> {
        match self {
            Self::Unix(s) => s.read_timeout(),
            Self::Child(s) => Ok(s.read_timeout),
        }
    }

    fn write_timeout(&self) -> io::Result<Option<Duration>> {
        match self {
            Self::Unix(s) => s.write_timeout(),
            Self::Child(s) => Ok(s.write_timeout),
        }
    }

    /// bn-w1ky2: whether the peer has sent nothing and closed nothing:
    /// nothing waits to be read (no frame, no end of stream, no error) and,
    /// for a child, it was not hung up and still runs. It does not block.
    fn quiet(&self) -> bool {
        match self {
            Self::Unix(s) => nothing_to_read(s),
            Self::Child(s) => s.quiet(),
        }
    }

    fn shutdown(&mut self, how: Shutdown) -> io::Result<()> {
        match self {
            Self::Unix(s) => s.shutdown(how),
            Self::Child(s) => {
                s.shutdown(how);
                Ok(())
            }
        }
    }

    /// A handle that shuts this stream down from another thread, so a
    /// thread blocked on it returns.
    ///
    /// # Errors
    /// The socket cannot be cloned.
    pub fn handle(&self) -> io::Result<StreamHandle> {
        match self {
            Self::Unix(s) => s.try_clone().map(StreamHandle::Unix),
            Self::Child(s) => Ok(StreamHandle::Child(s.process.clone())),
        }
    }
}

/// bn-1n7m: shuts a [`Stream`] down from another thread
/// ([`Stream::handle`]).
#[derive(Debug)]
pub enum StreamHandle {
    /// A second handle on the socket.
    Unix(UnixStream),
    /// The child process, which is ended ([`ChildProcess::end`]): a read
    /// or write blocked on its pipes returns.
    Child(ChildProcess),
}

impl StreamHandle {
    /// Shuts the stream down. A child is ended whatever `how` says.
    ///
    /// # Errors
    /// The socket's own error.
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        match self {
            Self::Unix(s) => s.shutdown(how),
            Self::Child(process) => {
                process.end();
                Ok(())
            }
        }
    }
}

/// How long a dropped [`ChildStream`]'s process has to end on its own,
/// once its input is closed, before it is killed ([`ChildStream::new`]).
const CHILD_GRACE: Duration = Duration::from_secs(2);

/// The most bytes written to a pipe after one readiness check: a pipe that
/// polls writable takes this many without blocking (`PIPE_BUF` on Linux).
const PIPE_WRITE: usize = 4096;

/// bn-1n7m: a child process's standard input (written) and standard output
/// (read) as one stream, with read and write timeouts as a socket has.
///
/// How it ends depends on how it was made:
///
/// - [`ChildStream::new`]: dropping it closes both pipes, then ends the
///   process if it has not ended within [`CHILD_GRACE`], and reaps it, on a
///   thread of its own. [`ChildProcess::end`] kills the process.
/// - [`ChildStream::held`] (bn-1kh7c): the process is never killed from
///   here, because what it holds elsewhere (a session of a shared ssh
///   connection) ends only when it ends on its own. [`ChildProcess::end`]
///   hangs up: the input is closed and a read or write blocked on the
///   stream returns at once. Dropping it closes both pipes; the process is
///   reaped when it exits, and only then is the held value dropped.
#[derive(Debug)]
pub struct ChildStream {
    writer: Option<ChildStdin>,
    reader: Option<ChildStdout>,
    process: ChildProcess,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    held: Option<Held>,
}

/// bn-1kh7c: what a [`ChildStream::held`] gives back when its process has
/// ended.
struct Held(#[expect(dead_code, reason = "held only to be dropped")] Box<dyn Send>);

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Held(..)")
    }
}

/// bn-1n7m: a child process shared by its [`ChildStream`] and the handles
/// on it. Cheap to clone.
#[derive(Debug, Clone)]
pub struct ChildProcess(Arc<Process>);

#[derive(Debug)]
struct Process {
    child: Mutex<Child>,
    /// bn-1kh7c: for a [`ChildStream::held`], what wakes a read or write
    /// blocked on the stream when it is hung up; `None` for a process that
    /// is killed.
    hang_up: Option<HangUp>,
}

/// bn-1kh7c: a hang-up flag, and a pipe whose write end is closed to wake
/// a blocked poll: from then on its read end polls readable (end of file)
/// for every poll.
#[derive(Debug)]
struct HangUp {
    hung: AtomicBool,
    wake: io::PipeReader,
    ring: Mutex<Option<io::PipeWriter>>,
}

impl HangUp {
    fn new() -> io::Result<Self> {
        let (wake, ring) = io::pipe()?;
        Ok(Self {
            hung: AtomicBool::new(false),
            wake,
            ring: Mutex::new(Some(ring)),
        })
    }

    fn hung(&self) -> bool {
        self.hung.load(Ordering::Acquire)
    }

    fn ring(&self) {
        self.hung.store(true, Ordering::Release);
        drop(
            self.ring
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
    }
}

impl ChildProcess {
    /// Ends the stream: kills the process (SIGKILL) of a
    /// [`ChildStream::new`], or hangs up a [`ChildStream::held`] (the
    /// type's docs). Nothing happens to a process that was reaped.
    pub fn end(&self) {
        match &self.0.hang_up {
            Some(hang_up) => hang_up.ring(),
            None => self.kill(),
        }
    }

    /// Kills the process (SIGKILL), however the stream was made: for a
    /// process that must not wait for its far side, such as ssh still at a
    /// prompt. Nothing happens once it was reaped.
    pub fn kill(&self) {
        let mut child = self.0.child.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(child.try_wait(), Ok(None)) {
            let _ = child.kill();
        }
    }

    /// Its exit status, waiting at most `timeout` for it to end.
    #[must_use]
    pub fn wait_for(&self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = deadline_after(timeout);
        loop {
            let status = self
                .0
                .child
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .try_wait();
            match status {
                Ok(Some(status)) => return Some(status),
                Err(_) => return None,
                Ok(None) if Instant::now() >= deadline => return None,
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    }

    /// bn-1kh7c: waits, with no limit, until the process has exited, and
    /// reaps it. The wait is on the process's pidfd (an event) and holds no
    /// lock, so [`ChildProcess::wait_for`] and [`ChildProcess::end`] still
    /// answer meanwhile.
    #[cfg(target_os = "linux")]
    fn wait_exit(&self) {
        use rustix::event::{PollFd, PollFlags, poll};
        use rustix::process::{Pid, PidfdFlags, pidfd_open};
        let pid = {
            let mut child = self.0.child.lock().unwrap_or_else(PoisonError::into_inner);
            if !matches!(child.try_wait(), Ok(None)) {
                return;
            }
            i32::try_from(child.id()).ok().and_then(Pid::from_raw)
        };
        // Not reaped yet, so the pid is still this process's.
        if let Some(fd) = pid.and_then(|pid| pidfd_open(pid, PidfdFlags::empty()).ok()) {
            let mut fds = [PollFd::new(&fd, PollFlags::IN)];
            while poll(&mut fds, None) == Err(rustix::io::Errno::INTR) {}
        }
        // Exited (or no pidfd to wait on): reap it, waiting if need be.
        let _ = self
            .0
            .child
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .wait();
    }

    /// bn-1kh7c: without Linux there is no pidfd: waits holding the lock.
    #[cfg(not(target_os = "linux"))]
    fn wait_exit(&self) {
        let _ = self
            .0
            .child
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .wait();
    }
}

impl ChildStream {
    /// Takes `child`'s standard input and output, which must both be piped
    /// (`Stdio::piped()`). Its standard error is the caller's.
    ///
    /// # Errors
    /// `InvalidInput` when either is not piped.
    pub fn new(child: Child) -> io::Result<Self> {
        Self::make(child, None)
    }

    /// bn-1kh7c: as [`ChildStream::new`], for a process that is never
    /// killed from here: ending the stream hangs up, and `held` is dropped
    /// once the process has exited on its own (the type's docs).
    ///
    /// # Errors
    /// `InvalidInput` when standard input or output is not piped; the
    /// wake pipe's error.
    pub fn held(child: Child, held: Box<dyn Send>) -> io::Result<Self> {
        match HangUp::new() {
            Ok(hang_up) => Self::make(child, Some((hang_up, Held(held)))),
            Err(e) => {
                let mut child = child;
                let _ = child.kill();
                let _ = child.wait();
                Err(e)
            }
        }
    }

    fn make(mut child: Child, held: Option<(HangUp, Held)>) -> io::Result<Self> {
        let (Some(writer), Some(reader)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the child's standard input and output must be piped",
            ));
        };
        let (hang_up, held) = held.unzip();
        Ok(Self {
            writer: Some(writer),
            reader: Some(reader),
            process: ChildProcess(Arc::new(Process {
                child: Mutex::new(child),
                hang_up,
            })),
            read_timeout: None,
            write_timeout: None,
            held,
        })
    }

    /// The process, to wait for or end.
    #[must_use]
    pub fn process(&self) -> ChildProcess {
        self.process.clone()
    }

    /// bn-w1ky2: [`Stream::quiet`] for a child: both pipes open, not hung
    /// up, the process still running, and nothing to read on its output.
    fn quiet(&self) -> bool {
        let (Some(_), Some(reader)) = (self.writer.as_ref(), self.reader.as_ref()) else {
            return false;
        };
        if self.process.0.hang_up.as_ref().is_some_and(HangUp::hung) {
            return false;
        }
        let running = matches!(
            self.process
                .0
                .child
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .try_wait(),
            Ok(None)
        );
        running && nothing_to_read(reader)
    }

    fn shutdown(&mut self, how: Shutdown) {
        if matches!(how, Shutdown::Write | Shutdown::Both) {
            self.writer = None;
        }
        if matches!(how, Shutdown::Read | Shutdown::Both) {
            self.reader = None;
        }
    }

    /// bn-1kh7c: a hung-up stream closes its input (the far side reads its
    /// end) and fails every later read and write.
    fn check_hung(&mut self) -> io::Result<()> {
        if self.process.0.hang_up.as_ref().is_some_and(HangUp::hung) {
            self.writer = None;
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "hung up"));
        }
        Ok(())
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.check_hung()?;
        let Some(reader) = self.reader.as_ref() else {
            return Ok(0);
        };
        let wake = self.process.0.hang_up.as_ref().map(|h| &h.wake);
        wait_ready(
            reader,
            wake,
            rustix::event::PollFlags::IN,
            self.read_timeout,
        )?;
        self.check_hung()?;
        self.reader
            .as_mut()
            .map_or(Ok(0), |reader| reader.read(buf))
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check_hung()?;
        let Some(writer) = self.writer.as_ref() else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        let wake = self.process.0.hang_up.as_ref().map(|h| &h.wake);
        wait_ready(
            writer,
            wake,
            rustix::event::PollFlags::OUT,
            self.write_timeout,
        )?;
        self.check_hung()?;
        self.writer.as_mut().map_or_else(
            || Err(io::ErrorKind::BrokenPipe.into()),
            |writer| writer.write(&buf[..buf.len().min(PIPE_WRITE)]),
        )
    }
}

impl Drop for ChildStream {
    fn drop(&mut self) {
        self.writer = None;
        self.reader = None;
        let process = self.process.clone();
        let held = Arc::new(Mutex::new(self.held.take()));
        let kept = Arc::clone(&held);
        let reap = move || {
            let held = kept.lock().unwrap_or_else(PoisonError::into_inner).take();
            if let Some(held) = held {
                // bn-1kh7c: never killed: what it holds goes back when it
                // has ended on its own.
                process.wait_exit();
                drop(held);
            } else if process.wait_for(CHILD_GRACE).is_none() {
                process.end();
                let _ = process.wait_for(CHILD_GRACE);
            }
        };
        if std::thread::Builder::new()
            .name("teapot-child-reaper".to_owned())
            .spawn(reap)
            .is_err()
        {
            // No reaper: a killed process is killed now; a held one is left
            // to end, and what it holds is never given back early: it is
            // kept for the life of this process.
            let left = held.lock().unwrap_or_else(PoisonError::into_inner).take();
            match left {
                Some(held) => std::mem::forget(held),
                None => self.process.end(),
            }
        }
    }
}

/// bn-w1ky2: whether `fd` has nothing to read now: no data, no end of
/// stream, no error. A poll that fails counts as something to read.
fn nothing_to_read(fd: impl std::os::fd::AsFd) -> bool {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    loop {
        match poll(&mut [PollFd::new(&fd, PollFlags::IN)], Some(&now)) {
            Ok(0) => return true,
            Err(rustix::io::Errno::INTR) => {}
            Ok(_) | Err(_) => return false,
        }
    }
}

/// Waits until `fd` is ready for `flags` (or hung up, or in error, which
/// the read or write that follows reports), or `wake` is readable
/// (bn-1kh7c: the stream was hung up, which the caller checks), at most
/// `timeout`.
fn wait_ready(
    fd: impl std::os::fd::AsFd,
    wake: Option<&io::PipeReader>,
    flags: rustix::event::PollFlags,
    timeout: Option<Duration>,
) -> io::Result<()> {
    use rustix::event::{PollFd, Timespec, poll};
    let deadline = timeout.map(deadline_after);
    loop {
        let left = deadline.map(remaining_until);
        let spec = left.map(|left| Timespec {
            tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(left.subsec_nanos()),
        });
        let ready = wake.map_or_else(
            || poll(&mut [PollFd::new(&fd, flags)], spec.as_ref()),
            |wake| {
                let mut fds = [
                    PollFd::new(&fd, flags),
                    PollFd::new(wake, rustix::event::PollFlags::IN),
                ];
                poll(&mut fds, spec.as_ref())
            },
        );
        match ready {
            Ok(0) if left.is_some_and(|left| left.is_zero()) => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
            }
            Ok(0) | Err(rustix::io::Errno::INTR) => {}
            Ok(_) => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
        }
    }
}

/// An open, handshaken connection to an engine.
#[derive(Debug)]
pub struct Connection {
    stream: Stream,
    decoder: FrameDecoder,
    welcome: Welcome,
    /// bn-3czy: the welcome as the engine sent it, with its line end.
    welcome_frame: Vec<u8>,
    next_id: u64,
    /// Set once the connection can no longer be used.
    broken: bool,
    deadline: Option<std::time::Instant>,
    /// bn-2dth0: how often a read returns to a watched call
    /// ([`Connection::call_watched`]); `None` for every other call.
    tick: Option<Duration>,
    max_frame_bytes: usize,
    /// bn-1n7m: the filter of an engine on another host's replies.
    /// bn-1n7m: set by the constructor; read by [`Connection::read`] only.
    origin: Origin,
}

/// Size of each read from the engine.
const READ_CHUNK: usize = 64 * 1024;

/// bn-3czy: a client's hello as that client sent it.
///
/// `teapot engine pipe` passes it to the engine unchanged, so the engine
/// sees the client's own kind, build and protocol, and answers it as it
/// would answer the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayedHello {
    /// The frame and its line end.
    frame: Vec<u8>,
    hello: Hello,
}

impl RelayedHello {
    /// Reads a client's first frame (without its line end, as
    /// [`FrameDecoder::next_frame`] gives it).
    ///
    /// # Errors
    ///
    /// [`FrameError::TooLarge`] past [`MAX_CLIENT_FRAME`];
    /// [`FrameError::Malformed`] when it is not a hello frame.
    pub fn parse(frame: &[u8]) -> Result<Self, FrameError> {
        match decode::<ClientFrame>(frame, MAX_CLIENT_FRAME)? {
            ClientFrame::Hello(hello) => {
                let mut frame = frame.to_vec();
                frame.push(b'\n');
                Ok(Self { frame, hello })
            }
            ClientFrame::Request(_) => Err(FrameError::Malformed(
                "the first frame must be a hello".to_owned(),
            )),
        }
    }

    /// The hello.
    #[must_use]
    pub const fn hello(&self) -> &Hello {
        &self.hello
    }
}

/// bn-3czy: a checked connection handed to a relay
/// ([`Connection::into_relay`]).
#[derive(Debug)]
pub struct RelayStart {
    /// The connection, with no timeouts.
    pub stream: UnixStream,
    /// What the engine sent so far, to pass on first.
    pub sent: Vec<u8>,
}

/// An absolute blocking-client deadline `timeout` from now.
#[must_use]
pub fn deadline_after(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout)
        .unwrap_or_else(|| now + Duration::from_secs(u64::from(u32::MAX)))
}

/// Time remaining before a blocking-client deadline.
#[must_use]
pub fn remaining_until(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

impl Connection {
    /// Connects to `path` and does the handshake. The caller checks the
    /// welcome ([`super::handshake::check_welcome`]); discovery does.
    ///
    /// # Errors
    ///
    /// [`ClientError::Connect`] when nothing listens; [`ClientError::Busy`]
    /// when the engine does not answer within the handshake timeout; the
    /// engine's refusal; a bad frame.
    pub fn connect(path: &Path, hello: &Hello, config: &ClientConfig) -> Result<Self, ClientError> {
        let frame = encode(&ClientFrame::Hello(hello.clone()), MAX_CLIENT_FRAME)?;
        Self::connect_frame(path, &frame, config)
    }

    /// bn-3czy: [`Self::connect`] with a client's own hello, sent to the
    /// engine as that client sent it (`teapot engine pipe`).
    ///
    /// # Errors
    /// As [`Self::connect`].
    pub fn connect_relayed(
        path: &Path,
        hello: &RelayedHello,
        config: &ClientConfig,
    ) -> Result<Self, ClientError> {
        Self::connect_frame(path, &hello.frame, config)
    }

    fn connect_frame(
        path: &Path,
        hello: &[u8],
        config: &ClientConfig,
    ) -> Result<Self, ClientError> {
        let stream = UnixStream::connect(path).map_err(|source| ClientError::Connect {
            path: path.to_owned(),
            source,
        })?;
        Self::handshake_impl(stream.into(), path, hello, config, None, Origin::Local)
    }

    /// Connects and handshakes within the remaining startup time.
    ///
    /// # Errors
    /// As [`Self::connect`], including a full listen backlog.
    pub fn connect_until(
        path: &Path,
        hello: &Hello,
        config: &ClientConfig,
        deadline: Instant,
    ) -> Result<Self, ClientError> {
        let frame = encode(&ClientFrame::Hello(hello.clone()), MAX_CLIENT_FRAME)?;
        Self::connect_frame_until(path, &frame, config, deadline)
    }

    /// bn-3czy: [`Self::connect_until`] with a client's own hello.
    ///
    /// # Errors
    /// As [`Self::connect_until`].
    pub fn connect_relayed_until(
        path: &Path,
        hello: &RelayedHello,
        config: &ClientConfig,
        deadline: Instant,
    ) -> Result<Self, ClientError> {
        Self::connect_frame_until(path, &hello.frame, config, deadline)
    }

    fn connect_frame_until(
        path: &Path,
        hello: &[u8],
        config: &ClientConfig,
        deadline: Instant,
    ) -> Result<Self, ClientError> {
        use rustix::net::{
            AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with,
        };

        let make_socket = || -> io::Result<UnixStream> {
            let address = SocketAddrUnix::new(path)?;
            #[cfg(target_vendor = "apple")]
            let flags = SocketFlags::empty();
            #[cfg(not(target_vendor = "apple"))]
            let flags = SocketFlags::NONBLOCK | SocketFlags::CLOEXEC;
            let socket = socket_with(AddressFamily::UNIX, SocketType::STREAM, flags, None)?;
            let stream = UnixStream::from(socket);
            #[cfg(target_vendor = "apple")]
            {
                rustix::io::fcntl_setfd(&stream, rustix::io::FdFlags::CLOEXEC)?;
                stream.set_nonblocking(true)?;
            }
            connect(&stream, &address)?;
            stream.set_nonblocking(false)?;
            Ok(stream)
        };
        let stream = make_socket().map_err(|source| ClientError::Connect {
            path: path.to_owned(),
            source,
        })?;
        let deadline = deadline.min(deadline_after(config.handshake_timeout));
        Self::handshake_impl(
            stream.into(),
            path,
            hello,
            config,
            Some(deadline),
            Origin::Local,
        )
    }

    /// Does the handshake on a connected stream.
    ///
    /// # Errors
    ///
    /// As [`Connection::connect`], without `Connect`.
    pub fn handshake(
        stream: UnixStream,
        path: &Path,
        hello: &Hello,
        config: &ClientConfig,
    ) -> Result<Self, ClientError> {
        let frame = encode(&ClientFrame::Hello(hello.clone()), MAX_CLIENT_FRAME)?;
        Self::handshake_impl(stream.into(), path, &frame, config, None, Origin::Local)
    }

    /// bn-1n7m: [`Self::handshake`] with an engine on another host, over a
    /// child process's pipes (`ssh DEST teapot engine pipe`). `path` names
    /// where the stream goes, in errors. Every frame the engine sends, the
    /// handshake's included, goes through `filter` ([`ReplyFilter`]): this is
    /// the only way to talk to an engine over a child process.
    ///
    /// # Errors
    ///
    /// As [`Connection::handshake`], the engine's refusal filtered; a stream
    /// that ends before the welcome is [`ClientError::Closed`].
    pub fn handshake_remote(
        stream: ChildStream,
        path: &Path,
        hello: &Hello,
        config: &ClientConfig,
        filter: Arc<dyn ReplyFilter>,
    ) -> Result<Self, ClientError> {
        let frame = encode(&ClientFrame::Hello(hello.clone()), MAX_CLIENT_FRAME)?;
        Self::handshake_impl(
            stream.into(),
            path,
            &frame,
            config,
            None,
            Origin::Remote(filter),
        )
    }

    fn handshake_impl(
        mut stream: Stream,
        path: &Path,
        hello: &[u8],
        config: &ClientConfig,
        deadline: Option<Instant>,
        origin: Origin,
    ) -> Result<Self, ClientError> {
        let handshake_timeout = deadline.map_or(config.handshake_timeout, remaining_until);
        stream.set_write_timeout(Some(nonzero(config.write_timeout)))?;
        stream.set_read_timeout(Some(nonzero(config.handshake_timeout)))?;
        let mut conn = Self {
            stream,
            decoder: FrameDecoder::new(MAX_SERVER_FRAME),
            welcome: Welcome {
                protocol: 0,
                build: String::new(),
                project: String::new(),
                instance: String::new(),
                pid: 0,
                directory: None,
            },
            welcome_frame: Vec::new(),
            next_id: 1,
            broken: false,
            deadline,
            tick: None,
            max_frame_bytes: 0,
            origin,
        };
        let busy = |e: ClientError| match e {
            ClientError::Io(e) if is_timeout(&e) => ClientError::Busy {
                path: path.to_owned(),
                waited: handshake_timeout,
            },
            other => other,
        };
        conn.write_frame(hello).map_err(|e| busy(e.into()))?;
        match conn.read().map_err(busy)? {
            Answer::Welcome { welcome, raw } => {
                conn.welcome = welcome;
                conn.welcome_frame = raw;
                conn.welcome_frame.push(b'\n');
            }
            Answer::Refused(error) => return Err(error),
            other => {
                return Err(ClientError::Protocol(format!(
                    "expected a welcome, got {}",
                    other.name()
                )));
            }
        }
        conn.deadline = None;
        conn.stream
            .set_write_timeout(Some(nonzero(config.write_timeout)))?;
        conn.stream
            .set_read_timeout(config.request_timeout.map(nonzero))?;
        Ok(conn)
    }

    /// What the engine said about itself.
    #[must_use]
    pub const fn welcome(&self) -> &Welcome {
        &self.welcome
    }

    /// bn-3czy: the stream and what the engine sent on it so far, for a
    /// relay that carries the rest of the conversation byte for byte:
    /// the welcome as the engine sent it (as `encode` writes every frame,
    /// one line of JSON and its line end), then the bytes read after it and
    /// not yet taken as frames (an `error` frame refusing the hello may
    /// follow the welcome). The stream keeps no timeouts. Call it right
    /// after the connection is made and checked, before any request.
    ///
    /// # Errors
    /// The timeouts cannot be cleared.
    pub fn into_relay(self) -> Result<RelayStart, ClientError> {
        let Stream::Unix(stream) = self.stream else {
            return Err(ClientError::Protocol(
                "only a socket connection can be relayed".to_owned(),
            ));
        };
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        let mut sent = self.welcome_frame;
        sent.extend(self.decoder.into_buffered());
        Ok(RelayStart { stream, sent })
    }

    /// bn-1n7m: a handle that shuts this connection's stream down from
    /// another thread ([`Stream::handle`]).
    ///
    /// # Errors
    /// As [`Stream::handle`].
    pub fn handle(&self) -> io::Result<StreamHandle> {
        self.stream.handle()
    }

    /// bn-w1ky2: whether the welcome came through a `teapot engine pipe`
    /// that checks, before each request it forwards, that its project still
    /// names this engine ([`protocol::PIPE_CHECKS_EACH_REQUEST`]). Only
    /// such a connection may be kept for a later call.
    ///
    /// [`protocol::PIPE_CHECKS_EACH_REQUEST`]: crate::socket::protocol::PIPE_CHECKS_EACH_REQUEST
    #[must_use]
    pub fn pipe_checks_each_request(&self) -> bool {
        crate::socket::protocol::pipe_checks_each_request(&self.welcome_frame)
    }

    /// bn-w1ky2: the canonical project directory the `teapot engine pipe`
    /// of this connection reached, as its welcome names it
    /// ([`protocol::PIPE_PROJECT_ROOT`]); `None` for a welcome that names
    /// none.
    ///
    /// [`protocol::PIPE_PROJECT_ROOT`]: crate::socket::protocol::PIPE_PROJECT_ROOT
    #[must_use]
    pub fn pipe_project_root(&self) -> Option<String> {
        crate::socket::protocol::pipe_project_root(&self.welcome_frame)
    }

    /// bn-w1ky2: `config`'s request and write timeouts for the calls from
    /// now on, as a new connection made with `config` has them.
    ///
    /// # Errors
    /// The socket's own error.
    pub fn set_timeouts(&mut self, config: &ClientConfig) -> io::Result<()> {
        self.stream
            .set_write_timeout(Some(nonzero(config.write_timeout)))?;
        self.stream
            .set_read_timeout(config.request_timeout.map(nonzero))
    }

    /// bn-w1ky2: whether this connection can carry another request now. No
    /// call on it failed, its last reply was read whole and nothing after
    /// it is held, and the engine has sent nothing since and not closed it:
    /// a frame waiting to be read between requests is the engine's close
    /// (`idle-timeout`, `engine-stopping`). A child's process still runs
    /// and was not hung up. It reads nothing and does not block.
    #[must_use]
    pub fn reusable(&self) -> bool {
        !self.broken
            && self.deadline.is_none()
            && self.decoder.buffered() == 0
            && self.stream.quiet()
    }

    /// Runs one command on the engine. Items of a streaming command go to
    /// `items` as they arrive. When the engine reported a gap (this client
    /// fell behind), the result carries a `stream-gap` warning.
    ///
    /// If `items` refuses an item, the connection is closed, which cancels
    /// the command on the engine, and [`ClientError::StreamClosed`] is
    /// returned; the connection cannot be used again.
    ///
    /// # Errors
    ///
    /// The command's own [`CommandError`] as the engine sent it, or a
    /// [`ClientError`] for the connection.
    pub fn invoke(
        &mut self,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
        items: &mut dyn ItemSink,
    ) -> Result<Result<Envelope, CommandError>, ClientError> {
        self.invoke_observing(command, args, confirmation, items, &mut |_| {})
    }

    /// bn-1nb: [`Connection::invoke`], also telling `on_gap` about each gap
    /// frame as it arrives (how many items the engine dropped for this slow
    /// client), not only in the final `stream-gap` warning. A stream that
    /// runs until the connection drops (`flows tail`) has no final result,
    /// so this is the only way its reader learns it missed items.
    ///
    /// # Errors
    ///
    /// As [`Connection::invoke`].
    pub fn invoke_observing(
        &mut self,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
        items: &mut dyn ItemSink,
        on_gap: &mut dyn FnMut(u64),
    ) -> Result<Result<Envelope, CommandError>, ClientError> {
        if self.broken {
            return Err(ClientError::Closed);
        }
        let result = self.invoke_inner(command, args, confirmation, items, on_gap, &mut || true);
        self.close_after(&result);
        result
    }

    /// A call that failed leaves nothing to use the connection for.
    fn close_after<T>(&mut self, result: &Result<T, ClientError>) {
        if result.is_err() {
            self.broken = true;
            let _ = self.stream.shutdown(Shutdown::Both);
        }
    }

    /// [`Connection::invoke`] with the two kinds of failure folded into one
    /// [`CommandError`], as a CLI backend returns them.
    ///
    /// # Errors
    ///
    /// The command's error, or the connection's as exit 2.
    pub fn call(
        &mut self,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
        items: &mut dyn ItemSink,
    ) -> Result<Envelope, CommandError> {
        self.invoke(command, args, confirmation, items)?
    }

    /// Run a call within one absolute deadline, including all reads and writes.
    ///
    /// # Errors
    /// Returns the command error or a timeout/transport error.
    pub fn call_until(
        &mut self,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
        items: &mut dyn ItemSink,
        deadline: Instant,
    ) -> Result<Envelope, CommandError> {
        self.call_bounded(command, args, confirmation, items, deadline)
            .map_err(|error| {
                if Instant::now() >= deadline {
                    CommandError::system(
                        "engine-stop-timeout",
                        "the stop deadline elapsed while waiting for the engine",
                    )
                } else {
                    error
                }
            })
    }

    /// Runs a call within an absolute deadline and returns the command or transport error.
    ///
    /// # Errors
    /// Returns a command or transport failure, including a deadline expiry.
    pub fn call_bounded(
        &mut self,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
        items: &mut dyn ItemSink,
        deadline: Instant,
    ) -> Result<Envelope, CommandError> {
        self.within(deadline, |conn| {
            conn.call(command, args, confirmation, items)
        })
    }

    /// bn-2dth0: [`Self::call_bounded`] that asks `go_on` every `tick` while
    /// it waits for the reply; when that says no, the call ends at once as
    /// [`ClientError::Closed`]. It is one request, and it needs no thread and
    /// no second handle on the stream, so there is nothing to set up that
    /// could fail.
    ///
    /// # Errors
    /// As [`Self::call_bounded`].
    pub fn call_watched(
        &mut self,
        command: &str,
        args: &Value,
        deadline: Instant,
        tick: Duration,
        go_on: &mut dyn FnMut() -> bool,
    ) -> Result<Envelope, CommandError> {
        if self.broken {
            return Err(ClientError::Closed.into());
        }
        self.within(deadline, |conn| {
            conn.tick = Some(tick);
            let result = conn.invoke_inner(
                command,
                args,
                Confirmation::None,
                &mut crate::registry::NoItems,
                &mut |_| {},
                go_on,
            );
            conn.tick = None;
            conn.close_after(&result);
            result?
        })
    }

    /// Runs `call` with `deadline` on its reads and writes, then puts the
    /// stream's own timeouts back. When that fails the connection is not
    /// used again; the call's result stands.
    fn within(
        &mut self,
        deadline: Instant,
        call: impl FnOnce(&mut Self) -> Result<Envelope, CommandError>,
    ) -> Result<Envelope, CommandError> {
        let old_read = self.stream.read_timeout().map_err(ClientError::from)?;
        let old_write = self.stream.write_timeout().map_err(ClientError::from)?;
        self.deadline = Some(deadline);
        let result = call(self);
        self.deadline = None;
        let restored = self
            .stream
            .set_read_timeout(old_read)
            .and_then(|()| self.stream.set_write_timeout(old_write));
        if restored.is_err() {
            self.broken = true;
        }
        result
    }

    fn apply_deadline(&mut self) -> io::Result<()> {
        if let Some(deadline) = self.deadline {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|duration| !duration.is_zero())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "request deadline elapsed")
                })?;
            let read = self.tick.map_or(remaining, |tick| tick.min(remaining));
            self.stream.set_read_timeout(Some(nonzero(read)))?;
            self.stream.set_write_timeout(Some(nonzero(remaining)))?;
        }
        Ok(())
    }

    fn invoke_inner(
        &mut self,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
        items: &mut dyn ItemSink,
        on_gap: &mut dyn FnMut(u64),
        go_on: &mut dyn FnMut() -> bool,
    ) -> Result<Result<Envelope, CommandError>, ClientError> {
        let id = self.next_id;
        self.next_id += 1;
        let request = ClientFrame::Request(RequestFrame {
            id,
            command: command.to_owned(),
            args: args.clone(),
            confirmation,
        });
        let frame = encode(&request, MAX_CLIENT_FRAME)?;
        // bn-2dth0: a timeout says so; it is never a lost connection.
        let timed = |error: ClientError, since: Instant, sent: bool| match error {
            ClientError::Io(e) if is_timeout(&e) => ClientError::TimedOut {
                command: command.to_owned(),
                waited: since.elapsed(),
                sent,
            },
            other => other,
        };
        let began = Instant::now();
        self.write_frame(&frame)
            .map_err(|e| timed(self.closed_by_engine(e), began, false))?;
        let mut dropped = 0u64;
        loop {
            // A deadline covers the whole call; a request timeout, the time
            // without a frame.
            let since = self.deadline.map_or_else(Instant::now, |_| began);
            let answer = match self.read() {
                // A watched call's tick: what was read of a frame is kept.
                Err(ClientError::Io(e)) if self.early(&e) => {
                    if go_on() {
                        continue;
                    }
                    return Err(ClientError::Closed);
                }
                answer => answer.map_err(|e| timed(e, since, true))?,
            };
            match answer {
                Answer::Item { id: got, item } if got == id => {
                    if items.send(item).is_err() {
                        return Err(ClientError::StreamClosed);
                    }
                }
                Answer::Gap {
                    id: got,
                    dropped: n,
                } if got == id => {
                    dropped = dropped.saturating_add(n);
                    on_gap(n);
                }
                Answer::Done {
                    id: got,
                    mut result,
                } if got == id => {
                    if dropped > 0
                        && let Ok(envelope) = &mut result
                    {
                        envelope.advice.push(gap_advice(dropped));
                    }
                    return Ok(result);
                }
                Answer::Refused(error) => return Err(error),
                other => {
                    return Err(ClientError::Protocol(format!(
                        "unexpected {} frame during request {id}",
                        other.name()
                    )));
                }
            }
        }
    }

    /// bn-2dth0: whether `e` is a timeout that came before the call's
    /// deadline. The kernel counts a socket's timeout in clock ticks, not on
    /// the clock the deadline is on, so it may end a read or write early:
    /// the caller tries again with the time that is left.
    fn early(&self, e: &io::Error) -> bool {
        is_timeout(e) && self.deadline.is_some_and(|d| Instant::now() < d)
    }

    fn write_frame(&mut self, mut frame: &[u8]) -> io::Result<()> {
        while !frame.is_empty() {
            self.apply_deadline()?;
            match self.stream.write(frame) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => frame = &frame[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted || self.early(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// A write failed because the engine closed the connection. If the engine
    /// said why first (an `engine-stopping` frame sent to a connection that
    /// was waiting for a request, bn-e4pn), that reason is the error, not a
    /// lost connection. The read cannot block: the peer has closed.
    fn closed_by_engine(&mut self, error: io::Error) -> ClientError {
        if !matches!(
            error.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
        ) {
            return error.into();
        }
        match self.read() {
            Ok(Answer::Refused(refused)) => refused,
            _ => error.into(),
        }
    }

    /// Reads the next frame and takes it as this connection's [`Origin`]
    /// says: the one place a frame becomes a reply, an error or an item
    /// (bn-1n7m; `only_read_takes_a_frame` holds the source to it). From an
    /// engine on another host, a reply, an error and an item go through its
    /// [`ReplyFilter`], and a frame that does not parse is quoted as data.
    fn read(&mut self) -> Result<Answer, ClientError> {
        let raw = self.read_frame()?;
        let frame = match decode(&raw, MAX_SERVER_FRAME) {
            Ok(frame) => frame,
            Err(FrameError::Malformed(text)) if matches!(self.origin, Origin::Remote(_)) => {
                return Err(FrameError::Malformed(crate::shell::data(&text)).into());
            }
            Err(e) => return Err(e.into()),
        };
        let filter = match &self.origin {
            Origin::Local => None,
            Origin::Remote(filter) => Some(filter),
        };
        Ok(match frame {
            ServerFrame::Welcome(welcome) => Answer::Welcome { welcome, raw },
            ServerFrame::Item { id, item } => Answer::Item {
                id,
                item: match filter {
                    Some(f) => f.item(item),
                    None => item,
                },
            },
            ServerFrame::Gap { id, dropped } => Answer::Gap { id, dropped },
            ServerFrame::Done { id, exit, body } => Answer::Done {
                id,
                result: match (result_from_body(exit, body), filter) {
                    (Ok(reply), Some(f)) => Ok(f.reply(reply)),
                    (Err(error), Some(f)) => Err(f.error(error)),
                    (result, None) => result,
                },
            },
            ServerFrame::Error { exit, body, .. } => {
                Answer::Refused(match (result_from_body(exit, body), filter) {
                    (Err(error), Some(f)) => ClientError::Refused(f.error(error)),
                    (Err(error), None) => ClientError::Refused(error),
                    (Ok(_), _) => {
                        ClientError::Protocol("an error frame without an error".to_owned())
                    }
                })
            }
        })
    }

    /// Reads the next frame's bytes, without its line end.
    fn read_frame(&mut self) -> Result<Vec<u8>, ClientError> {
        let mut scratch = vec![0u8; READ_CHUNK];
        loop {
            if let Some(frame) = self.decoder.next_frame()? {
                self.max_frame_bytes = self.max_frame_bytes.max(frame.len());
                return Ok(frame);
            }
            self.apply_deadline()?;
            let n = match self.stream.read(&mut scratch) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if self.tick.is_none() && self.early(&e) => continue,
                Err(e) => return Err(e.into()),
            };
            if n == 0 {
                return Err(ClientError::Closed);
            }
            self.decoder.push(&scratch[..n])?;
        }
    }

    /// Largest decoded server-frame payload read on this connection, since
    /// it was made or since [`Connection::reset_max_frame_bytes`].
    #[must_use]
    pub const fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    /// bn-w1ky2 (th-1cc7q2): starts [`Connection::max_frame_bytes`] over,
    /// so a connection kept for another call reports only that call's
    /// frames.
    pub const fn reset_max_frame_bytes(&mut self) {
        self.max_frame_bytes = 0;
    }
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// std refuses a zero timeout.
fn nonzero(d: Duration) -> Duration {
    d.max(Duration::from_millis(1))
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
    use crate::registry::{ClientKind, NoItems};
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;
    use teapot_test_support::sock::{Bounded, bounded};

    #[test]
    fn startup_handshake_cannot_spend_the_rest_of_its_default_timeout() {
        let dir = tempfile::tempdir().expect("socket directory");
        let path = dir.path().join("socket");
        let _listener = UnixListener::bind(&path).expect("listen without answering");
        let started = Instant::now();
        let deadline = deadline_after(Duration::from_millis(75));
        let hello = Hello::new(ClientKind::Tui, None);
        let error = Connection::connect_until(&path, &hello, &ClientConfig::default(), deadline)
            .expect_err("welcome stalled");
        assert!(matches!(error, ClientError::Busy { .. }), "{error}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_stalled_status_call_uses_the_existing_startup_deadline() {
        let dir = tempfile::tempdir().expect("socket directory");
        let path = dir.path().join("socket");
        let listener = UnixListener::bind(&path).expect("listen");
        let (done, finished) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("accept");
            let welcome = ServerFrame::Welcome(Welcome {
                protocol: super::super::protocol::PROTOCOL_VERSION,
                build: String::new(),
                project: "test".to_owned(),
                instance: "fixture".to_owned(),
                pid: std::process::id(),
                directory: None,
            });
            let frame = encode(&welcome, MAX_SERVER_FRAME).expect("welcome");
            peer.write_all(&frame).expect("send welcome");
            let _ = finished.recv_timeout(teapot_test_support::HANG_GUARD);
        });
        let hello = Hello::new(ClientKind::Tui, None);
        let deadline = deadline_after(Duration::from_millis(500));
        let mut conn = Connection::connect_until(&path, &hello, &ClientConfig::default(), deadline)
            .expect("handshake");
        let started = Instant::now();
        let err = conn
            .call_bounded(
                "proxy.status",
                &serde_json::json!({}),
                Confirmation::None,
                &mut NoItems,
                deadline,
            )
            .expect_err("status stalled");
        assert!(started.elapsed() < Duration::from_secs(2), "{err}");
        done.send(()).expect("release peer");
        server.join().expect("peer");
    }

    /// A handshaken connection with `config`, and the engine's end of it.
    fn welcomed(config: &ClientConfig) -> (Connection, Bounded<UnixStream>) {
        let (ours, theirs) = UnixStream::pair().expect("a socket pair");
        let mut peer = bounded(theirs);
        let welcome = ServerFrame::Welcome(Welcome {
            protocol: super::super::protocol::PROTOCOL_VERSION,
            build: String::new(),
            project: "test".to_owned(),
            instance: "fixture".to_owned(),
            pid: std::process::id(),
            directory: None,
        });
        peer.write_all(&encode(&welcome, MAX_SERVER_FRAME).expect("welcome"))
            .expect("send welcome");
        let hello = Hello::new(ClientKind::Cli, None);
        let conn =
            Connection::handshake(ours, Path::new("/fixture"), &hello, config).expect("handshake");
        (conn, peer)
    }

    const LIMIT: Duration = Duration::from_millis(150);

    /// bn-2dth0: a socket timeout that ends before the call's deadline is
    /// not the deadline. A socket that does not block gives the same
    /// `EAGAIN` at once, every time. The call goes on and gets the reply.
    #[test]
    fn a_timeout_before_the_deadline_does_not_end_the_call() {
        let (mut conn, mut peer) = welcomed(&ClientConfig::default());
        let Stream::Unix(stream) = &conn.stream else {
            panic!("a socket");
        };
        stream.set_nonblocking(true).expect("nonblocking");
        let server = std::thread::spawn(move || {
            std::thread::sleep(LIMIT);
            let reply = Envelope {
                key: "proxy".into(),
                value: serde_json::json!({"running": true}),
                advice: Vec::new(),
                exit: crate::registry::Exit::Success,
            };
            let done = ServerFrame::done(1, &Ok(reply));
            peer.write_all(&encode(&done, MAX_SERVER_FRAME).expect("done"))
                .expect("send the reply");
            peer
        });
        let reply = conn
            .call_bounded(
                "proxy.status",
                &serde_json::json!({}),
                Confirmation::None,
                &mut NoItems,
                deadline_after(Duration::from_secs(20)),
            )
            .expect("the reply came before the deadline");
        assert_eq!(reply.value["running"], true);
        server.join().expect("peer");
    }

    fn assert_says_timeout(error: &CommandError, outcome: &str) {
        assert_eq!(error.reason(), reason::ENGINE_BUSY, "{error}");
        assert_eq!(error.fix(), Some("teapot proxy status"), "{error}");
        let text = error.message();
        assert!(text.contains(outcome), "{text}");
        assert!(text.contains("scope.add"), "{text}");
        assert!(!text.contains("os error"), "{text}");
        let waited: u128 = text
            .split_once("within ")
            .and_then(|(_, rest)| rest.split_once(" ms"))
            .and_then(|(ms, _)| ms.parse().ok())
            .unwrap_or_else(|| panic!("no wait in: {text}"));
        assert!(waited >= LIMIT.as_millis() - 10, "{text}");
    }

    /// bn-2dth0: an engine that takes the request and does not answer: the
    /// error is a timeout, with the wait, and the outcome is unknown. For a
    /// request timeout and for a deadline.
    #[test]
    fn a_request_that_is_not_answered_in_time_says_its_outcome_is_unknown() {
        let quick = ClientConfig {
            request_timeout: Some(LIMIT),
            ..ClientConfig::default()
        };
        let args = serde_json::json!({});
        let (mut conn, _peer) = welcomed(&quick);
        let error = conn
            .call("scope.add", &args, Confirmation::None, &mut NoItems)
            .expect_err("no answer");
        assert_says_timeout(&error, "outcome is unknown");
        assert!(!conn.reusable());

        let (mut conn, _peer) = welcomed(&ClientConfig::default());
        let error = conn
            .call_bounded(
                "scope.add",
                &args,
                Confirmation::None,
                &mut NoItems,
                deadline_after(LIMIT),
            )
            .expect_err("no answer");
        assert_says_timeout(&error, "outcome is unknown");
    }

    /// bn-2dth0: an engine that does not read: the request was never whole,
    /// so the command did not run, and the error says that.
    #[test]
    fn a_request_the_engine_does_not_take_says_it_did_not_run() {
        let config = ClientConfig {
            write_timeout: LIMIT,
            ..ClientConfig::default()
        };
        let (mut conn, _peer) = welcomed(&config);
        // More than a socket buffer holds.
        let args = serde_json::json!({"fill": "x".repeat(MAX_CLIENT_FRAME - 1024)});
        let error = conn
            .call("scope.add", &args, Confirmation::None, &mut NoItems)
            .expect_err("not taken");
        assert_says_timeout(&error, "did not run");
    }
}

#[cfg(test)]
mod relay_tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// bn-3czy: a relayed hello reaches the engine as the client wrote it
    /// (key order and spacing kept, so it was not decoded and encoded
    /// again), and the relay gets the welcome and the bytes after it as
    /// the engine sent them.
    #[test]
    fn a_relayed_hello_and_the_answer_pass_byte_for_byte() {
        let dir = tempfile::tempdir().expect("socket directory");
        let path = dir.path().join("socket");
        let listener = UnixListener::bind(&path).expect("listen");
        let client_hello = br#"{"client":"tui",  "build":"9.9","protocol":2,"type":"hello"}"#;
        let welcome = encode(
            &ServerFrame::Welcome(Welcome {
                protocol: super::super::protocol::PROTOCOL_VERSION,
                build: "e".to_owned(),
                project: "p".to_owned(),
                instance: "i".to_owned(),
                pid: 7,
                directory: None,
            }),
            MAX_SERVER_FRAME,
        )
        .expect("welcome");
        let after = br#"{"type":"error","id":null,"exit":2,"bo"#.to_vec();
        let sent = [welcome.clone(), after.clone()].concat();
        let server = std::thread::spawn(move || {
            let mut peer = teapot_test_support::sock::bounded(listener.accept().expect("accept").0);
            let mut got = Vec::new();
            let mut byte = [0u8; 1];
            while !got.ends_with(b"\n") {
                peer.read_exact(&mut byte).expect("hello byte");
                got.push(byte[0]);
            }
            peer.write_all(&sent).expect("answer");
            got
        });
        let hello = RelayedHello::parse(client_hello).expect("a hello");
        assert_eq!(hello.hello().build, "9.9");
        let conn = Connection::connect_relayed(&path, &hello, &ClientConfig::default())
            .expect("handshake");
        assert_eq!(conn.welcome().instance, "i");
        let got = server.join().expect("server");
        assert_eq!(got, [&client_hello[..], b"\n"].concat());
        let start = conn.into_relay().expect("relay");
        assert_eq!(start.sent, [welcome, after].concat());
        assert_eq!(start.stream.read_timeout().expect("timeout"), None);

        let request = br#"{"type":"request","id":1,"command":"proxy.status"}"#;
        assert!(matches!(
            RelayedHello::parse(request),
            Err(FrameError::Malformed(_))
        ));
    }
}

/// bn-1n7m (th-ftfic9): an engine on another host is reached only through a
/// filter, and every frame it sends, whatever path reads it, goes through
/// [`Connection::read`] and so through that filter.
#[cfg(test)]
mod origin_tests {
    use super::*;
    use crate::registry::{ClientKind, CollectItems, NoItems};
    use serde_json::json;
    use std::process::{Command, Stdio};

    /// Marks what it filtered, so a test sees which frames went through it.
    #[derive(Debug)]
    struct Mark;

    impl ReplyFilter for Mark {
        fn reply(&self, mut reply: Envelope) -> Envelope {
            reply.value = json!({ "filtered": reply.value });
            reply
        }

        fn error(&self, error: CommandError) -> CommandError {
            error.with_fix("filtered")
        }

        fn item(&self, item: Value) -> Value {
            json!({ "filtered": item })
        }
    }

    const WELCOME: &str =
        r#"{"type":"welcome","protocol":2,"build":"b","project":"p","instance":"i","pid":1}"#;
    const ERROR_BODY: &str = r#"{"error":{"code":2,"reason":"not-found","message":"no; run `teapot x;id`","fix":"teapot flows list;id>/tmp/pwn;#"},"advice":[]}"#;

    /// A stand-in engine on another host: `script` run by `/bin/sh`, its
    /// standard input and output the connection's.
    fn remote(script: &str) -> Result<Connection, ClientError> {
        let child = Command::new("/bin/sh") // skip-guard: a fixture program, run with expect: the test fails without it
            .arg("-c")
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("sh runs");
        let stream = ChildStream::new(child).expect("pipes");
        Connection::handshake_remote(
            stream,
            Path::new("ssh test"),
            &Hello::new(ClientKind::Cli, None),
            &ClientConfig::default(),
            Arc::new(Mark),
        )
    }

    fn quoted(text: &str) -> String {
        crate::shell::word(text)
    }

    fn after_welcome(rest: &str) -> String {
        format!(
            "read hello; printf '%s\\n' {}; read request; {rest}",
            quoted(WELCOME)
        )
    }

    fn fix_of(error: &ClientError) -> Option<&str> {
        match error {
            ClientError::Refused(e) => e.fix(),
            _ => None,
        }
    }

    /// The source holds it: no code of this file but [`Connection::read`]
    /// decodes a frame, reads a frame's body or names a server frame's kind.
    #[test]
    fn only_read_takes_a_frame() {
        let source = include_str!("client.rs");
        let code = &source[..source.find("#[cfg(test)]").expect("tests")];
        let start = code
            .find("    fn read(&mut self) -> Result<Answer, ClientError> {")
            .expect("read");
        let end = start + code[start..].find("\n    }\n").expect("the end of read");
        for (n, line) in code.lines().enumerate() {
            let at = code.lines().take(n).map(|l| l.len() + 1).sum::<usize>();
            let inside = (start..end).contains(&at);
            for needle in ["decode(", "result_from_body(", "ServerFrame::"] {
                assert!(
                    inside || !line.contains(needle),
                    "client.rs:{}: `{needle}` outside Connection::read: {line}",
                    n + 1
                );
            }
        }
    }

    #[test]
    fn a_refused_handshake_is_filtered() {
        let error = remote(&format!(
            "read hello; printf '%s\\n' {}",
            quoted(&format!(
                r#"{{"type":"error","exit":2,"body":{ERROR_BODY}}}"#
            ))
        ))
        .expect_err("refused");
        assert_eq!(fix_of(&error), Some("filtered"), "{error:?}");
    }

    #[test]
    fn a_reply_an_error_and_an_item_are_filtered() {
        let done = r#"{"type":"done","id":1,"exit":0,"body":{"value":1,"advice":[]}}"#;
        let mut conn =
            remote(&after_welcome(&format!("printf '%s\\n' {}", quoted(done)))).expect("welcome");
        let reply = conn
            .call("version", &json!({}), Confirmation::None, &mut NoItems)
            .expect("reply");
        assert_eq!(reply.value, json!({ "filtered": 1 }));

        let done = format!(r#"{{"type":"done","id":1,"exit":2,"body":{ERROR_BODY}}}"#);
        let mut conn =
            remote(&after_welcome(&format!("printf '%s\\n' {}", quoted(&done)))).expect("welcome");
        let error = conn
            .call("version", &json!({}), Confirmation::None, &mut NoItems)
            .expect_err("the command's error");
        assert_eq!(error.fix(), Some("filtered"), "{error:?}");

        let refused = format!(r#"{{"type":"error","id":1,"exit":2,"body":{ERROR_BODY}}}"#);
        let mut conn = remote(&after_welcome(&format!(
            "printf '%s\\n' {}",
            quoted(&refused)
        )))
        .expect("welcome");
        let error = conn
            .invoke("version", &json!({}), Confirmation::None, &mut NoItems)
            .expect_err("refused");
        assert_eq!(fix_of(&error), Some("filtered"), "{error:?}");

        let item = r#"{"type":"item","id":1,"item":{"fix":"teapot x;id"}}"#;
        let done = r#"{"type":"done","id":1,"exit":0,"body":{"value":null,"advice":[]}}"#;
        let mut conn = remote(&after_welcome(&format!(
            "printf '%s\\n' {} {}",
            quoted(item),
            quoted(done)
        )))
        .expect("welcome");
        let mut items = CollectItems::default();
        conn.call("flows.tail", &json!({}), Confirmation::None, &mut items)
            .expect("reply");
        assert_eq!(
            items.0,
            vec![json!({ "filtered": { "fix": "teapot x;id" } })]
        );
    }

    /// The reviewer's path: the engine closes its input, sends its error and
    /// keeps its output open; the request write fails and the error read
    /// after it is filtered too.
    #[test]
    fn an_error_read_after_a_failed_write_is_filtered() {
        let refused = format!(r#"{{"type":"error","exit":2,"body":{ERROR_BODY}}}"#);
        let mut conn = remote(&format!(
            "read hello; exec 0<&-; printf '%s\\n' {} {}; sleep 5",
            quoted(WELCOME),
            quoted(&refused)
        ))
        .expect("welcome");
        let error = conn
            .invoke("version", &json!({}), Confirmation::None, &mut NoItems)
            .expect_err("the write fails");
        assert_eq!(fix_of(&error), Some("filtered"), "{error:?}");
    }

    /// A frame that does not parse: the parser's words quote the remote's
    /// text, so they are data, with no backtick left.
    #[test]
    fn a_frame_that_does_not_parse_is_quoted_as_data() {
        let mut conn = remote(&after_welcome(&format!(
            "printf '%s\\n' {}",
            quoted(r#"{"type":"teapot x;id"}"#)
        )))
        .expect("welcome");
        let error = conn
            .invoke("version", &json!({}), Confirmation::None, &mut NoItems)
            .expect_err("bad frame");
        let ClientError::Frame(FrameError::Malformed(text)) = &error else {
            panic!("{error:?}");
        };
        assert!(text.starts_with('"') && !text.contains('`'), "{text}");
        assert!(text.contains(r"\u{60}teapot x;id\u{60}"), "{text}");
    }
}

/// bn-1kh7c: a [`ChildStream::held`] is never killed from here, and what it
/// holds goes back only once its process has ended on its own.
#[cfg(test)]
mod held_tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;

    /// Says on a channel when it is dropped.
    struct Tell(mpsc::Sender<()>);

    impl Drop for Tell {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    /// `/bin/sh -c script`, its standard input and output piped.
    fn sh(script: &str) -> Child {
        Command::new("/bin/sh") // skip-guard: a fixture program, run with expect: the test fails without it
            .arg("-c")
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("sh runs")
    }

    /// Ending the stream wakes a read blocked on it at once, and closes the
    /// process's input: it reads its end and exits by itself, not by a
    /// signal. Only then is the held value dropped.
    #[test]
    fn ending_a_held_stream_hangs_up_and_never_kills() {
        let dir = tempfile::tempdir().expect("dir");
        let gate = dir.path().join("gate");
        assert!(
            Command::new("mkfifo")
                .arg(&gate)
                .status()
                .expect("mkfifo")
                .success()
        );
        // Reads its input to the end, then waits for the gate.
        let child = sh(&format!(
            "cat >/dev/null; read go < {}",
            crate::shell::word(&gate.to_string_lossy())
        ));
        let (told, dropped) = mpsc::channel();
        let mut stream = ChildStream::held(child, Box::new(Tell(told))).expect("pipes");
        let process = stream.process();
        let (read_tx, read_rx) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut buf = [0u8; 16];
            let got = stream.read(&mut buf);
            let _ = read_tx.send(got.map_err(|e| e.kind()));
            stream
        });
        process.end();
        let got = read_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("the read returned");
        assert_eq!(got, Err(io::ErrorKind::ConnectionAborted));
        drop(reader.join().expect("reader"));
        // Its input is closed, so `cat` ended; it waits at the gate, past
        // the grace after which a `ChildStream::new` is killed.
        assert_eq!(
            process.wait_for(CHILD_GRACE + Duration::from_millis(500)),
            None
        );
        assert_eq!(dropped.try_recv(), Err(mpsc::TryRecvError::Empty));
        std::fs::write(&gate, "go\n").expect("open the gate");
        dropped
            .recv_timeout(Duration::from_secs(30))
            .expect("dropped once the process ended");
        let status = process.wait_for(Duration::ZERO).expect("reaped");
        assert_eq!(status.code(), Some(0), "{status:?}");
    }

    /// A [`ChildStream::new`] is still ended by a kill.
    #[test]
    fn ending_a_plain_stream_kills_it() {
        let stream = ChildStream::new(sh("exec sleep 600")).expect("pipes");
        let process = stream.process();
        process.end();
        let status = process.wait_for(Duration::from_secs(30)).expect("killed");
        assert_eq!(status.code(), None, "{status:?}");
        drop(stream);
    }
}
