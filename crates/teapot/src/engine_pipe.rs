//! `teapot engine pipe [--project DIR]`: standard input and output joined to
//! the running engine's control socket (bn-3czy, plan 10.4,
//! `notes/m6-5-layout.md`).
//!
//! `teapot --remote` (bn-1n7m) runs `ssh -T -- DEST teapot engine pipe
//! --project DIR` and speaks the control protocol over that process's
//! standard input and output. Authentication and encryption are SSH's; the
//! pipe opens no network port (plan 13).
//!
//! A front-end command, not a registry command: it runs no handler and
//! sends no request of its own. One run:
//!
//! 1. Find the project as every command does. No engine holds its lock: one
//!    error on stderr and exit 2, before standard input is read. The pipe
//!    never starts an engine and never creates or migrates a project.
//! 2. Read the client's first frame from standard input. It must be a
//!    `hello`.
//! 3. Discover the engine with that hello, sent to the engine unchanged
//!    (`find_engine_relayed`): the existing lock, socket directory and
//!    socket checks, and the welcome checked against the project and the
//!    instance in the lock (`check_welcome`). Any failure: one error on
//!    stderr, nothing on stdout, exit 2.
//! 4. Pass the welcome on with fields added (bn-w1ky2):
//!    `"project-root"`, the canonical project directory the pipe reached
//!    (when it is UTF-8), and, only when `--project` was given as an
//!    absolute path, `"pipe-checks-each-request": true`. Then copy both
//!    ways: standard input to the socket on a thread of its own, the
//!    socket to standard output on this one. The engine's bytes go out as
//!    it sent them. The client's are read as frames (at most
//!    `MAX_CLIENT_FRAME` each). With an absolute `--project`, before each
//!    frame goes to the engine the pipe makes steps 1 and 3 again from
//!    that path's words, as a new pipe would, with the client's hello: the
//!    project found again, and the engine discovered for it (its own
//!    connection, closed after). All it finds must be what this pipe
//!    reached: the project directory, the project ID, the socket, the
//!    engine instance and pid. If anything differs, or the discovery
//!    fails, the frame is not sent: the pipe answers it with the error
//!    (`wrong-engine` for a difference; the discovery's own, such as
//!    `engine-not-running`) as an `error` frame for its id, and ends with
//!    exit 2. A relative or absent `--project` names a project only from
//!    where the pipe started, so such a pipe makes no such check and does
//!    not announce one. A client
//!    may send a connection more than one request only because of this
//!    check (`teapot --remote` keeps a connection for later calls only
//!    when the welcome says so). The TUI binds its attach to one project:
//!    an attach is bound to the canonical project root its first session
//!    found; every later session names it absolutely. Each direction blocks while its writer
//!    cannot take more, so a slow reader slows the engine's writes (the
//!    engine drops stream items with a `gap` frame, as for a slow local
//!    client) and nothing queues without bound: the output side holds one
//!    buffer of [`CHUNK`] bytes, the input side one such buffer and one
//!    frame.
//!
//! Ends:
//!
//! - End of standard input: the socket's write side is shut down and the
//!   engine's remaining output is copied until the engine closes, which it
//!   does on end of input (it cancels the request that is running).
//! - The engine closes: the pipe ends, exit 0.
//! - Standard output's reader goes away (`EPIPE`): the pipe ends, exit 0.
//! - A read or write error: `connection-lost` (the socket) or `pipe-io`
//!   (standard input or output), exit 2.
//!
//! The process then exits; the input thread, blocked on standard input,
//! ends with it. The pipe starts no process.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use clap::{Arg, ArgAction, Command};
use teapot_api::registry::{CommandError, Exit, argv};
use teapot_api::socket::client::RelayedHello;
use teapot_api::socket::discovery::DiscoveryConfig;
use teapot_api::socket::protocol::{
    ClientFrame, FrameDecoder, MAX_CLIENT_FRAME, MAX_SERVER_FRAME, ServerFrame, decode, encode,
    pass_welcome_on, reason,
};
use teapot_engine::commands::proxy;
use teapot_store::project::ProjectDir;

use crate::errors;
use crate::globals::{self, Env};
use crate::printed::Printed;

/// The noun.
pub const NOUN: &str = "engine";

/// The verb.
pub const VERB: &str = "pipe";

/// Size of each direction's one buffer.
pub const CHUNK: usize = 64 * 1024;

/// A failed read or write of standard input or output.
const PIPE_IO: &str = "pipe-io";

const SUMMARY: &str = "Connect standard input and output to the running engine";

const HELP: &str = "\
Joins standard input and output to the control socket of the project's \
running engine, for `ssh HOST teapot engine pipe --project DIR` (what \
`teapot --remote` runs). Standard output carries only the engine's frames; \
diagnostics go to standard error.

It finds the engine as every command does: the engine lock, the socket \
directory (mode 0700, yours) and the socket (yours). The client's first \
frame must be its hello. It goes to the engine unchanged, and the engine's \
welcome is checked against the project and the engine instance in the lock \
before the pipe writes anything to standard output or reads past the hello. \
The welcome it passes on names the canonical project directory it reached \
(project-root). With --project given as an absolute path, the welcome also \
says that the pipe checks each request: before it sends each later frame to \
the engine, it finds the project from that path and discovers its engine \
again, as a new pipe would. All it finds (project directory, project ID, \
socket, engine instance) must be what it reached at the start. If not, it \
answers the request with an error frame (wrong-engine, or the discovery's \
error, such as engine-not-running) and ends. It never starts an engine and \
never opens a network port.

End of input closes the socket's write side; the pipe ends when the engine \
closes the connection or the reader of its output goes away.

Exit codes: 0 the engine or the reader closed the stream, 1 usage error, a \
bad first frame, or a frame over the size limit, 2 no engine runs, the \
socket is not safe, the engine is not the one the lock names (at the start \
or before a request), or an I/O error.";

/// The `engine` noun with its `pipe` verb, for help.
#[must_use]
pub fn command() -> Command {
    Command::new(NOUN)
        .about(VERB)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new(VERB)
                .about(SUMMARY)
                .after_help(HELP)
                .override_usage("teapot engine pipe [--project <DIR>]"),
        )
}

/// The command line the pipe takes: `--project`, and `--json` or
/// `--format` for how errors are written.
fn parser() -> Command {
    Command::new("teapot")
        .version(env!("CARGO_PKG_VERSION"))
        .max_term_width(100)
        .subcommand_required(true)
        .arg(
            Arg::new("project")
                .long("project")
                .value_name("DIR")
                .value_parser(clap::value_parser!(PathBuf))
                .global(true)
                .help("Project directory [default: nearest .teapot/ upward from here]"),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .value_name("FORMAT")
                .value_parser(argv::FORMATS.to_vec())
                .global(true)
                .help("How errors are written on stderr"),
        )
        .arg(
            Arg::new("json")
                .long("json")
                .action(ArgAction::SetTrue)
                .global(true)
                .help("Errors as the JSON error envelope on stderr"),
        )
        .subcommand(command())
}

/// Whether `args` run `teapot engine ...`: the first word that is neither a
/// flag nor a global flag's value is `engine`.
#[must_use]
pub fn wanted(args: &[OsString]) -> bool {
    let mut words = args.iter().skip(1).map(|a| a.to_string_lossy());
    while let Some(word) = words.next() {
        if let Some(long) = word.strip_prefix("--") {
            if !long.contains('=') && argv::global_flag(long).is_some_and(|g| g.takes_value) {
                words.next();
            }
            continue;
        }
        if word.starts_with('-') {
            continue;
        }
        return word == NOUN;
    }
    false
}

/// Runs `teapot engine pipe`; the exit code.
pub fn run(
    args: &[OsString],
    env: &Env,
    stdin: impl Read + Send + 'static,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Exit {
    if let Some(help) = globals::help_asked(parser(), args) {
        let _ = write!(stdout, "{help}");
        let _ = stdout.flush();
        return Exit::Success;
    }
    let style = globals::prescan(args, env);
    let matches = match parser().try_get_matches_from(args) {
        Ok(m) => m,
        Err(e) => {
            use clap::error::ErrorKind;
            // As for every noun: help asked for on stdout, exit 0; a noun
            // without its verb shows help on stderr, exit 1.
            if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                let _ = write!(stdout, "{}", e.render());
                let _ = stdout.flush();
                return Exit::Success;
            }
            if e.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
                let _ = write!(stderr, "{}", e.render());
                let _ = stderr.flush();
                return Exit::Usage;
            }
            let message = teapot_api::registry::message_for_record(
                e.render().to_string().lines().next().unwrap_or_default(),
            );
            let message = message.trim_start_matches("error: ").to_owned();
            let error =
                CommandError::usage(reason_of(&e), message).with_fix("teapot engine pipe --help");
            return errors::report(stderr, &error, &style);
        }
    };
    let project = matches.get_one::<PathBuf>("project").cloned();
    let printed = Printed::new(project.as_deref(), env.cwd.as_deref(), &env.vars);
    match pipe(project.as_deref(), env, stdin, stdout) {
        Ok(()) => Exit::Success,
        Err(e) => errors::report(stderr, &printed.error(e), &style),
    }
}

fn reason_of(e: &clap::Error) -> &'static str {
    use clap::error::ErrorKind;
    match e.kind() {
        ErrorKind::InvalidSubcommand => teapot_api::registry::reason::UNKNOWN_COMMAND,
        ErrorKind::UnknownArgument => teapot_api::registry::reason::UNKNOWN_ARGUMENT,
        _ => teapot_api::registry::reason::INVALID_ARGUMENTS,
    }
}

/// bn-w1ky2: what this pipe was given: `--project` as given, the
/// directory it started in, and the environment.
#[derive(Debug, Clone)]
struct Target {
    project: Option<PathBuf>,
    /// The working directory this pipe started in (getcwd), the base of
    /// a relative or absent `--project`, as for every command.
    start: PathBuf,
    vars: teapot_core::dirs::Env,
}

/// bn-w1ky2 (th-18itch): everything a discovery found: the project
/// directory (canonical), the project ID and the socket discovery derived
/// and checked, and the engine that answered there (checked against the
/// lock).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reached {
    root: PathBuf,
    project: String,
    socket: PathBuf,
    instance: String,
    pid: u32,
}

impl Target {
    /// The pipe's start: `--project` and the working directory now.
    fn new(project: Option<&Path>, vars: &teapot_core::dirs::Env) -> Result<Self, CommandError> {
        let start = std::env::current_dir().map_err(|e| {
            CommandError::system(
                "no-working-directory",
                format!("cannot read the working directory: {e}"),
            )
        })?;
        Ok(Self {
            project: project.map(Path::to_owned),
            start,
            vars: vars.clone(),
        })
    }

    /// bn-w1ky2: whether `--project` was given as an absolute path, the
    /// only project this pipe checks again before each request: it names
    /// the project by its own words, from any directory.
    fn absolute(&self) -> bool {
        self.project.as_deref().is_some_and(Path::is_absolute)
    }

    /// Step 1: the project directory, found as every command finds it,
    /// from `--project` and the start directory, and an engine that holds
    /// its lock.
    fn running(&self) -> Result<ProjectDir, CommandError> {
        let dir = teapot_store::project::locate(self.project.as_deref(), &self.start, &self.vars)
            .map_err(crate::route::locate_error)?
            .dir;
        proxy::project_holder(&dir, &self.vars, &DiscoveryConfig::default(), None)?
            .ok_or_else(not_running)?;
        Ok(dir)
    }

    /// Step 3, as a new pipe makes it, with the client's `hello`, for the
    /// project `dir` that step 1 ([`Target::running`]) found: the engine
    /// discovered for it ([`proxy::find_engine_relayed`]: lock, project ID,
    /// socket directory and socket, and the welcome checked against the
    /// project and the lock). What it found, and the connection it made.
    ///
    /// # Errors
    ///
    /// As a new pipe's: no engine holds its lock (`engine-not-running`), or
    /// discovery fails (`wrong-engine` for an engine that is not the one the
    /// lock names, ...).
    fn discover(
        &self,
        dir: &ProjectDir,
        hello: &RelayedHello,
    ) -> Result<(Reached, proxy::FoundEngine), CommandError> {
        let found =
            proxy::find_engine_relayed(dir, &self.vars, &DiscoveryConfig::default(), hello)?
                .ok_or_else(not_running)?;
        let root = std::fs::canonicalize(dir.root()).map_err(|_| not_running())?;
        let welcome = found.connection.welcome();
        let reached = Reached {
            root,
            project: welcome.project.clone(),
            socket: found.socket.clone(),
            instance: welcome.instance.clone(),
            pid: welcome.pid,
        };
        Ok((reached, found))
    }

    /// bn-w1ky2 (th-18itch): the check before each request, for an
    /// absolute `--project`: steps 1 and 3 again from its words, as a new
    /// pipe would, and all it finds the same as what this pipe reached at
    /// its start. The connection it made is closed.
    ///
    /// # Errors
    ///
    /// Step 1's or [`discover`]'s error; `wrong-engine` when anything it
    /// found differs.
    ///
    /// [`discover`]: Target::discover
    fn check(&self, hello: &RelayedHello, reached: &Reached) -> Result<(), CommandError> {
        let dir = self.running()?;
        let (now, found) = self.discover(&dir, hello)?;
        drop(found);
        if now == *reached {
            Ok(())
        } else {
            Err(differs(&now, reached))
        }
    }
}

/// bn-w1ky2: `wrong-engine` for a discovery that found `now`, not what the
/// pipe reached.
fn differs(now: &Reached, reached: &Reached) -> CommandError {
    let differs: Vec<&str> = [
        (now.root != reached.root, "project directory"),
        (now.project != reached.project, "project ID"),
        (now.socket != reached.socket, "control socket"),
        (now.instance != reached.instance, "engine instance"),
        (now.pid != reached.pid, "engine pid"),
    ]
    .into_iter()
    .filter_map(|(differs, what)| differs.then_some(what))
    .collect();
    let cut = |text: &str| teapot_core::redact::cut_for_message(text, 64);
    CommandError::system(
        reason::WRONG_ENGINE,
        format!(
            "the project now resolves to another engine than the one this connection reached, so the request was not sent; what differs: {}; now project {}, engine instance {} (pid {}); reached project {}, engine instance {} (pid {})",
            differs.join(", "),
            cut(&now.project),
            cut(&now.instance),
            now.pid,
            cut(&reached.project),
            cut(&reached.instance),
            reached.pid,
        ),
    )
    .with_fix("teapot proxy status")
}

/// Steps 1 to 4 of the module docs. `Ok` for every clean end.
fn pipe(
    project: Option<&Path>,
    env: &Env,
    mut stdin: impl Read + Send + 'static,
    stdout: &mut dyn Write,
) -> Result<(), CommandError> {
    let target = Target::new(project, &env.vars)?;
    // Before standard input is read: no engine, no pipe.
    let dir = target.running()?;
    let Some((hello, more)) = first_frame(&mut stdin)? else {
        // The client closed before it said anything: nothing to carry.
        return Ok(());
    };
    let (reached, found) = target.discover(&dir, &hello)?;
    let start = found.connection.into_relay().map_err(CommandError::from)?;
    let checks = target.absolute();
    let sent = announce(&start.sent, reached.root.to_str(), checks)?;
    let guard = checks.then_some(Guard {
        target,
        hello,
        reached,
    });
    bridge(&start.stream, &sent, more, stdin, stdout, guard)
}

/// bn-w1ky2: `sent` (the welcome, then what the engine sent after it) with
/// the welcome naming the canonical project `root` this pipe reached
/// ([`PIPE_PROJECT_ROOT`]), when it is UTF-8, and, when `checks`, saying
/// that this pipe checks its project before each request
/// ([`PIPE_CHECKS_EACH_REQUEST`]).
///
/// [`PIPE_PROJECT_ROOT`]: teapot_api::socket::protocol::PIPE_PROJECT_ROOT
/// [`PIPE_CHECKS_EACH_REQUEST`]: teapot_api::socket::protocol::PIPE_CHECKS_EACH_REQUEST
fn announce(sent: &[u8], root: Option<&str>, checks: bool) -> Result<Vec<u8>, CommandError> {
    let end = sent.iter().position(|b| *b == b'\n').unwrap_or(sent.len());
    let (welcome, rest) = sent.split_at(end);
    let mut out = pass_welcome_on(welcome, root, checks).map_err(|e| e.to_command_error())?;
    if rest.is_empty() {
        out.push(b'\n');
    } else {
        out.extend_from_slice(rest);
    }
    Ok(out)
}

/// bn-w1ky2: what each request is checked against before it is forwarded:
/// what a new pipe would be given, the client's hello, and what this pipe
/// reached at its start.
#[derive(Debug, Clone)]
struct Guard {
    target: Target,
    hello: RelayedHello,
    reached: Reached,
}

/// bn-w1ky2: a request the pipe would not forward: its id, when it had one,
/// and why.
type Refusal = Arc<Mutex<Option<(Option<u64>, CommandError)>>>;

fn not_running() -> CommandError {
    CommandError::system(
        "engine-not-running",
        "no engine runs for this project; teapot engine pipe connects to a running engine and never starts one",
    )
    .with_fix("teapot proxy start --detach")
}

/// The client's first frame, as a hello, and the bytes read after it.
/// `None` when standard input ends before any byte.
fn first_frame(stdin: &mut impl Read) -> Result<Option<(RelayedHello, Vec<u8>)>, CommandError> {
    let mut decoder = FrameDecoder::new(MAX_CLIENT_FRAME);
    let mut buf = vec![0u8; CHUNK];
    loop {
        let frame = decoder.next_frame().map_err(|e| e.to_command_error())?;
        if let Some(frame) = frame {
            let hello = RelayedHello::parse(&frame).map_err(|e| e.to_command_error())?;
            return Ok(Some((hello, decoder.into_buffered())));
        }
        let n = match stdin.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(pipe_io("standard input", &e)),
        };
        if n == 0 {
            if decoder.has_partial() {
                return Err(CommandError::usage(
                    reason::MALFORMED_FRAME,
                    "standard input ended inside the first frame, before its line end",
                ));
            }
            return Ok(None);
        }
        decoder.push(&buf[..n]).map_err(|e| e.to_command_error())?;
    }
}

fn pipe_io(what: &str, e: &io::Error) -> CommandError {
    CommandError::system(PIPE_IO, format!("{what}: {e}"))
}

fn connection_lost(e: &io::Error) -> CommandError {
    CommandError::system(
        reason::CONNECTION_LOST,
        format!("the control connection to the engine failed: {e}"),
    )
}

/// Step 4: `sent` (the welcome and what followed it) to `stdout`, `more`
/// (the client's bytes after its hello) to the engine, then both ways
/// until one side ends. bn-w1ky2: with a `guard` (an absolute
/// `--project`), a request it refuses is answered
/// here with an `error` frame for it, after all the engine sent, and the
/// pipe ends with that error.
fn bridge(
    socket: &UnixStream,
    sent: &[u8],
    more: Vec<u8>,
    stdin: impl Read + Send + 'static,
    stdout: &mut dyn Write,
    guard: Option<Guard>,
) -> Result<(), CommandError> {
    let upstream = socket.try_clone().map_err(|e| connection_lost(&e))?;
    // What ended the input side, when it was an error.
    let failed: Arc<Mutex<Option<CommandError>>> = Arc::new(Mutex::new(None));
    let refused: Refusal = Arc::new(Mutex::new(None));
    let result = match write_out(stdout, sent) {
        Out::Written => {
            let failed_up = Arc::clone(&failed);
            let refused_up = Arc::clone(&refused);
            std::thread::Builder::new()
                .name("engine-pipe-input".to_owned())
                .spawn(move || {
                    copy_in(
                        stdin,
                        upstream,
                        &more,
                        &failed_up,
                        &refused_up,
                        guard.as_ref(),
                    );
                })
                .map_err(|e| pipe_io("cannot start the input thread", &e))?;
            copy_out(socket, stdout)
        }
        Out::ReaderGone => Ok(()),
        Out::Failed(e) => Err(e),
    };
    // Ends the input thread's next write; the process exit ends a read.
    let _ = socket.shutdown(Shutdown::Both);
    let refusal = refused
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some((id, error)) = refusal {
        // As the engine answers a frame it will not run: an error frame for
        // it, then the end.
        if let Ok(frame) = encode(&ServerFrame::error(id, &error), MAX_SERVER_FRAME) {
            let _ = write_out(stdout, &frame);
        }
        return Err(error);
    }
    let input = failed.lock().unwrap_or_else(PoisonError::into_inner).take();
    match (result, input) {
        (Err(e), _) | (Ok(()), Some(e)) => Err(e),
        (Ok(()), None) => Ok(()),
    }
}

/// The client's frames to the engine until end of input, then the socket's
/// write side shut down. bn-w1ky2 (th-18itch): the input is read as frames
/// (at most [`MAX_CLIENT_FRAME`] each), and with a `guard` (an absolute
/// `--project`), before each one is forwarded the pipe makes its start's
/// discovery again ([`Target::check`]): the project must still name the
/// engine this pipe reached. A frame that fails it, or
/// input that is not frames, is not forwarded: it is left in `refused` and
/// the whole socket is shut down, which ends the output side. An input
/// error is left in `failed` and the whole socket is shut down. A write the
/// engine no longer takes ends this side only: the output side sees the
/// engine close.
fn copy_in(
    mut stdin: impl Read,
    mut socket: UnixStream,
    more: &[u8],
    failed: &Mutex<Option<CommandError>>,
    refused: &Mutex<Option<(Option<u64>, CommandError)>>,
    guard: Option<&Guard>,
) {
    let refuse = |id: Option<u64>, error: CommandError, socket: &UnixStream| {
        *refused.lock().unwrap_or_else(PoisonError::into_inner) = Some((id, error));
        let _ = socket.shutdown(Shutdown::Both);
    };
    let mut decoder = FrameDecoder::new(MAX_CLIENT_FRAME);
    let mut buf = vec![0u8; CHUNK];
    let mut read = more.len();
    buf.resize(CHUNK.max(more.len()), 0);
    buf[..more.len()].copy_from_slice(more);
    loop {
        if let Err(e) = decoder.push(&buf[..read]) {
            refuse(None, e.to_command_error(), &socket);
            return;
        }
        loop {
            let frame = match decoder.next_frame() {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                Err(e) => {
                    refuse(None, e.to_command_error(), &socket);
                    return;
                }
            };
            if let Some(Err(error)) =
                guard.map(|guard| guard.target.check(&guard.hello, &guard.reached))
            {
                refuse(request_id(&frame), error, &socket);
                return;
            }
            if socket
                .write_all(&frame)
                .and_then(|()| socket.write_all(b"\n"))
                .is_err()
            {
                return;
            }
        }
        read = match stdin.read(&mut buf) {
            Ok(0) => {
                let _ = socket.shutdown(Shutdown::Write);
                return;
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => 0,
            Err(e) => {
                *failed.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some(pipe_io("standard input", &e));
                let _ = socket.shutdown(Shutdown::Both);
                return;
            }
        };
    }
}

/// bn-w1ky2: the id of a request frame, for the error that answers it.
fn request_id(frame: &[u8]) -> Option<u64> {
    match decode::<ClientFrame>(frame, MAX_CLIENT_FRAME) {
        Ok(ClientFrame::Request(request)) => Some(request.id),
        _ => None,
    }
}

/// The engine's bytes to standard output until the engine closes or the
/// reader goes away.
fn copy_out(mut socket: &UnixStream, stdout: &mut dyn Write) -> Result<(), CommandError> {
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = match socket.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(connection_lost(&e)),
        };
        match write_out(stdout, &buf[..n]) {
            Out::Written => {}
            Out::ReaderGone => return Ok(()),
            Out::Failed(e) => return Err(e),
        }
    }
}

enum Out {
    Written,
    ReaderGone,
    Failed(CommandError),
}

fn write_out(stdout: &mut dyn Write, bytes: &[u8]) -> Out {
    match stdout.write_all(bytes).and_then(|()| stdout.flush()) {
        Ok(()) => Out::Written,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Out::ReaderGone,
        Err(e) => Out::Failed(pipe_io("standard output", &e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(words: &[&str]) -> Vec<OsString> {
        std::iter::once("teapot")
            .chain(words.iter().copied())
            .map(OsString::from)
            .collect()
    }

    #[test]
    fn only_the_engine_noun_is_wanted() {
        assert!(wanted(&args(&["engine", "pipe"])));
        assert!(wanted(&args(&["--project", "engine", "engine", "pipe"])));
        assert!(wanted(&args(&["--project=x", "--json", "engine"])));
        assert!(wanted(&args(&["--format", "json", "engine", "pipe"])));
        assert!(!wanted(&args(&["--project", "engine", "flows", "list"])));
        assert!(!wanted(&args(&["flows", "list", "engine"])));
        assert!(!wanted(&args(&["help", "engine"])));
        assert!(!wanted(&args(&[])));
    }

    /// bn-1lnmj: and a flag the pipe does not take is still refused without it.
    #[test]
    fn help_works_whatever_global_flags_are_given() {
        for (words, want) in [
            (&["--quiet", "engine", "pipe", "--help"][..], Exit::Success),
            (&["engine", "pipe", "--remote", "x", "-h"], Exit::Success),
            (&["--quiet", "engine", "pipe"], Exit::Usage),
        ] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let env = Env::default();
            let exit = run(&args(words), &env, std::io::empty(), &mut out, &mut err);
            assert_eq!(exit, want, "{words:?}");
            let is_help = want == Exit::Success;
            assert_eq!((out.is_empty(), err.is_empty()), (!is_help, is_help));
        }
    }

    #[test]
    fn the_first_frame_must_be_a_hello() {
        let hello = b"{\"type\":\"hello\",\"protocol\":2,\"build\":\"x\",\"client\":\"cli\"}\n{\"type\":\"request\"";
        let (got, more) = first_frame(&mut &hello[..])
            .expect("read")
            .expect("a hello");
        assert_eq!(got.hello().build, "x");
        assert_eq!(more, b"{\"type\":\"request\"");
        assert!(first_frame(&mut &b""[..]).expect("empty").is_none());
        let err = first_frame(&mut &b"{\"type\":\"hel"[..]).expect_err("partial");
        assert_eq!(err.reason(), reason::MALFORMED_FRAME);
        let request = b"{\"type\":\"request\",\"id\":1,\"command\":\"proxy.status\"}\n";
        let err = first_frame(&mut &request[..]).expect_err("not a hello");
        assert_eq!(err.reason(), reason::MALFORMED_FRAME);
        assert_eq!(err.exit(), Exit::Usage);
    }
}
