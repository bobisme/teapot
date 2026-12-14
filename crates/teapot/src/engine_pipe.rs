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
//! 4. Pass the welcome on as the engine sent it, then copy both ways byte
//!    for byte: standard input to the socket on a thread of its own, the
//!    socket to standard output on this one. Each direction holds one
//!    buffer of [`CHUNK`] bytes and blocks while its writer cannot take
//!    more, so a slow reader slows the engine's writes (the engine drops
//!    stream items with a `gap` frame, as for a slow local client) and
//!    nothing queues without bound.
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
use teapot_api::socket::protocol::{FrameDecoder, MAX_CLIENT_FRAME, reason};
use teapot_engine::commands::proxy;
use teapot_store::lock::EngineLock;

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
It never starts an engine and never opens a network port.

End of input closes the socket's write side; the pipe ends when the engine \
closes the connection or the reader of its output goes away.

Exit codes: 0 the engine or the reader closed the stream, 1 usage error or a \
bad first frame, 2 no engine runs, the socket is not safe, the engine is not \
the one the lock names, or an I/O error.";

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

/// Steps 1 to 4 of the module docs. `Ok` for every clean end.
fn pipe(
    project: Option<&Path>,
    env: &Env,
    mut stdin: impl Read + Send + 'static,
    stdout: &mut dyn Write,
) -> Result<(), CommandError> {
    let cwd = std::env::current_dir().map_err(|e| {
        CommandError::system(
            "no-working-directory",
            format!("cannot read the working directory: {e}"),
        )
    })?;
    let dir = teapot_store::project::locate(project, &cwd, &env.vars)
        .map_err(crate::route::locate_error)?
        .dir;
    // Before standard input is read: no engine, no pipe.
    if EngineLock::holder(&dir.lock_path())
        .map_err(|e| proxy::lock_unreadable(&e))?
        .is_none()
    {
        return Err(not_running());
    }
    let Some((hello, more)) = first_frame(&mut stdin)? else {
        // The client closed before it said anything: nothing to carry.
        return Ok(());
    };
    let found = proxy::find_engine_relayed(&dir, &env.vars, &DiscoveryConfig::default(), &hello)?
        .ok_or_else(not_running)?;
    let start = found.connection.into_relay().map_err(CommandError::from)?;
    bridge(&start.stream, &start.sent, more, stdin, stdout)
}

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
/// until one side ends.
fn bridge(
    socket: &UnixStream,
    sent: &[u8],
    more: Vec<u8>,
    stdin: impl Read + Send + 'static,
    stdout: &mut dyn Write,
) -> Result<(), CommandError> {
    let upstream = socket.try_clone().map_err(|e| connection_lost(&e))?;
    // What ended the input side, when it was an error.
    let failed: Arc<Mutex<Option<CommandError>>> = Arc::new(Mutex::new(None));
    let result = match write_out(stdout, sent) {
        Out::Written => {
            let failed_up = Arc::clone(&failed);
            std::thread::Builder::new()
                .name("engine-pipe-input".to_owned())
                .spawn(move || copy_in(stdin, upstream, &more, &failed_up))
                .map_err(|e| pipe_io("cannot start the input thread", &e))?;
            copy_out(socket, stdout)
        }
        Out::ReaderGone => Ok(()),
        Out::Failed(e) => Err(e),
    };
    // Ends the input thread's next write; the process exit ends a read.
    let _ = socket.shutdown(Shutdown::Both);
    let input = failed.lock().unwrap_or_else(PoisonError::into_inner).take();
    match (result, input) {
        (Err(e), _) | (Ok(()), Some(e)) => Err(e),
        (Ok(()), None) => Ok(()),
    }
}

/// The client's bytes to the engine until end of input, then the socket's
/// write side shut down. An input error is left in `failed` and the whole
/// socket is shut down, which ends the output side. A write the engine no
/// longer takes ends this side only: the output side sees the engine
/// close.
fn copy_in(
    mut stdin: impl Read,
    mut socket: UnixStream,
    more: &[u8],
    failed: &Mutex<Option<CommandError>>,
) {
    if socket.write_all(more).is_err() {
        return;
    }
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = match stdin.read(&mut buf) {
            Ok(0) => {
                let _ = socket.shutdown(Shutdown::Write);
                return;
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                *failed.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some(pipe_io("standard input", &e));
                let _ = socket.shutdown(Shutdown::Both);
                return;
            }
        };
        if socket.write_all(&buf[..n]).is_err() {
            return;
        }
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
