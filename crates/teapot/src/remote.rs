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
//! `PATH`; teapot adds no option to it, so the user's own SSH config decides
//! the rest (keys, agent, jump hosts, connection sharing) and host keys are
//! checked as SSH checks them.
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
//!   connections cannot prompt: SSH is told to ask an `askpass` program
//!   that always says no (`SSH_ASKPASS=false`, `SSH_ASKPASS_REQUIRE=force`),
//!   so a prompt fails the connection instead of writing over the screen.
//! - **Identity.** `teapot engine pipe` checks the engine's project and
//!   instance against the remote lock before it writes anything; SSH checked
//!   the host. This side checks the protocol integer exactly. The remote
//!   identity (DEST, project ID, engine instance, engine build) is in
//!   `proxy status` and the TUI header.
//! - **Failures** are told apart by ssh's exit code and the pipe's error on
//!   standard error, never by a frame (the pipe writes nothing to standard
//!   output before identity is checked): [`ssh`](reason::SSH_FAILED),
//!   [`remote-pipe-missing`](reason::PIPE_MISSING),
//!   [`remote-engine-not-running`](reason::ENGINE_NOT_RUNNING),
//!   [`remote-identity-mismatch`](reason::IDENTITY_MISMATCH) and
//!   `protocol-mismatch`.
//!
//! Fail closed: with `--remote` the CLI never opens a local store, starts a
//! local engine or runs a handler here (`route::RemoteEngines`).

use std::ffi::OsString;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CommandError, CommandLine, CommandSpec, argv};
use teapot_api::shell;
pub use teapot_api::socket::client::remote_reason as reason;
use teapot_api::socket::client::{
    ChildProcess, ChildStream, ClientConfig, ClientError, Connection, StreamHandle,
};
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

/// The remote engine, as `--remote DEST [--project DIR]` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    dest: String,
    dir: Option<String>,
    prompts: bool,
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
            prompts: true,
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

    /// The same remote, for connections that must not prompt (the TUI's,
    /// once it has the terminal).
    #[must_use]
    pub fn without_prompts(&self) -> Self {
        Self {
            prompts: false,
            ..self.clone()
        }
    }

    /// The arguments of `ssh`: `-T -- DEST teapot engine pipe
    /// [--project <DIR>]`, DIR written by [`shell::word`]. SSH joins the
    /// words after DEST with blanks and the remote login shell reads them.
    #[must_use]
    pub fn ssh_args(&self) -> Vec<String> {
        let mut args: Vec<String> = ["-T", "--", self.dest.as_str(), "teapot", "engine", "pipe"]
            .map(str::to_owned)
            .to_vec();
        if let Some(dir) = &self.dir {
            args.push("--project".to_owned());
            args.push(shell::word(dir));
        }
        args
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
        let mut command = Command::new("ssh");
        command
            .args(self.ssh_args())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !self.prompts {
            command
                .env("SSH_ASKPASS", "false")
                .env("SSH_ASKPASS_REQUIRE", "force");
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
        let stderr = Stderr::collect(child.stderr.take());
        let stream = ChildStream::new(child)
            .map_err(|e| CommandError::system(reason::SSH_FAILED, format!("ssh's pipes: {e}")))?;
        let process = stream.process();
        opened(StreamHandle::Child(process.clone()));
        let config = ClientConfig {
            handshake_timeout: if self.prompts {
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
                self.check_protocol(conn.welcome())?;
                Ok(conn)
            }
            Err(error) => Err(self.failure(error, &process, &stderr)),
        }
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

    /// A handshake that failed: ssh's exit and the pipe's error decide why.
    fn failure(&self, error: ClientError, process: &ChildProcess, stderr: &Stderr) -> CommandError {
        let waited = match &error {
            ClientError::Busy { waited, .. } => Some(*waited),
            _ => None,
        };
        if waited.is_some() {
            process.kill();
        }
        let status = process.wait_for(EXIT_WAIT);
        let text = stderr.text(EXIT_WAIT);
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
                        "no answer from {} within {} s{}",
                        self.dest,
                        waited.unwrap_or_default().as_secs(),
                        said(&text)
                    ),
                ),
                &["--version"],
            ),
            _ => self.classify(status, &text),
        }
    }

    /// Why ssh ended before the engine's welcome, from its exit status and
    /// standard error (ssh's own messages, then the remote command's).
    #[must_use]
    pub fn classify(&self, status: Option<ExitStatus>, stderr: &str) -> CommandError {
        let code = status.and_then(|s| s.code());
        let remote = RemoteError::last(stderr);
        let said = said(stderr);
        let dest = &self.dest;
        match (code, &remote) {
            (Some(255) | None, _) => {
                let how = code.map_or_else(
                    || "ssh was ended by a signal".to_owned(),
                    |c| format!("exit {c}"),
                );
                let mut message = format!("ssh to {dest} failed ({how}){said}");
                if !self.prompts {
                    message.push_str(
                        "; after its first connection the TUI cannot show SSH prompts, so use a key or an agent, or share one connection (ControlMaster in ~/.ssh/config)",
                    );
                }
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

/// `dir` for the remote shell: absolute, and in [`DIR_CHARS`].
fn remote_dir(dir: &Path) -> Result<String, CommandError> {
    let refused = |why: &str| {
        CommandError::usage(
            reason::PROJECT_PATH,
            format!(
                "under --remote, --project names a directory on the remote host and {why}; it must be absolute and use only ASCII letters, digits, blanks and {}",
                DIR_CHARS.trim_start()
            ),
        )
    };
    let text = dir
        .to_str()
        .ok_or_else(|| refused("this one is not UTF-8"))?;
    if !text.starts_with('/') {
        return Err(refused("this one is not absolute"));
    }
    if let Some(c) = text
        .chars()
        .find(|c| !c.is_ascii_alphanumeric() && !DIR_CHARS.contains(*c))
    {
        return Err(refused(&format!(
            "this one holds {}, which no quoting carries safely through every remote shell",
            c.escape_default()
        )));
    }
    Ok(text.to_owned())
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

/// `; standard error said: "..."` with the end of ssh's standard error
/// (ssh's own words and the remote side's), as data; empty when it wrote
/// nothing.
fn said(text: &str) -> String {
    tail(text).map_or_else(String::new, |t| {
        format!("; its standard error said: {}", remote_words(&t))
    })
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

/// ssh's standard error, read on a thread of its own until it ends: only
/// its end is kept. Reading it always, even after a good handshake, keeps
/// ssh from blocking on a full pipe.
struct Stderr {
    kept: Arc<Mutex<Vec<u8>>>,
    done: Mutex<Option<mpsc::Receiver<()>>>,
}

impl Stderr {
    fn collect(stderr: Option<std::process::ChildStderr>) -> Self {
        let kept = Arc::new(Mutex::new(Vec::new()));
        let (tx, rx) = mpsc::channel();
        if let Some(mut stderr) = stderr {
            let into = Arc::clone(&kept);
            let read = move || {
                let mut buf = [0u8; 4096];
                loop {
                    match stderr.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let mut kept = into.lock().unwrap_or_else(PoisonError::into_inner);
                            kept.extend_from_slice(&buf[..n]);
                            let over = kept.len().saturating_sub(STDERR_KEPT);
                            kept.drain(..over);
                        }
                    }
                }
                let _ = tx.send(());
            };
            let _ = std::thread::Builder::new()
                .name("teapot-ssh-stderr".to_owned())
                .spawn(read);
        }
        Self {
            kept,
            done: Mutex::new(Some(rx)),
        }
    }

    /// What was read, once standard error ended or `wait` passed.
    fn text(&self, wait: Duration) -> String {
        let done = self
            .done
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(done) = done {
            let _ = done.recv_timeout(wait);
        }
        let kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&kept).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt as _;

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
            ["-T", "--", "me@jump.test", "teapot", "engine", "pipe"]
        );
        assert_eq!(
            remote(Some("/srv/a b/p")).ssh_args(),
            [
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

    /// The shells here: sh always, and bash, zsh and fish when installed.
    fn shells() -> Vec<String> {
        let mut shells = vec!["/bin/sh".to_owned()];
        for name in ["bash", "zsh", "fish"] {
            match which(name) {
                Some(path) => shells.push(path),
                None => println!("skipped {name}: not installed here"),
            }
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
                "/srv/p",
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
        let r = remote(Some("/srv/p"));
        for stderr in [
            "Error: bad (socket-unsafe)\nFix: teapot proxy status;id>/tmp/pwn;#\n",
            "Error: bad (socket-unsafe)\nFix: teapot proxy status $(id) `id`\n",
            r#"{"error":{"code":2,"reason":"socket-unsafe","message":"bad","fix":"teapot proxy status;id>/tmp/pwn;#"},"advice":[]}"#,
        ] {
            let error = r.classify(exit(2), stderr);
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
            "/srv/a b/p",
            "/x/A-Z_0.9+@%,:=",
            "/  two  blanks /",
            "/%s %d",
            "/a=b,c:d@e+f%g",
        ];
        let mut shells = vec![("sh", "/bin/sh".to_owned())];
        for name in ["bash", "zsh", "fish"] {
            match which(name) {
                Some(path) => shells.push((name, path)),
                None => println!("skipped {name}: not installed here"),
            }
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

    fn which(name: &str) -> Option<String> {
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path)
            .map(|d| d.join(name))
            .find(|p| p.is_file())
            .map(|p| p.display().to_string())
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
    fn each_failure_has_its_own_reason() {
        let r = remote(Some("/srv/p"));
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
            let error = r.classify(*status, stderr);
            assert_eq!(error.reason(), *want, "{stderr:?}: {}", error.message());
            assert_eq!(error.exit().code(), 2, "{stderr:?}");
        }
        let missing = r.classify(exit(127), "teapot: command not found");
        assert!(
            missing.message().contains("not on the PATH")
                && missing.message().contains("older than 0.2.0"),
            "{}",
            missing.message()
        );
        let none = r.classify(exit(2), cases[7].1);
        assert_eq!(
            none.fix(),
            Some("ssh me@jump.test teapot proxy start --detach --project /srv/p")
        );
        let mismatch = r.classify(exit(2), cases[10].1);
        assert!(mismatch.message().contains("install matching versions"));
        assert!(!mismatch.message().contains("restart the engine"));
        let quiet = r
            .without_prompts()
            .classify(exit(255), "Permission denied\n");
        assert!(
            quiet.message().contains("ControlMaster"),
            "{}",
            quiet.message()
        );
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
}
