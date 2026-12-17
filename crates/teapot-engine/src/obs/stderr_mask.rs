//! A detached engine masks what it says before it leaves the process
//! (bn-4u95v).
//!
//! A detached engine (`proxy start --detach`, `demo --detach`, an engine the
//! TUI starts) writes its start-up to a capture file the process that
//! started it reads and shows ([`crate::commands::proxy::startup_tail`]).
//! The starter masks that text too, but with its own registry of literal
//! secrets (`teapot_core::redact::literal`), which is one per process: a
//! secret the engine registered is not in it. Only the engine knows its
//! secrets, so the engine masks.
//!
//! [`install`] does it below every writer: standard error (and standard
//! output) become a pipe, and one thread reads it, passes each line through
//! [`super::mask::sanitize_line`] (control characters escaped, every
//! registered secret masked) and writes the line to the real file. So
//! `eprintln!`, a panic before the log is set up, the final error envelope
//! and a library's own message all go through it. A line is masked when the
//! thread reads it, so a secret registered after the line was written is
//! masked as well.
//!
//! - **Only a detached engine.** It applies when [`super::log::ENGINE_LOG_ENV`]
//!   is set, the marker that says "my standard error is a start-up capture",
//!   and only to a stream that is not a character device (`/dev/null`, a
//!   terminal), which no teapot process reads back.
//!   An engine under playpen inherits that marker, so the engine inside the
//!   sandbox masks its own lines before the launcher's mask sees them.
//! - **Nothing unmasked on a failure.** When the pipe or the thread cannot
//!   be made, the stream is pointed at `/dev/null`: the starter then shows
//!   no text, only the exit status.
//! - **A line too long** (over [`MAX_LINE`] bytes) is not written; one line
//!   says it was withheld. A cut line could hold half of a secret.
//! - **The end.** [`finish`] points both streams at `/dev/null`
//!   (the pipe's last write end closes) and waits, up to [`FINISH_WAIT`],
//!   for the thread to write what is left. `main` calls it as it returns,
//!   and so does a refusal that exits at once (`test_owner`). A process that dies first (a
//!   signal, an abort) loses those lines: they are never written unmasked.
//!
//! What it cannot mask: a secret the engine wrote before it registered it.
//! No process knew it then.
//!
//! Owner: bn-4u95v.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use teapot_core::dirs::Env;

use super::mask::sanitize_line;

/// The longest line passed on; a longer one is withheld whole.
pub const MAX_LINE: usize = 1024 * 1024;

/// How long [`finish`] waits for the last lines of each stream.
pub const FINISH_WAIT: Duration = Duration::from_secs(2);

/// What a withheld line becomes.
const WITHHELD: &[u8] = b"teapot: a line over 1 MiB was not shown\n";

/// Which standard stream.
#[derive(Debug, Clone, Copy)]
enum Stream {
    Out,
    Err,
}

impl Stream {
    fn point_at(self, fd: &OwnedFd) -> std::io::Result<()> {
        match self {
            Self::Out => rustix::stdio::dup2_stdout(fd),
            Self::Err => rustix::stdio::dup2_stderr(fd),
        }
        .map_err(std::io::Error::from)
    }

    /// True when the stream is a character device (`/dev/null`, a
    /// terminal): no teapot process reads it back.
    fn is_device(self) -> bool {
        let stat = match self {
            Self::Out => rustix::fs::fstat(std::io::stdout()),
            Self::Err => rustix::fs::fstat(std::io::stderr()),
        };
        stat.is_ok_and(|stat| {
            rustix::fs::FileType::from_raw_mode(stat.st_mode)
                == rustix::fs::FileType::CharacterDevice
        })
    }

    fn dup(self) -> std::io::Result<OwnedFd> {
        match self {
            Self::Out => rustix::io::fcntl_dupfd_cloexec(std::io::stdout(), 3),
            Self::Err => rustix::io::fcntl_dupfd_cloexec(std::io::stderr(), 3),
        }
        .map_err(std::io::Error::from)
    }
}

/// The masking threads' "all written" signals, once [`install`] ran.
static DRAINED: Mutex<Vec<Receiver<()>>> = Mutex::new(Vec::new());

/// Masks this process's standard output and error when it is a detached
/// engine ([`super::log::ENGINE_LOG_ENV`] set).
///
/// Nothing otherwise, or when they are masked already. Call it first
/// thing, before anything can be registered or written, and [`finish`]
/// before the process ends.
pub fn install(env: &Env) {
    if env.get(super::log::ENGINE_LOG_ENV).is_none() {
        return;
    }
    let mut drained = DRAINED.lock().unwrap_or_else(PoisonError::into_inner);
    if !drained.is_empty() {
        return;
    }
    for stream in [Stream::Out, Stream::Err] {
        if stream.is_device() {
            // `/dev/null` (a `proxy start --detach` has its output there):
            // no process reads it.
            continue;
        }
        match mask(stream) {
            Ok(done) => drained.push(done),
            // Fail closed: nothing unmasked leaves this process.
            Err(_) => {
                let _ = silence(stream);
            }
        }
    }
}

/// Points both streams at `/dev/null` and waits, up to [`FINISH_WAIT`]
/// a stream, for the lines written so far to be masked and passed on.
/// Nothing when [`install`] did not mask; later calls do nothing.
///
/// Call it before the process ends: on the return from `main`, and before
/// a `std::process::exit` whose last words must be read (a refusal). An
/// exit without it loses the lines still in the pipe; it never writes them
/// unmasked.
pub fn finish() {
    let drained = std::mem::take(&mut *DRAINED.lock().unwrap_or_else(PoisonError::into_inner));
    if drained.is_empty() {
        return;
    }
    // Standard output is buffered in this process: out first.
    let _ = std::io::stdout().flush();
    let _ = silence(Stream::Out);
    let _ = silence(Stream::Err);
    for done in drained {
        let _ = done.recv_timeout(FINISH_WAIT);
    }
}

fn silence(stream: Stream) -> std::io::Result<()> {
    let null = std::fs::OpenOptions::new().write(true).open("/dev/null")?;
    stream.point_at(&OwnedFd::from(null))
}

/// Puts a pipe in front of `stream`, read by a masking thread. The receiver
/// hears once the thread has written all it read.
fn mask(stream: Stream) -> std::io::Result<Receiver<()>> {
    let real = File::from(stream.dup()?);
    let (reader, writer) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
    let (done, drained) = mpsc::sync_channel(1);
    let reader = File::from(reader);
    std::thread::Builder::new()
        .name("teapot-stream-mask".into())
        .spawn(move || {
            pass_masked(reader, real);
            let _ = done.send(());
        })?;
    // From here every write to the stream goes through the thread. The
    // pipe's own write end closes as `writer` drops: the stream is the only
    // one left, so the thread ends when the stream is pointed elsewhere.
    stream.point_at(&writer)?;
    Ok(drained)
}

/// Reads `from` to its end and writes each line to `to`, masked. A write
/// that fails is dropped; reading goes on, so no writer ever blocks.
fn pass_masked(mut from: File, mut to: File) {
    let mut line: Vec<u8> = Vec::new();
    let mut over = false;
    let mut chunk = vec![0_u8; 8192];
    let mut put = |bytes: &[u8]| {
        let _ = to.write_all(bytes);
    };
    loop {
        let read = match from.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let mut rest = &chunk[..read];
        while !rest.is_empty() {
            let (piece, ended) =
                memchr::memchr(b'\n', rest).map_or((rest, false), |at| (&rest[..=at], true));
            rest = &rest[piece.len()..];
            if !over {
                line.extend_from_slice(piece);
                if line.len() > MAX_LINE + 1 {
                    over = true;
                    line = Vec::new();
                }
            }
            if ended {
                if over {
                    put(WITHHELD);
                } else {
                    put(&sanitize_line(&line));
                }
                line.clear();
                over = false;
            }
        }
    }
    if over {
        put(WITHHELD);
    } else if !line.is_empty() {
        put(&sanitize_line(&line));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek as _, SeekFrom};

    fn passed(input: &[u8]) -> Vec<u8> {
        let (read, write) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).expect("pipe");
        let mut out = tempfile::tempfile().expect("out");
        let to = out.try_clone().expect("clone");
        let input = input.to_vec();
        let writer = std::thread::spawn(move || {
            let mut write = File::from(write);
            write.write_all(&input).expect("write");
        });
        pass_masked(File::from(read), to);
        writer.join().expect("writer");
        out.seek(SeekFrom::Start(0)).expect("seek");
        let mut got = Vec::new();
        out.read_to_end(&mut got).expect("read");
        got
    }

    #[test]
    fn lines_pass_escaped_and_a_last_partial_line_too() {
        assert_eq!(passed(b"a\x1bb\nlast"), b"a\\u001bb\nlast".to_vec());
        assert_eq!(passed(b""), Vec::<u8>::new());
    }

    /// Set in the child of [`a_secret_only_the_child_knows_never_reaches_the_starters_tail`]:
    /// how it ends (`finish` or `abort`).
    const CHILD: &str = "TEAPOT_STDERR_MASK_CHILD";

    /// The reviewer's secret (cr-35e7m7 th-2ifltv): only the child registers it.
    const SECRET: &str = "child-only-secret-0123456789";

    /// The child: a detached engine (its log marker set) that registers a
    /// secret this test process never registers, says it on standard error
    /// as `main` would, and ends.
    #[test]
    fn child_role() {
        let Some(how) = std::env::var_os(CHILD) else {
            return; // skip-guard: a role: runs only when its test sets its variable
        };
        teapot_test_support::exit_with_parent();
        let env = Env::new().with(super::super::log::ENGINE_LOG_ENV, "engine-1-0.log");
        install(&env);
        teapot_core::redact::literal::register(SECRET.as_bytes()).expect("register");
        eprintln!("error: {SECRET}");
        let _ = writeln!(std::io::stderr(), "{{\"error\":\"refused: {SECRET}\"}}");
        if how == "abort" {
            std::process::abort();
        }
        finish();
    }

    /// bn-4u95v: what a detached engine writes to its start-up capture is
    /// masked by the engine, so the starter's tail never shows a secret the
    /// starter does not know, whether the child ends cleanly or dies at once.
    #[test]
    fn a_secret_only_the_child_knows_never_reaches_the_starters_tail() {
        assert!(
            !teapot_core::redact::literal::is_registered(SECRET.as_bytes()),
            "the starter must not know the child's secret"
        );
        for how in ["finish", "abort"] {
            let capture = tempfile::tempfile().expect("capture");
            let status = teapot_test_support::role_command("obs::stderr_mask::tests::child_role")
                .args(["--nocapture", "--test-threads=1"])
                .env(CHILD, how)
                .stdout(std::process::Stdio::null())
                .stderr(capture.try_clone().expect("clone"))
                .status()
                .expect("child");
            assert_eq!(status.success(), how == "finish", "{how}: {status:?}");
            let tail = crate::commands::proxy::startup_tail(&capture);
            let refusal = crate::commands::proxy::startup_refusal(&capture).unwrap_or_default();
            for shown in [&tail, &refusal] {
                assert!(!shown.contains(SECRET), "{how}: {shown}");
                assert!(!shown.contains("0123456789"), "{how}: {shown}");
            }
            if how == "finish" {
                // Nothing was lost: both lines arrived, masked.
                assert!(tail.contains("error: [REDACTED"), "{tail}");
                assert!(
                    refusal.starts_with("{\"error\":\"refused: [REDACTED"),
                    "{refusal}"
                );
            }
        }
    }

    #[test]
    fn an_overlong_line_is_withheld_whole_and_the_next_one_passes() {
        let mut input = vec![b'x'; MAX_LINE + 10];
        input.extend_from_slice(b"\nnext\n");
        let got = passed(&input);
        assert_eq!(got, [WITHHELD, b"next\n"].concat());
    }
}
