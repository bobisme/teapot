//! `token crack` handler (plan 9.14), offline and on the engine.
//!
//! Owner: bn-1r3d (notes/m6-5-layout.md). The token comes through
//! [`super::token::take`], as `token decode` takes it; the word loop and its
//! bounds are `teapot_core::token::crack`, whose check is
//! `teapot_core::token::sign::hmac_matches`.
//!
//! # The word list
//!
//! The operator's local file, opened once without waiting (a FIFO or a
//! device is refused, not read) and checked by the opened descriptor: a
//! regular file, not inside a project's `.teapot/` directory (neither the
//! path given nor the file it reaches), as `fuzz start --payloads` refuses
//! one there. An engine, which runs in another directory, takes an absolute
//! path only (the CLI makes a relative one absolute). The file is streamed;
//! errors name the path given and the kind of error, never a byte read.
//!
//! # Off the runtime
//!
//! On the engine the loop runs on a thread of its own, so a long run never
//! holds an async worker. Dropping the call's future sets a cancel flag the
//! loop reads before each word: the thread ends within one word and is
//! reaped by a small joiner, and nothing is written anywhere. Offline (no
//! runtime) the loop runs on the caller's thread. `--max-time` is judged by
//! the context's clock (`crate::clock`): the engine's, or the system clock
//! offline.
//!
//! # Secrets
//!
//! No error, advice or log line here holds a word. The secret found is in
//! the reply only with `--show-secret`; every other string of the reply is
//! a fixed word, a number, or went through `select` as `token decode`'s do.

use std::fs::{File, OpenOptions};
use std::future::Future;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rustix::fs::OFlags;
use teapot_api::commands::token_crack::{
    CrackLimits, CrackResult, DEFAULT_MAX_TIME_SECS, MAX_MAX_TIME_SECS, TokenCrack, TokenCrackArgs,
    reasons,
};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Handler, Reply, clipped_for_record, reason,
};
use teapot_core::fuzz::payloads::is_project_secret_path;
use teapot_core::token::crack::{
    self, CrackError, DEFAULT_MAX_BYTES, DEFAULT_MAX_WORDS, Limits, MAX_MAX_BYTES, MAX_MAX_WORDS,
    MAX_WORD, Outcome, Report, Stop, Target,
};
use teapot_core::token::sign::Alg;

use super::Offline;
use super::flows::Settle;
use super::projects::ProjectCtx;
use super::token::{Origin, take, token_error};
use crate::clock::{Clock as _, SharedClock, SystemClock};
use crate::engine::EngineCtx;

const FIX: &str = "teapot token crack --help";

/// The bounds of a call, checked before anything is read.
fn limits(args: &TokenCrackArgs) -> Result<(Limits, u64), CommandError> {
    let bound = |flag: &str, given: Option<u64>, default: u64, low: u64, high: u64| {
        let value = given.unwrap_or(default);
        if (low..=high).contains(&value) {
            Ok(value)
        } else {
            Err(CommandError::usage(
                reason::INVALID_ARGUMENTS,
                format!("--{flag} takes {low} to {high}, not {value}"),
            )
            .with_fix(FIX))
        }
    };
    let limits = Limits {
        max_words: bound(
            "max-words",
            args.max_words,
            DEFAULT_MAX_WORDS,
            1,
            MAX_MAX_WORDS,
        )?,
        max_bytes: bound(
            "max-bytes",
            args.max_bytes,
            DEFAULT_MAX_BYTES,
            1,
            MAX_MAX_BYTES,
        )?,
    };
    let secs = bound(
        "max-time",
        args.max_time,
        DEFAULT_MAX_TIME_SECS,
        0,
        MAX_MAX_TIME_SECS,
    )?;
    Ok((limits, secs))
}

fn crack_error(error: &CrackError) -> CommandError {
    let reason = match error {
        CrackError::Token(e) => return token_error(e),
        CrackError::SignatureSize { .. } => reasons::SIGNATURE_SIZE,
        CrackError::NoAlg | CrackError::None | CrackError::NotHmac { .. } | CrackError::Unknown => {
            reasons::ALG_NOT_HMAC
        }
    };
    CommandError::usage(reason, error.to_string()).with_fix("teapot token decode --help")
}

/// The path given, as the record shows it.
fn shown(arg: &str) -> String {
    clipped_for_record(arg, 256).escape_debug().to_string()
}

fn unreadable(arg: &str, why: &str) -> CommandError {
    CommandError::usage(
        reasons::WORDLIST_UNREADABLE,
        format!("cannot read the word list `{}`: {why}", shown(arg)),
    )
    .with_fix(FIX)
}

/// `--wordlist` as an absolute path: a relative one only where the handler
/// runs in the caller's directory (the CLI makes it absolute first).
fn wordlist_path(ctx: &impl ProjectCtx, arg: &str) -> Result<PathBuf, CommandError> {
    let path = Path::new(arg);
    if path.is_absolute() {
        return Ok(path.to_owned());
    }
    if !ctx.relative_paths_ok() {
        return Err(CommandError::usage(
            "absolute-path-needed",
            format!(
                "`{}` is relative, and the engine runs in another directory",
                shown(arg)
            ),
        )
        .with_fix("teapot token crack --from @last --wordlist /absolute/path/to/words.txt"));
    }
    let cwd = std::env::current_dir()
        .map_err(|e| CommandError::system("cwd-unreadable", e.to_string()))?;
    Ok(cwd.join(path))
}

/// Opens the word list once, without waiting on a FIFO, and checks the
/// opened file: regular, and not inside `.teapot/` by the path given or by
/// the kernel's path of the descriptor.
fn open_wordlist(arg: &str, path: &Path) -> Result<File, CommandError> {
    const SECRET: &str = "it is inside a project's .teapot directory, which holds the project's secrets; a word list is never read from there";
    if is_project_secret_path(path) {
        return Err(unreadable(arg, SECRET));
    }
    let cannot = |e: &dyn std::fmt::Display| unreadable(arg, &e.to_string());
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NONBLOCK | OFlags::NOCTTY).bits().cast_signed())
        .open(path)
        .map_err(|e| unreadable(arg, &e.kind().to_string()))?;
    if !file.metadata().map_err(|e| cannot(&e.kind()))?.is_file() {
        return Err(unreadable(arg, "it is not a regular file"));
    }
    let opened = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map_err(|e| cannot(&e.kind()))?;
    if is_project_secret_path(&opened) {
        return Err(unreadable(arg, SECRET));
    }
    // `O_NONBLOCK` only kept the open from waiting; reads block as usual.
    let flags = rustix::fs::fcntl_getfl(&file).map_err(|e| cannot(&e))?;
    rustix::fs::fcntl_setfl(&file, flags - OFlags::NONBLOCK).map_err(|e| cannot(&e))?;
    Ok(file)
}

/// Runs the loop until `deadline`, stopping early once `cancel` is set.
fn run(
    target: &Target,
    file: impl std::io::Read,
    limits: Limits,
    clock: &SharedClock,
    deadline: Duration,
    cancel: &AtomicBool,
) -> Result<Report, CommandError> {
    let mut stop = || {
        if cancel.load(Ordering::Relaxed) {
            Some(Stop::Cancelled)
        } else if clock.monotonic() >= deadline {
            Some(Stop::Time)
        } else {
            None
        }
    };
    crack::crack(target, file, limits, &mut stop).map_err(|kind| {
        CommandError::system(
            reasons::WORDLIST_UNREADABLE,
            format!("reading the word list failed: {kind}"),
        )
    })
}

/// [`run`] on a thread of its own when on a runtime (module docs).
async fn run_off_runtime(
    target: Target,
    file: impl std::io::Read + Send + 'static,
    limits: Limits,
    clock: SharedClock,
    secs: u64,
) -> Result<Report, CommandError> {
    /// Sets the cancel flag and hands the worker to a joiner thread.
    struct CancelOnDrop(Arc<AtomicBool>, Option<std::thread::JoinHandle<()>>);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
            // Never join here: this runs on a runtime thread. The worker
            // ends within one word; a small thread reaps it.
            if let Some(worker) = self.1.take() {
                let _ = std::thread::Builder::new()
                    .name("teapot-crack-join".to_owned())
                    .spawn(move || {
                        let _ = worker.join();
                    });
            }
        }
    }
    let deadline = clock.monotonic() + Duration::from_secs(secs);
    let cancel = Arc::new(AtomicBool::new(false));
    let Some(task) = asupersync::Cx::current() else {
        return run(&target, file, limits, &clock, deadline, &cancel);
    };
    let internal = |why: &str| CommandError::system(reason::INTERNAL, why.to_owned());
    let mut guard = CancelOnDrop(Arc::clone(&cancel), None);
    let (tx, mut rx) = asupersync::channel::oneshot::channel();
    guard.1 = Some(
        std::thread::Builder::new()
            .name("teapot-crack".to_owned())
            .spawn(move || {
                let _ = tx.send_blocking(run(&target, file, limits, &clock, deadline, &cancel));
            })
            .map_err(|e| internal(&format!("cannot start the crack thread: {e}")))?,
    );
    // The guard drops on every way out: the flag is set (harmless once the
    // loop has sent its report) and the worker is reaped off this thread.
    rx.recv(&task)
        .await
        .map_err(|_| internal("the crack thread ended without a result"))?
}

/// The secret as text, when it is UTF-8 without control characters.
fn printable(secret: &[u8]) -> Option<String> {
    std::str::from_utf8(secret)
        .ok()
        .filter(|s| !s.chars().any(char::is_control))
        .map(str::to_owned)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn stopped_advice(by: Stop, line: u64) -> Advice {
    let raise = match by {
        Stop::Words => "raise --max-words to go on",
        Stop::Bytes => "raise --max-bytes to go on",
        Stop::Time => "raise --max-time to go on",
        Stop::Cancelled => "the call was cancelled",
    };
    Advice::new(
        AdviceLevel::Warn,
        "stopped",
        format!(
            "stopped by {} at line {line}: that line and the rest were not tried; {raise}",
            by.name()
        ),
    )
}

/// What the outcome adds to the result and the advice.
fn outcome(out: &mut CrackResult, advice: &mut Vec<Advice>, report: &Report, alg: Alg, show: bool) {
    match &report.outcome {
        Outcome::Found { line, secret } => {
            "found".clone_into(&mut out.outcome);
            out.found = true;
            out.line = Some(*line);
            out.secret_bytes = Some(secret.len());
            advice.push(Advice::new(
                AdviceLevel::Warn,
                "found",
                format!(
                    "line {line} of the word list signs this token: its {} secret is a word anyone with that list can find, so anyone can sign tokens the server accepts",
                    alg.name()
                ),
            ));
            if show {
                out.secret_shown = true;
                out.secret = printable(secret);
                out.secret_hex = Some(hex(secret));
            } else {
                advice.push(Advice::new(
                    AdviceLevel::Info,
                    "secret-redacted",
                    format!(
                        "the secret is not printed: it is line {line} of the word list ({} bytes); --show-secret prints it",
                        secret.len()
                    ),
                ));
            }
        }
        Outcome::NotFound => {
            "not-found".clone_into(&mut out.outcome);
            advice.push(Advice::new(
                AdviceLevel::Info,
                "not-found",
                format!(
                    "the whole word list was read: none of the {} words tried signs this token",
                    report.words_tried
                ),
            ));
        }
        Outcome::Stopped { by, line } => {
            "stopped".clone_into(&mut out.outcome);
            out.line = Some(*line);
            out.stopped_by = Some(by.name().to_owned());
            advice.push(stopped_advice(*by, *line));
        }
    }
}

/// A flow's token: where it was, and advice on the flow's other tokens.
fn from_flow(out: &mut CrackResult, advice: &mut Vec<Advice>, origin: Origin) {
    if let Origin::Flow {
        id,
        occurrence,
        location,
        candidates,
        gaps,
        ..
    } = origin
    {
        "flow".clone_into(&mut out.source);
        out.flow = Some(id.0);
        out.location = Some(location);
        out.occurrence = Some(occurrence);
        if candidates.len() > 1 {
            advice.push(Advice::new(
                AdviceLevel::Info,
                "more-tokens",
                format!(
                    "flow {id} holds {} tokens; this is number {occurrence} (`token decode --from {id}` lists them)",
                    candidates.len()
                ),
            ));
        }
        if !gaps.is_empty() {
            advice.push(Advice::new(
                AdviceLevel::Warn,
                "search-incomplete",
                format!(
                    "not every token in flow {id} could be checked ({})",
                    gaps.join("; ")
                ),
            ));
        }
    }
}

fn reply(
    report: &Report,
    alg: Alg,
    origin: Origin,
    show: bool,
    limits: Limits,
    secs: u64,
) -> Reply<CrackResult> {
    let mut out = CrackResult {
        outcome: String::new(),
        found: false,
        alg: alg.name().to_owned(),
        line: None,
        stopped_by: None,
        words_tried: report.words_tried,
        lines_read: report.lines,
        bytes_read: report.bytes_read,
        blank_lines: report.blank_lines,
        long_lines: report.long_lines,
        first_long_line: report.first_long_line,
        secret_shown: false,
        secret_bytes: None,
        secret: None,
        secret_hex: None,
        source: "supplied".to_owned(),
        flow: None,
        location: None,
        occurrence: None,
        limits: CrackLimits {
            max_words: limits.max_words,
            max_bytes: limits.max_bytes,
            max_time_secs: secs,
            max_word_bytes: MAX_WORD,
        },
    };
    let mut advice = Vec::new();
    outcome(&mut out, &mut advice, report, alg, show);
    if let Some(first) = report.first_long_line {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "long-lines",
            format!(
                "{} line(s) longer than {MAX_WORD} bytes were skipped, not tried (the first is line {first})",
                report.long_lines
            ),
        ));
    }
    from_flow(&mut out, &mut advice, origin);
    let mut reply = Reply::new(out);
    for a in advice {
        reply = reply.advise(a);
    }
    reply
}

/// The clock a run's deadline is judged by: the engine's own (the lab's
/// virtual clock in tests), or the system clock offline.
trait CrackCtx: ProjectCtx + Settle {
    fn clock(&self) -> SharedClock;
}

impl CrackCtx for Offline {
    fn clock(&self) -> SharedClock {
        SystemClock::shared()
    }
}

impl CrackCtx for EngineCtx {
    fn clock(&self) -> SharedClock {
        self.clock.clone()
    }
}

async fn crack(
    ctx: &impl CrackCtx,
    args: TokenCrackArgs,
) -> Result<Reply<CrackResult>, CommandError> {
    let (limits, secs) = limits(&args)?;
    let path = wordlist_path(ctx, &args.wordlist)?;
    let taken = take(ctx, args.input()).await?;
    let target = Target::new(&taken.text, &taken.token).map_err(|e| crack_error(&e))?;
    let file = open_wordlist(&args.wordlist, &path)?;
    let alg = target.alg();
    let report = run_off_runtime(target, file, limits, ctx.clock(), secs).await?;
    Ok(reply(
        &report,
        alg,
        taken.origin,
        args.show_secret,
        limits,
        secs,
    ))
}

macro_rules! handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for TokenCrack {
            fn run(
                ctx: &$ctx,
                args: TokenCrackArgs,
            ) -> impl Future<Output = Result<Reply<CrackResult>, CommandError>> + Send {
                crack(ctx, args)
            }
        }
    };
}

handlers!(Offline);
handlers!(EngineCtx);

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::sync::mpsc;

    use teapot_core::codec_text::b64;
    use teapot_core::token::sign::Key;

    use super::*;

    fn target() -> Target {
        let e = |b: &[u8]| b64::encode(b, true, 1 << 10).expect("small");
        let input = format!("{}.{}", e(br#"{"alg":"HS256"}"#), e(b"{}"));
        let key = Key::new(Alg::Hs256, "PUBLIC-TEST-never-in-the-list").expect("a secret");
        let text = format!("{input}.{}", e(&key.sign(input.as_bytes()).expect("signs")));
        Target::new(&text, &teapot_core::token::decode(&text).expect("token")).expect("target")
    }

    /// An endless word list that says when it is dropped: when the thread
    /// that owns it ends.
    struct Endless(mpsc::Sender<()>);
    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = if i % 8 == 7 { b'\n' } else { b'w' };
            }
            Ok(buf.len())
        }
    }
    impl Drop for Endless {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    /// Dropping the call's future (here, a timeout) stops the loop: its
    /// thread ends and drops the word list, with no other bound near.
    #[test]
    fn dropping_the_call_ends_the_crack_thread() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .expect("runtime");
        let (dropped, ended) = mpsc::channel();
        let limits = Limits {
            max_words: MAX_MAX_WORDS,
            max_bytes: MAX_MAX_BYTES,
        };
        let timed_out = runtime.block_on(async move {
            let cx = asupersync::Cx::current().expect("runtime context");
            let call = Box::pin(run_off_runtime(
                target(),
                Endless(dropped),
                limits,
                SystemClock::shared(),
                MAX_MAX_TIME_SECS,
            ));
            asupersync::time::timeout(cx.now(), Duration::from_millis(50), call)
                .await
                .is_err()
        });
        assert!(timed_out, "the endless list ended by itself");
        ended
            .recv_timeout(Duration::from_secs(30))
            .expect("the crack thread ended after the call was dropped");
    }

    /// A clock that moves one second each time it is read.
    #[derive(Debug, Default)]
    struct Stepping(std::sync::atomic::AtomicU64);
    impl crate::clock::Clock for Stepping {
        fn now_utc(&self) -> time::OffsetDateTime {
            time::macros::datetime!(2026-12-14 00:00 UTC)
        }
        fn monotonic(&self) -> Duration {
            Duration::from_secs(self.0.fetch_add(1, Ordering::SeqCst))
        }
    }

    /// The deadline is the context's clock's: with a clock that moves a
    /// second per reading, a 3-second run stops by max-time after a fixed
    /// number of readings, however fast the machine is.
    #[test]
    fn the_deadline_is_judged_by_the_clock_given() {
        let (dropped, _ended) = mpsc::channel();
        let clock: SharedClock = Arc::new(Stepping::default());
        let report = runtime_free(&clock, Endless(dropped), 3);
        match report.outcome {
            Outcome::Stopped {
                by: Stop::Time,
                line,
            } => assert_eq!(report.words_tried, line - 1),
            other => panic!("{other:?}"),
        }
        assert!(report.words_tried < 3, "{}", report.words_tried);
    }

    /// [`run_off_runtime`] with no runtime: on this thread.
    fn runtime_free(clock: &SharedClock, list: Endless, secs: u64) -> Report {
        let call = run_off_runtime(target(), list, Limits::default(), Arc::clone(clock), secs);
        let mut call = std::pin::pin!(call);
        let waker = std::task::Waker::noop();
        match call
            .as_mut()
            .poll(&mut std::task::Context::from_waker(waker))
        {
            std::task::Poll::Ready(report) => report.expect("runs"),
            std::task::Poll::Pending => panic!("no runtime: it runs to the end at once"),
        }
    }

    #[test]
    fn a_cancel_flag_stops_the_loop_before_the_next_word() {
        let (dropped, _ended) = mpsc::channel();
        let report = run(
            &target(),
            Endless(dropped),
            Limits::default(),
            &SystemClock::shared(),
            Duration::from_secs(600),
            &AtomicBool::new(true),
        )
        .expect("runs");
        assert!(matches!(
            report.outcome,
            Outcome::Stopped {
                by: Stop::Cancelled,
                line: 1
            }
        ));
        assert_eq!(report.words_tried, 0);
    }
}
