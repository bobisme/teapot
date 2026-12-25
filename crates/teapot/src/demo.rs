//! The bundled, loopback-only practice app launcher.
//!
//! The testbed and engine live in this process. The engine is constructed
//! with the immutable demo containment option before its thread starts, and
//! dropping the launcher first asks that exact engine to stop and joins it.

use std::borrow::Cow;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;
use teapot_api::registry::{ArgClass, CommandLine};

use signal_hook::consts::{SIGINT, SIGTERM};
use teapot_api::commands::demo::{DemoArgs, DemoStarted};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Envelope, Exit};
use teapot_engine::commands::proxy::engine_error;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_testbed::server::Testbed;

use crate::format::Style;
use crate::globals::Env;

const START_GUARD: Duration = Duration::from_secs(60);

/// Waits [`START_GUARD`] for `rx`, and `stall` each time `got_on` says that
/// the engine did (bn-38jzk: an old demo project is upgraded first).
fn wait_for<T>(
    rx: &mpsc::Receiver<T>,
    stall: Duration,
    mut got_on: impl FnMut() -> bool,
) -> Result<T, mpsc::RecvTimeoutError> {
    let mut since = std::time::Instant::now();
    let mut guard = START_GUARD;
    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            other => return other,
        }
        if got_on() {
            since = std::time::Instant::now();
            guard = stall;
        } else if since.elapsed() >= guard {
            return Err(mpsc::RecvTimeoutError::Timeout);
        }
    }
}
const WAIT_TICK: Duration = Duration::from_millis(50);

struct RunningEngine {
    started: Started,
    done: mpsc::Receiver<Result<Stopped, EngineError>>,
    thread: Option<JoinHandle<()>>,
}

impl RunningEngine {
    fn start(
        project: teapot_store::project::ProjectDir,
        env: &teapot_core::dirs::Env,
        pass: Option<std::path::PathBuf>,
    ) -> Result<Self, CommandError> {
        let dir = project.clone();
        let mut options = EngineOptions::new(project, env.clone()).with_demo_containment();
        // The demo's egress stays loopback-only whatever the pass allows; the
        // pass only adds the gate's checks, as for `proxy start`.
        options.policy.pass = pass;
        options.handle_signals = false;
        options.listen = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        // The launcher owns diagnostics and the TUI's terminal, so a demo
        // engine installs no process-global log sink, except the one that
        // `demo --detach` starts: its own process names its log file, and
        // it writes it like every detached engine (bn-mnt4).
        options.log = env.get(teapot_engine::obs::log::ENGINE_LOG_ENV).map(|_| {
            teapot_engine::obs::log::LogOptions {
                level: None,
                stderr: false,
            }
        });
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let (done_tx, done) = mpsc::sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("teapot-demo-engine".to_owned())
            .spawn(move || {
                let result = engine::run(options, |started| {
                    let _ = started_tx.send(started.clone());
                });
                let _ = done_tx.send(result);
            })
            .map_err(|e| {
                CommandError::system("demo-engine", format!("start engine thread: {e}"))
            })?;
        // The engine runs here: its lines are on standard error already.
        let mut lines = 0;
        let mut got_on = || {
            let now = teapot_engine::start_watch::lines();
            std::mem::replace(&mut lines, now) != now
        };
        let started = loop {
            let started = wait_for(&started_rx, START_GUARD, &mut got_on);
            // It ends with this process, and that would undo the upgrade: the
            // person decides.
            if matches!(started, Err(mpsc::RecvTimeoutError::Timeout))
                && teapot_engine::commands::proxy::upgrading(&dir).is_some()
            {
                eprintln!(
                    "teapot: the upgrade of the project store has not got on for {} s; still waiting, since a stop would undo it",
                    START_GUARD.as_secs()
                );
                continue;
            }
            break started;
        };
        let Ok(started) = started else {
            let error = done
                .recv_timeout(Duration::from_secs(1))
                .ok()
                .and_then(Result::err)
                .map_or_else(
                    || CommandError::system("demo-engine", "the demo engine did not start"),
                    engine_error,
                );
            // A wedged engine must not wedge the launcher while it reports
            // the guarded start failure. Process exit reclaims its thread.
            drop(thread);
            return Err(error);
        };
        // Started: the start-up capture that was this process's standard
        // error is no longer wanted; whatever it says goes through the log.
        if env.get(teapot_engine::obs::log::ENGINE_LOG_ENV).is_some() {
            let _ = teapot_engine::obs::log::silence_stderr();
        }
        Ok(Self {
            started,
            done,
            thread: Some(thread),
        })
    }

    fn wait(
        &mut self,
        interrupted: &AtomicBool,
        terminated: &AtomicBool,
    ) -> Result<(), CommandError> {
        loop {
            if interrupted.load(Ordering::Relaxed) || terminated.load(Ordering::Relaxed) {
                self.started.shutdown.request();
                return Ok(());
            }
            match self.done.recv_timeout(WAIT_TICK) {
                Ok(result) => {
                    if let Some(thread) = self.thread.take() {
                        let _ = thread.join();
                    }
                    return result.map(|_| ()).map_err(engine_error);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(CommandError::system(
                        "demo-engine",
                        "the demo engine thread ended without a result",
                    ));
                }
            }
        }
    }

    fn stop_and_join(&mut self) -> Result<(), CommandError> {
        if self.thread.is_none() {
            return Ok(());
        }
        self.started.shutdown.request();
        let result = self.done.recv().map_err(|_| {
            CommandError::system(
                "demo-engine",
                "the demo engine thread ended without a result",
            )
        })?;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        result.map(|_| ()).map_err(engine_error)
    }
}

impl Drop for RunningEngine {
    fn drop(&mut self) {
        if self.thread.is_some() {
            let _ = self.stop_and_join();
        }
    }
}

fn fail(stderr: &mut dyn Write, style: &Style, error: &CommandError) -> Exit {
    crate::errors::report(stderr, error, style)
}

fn install_signals() -> Result<(Arc<AtomicBool>, Arc<AtomicBool>), CommandError> {
    let interrupted = Arc::new(AtomicBool::new(false));
    let terminated = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(SIGINT, Arc::clone(&interrupted))
        .map_err(|e| CommandError::system("signals-failed", e.to_string()))?;
    signal_hook::flag::register(SIGTERM, Arc::clone(&terminated))
        .map_err(|e| CommandError::system("signals-failed", e.to_string()))?;
    Ok((interrupted, terminated))
}

/// The child's refusal as its parent's answer: the child's own text and its
/// exit code. `refusal` is what [`DetachLog::refusal`] read: past its bound
/// (`None`) the text is withheld whole, with the child's exit code and class
/// kept. `None` back when the child said nothing (the caller reports a
/// generic failure).
fn forward_refusal(
    refusal: Option<&str>,
    exit: Exit,
    stderr: &mut dyn Write,
    style: &Style,
) -> Option<Exit> {
    match refusal.map(str::trim) {
        Some("") => None,
        Some(text) => {
            let _ = stderr.write_all(text.as_bytes());
            let _ = stderr.write_all(b"\n");
            let _ = stderr.flush();
            Some(exit)
        }
        None => {
            let error = teapot_engine::commands::proxy::withheld_refusal(
                exit,
                "the background demo",
                "teapot demo (in the foreground, to see why)",
            );
            let _ = fail(stderr, style, &error);
            Some(exit)
        }
    }
}

/// The background demo's one line, waited for while it gets on.
fn first_line<T>(
    line: &mpsc::Receiver<T>,
    log: &teapot_engine::commands::proxy::DetachLog,
    progress: &teapot_engine::commands::proxy::StartProgress,
    stall: Duration,
) -> Result<T, mpsc::RecvTimeoutError> {
    let capture = log.reader().ok();
    wait_for(line, stall, || {
        (capture.as_ref()).is_some_and(|c| progress.look(c, &|line| eprintln!("{line}")))
    })
}

/// The background demo ended, or is stopped here when it `timed_out`, before
/// it gave its line: says why.
fn not_started(
    mut child: std::process::Child,
    reader: JoinHandle<()>,
    detach_log: teapot_engine::commands::proxy::DetachLog,
    timed_out: bool,
    stderr: &mut dyn Write,
    style: &Style,
) -> Exit {
    let log_path = detach_log.log_path.clone();
    if timed_out {
        let _ = child.kill();
    }
    let status = child.wait();
    let _ = reader.join();
    // The child's verdict is its exit status, and its refusal is
    // read whole under a bound of its own, never the display tail
    // (bn-3mc2, review cr-35e7m7).
    let refusal = detach_log.refusal();
    let log_text = detach_log.tail();
    // It has exited (or was killed and waited for): nothing runs.
    detach_log.finish(true);
    // The child refused on its own (demo-running, not-a-demo-project,
    // pass-not-found, ...): its error is the answer, in the format it
    // printed it, with its exit code.
    let child_exit = status
        .ok()
        .and_then(|s| s.code())
        .and_then(|c| u8::try_from(c).ok())
        .and_then(Exit::from_code)
        .filter(|exit| !timed_out && *exit != Exit::Success);
    if let Some(exit) = child_exit
        && let Some(done) = forward_refusal(refusal.as_deref(), exit, stderr, style)
    {
        return done;
    }
    let detail = if timed_out {
        "timed out"
    } else {
        log_text.lines().last().unwrap_or("it exited")
    };
    let message = format!(
        "the background demo did not start: {detail}{}",
        teapot_engine::commands::proxy::log_hint(&log_path)
    );
    fail(
        stderr,
        style,
        &CommandError::system("detach-failed", message),
    )
}

/// `--detach`: runs this command line again in the background (its own
/// process group, as `proxy start --detach` does), forwards the one JSON
/// response it prints and returns. The background demo is stopped with
/// `teapot proxy stop --project PROJECT`, like any engine. `project` is the
/// one it opens, when it is there already.
fn detach(
    env: &Env,
    project: Option<&teapot_store::project::ProjectDir>,
    stdout: &mut (dyn Write + Send),
    stderr: &mut dyn Write,
    style: &Style,
) -> Exit {
    use std::io::{BufRead as _, BufReader};
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;

    let fail_start = |stderr: &mut dyn Write, message: String| {
        fail(
            stderr,
            style,
            &CommandError::system("detach-failed", message),
        )
    };
    let mut argv: Vec<std::ffi::OsString> =
        std::env::args_os().filter(|a| a != "--detach").collect();
    if !argv.iter().any(|a| a == "--print-url") {
        argv.push("--print-url".into());
    }
    let command = match teapot_engine::commands::proxy::own_command(&argv) {
        Ok(command) => command,
        Err(e) => return fail(stderr, style, &e),
    };
    let detach_log = match teapot_engine::commands::proxy::detach_log(&env.vars) {
        Ok(log) => log,
        Err(e) => return fail(stderr, style, &e),
    };
    // engine-child: this starts the background demo engine itself:
    // `detach_log.apply` gives it the marker and the lock on purpose
    // (bn-3mc2).
    let mut process = std::process::Command::new(&command[0]);
    // bn-rjsa0: no descriptor this process inherited.
    teapot_core::child::no_inherited_fds(&mut process);
    // bn-1zne: under the tests, the background demo ends with the test.
    teapot_engine::test_owner::bind(&mut process, &env.vars);
    // The background demo logs like any detached engine: its own log file,
    // its start-up on a transient capture, a lock on its standard input.
    if let Err(e) = detach_log.apply(&mut process) {
        detach_log.finish(true);
        return fail(stderr, style, &e);
    }
    let spawned = process
        .args(&command[1..])
        .stdout(Stdio::piped())
        // Its own process group: the terminal's ^C does not reach it.
        .process_group(0)
        .spawn();
    // The command holds copies of the capture and the lock; the demo has its
    // own now, and the lock must be free the moment the demo is gone.
    drop(process);
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            detach_log.finish(true);
            return fail_start(stderr, format!("cannot start the background demo: {e}"));
        }
    };
    let pipe = child.stdout.take().expect("piped stdout");
    let (line_tx, line_rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut line = String::new();
        let read = BufReader::new(pipe).read_line(&mut line);
        let _ = line_tx.send(read.map(|_| line));
    });
    let progress = teapot_engine::commands::proxy::StartProgress::default();
    let line = match first_line(&line_rx, &detach_log, &progress, START_GUARD) {
        Ok(Ok(line)) if !line.trim().is_empty() => line,
        other => {
            let timed_out = other.is_err();
            let left = timed_out.then_some(project).flatten().and_then(|dir| {
                teapot_engine::commands::proxy::demo_left_upgrading(
                    &mut child,
                    dir,
                    &progress,
                    &detach_log,
                    START_GUARD,
                )
            });
            if let Some(left) = left {
                detach_log.finish(false);
                return fail(stderr, style, &left);
            }
            return not_started(child, reader, detach_log, timed_out, stderr, style);
        }
    };
    // The demo prints nothing more; closing our end cannot disturb it. The
    // capture has done its work. The demo's log stays: `teapot proxy status
    // --project PROJECT` shows where.
    drop(reader);
    detach_log.finish(false);
    // The demo masked its line with its own secrets (bn-4u95v); this
    // process's are masked here too.
    let line = teapot_engine::obs::mask::sanitize_line(line.as_bytes());
    if stdout
        .write_all(&line)
        .and_then(|()| stdout.flush())
        .is_err()
    {
        return Exit::System;
    }
    Exit::Success
}

/// Runs `teapot demo` after the common front end has parsed its arguments.
#[allow(
    clippy::too_many_lines,
    reason = "one function owns demo setup, presentation, wait and teardown"
)]
pub fn run(
    args: serde_json::Value,
    project_flag: Option<&std::path::Path>,
    env: &Env,
    stdout: &mut (dyn Write + Send),
    stderr: &mut dyn Write,
    style: &Style,
) -> Exit {
    let args: DemoArgs = match serde_json::from_value(args) {
        Ok(args) => args,
        Err(e) => {
            return fail(
                stderr,
                style,
                &CommandError::system("internal", format!("cannot decode demo arguments: {e}")),
            );
        }
    };
    if args.enforce == Some(true) {
        return fail(
            stderr,
            style,
            &CommandError::refused(
                "demo-not-enforceable",
                "the demo target is on loopback, which playpen cannot enforce",
            )
            .with_fix("teapot demo --no-enforce"),
        );
    }
    let data = match teapot_core::dirs::data_dir(&env.vars) {
        Ok(path) => path,
        Err(e) => {
            return fail(
                stderr,
                style,
                &CommandError::system("demo-project", e.to_string()),
            );
        }
    };
    let existing =
        teapot_engine::commands::demo::existing(&data, project_flag, args.new, args.reset);
    if args.detach {
        let project = existing.map(teapot_store::project::ProjectDir::new);
        return detach(env, project.as_ref(), stdout, stderr, style);
    }
    let pass = args.pass.as_deref().map(|pass| {
        let pass = std::path::PathBuf::from(pass);
        match &env.cwd {
            Some(cwd) if pass.is_relative() => cwd.join(pass),
            _ => pass,
        }
    });
    if let Some(pass) = &pass
        && !pass.is_file()
    {
        return fail(
            stderr,
            style,
            &CommandError::usage(
                "pass-not-found",
                format!("the pass file {} does not exist", pass.display()),
            )
            .with_fix("teapot demo --pass /absolute/path/engagement.pass.toml"),
        );
    }
    // Resume the named project, else the most recent one, unless a new or
    // reset project was asked for. A resumed project keeps the practice
    // app's port when it is free, so its captured URLs and any pass naming
    // that port still fit.
    let resume_path = existing.filter(|_| !args.reset);
    let wanted_port = resume_path
        .as_deref()
        .and_then(|path| {
            teapot_engine::commands::demo::previous_port(&teapot_store::project::ProjectDir::new(
                path,
            ))
        })
        .unwrap_or(0);
    let started = Testbed::start_with(teapot_testbed::server::Options {
        port: wanted_port,
        ..teapot_testbed::server::Options::default()
    })
    .or_else(|_| Testbed::start());
    let testbed = match started {
        Ok(testbed) => testbed,
        Err(e) => {
            return fail(
                stderr,
                style,
                &CommandError::system("demo-testbed", format!("start bundled testbed: {e}")),
            );
        }
    };
    let origin = testbed.http_addr();
    if !origin.ip().is_loopback() {
        return fail(
            stderr,
            style,
            &CommandError::system("demo-testbed", "the bundled testbed did not bind loopback"),
        );
    }
    let prepared = match &resume_path {
        Some(path) => teapot_engine::commands::demo::resume(path, origin),
        None => teapot_engine::commands::demo::prepare(&data, origin, args.reset),
    };
    let project = match prepared {
        Ok(project) => project,
        Err(e) => return fail(stderr, style, &e),
    };
    let resumed = resume_path.is_some();
    let mut engine = match RunningEngine::start(project.clone(), &env.vars, pass.clone()) {
        Ok(engine) => engine,
        Err(e) => return fail(stderr, style, &e),
    };
    let url = format!("http://{origin}/app/demo");
    let value = DemoStarted {
        url: url.clone(),
        project: project.root().display().to_string(),
        proxy: engine.started.listener.to_string(),
        resumed,
    };
    let project_arg = project.root().display().to_string();
    let name = project
        .root()
        .file_name()
        .map_or_else(|| project_arg.clone(), |n| n.to_string_lossy().into_owned());
    let mut advice = vec![
        Advice::new(
            AdviceLevel::Info,
            "demo-project",
            if resumed {
                format!(
                    "Resumed demo project {name} ({project_arg}); its flows and sessions are kept. `teapot demo --new` starts a fresh one"
                )
            } else {
                format!("Started new demo project {name} ({project_arg})")
            },
        ),
        Advice::new(
            AdviceLevel::Info,
            "demo-proxy",
            format!(
                "Open {url} through the proxy at http://{}",
                engine.started.listener
            ),
        ),
        Advice::next(CommandLine::with_classed(
            "teapot --project {} flows list",
            &[(ArgClass::Filter, &project_arg)],
        )),
    ];
    // bn-245u: the resumed project's port was taken by something else, so the
    // practice app moved. Say so: captured URLs and a pass naming the old port
    // no longer fit, and a silent move looks like a different app.
    if wanted_port != 0 && origin.port() != wanted_port {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "demo-port-changed",
            format!(
                "The practice app's port {wanted_port} is in use, so it moved: http://{}:{wanted_port}/app/demo is now {url}. Captured URLs and a pass that name port {wanted_port} no longer reach it",
                origin.ip()
            ),
        ));
    }
    if let Some(pass) = &pass {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "demo-pass",
            format!(
                "Engine started with the pass {}; it must list 127.0.0.1 and port {} or the proxy refuses the practice app. Egress stays loopback-only",
                pass.display(),
                origin.port()
            ),
        ));
    }
    if args.print_url {
        advice.push(
            Advice::new(
                AdviceLevel::Info,
                "demo-stop",
                "Stop the demo and its loopback target with this command",
            )
            .with_command(CommandLine::with_classed(
                "teapot proxy stop --project {}",
                &[(ArgClass::Filter, &project_arg)],
            )),
        );
    }
    let envelope = Envelope {
        key: Cow::Borrowed("demo"),
        value: match serde_json::to_value(value) {
            Ok(value) => value,
            Err(e) => {
                return fail(
                    stderr,
                    style,
                    &CommandError::system("internal", format!("encode demo result: {e}")),
                );
            }
        },
        advice,
        exit: Exit::Success,
    };
    if crate::format::write_result(stdout, &envelope, style, false).is_err() {
        return Exit::System;
    }

    let headed = env.stdin_tty && env.stdout_tty && !args.print_url;
    let result = if headed {
        let tui_args = crate::tui::TuiArgs {
            project: Some(project.root().to_owned()),
            pass: None,
            enforce: Some(false),
            tour: true,
            demo_url: Some(url),
            demo_proxy: Some(format!("http://{}", engine.started.listener)),
            remote: None,
        };
        let code = crate::tui::run(&tui_args, &env.vars, stderr, style);
        if code == Exit::Success.code() {
            Ok(())
        } else {
            Err(CommandError::system(
                "demo-tui",
                format!("the demo TUI exited with status {code}"),
            ))
        }
    } else {
        let (interrupted, terminated) = match install_signals() {
            Ok(flags) => flags,
            Err(e) => return fail(stderr, style, &e),
        };
        engine.wait(&interrupted, &terminated)
    };
    let stopped = engine.stop_and_join();
    drop(testbed);
    match result.and(stopped) {
        Ok(()) => Exit::Success,
        Err(e) => fail(stderr, style, &e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::Format;
    use teapot_engine::commands::proxy::{REFUSAL_BOUND, startup_refusal};

    fn style() -> Style {
        Style {
            format: Format::Text,
            color: false,
            quiet: false,
            raw: false,
            fields: Vec::new(),
            blocks: false,
            ascii: false,
            header: true,
            bool_words: &[],
            null_words: &[],
            rows_field: None,
            facts: false,
            omit_empty: false,
            fields_given: false,
            fold_long: false,
        }
    }

    /// What a failed detached demo's capture holds: 32,768 lines of `n`
    /// (more than the refusal bound), then `last`.
    fn forwarded(last: &str, exit: Exit) -> (Option<Exit>, String) {
        let mut capture = tempfile::tempfile().expect("capture");
        capture.write_all(&b"n\n".repeat(32_768)).expect("preamble");
        capture.write_all(last.as_bytes()).expect("last line");
        capture.write_all(b"\n").expect("newline");
        let refusal = startup_refusal(&capture);
        let mut stderr = Vec::new();
        let code = forward_refusal(refusal.as_deref(), exit, &mut stderr, &style());
        (code, String::from_utf8(stderr).expect("text"))
    }

    /// The reviewer's fixture (cr-35e7m7, round 2): a short refusal after a
    /// long preamble reaches the person, and the demo exits with the
    /// child's own code.
    #[test]
    fn a_short_refusal_after_a_long_preamble_is_forwarded_with_the_childs_exit() {
        let error = CommandError::refused("upstream-proxy-refused", "port unavailable");
        let line = serde_json::to_string(&error.to_envelope().to_value()).expect("json");
        let (code, said) = forwarded(&line, Exit::Refused);
        assert_eq!(code, Some(Exit::Refused));
        assert_eq!(said, format!("{line}\n"));
    }

    /// A final line over the bound is withheld whole, with the child's exit
    /// and class, whatever came before it.
    #[test]
    fn an_overlong_final_line_is_withheld_with_the_childs_exit_and_class() {
        let last = "x".repeat(usize::try_from(REFUSAL_BOUND).expect("fits") + 1);
        let (code, said) = forwarded(&last, Exit::Refused);
        assert_eq!(code, Some(Exit::Refused));
        assert!(said.contains("startup-refusal-withheld"), "{said}");
        assert!(!said.contains("xxxx"), "the text is not shown");
    }

    /// Not a test: the background demo of the test below. It says that it
    /// upgrades, once, and hangs.
    #[test]
    #[ignore = "the background process of the test below"]
    fn hanging_demo_process() {
        use teapot_engine::start_watch::PREFIX;
        let tmp = std::path::PathBuf::from(std::env::args_os().next_back().expect("a directory"));
        eprintln!("{PREFIX}upgrading the project store: schema 27 of 27 (2 s)");
        while tmp.exists() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// cr-26tw9r, th-28wnm7: a background demo that shows nothing more while
    /// it upgrades its project is left and named; any other is stopped.
    #[test]
    fn a_background_demo_that_upgrades_is_left_running() {
        use teapot_engine::commands::proxy::{StartProgress, demo_left_upgrading, detach_log};

        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = teapot_store::project::ProjectDir::new(tmp.path().join("demo-1"));
        std::fs::create_dir(dir.root()).expect("project");
        drop(dir.acquire("make").expect("project"));
        let set = |version: u32| {
            let db = rusqlite::Connection::open(dir.db_path()).expect("database");
            db.execute_batch(&format!("PRAGMA user_version = {version};"))
                .expect("version");
        };
        let env = teapot_core::dirs::Env::new().with("XDG_STATE_HOME", tmp.path().join("state"));
        let log = detach_log(&env).expect("log");
        let (_, module) = module_path!().split_once("::").expect("a module");
        let mut command = std::process::Command::new(std::env::current_exe().expect("this test"));
        command
            .arg(format!("{module}::hanging_demo_process"))
            .args(["--exact", "--ignored", "--nocapture"])
            .arg(tmp.path())
            .stdout(std::process::Stdio::null());
        log.apply(&mut command).expect("apply");
        let mut child = command.spawn().expect("the background process");

        let (_line, rx) = mpsc::channel::<()>();
        let progress = StartProgress::default();
        first_line(&rx, &log, &progress, Duration::ZERO).expect_err("it hangs");
        let mut left = |progress: &StartProgress| {
            demo_left_upgrading(&mut child, &dir, progress, &log, START_GUARD)
        };
        assert!(left(&progress).is_none(), "the store is up to date");
        set(teapot_store::schema::LATEST - 1);
        assert!(left(&StartProgress::default()).is_none(), "it said nothing");
        let error = left(&progress).expect("left running");
        let text = error.message();
        for part in [
            "has not got on for 60 s",
            "schema 27 of 27",
            "was left running",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(text.contains(&format!("(pid {})", child.id())), "{text}");
        assert!(matches!(child.try_wait(), Ok(None)), "it runs");
        let fix = error.fix().expect("a fix");
        assert!(fix.starts_with("teapot proxy status --project "), "{fix}");
        child.kill().expect("kill");
        child.wait().expect("wait");
        assert!(
            demo_left_upgrading(&mut child, &dir, &progress, &log, START_GUARD).is_none(),
            "it is gone"
        );
    }
}
