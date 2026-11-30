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

use signal_hook::consts::{SIGINT, SIGTERM};
use teapot_api::commands::demo::{DemoArgs, DemoStarted};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Envelope, Exit};
use teapot_engine::commands::proxy::engine_error;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_testbed::server::Testbed;

use crate::format::Style;
use crate::globals::Env;

const START_GUARD: Duration = Duration::from_secs(60);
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
    ) -> Result<Self, CommandError> {
        let mut options = EngineOptions::new(project, env.clone()).with_demo_containment();
        options.handle_signals = false;
        options.listen = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        // The launcher owns diagnostics and the TUI's terminal. A demo engine
        // is short-lived, so it does not install a process-global log sink.
        options.log = None;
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
        let Ok(started) = started_rx.recv_timeout(START_GUARD) else {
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

/// Runs `teapot demo` after the common front end has parsed its arguments.
#[allow(
    clippy::too_many_lines,
    reason = "one function owns demo setup, presentation, wait and teardown"
)]
pub fn run(
    args: serde_json::Value,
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
    let testbed = match Testbed::start() {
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
    let project = match teapot_engine::commands::demo::prepare(&data, origin, args.reset) {
        Ok(project) => project,
        Err(e) => return fail(stderr, style, &e),
    };
    let mut engine = match RunningEngine::start(project.clone(), &env.vars) {
        Ok(engine) => engine,
        Err(e) => return fail(stderr, style, &e),
    };
    let url = format!("http://{origin}/app/demo");
    let value = DemoStarted {
        url: url.clone(),
        project: project.root().display().to_string(),
        proxy: engine.started.listener.to_string(),
    };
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
        advice: vec![
            Advice::new(
                AdviceLevel::Info,
                "demo-proxy",
                format!(
                    "Open {url} through the proxy at http://{}",
                    engine.started.listener
                ),
            ),
            Advice::next(format!(
                "teapot --project {} flows list",
                project.root().display()
            )),
        ],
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
