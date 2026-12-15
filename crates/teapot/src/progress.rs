//! Progress of `scan start --wait` on standard error (bn-2boh).
//!
//! A waited scan can run for minutes, and its result comes only at the end.
//! In text output with standard error at a terminal, a thread beside the
//! call asks the engine for `scan status` on a connection of its own and
//! writes one line: the scan's job, its stage, the requests sent, the
//! endpoints done of the planned ones and the findings. The line is written
//! at most once per [`EVERY`] (on a `TERM=dumb` terminal a new line at most
//! once per [`EVERY_DUMB`], with no cursor control) and erased before the
//! result is printed, so standard output gets the result alone.
//!
//! Nothing is shown with `--json` (stdout is one envelope, stderr stays
//! quiet), off a terminal, with `--quiet`, or without `--wait`.
//!
//! Which scan: the newest scan job when the call starts is noted, and only a
//! newer one is shown, so a prompt for `--yes` gets no progress line under
//! it. A scan another caller starts in the same moment could be shown
//! instead; the result printed at the end is always the call's own.

use std::io::Write;
use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::{Confirmation, NoItems};

use crate::format::{Format, Style};
use crate::globals::Env;
use crate::route::{Backend, Call, Engines, SocketEngines};

/// Least time between two progress lines on a terminal.
pub const EVERY: Duration = Duration::from_secs(2);

/// Least time between two progress lines on a `TERM=dumb` terminal, where
/// each is a new line.
pub const EVERY_DUMB: Duration = Duration::from_secs(10);

/// Most time the call waits for the thread to note the newest scan.
const NOTE_WAIT: Duration = Duration::from_secs(1);

/// The command whose wait is reported.
const SCAN_START: &str = "scan.start";

/// Erases the line the cursor is on.
const ERASE: &str = "\r\x1b[K";

/// Whether this call shows progress: `scan start --wait` (not a dry run),
/// text output, standard error at a terminal, no `--quiet`.
#[must_use]
pub fn wanted(command: &str, args: &Value, style: &Style, env: &Env) -> bool {
    command == SCAN_START
        && args.get("wait").and_then(Value::as_bool) == Some(true)
        && args.get("dry_run").and_then(Value::as_bool) != Some(true)
        && style.format != Format::Json
        && !style.quiet
        && env.stderr_tty
}

/// What the line says, read from a `scan status` result.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Progress {
    /// The scan's job.
    pub job: u64,
    /// `running`, `ending`, ...
    pub state: String,
    /// `probing`, `checking`, ...
    pub stage: String,
    /// Requests sent.
    pub sent: u64,
    /// Endpoints done.
    pub done: u64,
    /// Endpoints planned.
    pub endpoints: u64,
    /// Findings reported.
    pub findings: u64,
    /// bn-29t8: seconds it has sent nothing, once `scan status` says it
    /// waits (`waiting`); 0 otherwise.
    pub idle: u64,
}

impl Progress {
    /// Reads a `scan status` result; `None` without a job.
    #[must_use]
    pub fn of(scan: &Value) -> Option<Self> {
        let number = |path: &str| scan.pointer(path).and_then(Value::as_u64).unwrap_or(0);
        let word = |path: &str| {
            scan.pointer(path)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        Some(Self {
            job: scan.pointer("/job").and_then(Value::as_u64)?,
            state: word("/state"),
            stage: word("/stage"),
            sent: number("/sent"),
            done: number("/progress/endpoints_done"),
            endpoints: number("/plan/endpoints"),
            findings: number("/findings/reported"),
            idle: number("/waiting/idle_secs"),
        })
    }

    /// The progress line, with the time since the call started.
    #[must_use]
    pub fn line(&self, elapsed: Duration) -> String {
        let secs = elapsed.as_secs();
        // The state and stage come from the engine: only plain words.
        let plain = |w: &str| w.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        let shown = |w: &'_ str| {
            if plain(w) {
                w.to_owned()
            } else {
                "?".to_owned()
            }
        };
        // bn-29t8: a scan that sends nothing says so; `scan status` says
        // what it waits on.
        let idle = if self.idle > 0 {
            format!(", nothing sent for {} s", self.idle)
        } else {
            String::new()
        };
        format!(
            "scan {} {}, {}: {} requests sent, {} of {} endpoints done, {} finding{}{idle} ({}:{:02})",
            self.job,
            shown(&self.state),
            shown(&self.stage),
            self.sent,
            self.done,
            self.endpoints,
            self.findings,
            if self.findings == 1 { "" } else { "s" },
            secs / 60,
            secs % 60,
        )
    }
}

/// The thread that writes the progress line. Dropping it stops the thread,
/// erases the line and waits for the thread to end.
pub struct Reporter {
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Reporter {
    /// Starts the thread when `engines` can open a connection of its own;
    /// `None` otherwise (no progress, the call is not changed).
    #[must_use]
    pub fn start(engines: &dyn Engines, project: Option<PathBuf>, dumb: bool) -> Option<Self> {
        let engines = engines.detached()?;
        let (stop, stopped) = mpsc::channel::<()>();
        let (ready, noted) = mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("scan-progress".to_owned())
            .spawn(move || report(&engines, project.as_deref(), dumb, &ready, &stopped))
            .ok()?;
        // The newest scan is noted before the call starts one (bounded: a
        // slow engine only costs the first lines).
        let _ = noted.recv_timeout(NOTE_WAIT);
        Some(Self {
            stop: Some(stop),
            thread: Some(thread),
        })
    }
}

impl Drop for Reporter {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn status(backend: &mut dyn Backend) -> Option<Progress> {
    let call = Call {
        command: "scan.status".to_owned(),
        args: json!({}),
        confirmation: Confirmation::None,
    };
    let envelope = backend.invoke(&call, &mut NoItems).ok()?;
    Progress::of(&envelope.value)
}

fn report(
    engines: &SocketEngines,
    project: Option<&std::path::Path>,
    dumb: bool,
    ready: &Sender<()>,
    stopped: &mpsc::Receiver<()>,
) {
    let started = Instant::now();
    let Ok(Some(mut backend)) = engines.connect(project) else {
        let _ = ready.send(());
        return;
    };
    // The newest scan before this call's: only a newer one is shown.
    let before = status(&mut *backend).map_or(0, |p| p.job);
    let _ = ready.send(());
    let every = if dumb { EVERY_DUMB } else { EVERY };
    let mut shown = false;
    let mut stderr = std::io::stderr();
    while stopped.recv_timeout(every) == Err(RecvTimeoutError::Timeout) {
        let Some(scan) = status(&mut *backend).filter(|p| p.job > before) else {
            continue;
        };
        let text = scan.line(started.elapsed());
        let written = if dumb {
            writeln!(stderr, "{text}")
        } else {
            write!(stderr, "{ERASE}{text}")
        };
        if written.and_then(|()| stderr.flush()).is_err() {
            return;
        }
        shown = true;
    }
    if shown && !dumb {
        let _ = write!(stderr, "{ERASE}");
        let _ = stderr.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn style(format: Format) -> Style {
        Style {
            format,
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

    fn terminal() -> Env {
        Env {
            stderr_tty: true,
            ..Env::default()
        }
    }

    #[test]
    fn only_a_waited_scan_in_text_at_a_terminal_shows_progress() {
        let wait = json!({"wait": true});
        assert!(wanted(SCAN_START, &wait, &style(Format::Text), &terminal()));
        assert!(wanted(
            SCAN_START,
            &wait,
            &style(Format::Pretty),
            &terminal()
        ));
        // JSON: stdout is one envelope and stderr stays quiet.
        assert!(!wanted(
            SCAN_START,
            &wait,
            &style(Format::Json),
            &terminal()
        ));
        // Standard error is not a terminal (a pipe, a log file).
        assert!(!wanted(
            SCAN_START,
            &wait,
            &style(Format::Text),
            &Env::default()
        ));
        // No wait, a dry run, `--quiet`, another command.
        let none = json!({"wait": false});
        assert!(!wanted(
            SCAN_START,
            &none,
            &style(Format::Text),
            &terminal()
        ));
        let dry = json!({"wait": true, "dry_run": true});
        assert!(!wanted(SCAN_START, &dry, &style(Format::Text), &terminal()));
        let mut quiet = style(Format::Text);
        quiet.quiet = true;
        assert!(!wanted(SCAN_START, &wait, &quiet, &terminal()));
        assert!(!wanted(
            "crawl.start",
            &wait,
            &style(Format::Text),
            &terminal()
        ));
    }

    #[test]
    fn the_line_says_requests_endpoints_and_findings() {
        let scan = json!({
            "job": 12, "state": "running", "stage": "probing", "sent": 340,
            "plan": {"endpoints": 14}, "progress": {"endpoints_done": 3},
            "findings": {"reported": 1},
        });
        let mut progress = Progress::of(&scan).unwrap_or_else(|| panic!("a job: {scan}"));
        assert_eq!(
            progress.line(Duration::from_secs(75)),
            "scan 12 running, probing: 340 requests sent, 3 of 14 endpoints done, 1 finding (1:15)"
        );
        progress.findings = 2;
        assert!(progress.line(Duration::ZERO).ends_with("2 findings (0:00)"));
        // bn-29t8: a scan that waits says how long it has sent nothing.
        progress.idle = 45;
        assert!(
            progress
                .line(Duration::ZERO)
                .ends_with("2 findings, nothing sent for 45 s (0:00)")
        );
        progress.idle = 0;
        // No job: nothing to show. Text from the engine is never written raw.
        assert_eq!(Progress::of(&json!({"state": "running"})), None);
        progress.stage = "\x1b[2J".to_owned();
        assert!(progress.line(Duration::ZERO).contains("running, ?:"));
    }
}
