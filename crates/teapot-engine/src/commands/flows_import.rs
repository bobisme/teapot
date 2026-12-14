//! `flows import` handler over `teapot_store::import`.
//!
//! Owner: bn-2p7.
//!
//! The same code runs with no engine ([`Offline`]: the process takes the
//! project's lock, starts a store writer on it, writes and releases it, so the
//! audit row that follows can take the lock) and inside a running engine
//! ([`EngineCtx`]: the flows go through the engine's own writer, which already
//! holds the lock).
//!
//! # Blocking
//!
//! Reading a large HAR and waiting for the writer are blocking work. In the
//! CLI's process that is fine. In the engine the handler runs the whole job on
//! its own thread and awaits it, so the runtime's workers keep relaying
//! while an import is read and stored. The job holds nothing of the engine
//! but a [`CaptureHandle`] and a clock, both owned.
//!
//! Nothing here sends a request: an imported flow is a record (origin
//! `import`), and replaying it is a replay like any other.

use std::future::{Future, ready};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use teapot_api::registry::{ArgClass, CommandLine};

use teapot_api::commands::flows_import::{
    FlowsImport, FlowsImportArgs, ImportResult, SkippedEntry,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply};
use teapot_core::flow::Flow;
use teapot_store::budget::CaptureHandle;
use teapot_store::import::har::{HarError, ImportLimits, ParsedHar};
use teapot_store::import::{self, ImportError, Written};
use teapot_store::lock::LockError;
use teapot_store::project::ProjectDir;
use time::OffsetDateTime;

use super::Offline;
use super::projects::{ProjectCtx, existing};
use crate::clock::{Clock as _, SystemClock};
use crate::engine::EngineCtx;

/// Where an import's flows are stored.
enum Target {
    /// A project nobody else holds: start a writer on it.
    Project(ProjectDir),
    /// A running engine's writer.
    Engine(CaptureHandle),
}

/// Everything one import needs, owned, so it can run on a thread.
struct Job {
    args: FlowsImportArgs,
    path: PathBuf,
    now: OffsetDateTime,
    target: Target,
}

/// Checks the arguments and resolves the file and the project, with no I/O on
/// the HAR itself.
fn prepare(
    ctx: &impl ProjectCtx,
    args: FlowsImportArgs,
    now: OffsetDateTime,
    engine: Option<CaptureHandle>,
) -> Result<Job, CommandError> {
    for tag in &args.tag {
        import::check_tag(tag).map_err(|e| import_error(&e))?;
    }
    let path = file_path(ctx, &args.file)?;
    let project = existing(ctx)?;
    let target = engine.map_or(Target::Project(project), Target::Engine);
    Ok(Job {
        args,
        path,
        now,
        target,
    })
}

/// A path argument: relative to the caller's directory offline; an engine
/// (whose working directory is not the caller's) takes absolute paths only.
fn file_path(ctx: &impl ProjectCtx, arg: &str) -> Result<PathBuf, CommandError> {
    let path = Path::new(arg);
    if path.is_absolute() {
        return Ok(path.to_owned());
    }
    if !ctx.relative_paths_ok() {
        return Err(CommandError::usage(
            "absolute-path-needed",
            format!(
                "`{}` is relative, and the engine runs in another directory",
                teapot_api::registry::clipped_for_record(arg, 256)
            ),
        )
        .with_fix("teapot flows import /absolute/path/to/file.har"));
    }
    let cwd = std::env::current_dir()
        .map_err(|e| CommandError::system("cwd-unreadable", e.to_string()))?;
    Ok(cwd.join(path))
}

impl Job {
    /// Reads the file and, unless `--dry-run`, stores the flows.
    fn execute(self) -> Result<Reply<ImportResult>, CommandError> {
        let parsed = import::read_file(&self.path, &ImportLimits::default(), self.now)
            .map_err(|e| import_error(&e))?;
        let ParsedHar {
            flows,
            skipped,
            skipped_total,
            entries,
            incomplete,
            dropped_headers,
            sanitized_headers,
            encodings_removed,
            creator,
        } = parsed;
        let imported = flows.len() as u64;
        let written = if self.args.dry_run || flows.is_empty() {
            None
        } else {
            Some(self.store(flows)?)
        };
        let result = ImportResult {
            file: self.args.file.clone(),
            dry_run: self.args.dry_run,
            creator,
            entries,
            imported,
            skipped: skipped_total,
            skipped_entries: skipped
                .into_iter()
                .map(|s| SkippedEntry {
                    index: s.index as u64,
                    reason: s.reason,
                })
                .collect(),
            incomplete,
            dropped_headers,
            sanitized_headers,
            encodings_removed,
            tags: self.args.tag,
            first_flow: written.and_then(|w| w.first).map(|id| id.0),
            last_flow: written.and_then(|w| w.last).map(|id| id.0),
        };
        Ok(reply(result))
    }

    fn store(&self, flows: Vec<Flow>) -> Result<Written, CommandError> {
        match &self.target {
            Target::Project(dir) => {
                import::write_offline(dir, flows, &self.args.tag).map_err(|e| import_error(&e))
            }
            Target::Engine(capture) => {
                let sender = capture.audit_sender().ok_or_else(|| {
                    CommandError::system(
                        "capture-off",
                        "the engine's capture is off, so it cannot store the flows",
                    )
                    .with_fix("teapot proxy capture resume")
                })?;
                let probe = || {
                    capture
                        .status()
                        .writer
                        .map_or((0, None), |w| (w.rejected_records, w.last_rejection))
                };
                import::write_flows(&sender, flows, &self.args.tag, &probe)
                    .map_err(|e| import_error(&e))
            }
        }
    }
}

/// The reply: the result and the advice a person or an agent needs next.
fn reply(result: ImportResult) -> Reply<ImportResult> {
    let mut advice = Vec::new();
    if result.dry_run {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "dry-run",
            format!(
                "nothing was written; {} of {} entries would be imported",
                result.imported, result.entries
            ),
        ));
    }
    if result.imported == 0 {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "nothing-imported",
            "the HAR has no entry that can become a flow",
        ));
    }
    if result.skipped > 0 {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "entries-skipped",
            format!(
                "{} entries were skipped; the first reasons are in skipped_entries",
                result.skipped
            ),
        ));
    }
    if result.incomplete > 0 {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "incomplete-bodies",
            format!(
                "{} flow(s) have a body the HAR does not carry whole; they are marked \
                 truncated, and replay refuses them",
                result.incomplete
            ),
        ));
    }
    let next = match (result.dry_run, result.last_flow) {
        (true, _) => Some(CommandLine::with_classed(
            "teapot flows import {}",
            &[(ArgClass::Filter, &result.file)],
        )),
        (false, Some(_)) => Some(CommandLine::fixed("teapot flows list --limit 20")),
        (false, None) => None,
    };
    let mut reply = Reply::new(result);
    for a in advice {
        reply = reply.advise(a);
    }
    match next {
        Some(next) => reply.next(next),
        None => reply,
    }
}

/// An [`ImportError`] as a command error, with the fix that follows.
fn import_error(error: &ImportError) -> CommandError {
    let message = error.to_string();
    match error {
        ImportError::Har(har) => match har {
            HarError::TooLarge { .. } => CommandError::usage("har-too-large", message),
            HarError::TooManyEntries { .. } => CommandError::usage("har-too-many-entries", message),
            HarError::NotAHar => CommandError::usage("not-a-har", message),
            HarError::Json(_) => CommandError::usage("har-invalid-json", message),
            _ => CommandError::system("har-unreadable", message),
        },
        ImportError::Open { .. } | ImportError::NotAFile(_) => {
            CommandError::usage("cannot-read-file", message)
                .with_fix("teapot flows import ./capture.har --dry-run")
        }
        ImportError::BadTag(_) => CommandError::usage("invalid-tag", message),
        ImportError::Lock(LockError::Held { .. }) => {
            CommandError::system("engine-running", message).with_fix("teapot proxy stop")
        }
        ImportError::Lock(_) => CommandError::system("engine-lock", message),
        ImportError::Start(_) => CommandError::system("writer-start-failed", message),
        _ => CommandError::system("import-failed", message).with_fix("teapot projects verify"),
    }
}

// ---- Running on a thread ---------------------------------------------------------

/// The slot a thread leaves its result in.
struct Slot<T> {
    state: Mutex<SlotState<T>>,
}

/// The result, once there is one, and the waker of whoever awaits it.
type SlotState<T> = (Option<Result<T, ()>>, Option<Waker>);

/// A job running on its own thread, as a future. A panic in the job is `Err`.
/// bn-3hnr: `api import` reads and normalizes its file the same way.
pub(super) struct OnThread<T>(Arc<Slot<T>>);

impl<T> Future for OnThread<T> {
    type Output = Result<T, ()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(result) = state.0.take() {
            return Poll::Ready(result);
        }
        state.1 = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// Runs `job` on a new thread. `Err` when the thread cannot be started.
pub(super) fn on_thread<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
) -> Result<OnThread<T>, std::io::Error> {
    let slot = Arc::new(Slot {
        state: Mutex::new((None, None)),
    });
    let theirs = Arc::clone(&slot);
    std::thread::Builder::new()
        .name("teapot-import".to_owned())
        .spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(job)).map_err(|_| ());
            let waker = {
                let mut state = theirs.state.lock().unwrap_or_else(PoisonError::into_inner);
                state.0 = Some(result);
                state.1.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        })?;
    Ok(OnThread(slot))
}

// ---- Handlers ---------------------------------------------------------------------

impl Handler<Offline> for FlowsImport {
    fn run(
        ctx: &Offline,
        args: FlowsImportArgs,
    ) -> impl Future<Output = Result<Reply<ImportResult>, CommandError>> + Send {
        let now = SystemClock::shared().now_utc();
        ready(prepare(ctx, args, now, None).and_then(Job::execute))
    }
}

impl Handler<EngineCtx> for FlowsImport {
    fn run(
        ctx: &EngineCtx,
        args: FlowsImportArgs,
    ) -> impl Future<Output = Result<Reply<ImportResult>, CommandError>> + Send {
        let prepared = prepare(ctx, args, ctx.clock.now_utc(), Some(ctx.capture.clone()));
        async move {
            let job = prepared?;
            let running = on_thread(move || job.execute()).map_err(|e| {
                CommandError::system("thread-failed", format!("cannot start the import: {e}"))
            })?;
            running.await.map_err(|()| {
                CommandError::system("import-failed", "the import stopped unexpectedly")
            })?
        }
    }
}
