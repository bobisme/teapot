//! Handlers of `baselines save|list|show|export|import` over
//! `teapot_core::run_baseline` and `teapot_store::run_baselines`.
//!
//! Owner: bn-i3c1 (M6.5, notes/m6-5-layout.md). Types:
//! `teapot_api::commands::baselines`.
//!
//! # Writing
//!
//! `save` and `import` write as `findings dismiss` does
//! ([`FindingsHost::write`]): with an engine, one job on the store writer
//! thread; with none, under the engine lock. `save` reads the job's evidence
//! and writes the baseline inside one transaction of that job, so the
//! baseline is one committed state of the store. `import` reads and checks
//! the whole file before it opens the store, then writes in one
//! transaction: a refused file writes nothing.
//!
//! # Files
//!
//! `export` writes through `teapot_store::export::write_private_file`: mode
//! 0600, a temporary file beside the target, synced, then renamed over it,
//! so an interrupted export leaves the last whole file. `import` opens the
//! path once without waiting (`O_NONBLOCK | O_NOCTTY`), checks the opened
//! file is a regular file within the size limit, and reads it through a
//! bound one byte past that limit. A running engine takes absolute paths
//! only (the CLI makes them absolute).
//!
//! # Seams
//!
//! bn-3rkk's `baselines diff` reads a baseline with
//! `teapot_store::run_baselines::load`; bn-3ba1's `scan start --baseline`
//! does the same before the scan, and after it makes the run's own baseline
//! in memory with [`run_of`] and [`assembled`], as `save` does.

use std::fs::{File, OpenOptions};
use std::future::{Future, ready};
use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::OFlags;
use serde_json::Value;
use teapot_api::commands::baselines::{
    BaselineEndpoint, BaselineExported, BaselineFinding, BaselineShown, BaselineSummary,
    BaselineWritten, BaselinesExport, BaselinesExportArgs, BaselinesImport, BaselinesImportArgs,
    BaselinesList, BaselinesListArgs, BaselinesListed, BaselinesSave, BaselinesSaveArgs,
    BaselinesShow, BaselinesShowArgs, MAX_SHOWN,
};
use teapot_api::commands::scan::{LISTED, ScanReport};
use teapot_api::registry::{
    Advice, AdviceLevel, ArgClass, CommandError, CommandLine, Handler, Reply, clipped_for_record,
};
use teapot_core::redact::Redactor;
use teapot_core::run_baseline::{
    self as core, AssembleError, Challenged, FileError, Head, Limits, Planned, Progress, Run,
    RunBaseline, Sealed, Source,
};
use teapot_core::scope::ScopeEntry;
use teapot_store::annotate::Connection;
use teapot_store::jobs::JobRow;
use teapot_store::run_baselines::{self as store, BaselineRow, BaselinesError, Origin};
use time::OffsetDateTime;

use super::Offline;
use super::findings::{FindingsHost, reader, sql_error};
use super::projects::ProjectCtx;
use super::scan::CHECKS_ALL;
use crate::engine::EngineCtx;
use crate::text::stamp;

// ---- Errors ---------------------------------------------------------------------

fn bad_name(name: &str) -> CommandError {
    CommandError::usage(
        "invalid-baseline-name",
        format!(
            "`{}` is not a baseline name: 1 to {} bytes of A-Z a-z 0-9 . _ - (not starting with . or -)",
            clipped_for_record(name, 64).escape_debug(),
            core::MAX_NAME
        ),
    )
    .with_fix("teapot baselines save main --job 7")
}

pub(super) fn check_name(name: &str) -> Result<(), CommandError> {
    if core::valid_name(name) {
        Ok(())
    } else {
        Err(bad_name(name))
    }
}

pub(super) fn unknown(name: &str) -> CommandError {
    CommandError::usage(
        "unknown-baseline",
        format!("there is no baseline named `{name}`"),
    )
    .with_fix("teapot baselines list")
}

/// A baseline the format refuses, from a file or from a job: the one
/// diagnostic boundary of a refused baseline (review th-1pokkc). A
/// [`FileError`]'s text is fixed words, schema names, indexes, numbers and
/// byte offsets only, never a value of the file, so it is shown as it is.
pub(super) fn file_error(error: &FileError) -> CommandError {
    let export = Some("teapot baselines export main --output baseline.json");
    let (reason, fix) = match error {
        FileError::TooLarge { .. } | FileError::TooMany { .. } | FileError::TooLong { .. } => {
            ("baseline-too-large", None)
        }
        FileError::NotABaseline => ("not-a-baseline", export),
        FileError::UnsupportedVersion { .. } => {
            ("baseline-version-unsupported", Some("teapot version"))
        }
        FileError::UnsupportedIdentity { .. } => {
            ("baseline-identity-unsupported", Some("teapot version"))
        }
        FileError::DigestMismatch => ("baseline-digest-mismatch", export),
        FileError::WouldNotReload(_) => ("baseline-not-portable", None),
        FileError::Malformed { .. } => ("baseline-malformed", None),
        _ => ("baseline-invalid", None),
    };
    let message = match error {
        FileError::UnsupportedVersion { .. } | FileError::UnsupportedIdentity { .. } => format!(
            "{error}: read it with a teapot that knows that version, or export it again from \
             the project that saved it with this teapot's version; nothing was written"
        ),
        FileError::DigestMismatch => {
            format!("{error}; export it again from the project that saved it; nothing was written")
        }
        FileError::WouldNotReload(_) => format!(
            "{error}; a baseline is stored and written only when this teapot reads its file \
             back, so save a scan of fewer endpoints; nothing was written"
        ),
        _ => format!("{error}; nothing was written"),
    };
    let e = CommandError::usage(reason, message);
    match fix {
        Some(fix) => e.with_fix(fix),
        None => e,
    }
}

pub(super) fn store_error(error: &BaselinesError) -> CommandError {
    match error {
        BaselinesError::Exists(name) => CommandError::usage(
            "baseline-exists",
            format!("a baseline named `{name}` exists; nothing was written"),
        )
        .with_fix("teapot baselines list"),
        BaselinesError::File(e) => file_error(e),
        BaselinesError::Row(detail) => CommandError::usage(
            "baseline-unsupported-job",
            format!("{detail}; nothing was written"),
        ),
        other => sql_error(other),
    }
}

fn read_error(path: &str, why: &str) -> CommandError {
    CommandError::usage(
        "cannot-read-file",
        format!("cannot read `{}`: {why}", clipped_for_record(path, 256)),
    )
    .with_fix("teapot baselines import ./baseline.json")
}

// ---- Paths and files ----------------------------------------------------------

/// A path argument: relative to the caller's directory offline; a running
/// engine (whose working directory is not the caller's) takes absolute
/// paths only.
fn path_of(ctx: &impl ProjectCtx, arg: &str, fix: &'static str) -> Result<PathBuf, CommandError> {
    let path = Path::new(arg);
    if path.is_absolute() {
        return Ok(path.to_owned());
    }
    if !ctx.relative_paths_ok() {
        return Err(CommandError::usage(
            "absolute-path-needed",
            format!(
                "`{}` is relative, and the engine runs in another directory",
                clipped_for_record(arg, 256)
            ),
        )
        .with_fix(fix));
    }
    let cwd = std::env::current_dir()
        .map_err(|e| CommandError::system("cwd-unreadable", e.to_string()))?;
    Ok(cwd.join(path))
}

/// Opens `path` once without waiting and reads it through a bound one byte
/// past `limit` (module docs, "Files").
fn read_file(arg: &str, path: &Path, limit: usize) -> Result<Vec<u8>, CommandError> {
    let cannot = |e: &dyn std::fmt::Display| read_error(arg, &e.to_string());
    let file: File = OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NONBLOCK | OFlags::NOCTTY).bits().cast_signed())
        .open(path)
        .map_err(|e| cannot(&e))?;
    let meta = file.metadata().map_err(|e| cannot(&e))?;
    if !meta.is_file() {
        return Err(read_error(arg, "it is not a regular file"));
    }
    if meta.len() > limit as u64 {
        return Err(file_error(&FileError::TooLarge { limit }));
    }
    let flags = rustix::fs::fcntl_getfl(&file).map_err(|e| cannot(&e))?;
    rustix::fs::fcntl_setfl(&file, flags - OFlags::NONBLOCK).map_err(|e| cannot(&e))?;
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| cannot(&e))?;
    if bytes.len() > limit {
        return Err(file_error(&FileError::TooLarge { limit }));
    }
    Ok(bytes)
}

// ---- Summaries --------------------------------------------------------------------

fn text_of(run: &Value, key: &str) -> Option<String> {
    run.get(key).and_then(Value::as_str).map(str::to_owned)
}

/// The summary of a stored row.
fn summary(row: &BaselineRow) -> BaselineSummary {
    let run = &row.run;
    BaselineSummary {
        name: row.name.clone(),
        origin: row.origin.clone(),
        job: row.job,
        state: text_of(run, "state").unwrap_or_default(),
        end_reason: text_of(run, "end_reason"),
        complete: run.get("complete").and_then(Value::as_bool) == Some(true),
        incomplete: text_of(run, "incomplete"),
        profile: text_of(run, "profile").unwrap_or_default(),
        checks: run
            .get("checks")
            .and_then(Value::as_array)
            .map_or(0, |c| c.len() as u64),
        endpoints: row.endpoints,
        points: row.points,
        evaluations: row.evaluations,
        unfinished: row.unfinished,
        findings: row.findings,
        digest: row.digest.clone(),
        format_version: row.format_version,
        teapot: row.teapot.clone(),
        saved: row.saved.clone(),
    }
}

// ---- save ---------------------------------------------------------------------

fn nanos(at: OffsetDateTime) -> i64 {
    i64::try_from(at.unix_timestamp_nanos()).unwrap_or(i64::MAX)
}

fn time_of(ns: i64) -> Option<String> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ns))
        .ok()
        .map(stamp)
}

/// The run of a finished scan job: its stored report, concluded from its
/// end state as `scan status` concludes it, and its scope.
///
/// # Errors
///
/// A job that is not a scan, has not ended, or has no readable report.
pub fn run_of(job: &JobRow) -> Result<Run, CommandError> {
    if job.kind != "scan" {
        return Err(CommandError::usage(
            "not-a-scan",
            format!(
                "job {} is a {} job; a baseline is saved from a scan job",
                job.id,
                clipped_for_record(&job.kind, 32)
            ),
        )
        .with_fix("teapot jobs list --kind scan"));
    }
    if job.state == "running" || job.ended_at_ns.is_none() {
        return Err(CommandError::usage(
            "job-running",
            format!(
                "scan {} has not ended, so there is nothing whole to save yet",
                job.id
            ),
        )
        .with_fix(CommandLine::with_ids("teapot scan status {}", &[&job.id])));
    }
    let mut report = job
        .result
        .clone()
        .and_then(|r| serde_json::from_value::<ScanReport>(r).ok())
        .ok_or_else(|| {
            CommandError::usage(
                "no-scan-result",
                format!("scan {} stored no readable result", job.id),
            )
            .with_fix(CommandLine::with_ids("teapot scan status {}", &[&job.id]))
        })?;
    crate::scan::run::conclude(&mut report, &job.state);
    let scope = match &job.scope {
        Value::Array(entries) => entries
            .iter()
            .map(|e| serde_json::from_value::<ScopeEntry>(e.clone()).map(|e| e.to_string()))
            .collect::<Result<Vec<_>, _>>()
            .ok(),
        _ => None,
    }
    .ok_or_else(|| {
        CommandError::system(
            "store-error",
            format!("scan {} has a scope this teapot cannot read", job.id),
        )
        .with_fix("teapot projects verify")
    })?;
    let s = &report.settings;
    let (checks, checks_partial) = checks_of(job, &s.checks);
    Ok(Run {
        kind: job.kind.clone(),
        state: job.state.clone(),
        end_reason: job.end_reason.clone(),
        complete: report.complete,
        incomplete: report.incomplete.clone(),
        profile: s.profile.clone(),
        active: s.active,
        passive: s.passive,
        checks,
        // Written either way, so a new file never reads as an older one.
        checks_partial: Some(checks_partial),
        classes: s.classes.clone(),
        methods: s.methods.clone(),
        session: job.session.clone(),
        scope,
        planned: Planned {
            endpoints: report.plan.endpoints,
            points: report.plan.points,
            work: report.plan.work,
        },
        progress: Progress {
            endpoints_done: report.progress.endpoints_done,
            endpoints_blocked: report.progress.endpoints_blocked,
            endpoints_unreachable: report.progress.endpoints_unreachable,
            work_ran: report.progress.work_ran,
        },
        challenged: challenged_of(&report),
    })
}

/// bn-3rkk (review th-3kjdw9): the scan's whole check set, from its job
/// row ([`CHECKS_ALL`]); the report's list is cut at [`LISTED`]. A job that
/// did not record it (one started by an older teapot) gives the report's
/// list, marked partial, so no finding of it is compared.
fn checks_of(job: &JobRow, listed: &[String]) -> (Vec<String>, bool) {
    let all = job
        .settings
        .get(CHECKS_ALL)
        .and_then(Value::as_array)
        .map(|ids| {
            ids.iter()
                .map(|id| id.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
        });
    match all {
        Some(Some(ids)) => (ids, false),
        _ => (listed.to_vec(), true),
    }
}

/// bn-3rkk: the hosts the scan saw challenged (bn-dmw5) or blocked and did
/// not clear. The report lists at most [`LISTED`] of each; a list that may
/// have been cut is partial, so no host of the run counts as clear.
fn challenged_of(report: &ScanReport) -> Challenged {
    let hosts = report
        .challenged_not_cleared
        .iter()
        .map(|h| h.host.as_str())
        .chain(report.blocked_hosts.iter().map(String::as_str))
        .map(|h| core::canon_host(h).ok_or(()))
        .collect::<Result<Vec<_>, ()>>();
    let cut = report.challenged_not_cleared_omitted > 0
        || report.challenged_not_cleared.len() >= LISTED
        || report.blocked_hosts.len() >= LISTED;
    match hosts {
        Ok(hosts) => Challenged {
            hosts,
            partial: cut,
        },
        // A host this build cannot name: no host is known to be clear.
        Err(()) => Challenged {
            hosts: Vec::new(),
            partial: true,
        },
    }
}

/// The sealed baseline `name` of scan `job`, from its [`run_of`] and its
/// evidence read in one transaction: the one way a job becomes a baseline,
/// for `save` and for bn-3ba1's `scan start --baseline` (which keeps it in
/// memory and writes nothing).
pub(super) fn assembled(
    name: &str,
    job: &JobRow,
    run: Run,
    evidence: core::Evidence,
    at: OffsetDateTime,
    limits: &Limits,
) -> Result<Sealed, CommandError> {
    let head = Head {
        name: name.to_owned(),
        saved: stamp(at),
        teapot: env!("CARGO_PKG_VERSION").to_owned(),
        source: Source {
            job: job.id,
            accounting_run: job.run.clone(),
            started: time_of(job.started_at_ns),
            ended: job.ended_at_ns.and_then(time_of),
        },
        run,
    };
    core::assemble(head, evidence, &Redactor::standard(), limits).map_err(|e| match e {
        AssembleError::NoEndpoint(key) => CommandError::system(
            "sitemap-behind",
            format!(
                "the site map has no endpoint {key} that scan {} tested, so the baseline \
                 cannot name it; nothing was written",
                job.id
            ),
        )
        .with_fix("teapot sitemap show"),
        AssembleError::File(e) => file_error(&e),
    })
}

/// The save, inside one transaction on the writer's connection.
fn save_in(
    conn: &mut Connection,
    args: &BaselinesSaveArgs,
    at: OffsetDateTime,
) -> Result<BaselineWritten, CommandError> {
    let limits = Limits::DEFAULT;
    let tx = conn.transaction().map_err(|e| sql_error(&e))?;
    let (job, evidence) = store::evidence(&tx, args.job, &limits)
        .map_err(|e| store_error(&e))?
        .ok_or_else(|| {
            CommandError::usage("no-such-job", format!("there is no job {}", args.job))
                .with_fix("teapot jobs list --kind scan")
        })?;
    let run = run_of(&job)?;
    if !run.complete && !args.allow_incomplete {
        return Err(CommandError::usage(
            "run-incomplete",
            format!(
                "scan {} ended incomplete, so it is no full record of what is there; \
                 nothing was written; why: {}",
                job.id,
                run.incomplete.as_deref().unwrap_or(&run.state)
            ),
        )
        .with_fix(CommandLine::with_classed(
            "teapot baselines save {} --job {} --allow-incomplete",
            &[(ArgClass::Kept, &args.name), (ArgClass::Kept, &job.id)],
        )));
    }
    let sealed = assembled(&args.name, &job, run, evidence, at, &limits)?;
    let written = store::write(
        &tx,
        &sealed,
        Origin::Saved,
        Some(job.id),
        args.replace,
        nanos(at),
    )
    .map_err(|e| store_error(&e))?;
    let row = store::get(&tx, &sealed.baseline().name)
        .map_err(|e| store_error(&e))?
        .ok_or_else(|| sql_error(&"the baseline just written is not there"))?;
    tx.commit().map_err(|e| sql_error(&e))?;
    Ok(BaselineWritten {
        result: written.as_str().to_owned(),
        masked: sealed.masked(),
        baseline: summary(&row),
    })
}

fn written_reply(written: BaselineWritten) -> Reply<BaselineWritten> {
    let mut reply = Reply::new(written);
    let b = &reply.value.baseline;
    let mut advice = Vec::new();
    if !b.complete {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "baseline-incomplete",
            format!(
                "the scan ended incomplete, so a comparison with this baseline cannot say \
                 what is gone where it did not evaluate; why: {}",
                b.incomplete.as_deref().unwrap_or(&b.state)
            ),
        ));
    }
    if b.unfinished > 0 {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "unfinished-checks",
            format!(
                "{} check runs did not finish cleanly (an error, a stop or a refused request) \
                 and are kept as unfinished, not evaluated",
                b.unfinished
            ),
        ));
    }
    if reply.value.masked > 0 {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "masked",
            format!(
                "{} values (titles, templates, scope entries) were masked by the export rules",
                reply.value.masked
            ),
        ));
    }
    let next = CommandLine::with_classed(
        "teapot baselines export {} --output baseline.json",
        &[(ArgClass::Kept, &reply.value.baseline.name)],
    );
    for a in advice {
        reply = reply.advise(a);
    }
    reply.next(next)
}

async fn save<C: FindingsHost>(
    ctx: &C,
    args: BaselinesSaveArgs,
) -> Result<Reply<BaselineWritten>, CommandError> {
    check_name(&args.name)?;
    let at = ctx.clock().now_utc();
    let written = ctx
        .write(move |conn| save_in(conn, &args, at).map(|w| (w, false)))
        .await?;
    Ok(written_reply(written))
}

// ---- list and show ------------------------------------------------------------

fn list(ctx: &impl ProjectCtx) -> Result<Reply<BaselinesListed>, CommandError> {
    let conn = reader(ctx)?;
    let rows = store::list(&conn).map_err(|e| store_error(&e))?;
    let empty = rows.is_empty();
    let reply = Reply::new(BaselinesListed {
        baselines: rows.iter().map(summary).collect(),
    });
    Ok(if empty {
        reply.advise(Advice::new(
            AdviceLevel::Info,
            "no-baselines",
            "no baseline is saved yet: `baselines save NAME --job JOB` saves a finished scan",
        ))
    } else {
        reply
    })
}

fn show(
    ctx: &impl ProjectCtx,
    args: &BaselinesShowArgs,
) -> Result<Reply<BaselineShown>, CommandError> {
    check_name(&args.name)?;
    let conn = reader(ctx)?;
    let row = store::get(&conn, &args.name)
        .map_err(|e| store_error(&e))?
        .ok_or_else(|| unknown(&args.name))?;
    let baseline = store::load(&conn, &args.name)
        .map_err(|e| store_error(&e))?
        .ok_or_else(|| unknown(&args.name))?;
    let shown = usize::try_from(MAX_SHOWN).unwrap_or(usize::MAX);
    let endpoints: Vec<BaselineEndpoint> = baseline
        .endpoints
        .iter()
        .take(shown)
        .map(|e| {
            let (done, open) = e.points.iter().fold(
                (e.checks.len() as u64, e.unfinished.len() as u64),
                |(d, o), p| (d + p.checks.len() as u64, o + p.unfinished.len() as u64),
            );
            BaselineEndpoint {
                key: e.key.clone(),
                method: e.method.clone(),
                origin: e.origin.clone(),
                template: e.template.clone(),
                points: e.points.len() as u64,
                evaluations: done,
                unfinished: open,
            }
        })
        .collect();
    let findings: Vec<BaselineFinding> = baseline
        .findings
        .iter()
        .take(shown)
        .map(|f| BaselineFinding {
            fingerprint: f.fingerprint.clone(),
            check: f.check.clone(),
            severity: f.severity.as_str().to_owned(),
            state: f.state.as_str().to_owned(),
            endpoint: f.endpoint.clone(),
            point: f.point.clone(),
            title: f.title.clone(),
        })
        .collect();
    let omitted = (baseline.endpoints.len() + baseline.findings.len()
        - endpoints.len()
        - findings.len()) as u64;
    let RunBaseline { run, source, .. } = baseline;
    let checks_partial = !run.checks_whole();
    Ok(Reply::new(BaselineShown {
        baseline: summary(&row),
        checks: run.checks,
        checks_partial,
        scope: run.scope,
        session: run.session,
        accounting_run: source.accounting_run,
        endpoints,
        findings,
        omitted,
    }))
}

// ---- export -------------------------------------------------------------------

const EXPORT_FIX: &str = "teapot baselines export main --output /absolute/path/baseline.json";

fn export(
    ctx: &impl ProjectCtx,
    args: &BaselinesExportArgs,
) -> Result<Reply<BaselineExported>, CommandError> {
    check_name(&args.name)?;
    let path = path_of(ctx, &args.output, EXPORT_FIX)?;
    let conn = reader(ctx)?;
    let baseline = store::load(&conn, &args.name)
        .map_err(|e| store_error(&e))?
        .ok_or_else(|| unknown(&args.name))?;
    drop(conn);
    // Sealed again: the file written is one this teapot reads back.
    let sealed = baseline
        .seal(&Redactor::standard(), &Limits::DEFAULT)
        .map_err(|e| file_error(&e))?;
    let bytes = sealed.bytes();
    let baseline = sealed.baseline();
    teapot_store::export::write_private_file(&path, bytes).map_err(|e| {
        CommandError::system(
            "export-write-failed",
            format!("cannot write {}: {e}", path.display()),
        )
    })?;
    let path_text = path.display().to_string();
    Ok(Reply::new(BaselineExported {
        name: baseline.name.clone(),
        path: path_text.clone(),
        mode: "0600".to_owned(),
        format: core::FORMAT.to_owned(),
        version: core::VERSION,
        digest: baseline.digest.clone(),
        bytes: bytes.len() as u64,
    })
    .advise(Advice::new(
        AdviceLevel::Info,
        "redacted",
        "the baseline holds identities, check IDs, counts and redacted titles and templates; \
         no request or response is in it",
    ))
    .next(CommandLine::with_classed(
        "teapot baselines import {}",
        &[(ArgClass::Kept, &path_text)],
    )))
}

// ---- import -------------------------------------------------------------------

/// Reads, checks and seals the file: no store access.
fn parse_file(path: &Path, args: &BaselinesImportArgs) -> Result<Sealed, CommandError> {
    let limits = Limits::DEFAULT;
    let bytes = read_file(&args.file, path, limits.max_bytes)?;
    let mut baseline = core::read(&bytes, &limits).map_err(|e| file_error(&e))?;
    if let Some(name) = &args.name {
        check_name(name)?;
        baseline.name.clone_from(name);
    }
    baseline
        .seal(&Redactor::standard(), &limits)
        .map_err(|e| file_error(&e))
}

async fn import<C: FindingsHost>(
    ctx: &C,
    args: BaselinesImportArgs,
) -> Result<Reply<BaselineWritten>, CommandError> {
    let path = path_of(
        ctx,
        &args.file,
        "teapot baselines import /absolute/path/baseline.json",
    )?;
    let sealed = parse_file(&path, &args)?;
    let at = nanos(ctx.clock().now_utc());
    let replace = args.replace;
    let written = ctx
        .write(move |conn| {
            let tx = conn.transaction().map_err(|e| sql_error(&e))?;
            let written = store::write(&tx, &sealed, Origin::Imported, None, replace, at)
                .map_err(|e| store_error(&e))?;
            let row = store::get(&tx, &sealed.baseline().name)
                .map_err(|e| store_error(&e))?
                .ok_or_else(|| sql_error(&"the baseline just written is not there"))?;
            tx.commit().map_err(|e| sql_error(&e))?;
            Ok((
                BaselineWritten {
                    result: written.as_str().to_owned(),
                    masked: sealed.masked(),
                    baseline: summary(&row),
                },
                false,
            ))
        })
        .await?;
    Ok(written_reply(written))
}

// ---- Handlers -----------------------------------------------------------------

macro_rules! handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for BaselinesSave {
            fn run(
                ctx: &$ctx,
                args: BaselinesSaveArgs,
            ) -> impl Future<Output = Result<Reply<BaselineWritten>, CommandError>> + Send {
                save(ctx, args)
            }
        }

        impl Handler<$ctx> for BaselinesList {
            fn run(
                ctx: &$ctx,
                _args: BaselinesListArgs,
            ) -> impl Future<Output = Result<Reply<BaselinesListed>, CommandError>> + Send {
                ready(list(ctx))
            }
        }

        impl Handler<$ctx> for BaselinesShow {
            fn run(
                ctx: &$ctx,
                args: BaselinesShowArgs,
            ) -> impl Future<Output = Result<Reply<BaselineShown>, CommandError>> + Send {
                ready(show(ctx, &args))
            }
        }

        impl Handler<$ctx> for BaselinesExport {
            fn run(
                ctx: &$ctx,
                args: BaselinesExportArgs,
            ) -> impl Future<Output = Result<Reply<BaselineExported>, CommandError>> + Send {
                ready(export(ctx, &args))
            }
        }

        impl Handler<$ctx> for BaselinesImport {
            fn run(
                ctx: &$ctx,
                args: BaselinesImportArgs,
            ) -> impl Future<Output = Result<Reply<BaselineWritten>, CommandError>> + Send {
                import(ctx, args)
            }
        }
    };
}

handlers!(Offline);
handlers!(EngineCtx);
