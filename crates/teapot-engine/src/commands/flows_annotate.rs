//! `flows tag|note|delete` handlers over `teapot_store::{annotate, delete}`.
//!
//! Owner: bn-pfv.
//!
//! # Reading, then writing
//!
//! A handler first resolves its `<target>` to flow IDs on a read-only
//! connection (selectors, or a filter paged to the end), then writes in one
//! call:
//!
//! - **with an engine**, the write is a job for the store writer thread
//!   (`CaptureHandle::run_on_writer`), run between capture batches on the
//!   writer's own connection. The engine has one writer, so a delete never
//!   races a batch of flows being captured, and blob collection goes through
//!   the engine's [`GcGate`], so it waits out a `projects backup`;
//! - **with no engine**, the process takes the engine lock, opens a write
//!   connection and a blob store, runs the same function, and lets go.
//!
//! The store functions do the checks again inside their transaction: a flow
//! deleted between the read and the write is [`CommandError`] `no-such-flow`
//! and nothing changes.
//!
//! # Held flows
//!
//! `flows delete` refuses flows that are `live` (the proxy is capturing them
//! or a replay is sending them) or `intercepted` (the intercept queue holds
//! them): `teapot_store::delete::HELD_STATES`. Nothing is deleted when any
//! named flow is held. // bn-1he: the queue sets `intercepted`; if it holds
//! flows another way, extend the check there.
//!
//! The filter and selector helpers are the same as `flows.rs`'s; they are
//! repeated here, in few lines, because that file is being rewritten by
//! another bone.

use std::fmt::Write as _;
use std::future::{Future, ready};
use teapot_api::registry::{ArgClass, CommandLine};

use teapot_api::commands::flows_annotate::{
    FlowsDelete, FlowsDeleteArgs, FlowsDeleted, FlowsNote, FlowsNoteArgs, FlowsNoted, FlowsTag,
    FlowsTagArgs, FlowsTagged, LISTED_MAX,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply};
use teapot_core::filter::Filter;
use teapot_core::flow::FlowId;
use teapot_store::annotate::{self, AnnotateError, Connection};
use teapot_store::backup::GcGate;
use teapot_store::blob::{BlobConfig, BlobError, BlobStore};
use teapot_store::budget::GcError;
use teapot_store::config::budget::BudgetConfig;
use teapot_store::delete::{self, Collection, DELETE_MAX, DeleteError, DeleteReport};
use teapot_store::lock::{EngineLock, LockError};
use teapot_store::open::{self, OpenError};
use teapot_store::query::{FlowReader, ListOptions};
use teapot_store::selector::Selector;
use teapot_store::writer::WriterJobOutcome;

use super::Offline;
use super::flows::{Written, filter_error, open_reader, query_error, selector_error, written};
use super::projects::{ProjectCtx, existing};
use crate::engine::EngineCtx;

/// Pages of a filter's matches read before giving up; each page is up to
/// [`PAGE`] flows, so this is far past [`DELETE_MAX`].
const PAGES_MAX: usize = 10_000;
/// Flows read per page of a filter's matches.
const PAGE: usize = 1000;

// ---- Writing ------------------------------------------------------------------

/// A context that can write to the project's store: through the engine's
/// writer, or directly under the engine lock. A job gets the write
/// connection, the blob store (when there is one), the gate that keeps
/// collection and backups apart, and the batch of one collection pass.
trait Writes: ProjectCtx {
    /// Runs `job` where writes happen in this context.
    fn write<R: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Connection, Option<&mut BlobStore>, &GcGate, u32) -> WriterJobOutcome<R>
        + Send
        + 'static,
    ) -> impl Future<Output = Result<R, CommandError>> + Send;

    /// Flows were deleted: tell whatever schedules collection.
    fn after_delete(&self) -> impl FnOnce() + Send + 'static {
        || {}
    }
}

impl Writes for Offline {
    fn write<R: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Connection, Option<&mut BlobStore>, &GcGate, u32) -> WriterJobOutcome<R>
        + Send
        + 'static,
    ) -> impl Future<Output = Result<R, CommandError>> + Send {
        ready(existing(self).and_then(|dir| {
            let lock =
                EngineLock::acquire(&dir.lock_path(), &format!("flows-{}", std::process::id()))
                    .map_err(|e| lock_error(&e))?;
            let mut conn = open::open_write(&dir, &lock).map_err(|e| open_error(&e))?;
            let mut store =
                BlobStore::open(&dir, BlobConfig::default()).map_err(|e| blob_error(&e))?;
            Ok(job(
                &mut conn,
                Some(&mut store),
                &GcGate::new(),
                BudgetConfig::default().gc_rows,
            )
            .value)
        }))
    }
}

impl Writes for EngineCtx {
    async fn write<R: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Connection, Option<&mut BlobStore>, &GcGate, u32) -> WriterJobOutcome<R>
        + Send
        + 'static,
    ) -> Result<R, CommandError> {
        let cx = super::writer::current_cx()?;
        crate::capture::writer_wait(&cx, self.capture.run_on_writer_async(job))
            .await
            .map_err(|e| match e {
                GcError::WriterGone => CommandError::system(
                    "capture-not-running",
                    "the store writer is not running, so the engine cannot change flows",
                )
                .with_fix("teapot proxy capture resume"),
                GcError::Busy | GcError::Timeout => CommandError::system(
                    "writer-busy",
                    "the store writer did not take the change in time; try again",
                ),
                GcError::Blob(e) => blob_error(&e),
            })
    }

    fn after_delete(&self) -> impl FnOnce() + Send + 'static {
        let capture = self.capture.clone();
        move || capture.note_deletions()
    }
}

// ---- Errors -------------------------------------------------------------------

fn lock_error(error: &LockError) -> CommandError {
    match error {
        LockError::Held { .. } => {
            CommandError::system("engine-running", error.to_string()).with_fix("teapot proxy stop")
        }
        other => CommandError::system("engine-lock", other.to_string()),
    }
}

fn open_error(error: &OpenError) -> CommandError {
    CommandError::system("project-unreadable", error.to_string()).with_fix("teapot projects verify")
}

fn blob_error(error: &BlobError) -> CommandError {
    CommandError::system("blob-store", error.to_string()).with_fix("teapot projects verify")
}

fn annotate_error(error: &AnnotateError) -> CommandError {
    match error {
        AnnotateError::NoSuchFlow(_) => {
            CommandError::usage("no-such-flow", error.to_string()).with_fix("teapot flows list")
        }
        AnnotateError::Sqlite(_) => CommandError::system("store-error", error.to_string())
            .with_fix("teapot projects verify"),
        AnnotateError::BadTag { .. } => CommandError::usage("invalid-tag", error.to_string()),
        AnnotateError::NoTags => CommandError::usage("no-tags", error.to_string()),
        AnnotateError::TooManyTags | AnnotateError::TooManyFlows => {
            CommandError::usage("too-many", error.to_string())
        }
        AnnotateError::NoteTooLong(_) => CommandError::usage("note-too-long", error.to_string()),
    }
}

fn delete_error(error: &DeleteError) -> CommandError {
    match error {
        DeleteError::TooMany => CommandError::usage("too-many-flows", error.to_string()),
        DeleteError::NoSuchFlow(_) => {
            CommandError::usage("no-such-flow", error.to_string()).with_fix("teapot flows list")
        }
        DeleteError::Held(held) => {
            let mut text = String::new();
            for h in held.iter().take(10) {
                let _ = write!(text, " {} ({})", h.id, h.state);
            }
            if held.len() > 10 {
                let _ = write!(text, " and {} more", held.len() - 10);
            }
            CommandError::usage(
                "flows-held",
                format!(
                    "{} flow(s) are still being captured or are held by the intercept queue, \
                     so nothing was deleted:{text}",
                    held.len()
                ),
            )
            .with_fix("teapot intercept queue list")
        }
        DeleteError::Sqlite(_) => CommandError::system("store-error", error.to_string())
            .with_fix("teapot projects verify"),
    }
}

// ---- Naming flows -------------------------------------------------------------

/// Parses a filter: the error is the one `flows list` gives.
fn parse_filter(source: &str, verb: &str) -> Result<Filter, CommandError> {
    Filter::parse(source).map_err(|error| filter_error(source, &error, verb))
}

/// The selectors in `target` when every comma-separated word is one.
fn selectors(target: &str) -> Option<Vec<Selector>> {
    target
        .split(',')
        .map(|w| w.trim().parse::<Selector>().ok())
        .collect()
}

/// The flows `target` names: selectors that must exist, or a filter's matches
/// now (at most `max`). At least one flow.
fn resolve(
    reader: &FlowReader,
    written: &Written,
    target: &str,
    verb: &str,
    max: usize,
    advice: &mut Vec<Advice>,
) -> Result<Vec<FlowId>, CommandError> {
    if target.trim().is_empty() {
        return Err(CommandError::usage(
            "no-target",
            "name the flows: IDs, @last, @-n, or a filter",
        )
        .with_fix(CommandLine::with_classed(
            "teapot flows {} @last",
            &[(ArgClass::Filter, &verb)],
        )));
    }
    let mut ids: Vec<FlowId> = Vec::new();
    if let Some(selectors) = selectors(target) {
        for s in selectors {
            let id = written
                .resolve(reader, s)
                .map_err(|e| selector_error(&e, verb))?;
            if !matches!(s, Selector::Id(_)) {
                advice.push(Advice::new(
                    AdviceLevel::Info,
                    "resolved",
                    format!("{s} is flow {id}"),
                ));
            }
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        if ids.len() > max {
            return Err(too_many(max));
        }
        return Ok(ids);
    }
    let filter = parse_filter(target, verb)?;
    let mut after = None;
    for _ in 0..PAGES_MAX {
        let page = reader
            .list(
                &filter,
                &ListOptions {
                    limit: PAGE,
                    after,
                    ..ListOptions::default()
                },
            )
            .map_err(query_error)?;
        ids.extend(page.flows.iter().map(|s| s.id));
        if ids.len() > max {
            return Err(too_many(max));
        }
        let Some(next) = page.next else {
            if ids.is_empty() {
                return Err(CommandError::usage(
                    "no-flow-matches",
                    "no flow matches the filter, so there is nothing to do",
                )
                .with_fix("teapot flows list"));
            }
            return Ok(ids);
        };
        after = Some(next);
    }
    Err(too_many(max))
}

fn too_many(max: usize) -> CommandError {
    CommandError::usage(
        "too-many-flows",
        format!("the target names more than {max} flows; narrow the filter"),
    )
    .with_fix("teapot flows list --count")
}

fn listed(ids: &[FlowId]) -> (Vec<u64>, bool) {
    (
        ids.iter().take(LISTED_MAX).map(|i| i.0).collect(),
        ids.len() > LISTED_MAX,
    )
}

fn count(ids: &[FlowId]) -> u64 {
    u64::try_from(ids.len()).unwrap_or(u64::MAX)
}

// ---- tag ----------------------------------------------------------------------

async fn tag(
    ctx: &impl Writes,
    written: &Written,
    args: &FlowsTagArgs,
) -> Result<Reply<FlowsTagged>, CommandError> {
    if args.tags.is_empty() {
        return Err(CommandError::usage("no-tags", "give at least one tag")
            .with_fix("teapot flows tag @last todo"));
    }
    // bn-13yf: the tags are one text to the record. When together they hold
    // a credential (`Bearer` and its token, a Digest answer word by word),
    // no message quotes a tag: a refusal names the tag by its place.
    let joined = args.tags.join(" ");
    let held = teapot_api::registry::message_for_record(&joined) != joined;
    for (n, t) in args.tags.iter().enumerate() {
        annotate::validate_tag(t).map_err(|e| match e {
            AnnotateError::BadTag { why, .. } if held => CommandError::usage(
                "invalid-tag",
                format!(
                    "tag {} is not valid: {why} (the tags are not shown: together they hold a credential)",
                    n + 1
                ),
            ),
            e => annotate_error(&e),
        })?;
    }
    let mut advice = Vec::new();
    let ids = {
        let reader = open_reader(ctx)?;
        resolve(
            &reader,
            written,
            &args.target,
            "tag",
            annotate::FLOWS_MAX,
            &mut advice,
        )?
    };
    let (add, remove) = if args.remove {
        (Vec::new(), args.tags.clone())
    } else {
        (args.tags.clone(), Vec::new())
    };
    let job_ids = ids.clone();
    let report = ctx
        .write(move |conn, _, _, _| {
            let result = annotate::tag(conn, &job_ids, &add, &remove);
            let changed = if result.is_ok() { job_ids } else { Vec::new() };
            WriterJobOutcome::changed(result, changed)
        })
        .await?
        .map_err(|e| annotate_error(&e))?;
    let (flows, truncated) = listed(&ids);
    let mut reply = Reply::new(FlowsTagged {
        count: count(&ids),
        flows,
        truncated,
        tags: args.tags.clone(),
        action: if args.remove { "remove" } else { "add" }.to_owned(),
        added: report.added,
        removed: report.removed,
    });
    for a in advice {
        reply = reply.advise(a);
    }
    // bn-3kbm: the next step follows the state the flows are in now. After an
    // add, the flows with the tag; after a remove, the tag is gone from them,
    // so not a list by it: the one flow, or the listing. A change that
    // changed nothing says so.
    let tags = if held {
        "the tags".to_owned()
    } else {
        args.tags.join(", ")
    };
    let (unchanged, what) = if args.remove {
        (
            report.removed == 0,
            format!("no flow had {tags}; nothing was removed"),
        )
    } else {
        (
            report.added == 0,
            format!("every flow had {tags} already; nothing was added"),
        )
    };
    if unchanged {
        reply = reply.advise(Advice::new(AdviceLevel::Info, "tag-unchanged", what));
    }
    let next = if args.remove {
        match ids.as_slice() {
            [only] => CommandLine::with_ids("teapot flows show {}", &[&only.0]),
            _ => CommandLine::fixed("teapot flows list"),
        }
    } else {
        args.tags.first().map_or_else(
            || CommandLine::fixed("teapot flows list"),
            |t| {
                CommandLine::with_classed(
                    "teapot flows list {}",
                    &[(ArgClass::Filter, &format!("tag:{t}"))],
                )
            },
        )
    };
    Ok(reply.next(next))
}

// ---- note ---------------------------------------------------------------------

async fn note(
    ctx: &impl Writes,
    written: &Written,
    args: &FlowsNoteArgs,
) -> Result<Reply<FlowsNoted>, CommandError> {
    let text = match (&args.text, args.clear) {
        (Some(_), true) => {
            return Err(CommandError::usage(
                "text-and-clear",
                "give the note text or --clear, not both",
            ));
        }
        (None, false) => {
            // bn-3o32: the selector as the audit log records it.
            let error = CommandError::usage(
                "no-note",
                "give the note text, or --clear to remove the note",
            );
            let line = teapot_api::registry::call_command::<FlowsNote>(&FlowsNoteArgs {
                flow: args.flow.clone(),
                text: None,
                clear: false,
            });
            return Err(match line {
                Some(line) => error.with_fix(line.with_tail("'text'")),
                None => error,
            });
        }
        (text, _) => text.clone(),
    };
    let selector: Selector = args.flow.parse().map_err(|e| selector_error(&e, "note"))?;
    let id = {
        let reader = open_reader(ctx)?;
        written
            .resolve(&reader, selector)
            .map_err(|e| selector_error(&e, "note"))?
    };
    let job_text = text.clone();
    let report = ctx
        .write(move |conn, _, _, _| {
            let result = annotate::set_note(conn, id, job_text.as_deref());
            let changed = if result.is_ok() { vec![id] } else { Vec::new() };
            WriterJobOutcome::changed(result, changed)
        })
        .await?
        .map_err(|e| annotate_error(&e))?;
    Ok(Reply::new(FlowsNoted {
        flow: id.0,
        selector: (!matches!(selector, Selector::Id(_))).then(|| selector.to_string()),
        note: text,
        previous: report.previous,
    })
    .next(CommandLine::with_ids("teapot flows show {}", &[&id])))
}

// ---- delete -------------------------------------------------------------------

const fn collection_name(collection: &Collection) -> &'static str {
    match collection {
        Collection::Done(_) => "done",
        Collection::Deferred { .. } => "deferred",
        Collection::Unavailable => "unavailable",
        Collection::Failed { .. } => "failed",
    }
}

fn delete_outcome(
    result: Result<DeleteReport, DeleteError>,
    mut ids: Vec<FlowId>,
) -> WriterJobOutcome<Result<DeleteReport, DeleteError>> {
    match &result {
        Ok(report) => match &report.affected_children {
            Some(children) => {
                ids.extend_from_slice(children);
                WriterJobOutcome::changed(result, ids)
            }
            None => WriterJobOutcome::invalidated(result),
        },
        Err(_) => WriterJobOutcome::no_flow_change(result),
    }
}

/// The dry run's advice, with the command that deletes. The command
/// is built from the recorded form of the target (a filter may carry a URL
/// or a credential term); when recording changed it, it is shown with the
/// note, not as a command.
fn dry_run_advice(count: usize, args: &FlowsDeleteArgs) -> Advice {
    let dry = Advice::new(
        AdviceLevel::Info,
        "dry-run",
        format!("{count} flow(s) would be deleted; nothing was"),
    );
    let line = teapot_api::registry::call_command::<FlowsDelete>(&FlowsDeleteArgs {
        dry_run: false,
        ..args.clone()
    });
    match line {
        // A line recording changed is shown in the message, with the note.
        Some(line) => dry.with_command(line.with_tail("--yes")),
        None => dry,
    }
}

async fn delete(
    ctx: &impl Writes,
    written: &Written,
    args: &FlowsDeleteArgs,
) -> Result<Reply<FlowsDeleted>, CommandError> {
    let mut advice = Vec::new();
    let ids = {
        let reader = open_reader(ctx)?;
        let ids = resolve(
            &reader,
            written,
            &args.target,
            "delete",
            DELETE_MAX,
            &mut advice,
        )?;
        // The same check the write makes, so a dry run refuses what the real
        // run would.
        delete::check(reader.connection(), &ids).map_err(|e| delete_error(&e))?;
        ids
    };
    let (flows, truncated) = listed(&ids);
    let mut result = FlowsDeleted {
        dry_run: args.dry_run,
        count: count(&ids),
        flows,
        truncated,
        deleted: 0,
        collection: "not-run".to_owned(),
        blobs_removed: 0,
        files_removed: 0,
        bytes_freed: 0,
    };
    let mut reply_advice = advice;
    if args.dry_run {
        reply_advice.push(dry_run_advice(ids.len(), args));
        let mut reply = Reply::new(result);
        for a in reply_advice {
            reply = reply.advise(a);
        }
        return Ok(reply);
    }
    let job_ids = ids.clone();
    let after_delete = ctx.after_delete();
    let report: DeleteReport = ctx
        .write(move |conn, store, gate, rows| {
            let result = delete::delete_flows(conn, store, gate, &job_ids, rows);
            if result.is_ok() {
                after_delete();
            }
            delete_outcome(result, job_ids)
        })
        .await?
        .map_err(|e| delete_error(&e))?;
    result.deleted = report.flows;
    collection_name(&report.collection).clone_into(&mut result.collection);
    let (gc, warning) = match &report.collection {
        Collection::Done(gc) => (*gc, None),
        Collection::Deferred { partial } => (
            *partial,
            Some((
                "collection-deferred",
                "a backup is running, so the bodies are still on disk; the engine collects them when it ends"
                    .to_owned(),
            )),
        ),
        Collection::Failed { partial, error } => (
            *partial,
            Some((
                "collection-failed",
                format!("the flows are deleted but collecting their bodies failed: {error}"),
            )),
        ),
        Collection::Unavailable => (
            teapot_store::blob::GcReport::default(),
            Some((
                "collection-unavailable",
                "the flows are deleted; their bodies are collected later".to_owned(),
            )),
        ),
    };
    result.blobs_removed = gc.rows_deleted;
    result.files_removed = gc.files_removed;
    result.bytes_freed = gc.bytes_freed;
    if let Some((kind, message)) = warning {
        reply_advice.push(
            Advice::new(AdviceLevel::Warn, kind, message).with_command("teapot projects verify"),
        );
    }
    let mut reply = Reply::new(result);
    for a in reply_advice {
        reply = reply.advise(a);
    }
    Ok(reply.next("teapot projects verify"))
}

// ---- Handlers -----------------------------------------------------------------

macro_rules! annotate_handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for FlowsTag {
            async fn run(
                ctx: &$ctx,
                args: FlowsTagArgs,
            ) -> Result<Reply<FlowsTagged>, CommandError> {
                tag(ctx, &written(ctx).await?, &args).await
            }
        }
        impl Handler<$ctx> for FlowsNote {
            async fn run(
                ctx: &$ctx,
                args: FlowsNoteArgs,
            ) -> Result<Reply<FlowsNoted>, CommandError> {
                note(ctx, &written(ctx).await?, &args).await
            }
        }
        impl Handler<$ctx> for FlowsDelete {
            async fn run(
                ctx: &$ctx,
                args: FlowsDeleteArgs,
            ) -> Result<Reply<FlowsDeleted>, CommandError> {
                delete(ctx, &written(ctx).await?, &args).await
            }
        }
    };
}

annotate_handlers!(Offline);
annotate_handlers!(EngineCtx);
