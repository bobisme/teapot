//! Importing flows from files (plan 3.1, 6.6, 7.1).
//!
//! Imported flows have origin `import`, are written through the store writer
//! (bn-2m6), which batches records into group commits and writes blob files
//! before the rows that name them (bn-2qj), and are never sent by the import.
//!
//! The import has two steps so that a bad file changes nothing: [`read_file`]
//! parses and converts the whole HAR (bounded by [`har::ImportLimits`]), and
//! only then [`write_flows`] (a running engine's writer) or [`write_offline`]
//! (a writer started on a project nobody else holds) stores the flows. A
//! `--dry-run` stops after the first step.
//!
//! Owner: bn-2p7.

pub mod har;

use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use teapot_core::flow::{Flow, FlowId, FlowState};
use time::OffsetDateTime;

use self::har::{HarError, ImportLimits, ParsedHar};
use crate::blob::BlobConfig;
use crate::lock::{EngineLock, LockError};
use crate::project::ProjectDir;
use crate::queue::{MarkState, Sender};
use crate::record::{
    Annotation, AnnotationChange, BodyEnd, FlowEnd, FlowStart, MessageDone, MessageHead,
    MessageKind, Record,
};
use crate::writer::{StartError, Writer, WriterConfig};

/// The longest a tag may be, in bytes.
pub const TAG_MAX: usize = 64;

/// The longest the import waits for the writer to commit what it sent. A hang
/// guard for a writer that stalls, not a performance bound: the writer
/// commits within its batch window and fails every sender when it cannot.
const COMMIT_GUARD: Duration = Duration::from_secs(600);

/// Why an import failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ImportError {
    /// The HAR could not be read as one.
    #[error(transparent)]
    Har(#[from] HarError),
    /// The file could not be opened.
    #[error("cannot open {}: {source}", path.display())]
    Open {
        /// The file.
        path: PathBuf,
        /// Why.
        source: std::io::Error,
    },
    /// The path is not a regular file (a directory, a pipe, a device).
    #[error("{} is not a regular file", .0.display())]
    NotAFile(PathBuf),
    /// The tag fails the rule of `flows tag` ([`crate::annotate::validate_tag`]).
    #[error(
        "`{0}` is not a usable tag: use 1 to 64 bytes of letters, digits and `_ - . : / @ + =`, not starting with `-`"
    )]
    BadTag(String),
    /// The project is held by an engine, or its lock could not be taken.
    #[error(transparent)]
    Lock(#[from] LockError),
    /// The store writer could not start.
    #[error(transparent)]
    Start(#[from] StartError),
    /// The store writer stopped or failed: `written` flows were queued before.
    #[error("the store writer stopped after {written} of {total} flows: {why}")]
    Writer {
        /// Flows fully queued before it stopped.
        written: u64,
        /// Flows to write.
        total: u64,
        /// Why.
        why: String,
    },
    /// The writer rejected records of the import (a bug, never silent).
    #[error("the store writer rejected {count} record(s) of the import: {last}")]
    Rejected {
        /// How many.
        count: u64,
        /// The last reason.
        last: String,
    },
    /// The writer did not commit in time.
    #[error("the store writer did not commit the import within {}s", COMMIT_GUARD.as_secs())]
    Stalled,
}

/// Reads the HAR at `path`.
///
/// # Errors
///
/// [`ImportError::Open`] or [`ImportError::NotAFile`] for a path that is not
/// a readable file, [`ImportError::Har`] as [`har::parse`].
pub fn read_file(
    path: &Path,
    limits: &ImportLimits,
    fallback: OffsetDateTime,
) -> Result<ParsedHar, ImportError> {
    let open_error = |source| ImportError::Open {
        path: path.to_owned(),
        source,
    };
    let file = File::open(path).map_err(open_error)?;
    let meta = file.metadata().map_err(open_error)?;
    if !meta.is_file() {
        return Err(ImportError::NotAFile(path.to_owned()));
    }
    // Refuse a file the metadata already shows to be too large without
    // reading any of it (the parse step counts bytes too, for a file that
    // grows while it is read).
    if meta.len() > limits.max_file_bytes {
        return Err(HarError::TooLarge {
            limit: limits.max_file_bytes,
        }
        .into());
    }
    Ok(har::parse(file, limits, fallback)?)
}

/// Checks a tag with the one rule tags follow, the store's annotate rule
/// ([`crate::annotate::validate_tag`]), so `flows import --tag x` and `flows
/// tag 1 x` accept the same tags.
///
/// # Errors
///
/// [`ImportError::BadTag`].
pub fn check_tag(tag: &str) -> Result<(), ImportError> {
    crate::annotate::validate_tag(tag)
        .map_err(|_| ImportError::BadTag(teapot_core::redact::cut_for_message(tag, TAG_MAX)))
}

/// What a write stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Written {
    /// Flows stored.
    pub flows: u64,
    /// The first flow's ID, when any were stored.
    pub first: Option<FlowId>,
    /// The last flow's ID.
    pub last: Option<FlowId>,
}

/// What the writer has rejected so far: a count and the last reason. The
/// import compares it before and after.
pub type RejectProbe<'a> = &'a dyn Fn() -> (u64, Option<String>);

/// Sends `flows` to a running writer through `sender`, tags each with `tags`,
/// and waits until they are committed.
///
/// The send waits for room when the queue is full (it is meant for a plain
/// thread, never an async worker): memory in flight stays within the queue's
/// bounds however many flows there are.
///
/// # Errors
///
/// [`ImportError::BadTag`] before anything is sent; [`ImportError::Writer`]
/// when the writer stops; [`ImportError::Rejected`] when it rejects records;
/// [`ImportError::Stalled`] past the hang guard.
pub fn write_flows(
    sender: &Sender,
    flows: Vec<Flow>,
    tags: &[String],
    rejected: RejectProbe<'_>,
) -> Result<Written, ImportError> {
    for tag in tags {
        check_tag(tag)?;
    }
    let total = flows.len() as u64;
    let before = rejected().0;
    let mut written = Written {
        flows: 0,
        first: None,
        last: None,
    };
    for flow in flows {
        let id = queue_flow(sender, &flow, tags).map_err(|why| ImportError::Writer {
            written: written.flows,
            total,
            why,
        })?;
        written.flows += 1;
        written.first.get_or_insert(id);
        written.last = Some(id);
    }
    wait_committed(sender, written.flows, total)?;
    let (after, last) = rejected();
    if after > before {
        return Err(ImportError::Rejected {
            count: after - before,
            last: last.unwrap_or_default(),
        });
    }
    Ok(written)
}

/// Starts a writer on `dir`, writes `flows` and stops the writer, so that on
/// return everything is committed and the project is free again. For a
/// project no engine holds.
///
/// # Errors
///
/// [`ImportError::Lock`] when an engine (or another command) holds the
/// project; otherwise as [`write_flows`].
pub fn write_offline(
    dir: &ProjectDir,
    flows: Vec<Flow>,
    tags: &[String],
) -> Result<Written, ImportError> {
    for tag in tags {
        check_tag(tag)?;
    }
    let lock = EngineLock::acquire(&dir.lock_path(), &format!("import-{}", std::process::id()))?;
    let writer = Writer::start(dir, &lock, WriterConfig::default(), BlobConfig::default())?;
    let sender = writer.sender();
    let probe = || {
        let stats = writer.stats();
        (stats.rejected_records, stats.last_rejection)
    };
    let result = write_flows(&sender, flows, tags, &probe);
    let total = result.as_ref().map_or(0, |w| w.flows);
    // The writer drains and commits before it stops; a failure there is the
    // import's failure too.
    let shut = writer.shutdown();
    drop(lock);
    let written = result?;
    if let Err(e) = shut {
        return Err(ImportError::Writer {
            written: total,
            total,
            why: e.to_string(),
        });
    }
    Ok(written)
}

/// Queues one flow's records. The error is the writer's reason.
fn queue_flow(sender: &Sender, flow: &Flow, tags: &[String]) -> Result<FlowId, String> {
    let fail = |e: &dyn std::fmt::Display| e.to_string();
    let id = sender
        .start_flow_blocking(FlowStart::from_flow(flow))
        .map_err(|e| fail(&e))?;
    let send = |record: Record| sender.send_blocking(record).map_err(|e| fail(&e));
    let request = &flow.request;
    send(Record::Head(Box::new(MessageHead::from_request(
        id,
        MessageKind::Request,
        request,
    ))))?;
    end_message(
        &send,
        id,
        MessageKind::Request,
        request.body.as_ref(),
        request.timing.body_done,
    )?;
    let timing = match &flow.response {
        Some(response) => {
            send(Record::Head(Box::new(MessageHead::from_response(
                id,
                MessageKind::Response,
                response,
            ))))?;
            end_message(
                &send,
                id,
                MessageKind::Response,
                response.body.as_ref(),
                response.timing.body_done,
            )?;
            &response.timing
        }
        None => &request.timing,
    };
    let ended = timing.body_done.unwrap_or(timing.start);
    send(Record::FlowEnd(FlowEnd {
        flow: id,
        state: flow.state,
        ended_at: ended,
        error: matches!(flow.state, FlowState::Error | FlowState::Malformed)
            .then(|| flow.error.clone())
            .flatten(),
        tunnel: None,
    }))?;
    for tag in flow.annotations.tags.iter().chain(tags) {
        send(Record::Annotate(Annotation {
            flow: id,
            change: AnnotationChange::AddTag(tag.clone()),
        }))?;
    }
    Ok(id)
}

/// The end of a message: its body, or, with none, its end time.
fn end_message(
    send: &dyn Fn(Record) -> Result<(), String>,
    flow: FlowId,
    kind: MessageKind,
    body: Option<&teapot_core::flow::Body>,
    done_at: Option<OffsetDateTime>,
) -> Result<(), String> {
    if let Some(end) = body.and_then(|b| BodyEnd::from_body(flow, kind, b, done_at, None)) {
        return send(Record::Body(Box::new(end)));
    }
    done_at.map_or(Ok(()), |done_at| {
        send(Record::MessageDone(MessageDone {
            flow,
            kind,
            done_at,
        }))
    })
}

/// Waits until everything sent is committed.
fn wait_committed(sender: &Sender, written: u64, total: u64) -> Result<(), ImportError> {
    let mark = sender.mark();
    // bn-2ybe: commit what is applied now, not at the window's end.
    mark.hurry();
    let started = Instant::now();
    loop {
        match mark.state() {
            MarkState::Committed => return Ok(()),
            MarkState::Lost => {
                return Err(ImportError::Writer {
                    written,
                    total,
                    why: "the writer failed or finished before it committed".to_owned(),
                });
            }
            MarkState::Pending => {}
        }
        if started.elapsed() > COMMIT_GUARD {
            return Err(ImportError::Stalled);
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// The flows the export tests use, as they are (no copy to keep in step).
#[cfg(test)]
#[allow(
    clippy::duplicate_mod,
    reason = "shares the export tests' fixture file on purpose"
)]
#[path = "../export/tests/fixtures.rs"]
mod fixtures;

#[cfg(test)]
mod tests;
