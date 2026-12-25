//! Handler of `api infer [host]` over `teapot_core::api_infer`.
//!
//! Owner: bn-2u1k (M6.5, notes/m6-5-layout.md). Types:
//! `teapot_api::commands::api_infer`.
//!
//! # Reading
//!
//! The flows are listed oldest first, a page at a time, from a read
//! connection (`teapot_store::query::FlowReader`); the browser's own calls
//! and challenged flows are left out by the list's filter. Each flow is
//! then judged from its summary row alone, before anything else of it is
//! read:
//!
//! - **Origin.** Read only when its origin is one this build knows and is
//!   not in `Origin::ACTIVE` (scan, fuzz, race, minimise: teapot's own
//!   payloads, notes/m6-5-layout.md). An origin this build does not know
//!   is not read either: the rule fails closed.
//! - **State.** Final, and not malformed or passed through; not refused by
//!   the gate (never sent).
//! - **Host.** The one named (canonical form), or the one host of every
//!   flow ([`Inferrer::admit`], which also charges the flow).
//!
//! Then the request line and headers are read (`FlowReader::lineage`, one
//! row), the request body when there is one, and the response body when
//! its media type is JSON, each content-decoded and at most
//! `teapot_core::api_infer::MAX_BODY` and one byte, so one body is in
//! memory at a time. A body counts as whole only when it was captured
//! complete, decoded completely and not cut by the read. Sessions are
//! attributed as the site map attributes them: not for a flow `authz
//! compare` sent (tag `authz-compare`, bn-10kq).
//!
//! # Samples
//!
//! The rule that keeps credentials out of examples is the site map's,
//! `teapot_store::sitemap::sample_is_sensitive`, which is the export
//! redaction rules'. Every other text the description takes from a flow (a
//! path segment, a name, a key, a media type, a session label, the host) is
//! judged by their secret half, `teapot_store::sitemap::text_is_secret`,
//! and the writer checks every string it writes by it again
//! (`teapot_core::api_infer`, review th-5saxbb). A host that holds a secret
//! is not named in the reply, its next line or an error either.
//!
//! # Writing
//!
//! As `findings export`: with `--output` the document goes to a new file
//! (mode 0600) renamed over the path (`teapot_store::export::write_private_file`);
//! without it, it is the reply's `content`, at most
//! [`MAX_CONTENT`]. A running engine takes absolute paths only (the CLI makes
//! a relative one absolute first). The reading runs on its own thread when
//! an engine runs, so the runtime's workers keep relaying.
//!
//! # Seams
//!
//! `api diff` (bn-3907) reads the same flows the same way: [`read`] with a
//! [`Sink`] that keeps one [`Inferrer`] per origin, under one budget for
//! all of them (`commands::api_diff`).

use std::future::Future;
use std::path::{Path, PathBuf};

use teapot_api::commands::api_infer::{ApiInfer, ApiInferArgs, ApiInferred, MAX_CONTENT};
use teapot_api::registry::{
    Advice, AdviceLevel, ArgClass, CommandError, CommandLine, Handler, Reply, clipped_for_record,
};
use teapot_core::api_infer::{
    self, Answer, Exchange, InferError, Inferred, Inferrer, Limits, OPENAPI_VERSION, Rules,
};
use teapot_core::filter::Filter;
use teapot_core::filter::fields::REFUSED_PREFIX;
use teapot_core::flow::{Completeness, FlowId, FlowState, Origin};
use teapot_core::shape::{Input, canonical_host};
use teapot_store::export::write_private_file;
use teapot_store::project::ProjectDir;
use teapot_store::query::{
    BodyRead, Decoding, FlowReader, ListOptions, Order, QueryError, SortKey, Summary,
};
use teapot_store::record::MessageKind;
use teapot_store::sitemap::{sample_is_sensitive, text_is_secret};

use super::Offline;
use super::flows::{Settle, query_error};
use super::flows_import::on_thread;
use super::projects::{ProjectCtx, existing};
use crate::engine::EngineCtx;

/// Flows listed per page.
const PAGE: usize = 512;

/// What the list leaves out: the browser's own calls (as the site map
/// does) and challenged flows (their answer is the challenge, not the
/// application's).
const LIST_FILTER: &str = "-tag:browser-own -tag:challenge";

/// The tag of a flow `authz compare` sent (`teapot_store::sitemap::AUTHZ_COMPARE_TAG`).
const COMPARED_FILTER: &str = "tag:authz-compare";

/// What a run read, besides the description. With a host named, the counts
/// are of that host's flows; without one, of every flow listed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Read {
    /// Flows left out because teapot's own active work sent them.
    pub excluded_active: u64,
    /// Other flows left out (module docs, "Reading").
    pub excluded_other: u64,
}

/// Why a run failed: a limit, or the store.
#[derive(Debug)]
pub enum InferFailure {
    /// A limit of `core::api_infer`.
    Infer(InferError),
    /// Reading the store.
    Query(QueryError),
    /// bn-3907: more origins than a reading keeps apart.
    TooManyOrigins {
        /// The limit.
        limit: usize,
    },
}

impl From<InferError> for InferFailure {
    fn from(error: InferError) -> Self {
        Self::Infer(error)
    }
}

impl From<QueryError> for InferFailure {
    fn from(error: QueryError) -> Self {
        Self::Query(error)
    }
}

fn parse_filter(text: &str) -> Result<Filter, InferFailure> {
    teapot_core::filter::parse(text)
        .map_err(|e| InferFailure::Infer(InferError::Internal(e.to_string())))
}

/// Whether a flow is read, from its summary (module docs, "Reading").
/// `Err(true)` when it was left out as active, `Err(false)` otherwise.
fn readable(summary: &Summary) -> Result<(), bool> {
    match summary.flow_origin() {
        Some(origin) if Origin::ACTIVE.contains(&origin) => return Err(true),
        Some(_) => {}
        None => return Err(false),
    }
    let final_state = match summary.flow_state() {
        Some(FlowState::Malformed | FlowState::Passthrough) | None => false,
        Some(state) => state.is_final(),
    };
    let refused = summary
        .error
        .as_deref()
        .is_some_and(|e| e.starts_with(REFUSED_PREFIX));
    if !final_state || refused || summary.method.is_none() {
        return Err(false);
    }
    Ok(())
}

/// A body read back for folding: the bytes, and whether they are whole.
fn body(
    reader: &FlowReader,
    id: FlowId,
    kind: MessageKind,
) -> Result<Option<(Vec<u8>, bool)>, QueryError> {
    let read = BodyRead {
        decode: true,
        max_bytes: api_infer::MAX_BODY + 1,
    };
    Ok(reader.read_body(id, kind, read)?.map(|b| {
        let whole = !b.cut
            && b.completeness == Completeness::Complete
            && !matches!(b.decoding, Decoding::Unsupported { .. });
        (b.bytes, whole)
    }))
}

/// The redaction rules every reading uses: the site map's (module docs,
/// "Samples").
pub const RULES: Rules = Rules {
    sample: sample_is_sensitive,
    secret: text_is_secret,
};

/// Where [`read`] folds the flows it admits. `api infer` folds a host into
/// one [`Inferrer`]; `api diff` (bn-3907) keeps one per origin.
pub trait Sink {
    /// Whether a flow to `host` that is not read is counted in [`Read`].
    fn counted(&self, host: Option<&str>) -> bool;

    /// The inferrer a readable flow of `summary` (to `host`) folds into,
    /// charged before anything else of the flow is read; `None` leaves the
    /// flow out, uncounted.
    ///
    /// # Errors
    ///
    /// A limit passed.
    fn inferrer(
        &mut self,
        summary: &Summary,
        host: &str,
    ) -> Result<Option<&mut Inferrer>, InferFailure>;

    /// After a flow was folded into the inferrer [`Sink::inferrer`] gave:
    /// the bytes of its bodies read.
    ///
    /// # Errors
    ///
    /// A limit passed.
    fn folded(&mut self, body_bytes: u64) -> Result<(), InferFailure> {
        let _ = body_bytes;
        Ok(())
    }
}

/// `api infer`'s sink: one host, named or the only one.
struct OneHost {
    inferrer: Inferrer,
    named: Option<String>,
}

impl Sink for OneHost {
    fn counted(&self, host: Option<&str>) -> bool {
        self.named
            .as_deref()
            .is_none_or(|named| host.is_some_and(|h| canonical_host(h) == named))
    }

    fn inferrer(&mut self, _: &Summary, host: &str) -> Result<Option<&mut Inferrer>, InferFailure> {
        Ok(self.inferrer.admit(host)?.then_some(&mut self.inferrer))
    }
}

/// Reads the flows of `host` (or of the one host) from `reader` and folds
/// them, under `limits` (module docs, "Reading").
///
/// # Errors
///
/// A limit passed, or the store unreadable.
pub fn infer(
    reader: &FlowReader,
    host: Option<&str>,
    limits: Limits,
) -> Result<(Inferred, Read), InferFailure> {
    let mut sink = OneHost {
        inferrer: Inferrer::new(host, limits, RULES),
        named: host.map(canonical_host),
    };
    let read = read(reader, &mut sink)?;
    Ok((sink.inferrer.finish(), read))
}

/// Reads every flow from `reader`, oldest first, and folds each readable
/// one into the inferrer `sink` gives for it (module docs, "Reading").
///
/// # Errors
///
/// A limit passed, or the store unreadable.
pub fn read(reader: &FlowReader, sink: &mut impl Sink) -> Result<Read, InferFailure> {
    let filter = parse_filter(LIST_FILTER)?;
    let compared = parse_filter(COMPARED_FILTER)?;
    let mut read = Read::default();
    let mut after = None;
    loop {
        let page = reader.list(
            &filter,
            &ListOptions {
                sort: SortKey::Id,
                order: Order::OldestFirst,
                after,
                limit: PAGE,
                ..ListOptions::default()
            },
        )?;
        for summary in &page.flows {
            let verdict = readable(summary);
            // With a host named, what is counted as left out is its flows only.
            let counted = sink.counted(summary.host.as_deref());
            match verdict {
                Ok(()) => {}
                Err(_) if !counted => continue,
                Err(true) => {
                    read.excluded_active += 1;
                    continue;
                }
                Err(false) => {
                    read.excluded_other += 1;
                    continue;
                }
            }
            let Some(raw_host) = summary.host.as_deref() else {
                read.excluded_other += 1;
                continue;
            };
            let Some(inferrer) = sink.inferrer(summary, raw_host)? else {
                continue;
            };
            match fold(reader, &compared, summary, inferrer)? {
                Some(bytes) => sink.folded(bytes)?,
                None => read.excluded_other += 1,
            }
        }
        match page.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    Ok(read)
}

/// Reads one admitted flow and folds it: the body bytes read, or `None`
/// when it has no request to read.
fn fold(
    reader: &FlowReader,
    compared: &Filter,
    summary: &Summary,
    inferrer: &mut Inferrer,
) -> Result<Option<u64>, InferFailure> {
    let id = summary.id;
    let Some(flow) = reader.lineage(id)? else {
        return Ok(None);
    };
    let (Some(destination), Some(line)) = (flow.destination.as_ref(), flow.request.line.as_ref())
    else {
        return Ok(None);
    };
    let request_body = if summary.req_size.is_some_and(|n| n > 0) {
        body(reader, id, MessageKind::Request)?
    } else {
        None
    };
    let response_body = if summary.res_size.is_some_and(|n| n > 0)
        && api_infer::reads_response_body(summary.content_type.as_deref())
    {
        body(reader, id, MessageKind::Response)?
    } else {
        None
    };
    let body_bytes = [&request_body, &response_body]
        .iter()
        .filter_map(|b| b.as_ref().map(|(bytes, _)| bytes.len() as u64))
        .sum();
    // bn-10kq: a comparison's own sends are not their session's traffic.
    let session = match summary.session.as_deref().filter(|s| !s.is_empty()) {
        Some(session) if !reader.matches_id(id, compared)? => Some(session),
        _ => None,
    };
    let (req_bytes, req_whole) = request_body
        .as_ref()
        .map_or((&[][..], true), |(b, whole)| (b.as_slice(), *whole));
    let request = Input::new(
        &line.method.0,
        destination.scheme.as_str(),
        &destination.host,
        destination.port,
        &line.target.0,
    )
    .with_headers(&flow.request.headers)
    .with_body(req_bytes);
    let response = summary.status.map(|status| Answer {
        status,
        media_type: summary.content_type.as_deref(),
        body: response_body
            .as_ref()
            .filter(|(_, whole)| *whole)
            .map(|(b, _)| b.as_slice()),
    });
    inferrer.add(&Exchange {
        request,
        request_body_whole: req_whole,
        session,
        flow: Some(id),
        response,
    })?;
    Ok(Some(body_bytes))
}

// ---- Errors -----------------------------------------------------------------------

fn infer_error(error: &InferError) -> CommandError {
    let (reason, fix) = match error {
        InferError::TooManyFlows { .. } => ("api-infer-too-many-flows", None),
        InferError::TooMuchBody { .. } => ("api-infer-too-much-body", None),
        InferError::TooManyOperations { .. } => ("api-infer-too-many-operations", None),
        InferError::TooManyParameters { .. } => ("api-infer-too-many-parameters", None),
        InferError::TooLarge { .. } | InferError::DocumentTooLarge { .. } => {
            ("api-infer-too-large", None)
        }
        // A host that holds a secret is [REDACTED] in the error and in no
        // fix line (`core::api_infer`).
        InferError::SeveralHosts { first, .. } => (
            "api-infer-several-hosts",
            (first != api_infer::MASK).then(|| {
                CommandLine::with_classed("teapot api infer {}", &[(ArgClass::Url, first)])
            }),
        ),
        _ => ("api-infer-failed", None),
    };
    let error = CommandError::usage(reason, format!("{error}; nothing was written"));
    match fix {
        Some(fix) => error.with_fix(fix),
        None => error,
    }
}

fn failure(error: InferFailure) -> CommandError {
    match error {
        InferFailure::Infer(e) => infer_error(&e),
        InferFailure::Query(e) => query_error(e),
        InferFailure::TooManyOrigins { limit } => CommandError::usage(
            "api-infer-too-many-origins",
            format!("the flows are on more than {limit} origins; nothing was written"),
        ),
    }
}

/// A path argument: relative to the caller's directory offline; a running
/// engine (whose working directory is not the caller's) takes absolute paths
/// only.
fn output_path(ctx: &impl ProjectCtx, arg: &str) -> Result<PathBuf, CommandError> {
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
        .with_fix("teapot api infer app.example.test --output /absolute/path/api.json"));
    }
    let cwd = std::env::current_dir()
        .map_err(|e| CommandError::system("cwd-unreadable", e.to_string()))?;
    Ok(cwd.join(path))
}

/// The host argument: a host name or address, nothing else.
fn host_arg(arg: Option<&str>) -> Result<Option<String>, CommandError> {
    let Some(arg) = arg else {
        return Ok(None);
    };
    let host = arg.trim();
    let bad = host.is_empty()
        || host.len() > 255
        || host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "/?#@".contains(c));
    if bad {
        return Err(CommandError::usage(
            "invalid-host",
            format!(
                "`{}` is not a host name: give the host alone, as `sitemap show` lists it",
                clipped_for_record(arg, 256)
            ),
        )
        .with_fix("teapot api infer app.example.test"));
    }
    Ok(Some(host.to_owned()))
}

// ---- The run ----------------------------------------------------------------------

/// What a run needs, owned, so it can move to a thread.
struct Job {
    dir: ProjectDir,
    host: Option<String>,
    path: Option<PathBuf>,
}

fn prepare(ctx: &impl ProjectCtx, args: &ApiInferArgs) -> Result<Job, CommandError> {
    let host = host_arg(args.host.as_deref())?;
    let path = args
        .output
        .as_deref()
        .map(|p| output_path(ctx, p))
        .transpose()?;
    Ok(Job {
        dir: existing(ctx)?,
        host,
        path,
    })
}

fn run(job: &Job) -> Result<Reply<ApiInferred>, CommandError> {
    let reader = FlowReader::open(&job.dir).map_err(query_error)?;
    let (inferred, read) = infer(&reader, job.host.as_deref(), Limits::DEFAULT).map_err(failure)?;
    let document = inferred.to_json().map_err(|e| infer_error(&e))?;
    let bytes = document.len() as u64;
    let (path, content) = match &job.path {
        Some(path) => {
            write_private_file(path, &document).map_err(|e| {
                CommandError::system(
                    "write-failed",
                    format!("cannot write {}: {e}", path.display()),
                )
            })?;
            (Some(path.display().to_string()), None)
        }
        None if document.len() > MAX_CONTENT => {
            return Err(CommandError::usage(
                "api-infer-too-large",
                format!(
                    "the description is {bytes} bytes, more than the {MAX_CONTENT} printed; \
                     write it to a file"
                ),
            )
            .with_fix("teapot api infer app.example.test --output /absolute/path/api.json"));
        }
        // The document is ASCII (`core::api_infer`).
        None => (None, Some(String::from_utf8_lossy(&document).into_owned())),
    };
    let ops = inferred.operations();
    let result = ApiInferred {
        host: inferred.host().map(str::to_owned),
        openapi: OPENAPI_VERSION.to_owned(),
        flows: inferred.flows(),
        excluded_active: read.excluded_active,
        excluded_other: read.excluded_other
            + inferred.skipped().methods
            + inferred.skipped().targets,
        bodies_not_read: inferred.skipped().bodies,
        operations: ops.len() as u64,
        parameters: ops.iter().map(|o| o.params.len() as u64).sum(),
        masked_examples: inferred.masked(),
        bytes,
        mode: path.as_ref().map(|_| "0600".to_owned()),
        path,
        content,
    };
    Ok(reply(result))
}

fn reply(result: ApiInferred) -> Reply<ApiInferred> {
    let mut advice = Vec::new();
    if result.flows == 0 {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "no-flows",
            match &result.host {
                Some(_) => "no captured flow of this host could be read: the description is empty",
                None => "no captured flow could be read: the description is empty",
            },
        ));
    }
    if result.excluded_active > 0 {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "active-flows-not-read",
            format!(
                "{} flows that teapot's scans, fuzzing, races or minimisation sent were not read",
                result.excluded_active
            ),
        ));
    }
    if result.bodies_not_read > 0 {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "bodies-not-read",
            format!(
                "{} bodies were not described: cut, over 1 MiB, or not the JSON they claimed to be",
                result.bodies_not_read
            ),
        ));
    }
    if result.masked_examples > 0 {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "examples-masked",
            format!(
                "{} examples are [REDACTED]: every value seen there looked like a credential",
                result.masked_examples
            ),
        ));
    }
    let next = result
        .host
        .as_ref()
        .map(|host| CommandLine::with_classed("teapot sitemap show {}", &[(ArgClass::Url, host)]));
    let mut reply = Reply::new(result);
    for a in advice {
        reply = reply.advise(a);
    }
    match next {
        Some(next) => reply.next(next),
        None => reply,
    }
}

// ---- Handlers ---------------------------------------------------------------------

impl Handler<Offline> for ApiInfer {
    fn run(
        ctx: &Offline,
        args: ApiInferArgs,
    ) -> impl Future<Output = Result<Reply<ApiInferred>, CommandError>> + Send {
        std::future::ready(prepare(ctx, &args).and_then(|job| run(&job)))
    }
}

impl Handler<EngineCtx> for ApiInfer {
    fn run(
        ctx: &EngineCtx,
        args: ApiInferArgs,
    ) -> impl Future<Output = Result<Reply<ApiInferred>, CommandError>> + Send {
        let prepared = prepare(ctx, &args);
        async move {
            let job = prepared?;
            // The flows the engine captured are committed before they are
            // read.
            ctx.settled().await;
            // Reading many flows is blocking work: its own thread.
            let running = on_thread(move || run(&job)).map_err(|e| {
                CommandError::system("thread-failed", format!("cannot start the inference: {e}"))
            })?;
            running.await.map_err(|()| {
                CommandError::system("infer-failed", "the inference stopped unexpectedly")
            })?
        }
    }
}
