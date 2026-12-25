//! Handler of `api import <file|url>` over `teapot_core::api_doc` and
//! `teapot_store::api_docs`.
//!
//! Owner: bn-3hnr (M6.5, notes/m6-5-layout.md). Types:
//! `teapot_api::commands::api_import`.
//!
//! # Reading
//!
//! The path is opened once, `O_NONBLOCK | O_NOCTTY`, so opening a FIFO or a
//! device does not wait and takes no terminal. Everything after is checked
//! on that descriptor, never on the path again: it must be a regular file
//! (`fstat`) of at most `max_bytes` of [`Limits::DEFAULT`]; `O_NONBLOCK` is
//! then cleared and the file is read through a bound one byte past the
//! limit. The document's identity is the path the kernel gives for the
//! opened descriptor (`/proc/self/fd/N`), so the bytes stored and the source
//! they are stored under are the same file even if the path is changed
//! meanwhile. `core::api_doc` parses and normalizes it under its own limits.
//! Nothing else is opened: a `$ref` to another file or a URL is counted and
//! never followed, and nothing is sent.
//!
//! # Writing
//!
//! As `flows import` and `findings dismiss`: with an engine the rows are one
//! job on the store writer thread; with no engine the process takes the
//! engine lock and writes. `teapot_store::api_docs::store` writes in one
//! transaction, so a failure leaves the tables as they were. The document is
//! known by the opened file's canonical path: the same file imported again
//! keeps its ID.
//!
//! # The URL form (bn-1r35)
//!
//! An argument that is a URL (`crate::api_fetch::is_url`) is fetched by the
//! engine (`crate::api_fetch`: every hop through the scope and the pass, the
//! body under the same `max_bytes`, a total time bound), then its bytes go
//! the same way as a file's: [`parse_bytes`], [`Parsed::store`]. The
//! document is known by the kind `url` (or `graphql` with `--graphql`) and
//! the canonical URL, so the same URL imported again keeps its ID. A fetch
//! that fails, or bytes that do not parse, write nothing: the stored
//! version stays. With no engine the URL form is refused before anything is
//! sent (`engine-not-running`).

use std::fs::{File, OpenOptions};
use std::future::{Future, ready};
use std::io::Read as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use rustix::fs::OFlags;

use teapot_api::commands::api_import::{ApiImport, ApiImportArgs, ApiImported, MAX_HOSTS_LISTED};
use teapot_api::registry::{
    Advice, AdviceLevel, ArgClass, CommandError, CommandLine, Handler, Reply, clipped_for_record,
};
use teapot_core::api_doc::{self, ApiDoc, DocError, Limits, Options};
use teapot_core::flow::FlowId;
use teapot_store::annotate::Connection;
use teapot_store::api_docs::{self, Import, SourceKind};
use teapot_store::budget::GcError;
use teapot_store::open;
use time::OffsetDateTime;

use super::Offline;
use super::flows_import::on_thread;
use super::projects::{ProjectCtx, existing, lock_error};
use crate::api_fetch::{self, Kind, Target};
use crate::clock::{Clock as _, SystemClock};
use crate::engine::EngineCtx;

/// A file read (or a URL fetched) and parsed, owned, ready to store.
struct Parsed {
    args: ApiImportArgs,
    /// Where the bytes came from.
    kind: SourceKind,
    /// The opened file's path ([`Source::identity`]), or the canonical URL:
    /// the document's identity.
    source: String,
    /// Requests the fetch sent (0 for a file) and their flows.
    requests: u64,
    flows: Vec<u64>,
    digest: String,
    size: u64,
    /// The `--server` as stored: origin and base path.
    server: Option<String>,
    doc: ApiDoc,
}

// ---- Errors ---------------------------------------------------------------------

fn doc_error(error: &DocError) -> CommandError {
    let reason = match error {
        DocError::TooLarge { .. } => "api-doc-too-large",
        DocError::TooDeep { .. } => "api-doc-too-deep",
        DocError::TooManyNodes { .. } => "api-doc-too-many-values",
        DocError::ScalarTooLarge { .. } => "api-doc-string-too-long",
        DocError::Expansion { .. } => "api-doc-expansion",
        DocError::TooComplex { .. } | DocError::TooMuchWork { .. } => "api-doc-too-complex",
        DocError::TooManyOperations { .. } => "api-doc-too-many-operations",
        DocError::TooManyParameters { .. } => "api-doc-too-many-parameters",
        DocError::NotUtf8 => "api-doc-not-utf8",
        DocError::Syntax { .. } => "api-doc-invalid",
        DocError::UnknownFormat => "api-doc-unknown-format",
        DocError::Unsupported { .. } => "api-doc-unsupported",
        DocError::RefCycle { .. } => "api-doc-ref-cycle",
        DocError::RefMissing { .. } => "api-doc-ref-missing",
        DocError::BadServer(_) => "invalid-server",
        _ => "api-doc-malformed",
    };
    let error = CommandError::usage(reason, format!("{error}; nothing was written"));
    if reason == "invalid-server" {
        error.with_fix("teapot api import ./openapi.yaml --server https://api.example.test")
    } else {
        error
    }
}

fn read_error(path: &str, why: &str) -> CommandError {
    CommandError::usage(
        "cannot-read-file",
        format!("cannot read `{}`: {why}", clipped_for_record(path, 256)),
    )
    .with_fix("teapot api import ./openapi.yaml --dry-run")
}

fn store_error(error: &impl std::fmt::Display) -> CommandError {
    CommandError::system("store-error", format!("{error}; nothing was written"))
        .with_fix("teapot projects verify")
}

// ---- Reading ----------------------------------------------------------------------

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
                clipped_for_record(arg, 256)
            ),
        )
        .with_fix("teapot api import /absolute/path/to/openapi.yaml"));
    }
    let cwd = std::env::current_dir()
        .map_err(|e| CommandError::system("cwd-unreadable", e.to_string()))?;
    Ok(cwd.join(path))
}

/// A source file, opened once (module docs, "Reading").
struct Source {
    file: File,
    /// The path of the opened file, from its descriptor: the document's
    /// identity.
    identity: String,
}

/// Opens `path` once and checks the opened file: a regular file of at most
/// `limit` bytes, still linked. Nothing is looked up by name after the open.
///
/// The identity is the kernel's path for the descriptor, not a second
/// resolution of `path`, so it names the file that was opened: a path
/// swapped after the open neither blocks the read nor files one file's bytes
/// under another's name.
fn open_source(arg: &str, path: &Path, limit: usize) -> Result<Source, CommandError> {
    let cannot = |e: &dyn std::fmt::Display| read_error(arg, &e.to_string());
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NONBLOCK | OFlags::NOCTTY).bits().cast_signed())
        .open(path)
        .map_err(|e| cannot(&e))?;
    let meta = file.metadata().map_err(|e| cannot(&e))?;
    if !meta.is_file() {
        return Err(read_error(arg, "it is not a regular file"));
    }
    if meta.len() > limit as u64 {
        return Err(doc_error(&DocError::TooLarge { limit }));
    }
    // `O_NONBLOCK` only kept the open from waiting; reads block as usual.
    let flags = rustix::fs::fcntl_getfl(&file).map_err(|e| cannot(&e))?;
    rustix::fs::fcntl_setfl(&file, flags - OFlags::NONBLOCK).map_err(|e| cannot(&e))?;
    let link = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map_err(|e| cannot(&e))?;
    // Removed after the open: the kernel's path for it says `(deleted)`.
    if file.metadata().map_err(|e| cannot(&e))?.nlink() == 0 {
        return Err(read_error(arg, "it was removed while it was opened"));
    }
    let identity = link
        .to_str()
        .filter(|s| s.len() <= api_docs::MAX_SOURCE)
        .ok_or_else(|| {
            read_error(
                arg,
                "its full path is not UTF-8 or is longer than 4096 bytes",
            )
        })?
        .to_owned();
    Ok(Source { file, identity })
}

/// The bytes of an opened source, through a bound one byte past `limit`.
fn read_bounded(arg: &str, file: File, limit: usize) -> Result<Vec<u8>, CommandError> {
    let mut bytes = Vec::new();
    file.take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| read_error(arg, &e.to_string()))?;
    if bytes.len() > limit {
        return Err(doc_error(&DocError::TooLarge { limit }));
    }
    Ok(bytes)
}

/// The `--server` given, checked; for `--graphql`, the endpoint itself.
fn server_of(args: &ApiImportArgs) -> Result<Option<api_doc::Server>, CommandError> {
    let text = if args.graphql {
        Some(args.file.as_str())
    } else {
        args.server.as_deref()
    };
    text.map(api_doc::parse_server)
        .transpose()
        .map_err(|e| doc_error(&e))
}

/// The arguments' own conflicts, before anything is read or sent.
fn check_args(args: &ApiImportArgs) -> Result<(), CommandError> {
    if args.graphql && !api_fetch::is_url(&args.file) {
        return Err(CommandError::usage(
            "graphql-needs-url",
            "--graphql asks a GraphQL endpoint for its schema, so give its URL; a saved \
             introspection result is imported as a file without --graphql",
        )
        .with_fix("teapot api import --graphql https://app.example.test/graphql"));
    }
    if args.graphql && args.server.is_some() {
        return Err(CommandError::usage(
            "graphql-server-conflict",
            "--graphql places the operations on the endpoint it asks, so --server is not taken \
             with it",
        )
        .with_fix("teapot api import --graphql https://app.example.test/graphql"));
    }
    Ok(())
}

/// Checks the arguments, reads the file and parses it. No store access.
fn parse(path: &Path, args: ApiImportArgs) -> Result<Parsed, CommandError> {
    let server = server_of(&args)?;
    let limits = Limits::DEFAULT;
    let Source { file, identity } = open_source(&args.file, path, limits.max_bytes)?;
    let bytes = read_bounded(&args.file, file, limits.max_bytes)?;
    parse_bytes(&bytes, args, server, SourceKind::File, identity)
}

/// A fetched description, decoded and parsed: blocking work, for the
/// import's own thread. No store access.
fn parse_fetched(
    fetched: api_fetch::Fetched,
    target: &Target,
    kind: Kind,
    args: ApiImportArgs,
) -> Result<Parsed, CommandError> {
    let server = server_of(&args)?;
    let requests = fetched.requests;
    let flows = fetched.flows.clone();
    let bytes = api_fetch::decode(fetched, Limits::DEFAULT.max_bytes)?;
    let source_kind = match kind {
        Kind::Document => SourceKind::Url,
        Kind::GraphQl => SourceKind::GraphQl,
    };
    let mut parsed = parse_bytes(&bytes, args, server, source_kind, target.source.clone())
        .map_err(|e| match kind {
            Kind::GraphQl if e.reason() == "api-doc-unknown-format" => not_introspection(),
            _ => e,
        })?;
    if kind == Kind::GraphQl && parsed.doc.format != api_doc::Format::GraphQl {
        return Err(not_introspection());
    }
    parsed.requests = requests;
    parsed.flows = flows;
    Ok(parsed)
}

fn not_introspection() -> CommandError {
    CommandError::usage(
        "graphql-not-introspection",
        "the endpoint's answer is not a GraphQL introspection result (introspection may be \
         turned off there); nothing was written",
    )
}

/// The bytes of a description, parsed under [`Limits::DEFAULT`].
fn parse_bytes(
    bytes: &[u8],
    args: ApiImportArgs,
    server: Option<api_doc::Server>,
    kind: SourceKind,
    source: String,
) -> Result<Parsed, CommandError> {
    let stored_server = server.as_ref().map(|s| {
        let origin = s
            .origin
            .as_ref()
            .map_or_else(String::new, api_doc::Origin::label);
        format!("{origin}{}", s.base_path)
    });
    let doc = api_doc::parse(
        bytes,
        &Options {
            server,
            limits: Limits::DEFAULT,
        },
    )
    .map_err(|e| doc_error(&e))?;
    Ok(Parsed {
        args,
        kind,
        source,
        requests: 0,
        flows: Vec::new(),
        digest: api_doc::digest(bytes),
        size: bytes.len() as u64,
        server: stored_server,
        doc,
    })
}

fn nanos(at: OffsetDateTime) -> i64 {
    i64::try_from(at.unix_timestamp_nanos()).unwrap_or(i64::MAX)
}

impl Parsed {
    fn import(&self, at_ns: i64) -> Import<'_> {
        Import {
            kind: self.kind,
            source: &self.source,
            digest: &self.digest,
            size: self.size,
            server: self.server.as_deref(),
            at_ns,
        }
    }

    /// The first host (by name) the operations are on.
    fn first_host(&self) -> Option<String> {
        self.doc
            .operations
            .iter()
            .filter_map(|o| o.origin.as_ref().map(|o| o.host.clone()))
            .min()
    }

    /// The result, before the store says what it did.
    fn result(&self, word: &str) -> ApiImported {
        let placed = self
            .doc
            .operations
            .iter()
            .filter(|o| o.origin.is_some())
            .count() as u64;
        let mut hosts: Vec<String> = self
            .doc
            .operations
            .iter()
            .filter_map(|o| o.origin.as_ref().map(api_doc::Origin::label))
            .collect();
        hosts.sort();
        hosts.dedup();
        hosts.truncate(MAX_HOSTS_LISTED);
        ApiImported {
            file: self.args.file.clone(),
            source: self.kind.as_str().to_owned(),
            requests: self.requests,
            flows: self.flows.clone(),
            dry_run: self.args.dry_run,
            result: word.to_owned(),
            document: None,
            format: self.doc.format.as_str().to_owned(),
            spec_version: self.doc.spec_version.clone(),
            title: self.doc.title.clone(),
            version: self.doc.version.clone(),
            digest: self.digest.clone(),
            size: self.size,
            operations: self.doc.operations.len() as u64,
            parameters: self.doc.parameters(),
            placed,
            unplaced: self.doc.operations.len() as u64 - placed,
            hosts,
            external_refs: self.doc.external_refs,
            skipped: self.doc.skipped,
            masked_examples: 0,
            leads_closed: 0,
        }
    }

    /// What an import would do, from a read connection.
    fn dry_run(&self, conn: &Connection) -> Result<ApiImported, CommandError> {
        let known =
            api_docs::document(conn, self.kind, &self.source).map_err(|e| store_error(&e))?;
        let mut result = self.result(match &known {
            None => "imported",
            Some(row) if row.fingerprint == self.doc.fingerprint() => "unchanged",
            Some(_) => "updated",
        });
        result.document = known.and_then(|row| u64::try_from(row.id).ok());
        Ok(result)
    }

    /// Stores the document on a write connection: the result, and the flows
    /// whose lead mark changed.
    fn store(
        &self,
        conn: &mut Connection,
        at_ns: i64,
    ) -> Result<(ApiImported, Vec<FlowId>), CommandError> {
        let (stored, closed) = api_docs::store_then(
            conn,
            &self.doc,
            &self.import(at_ns),
            super::api_diff::close_untrue,
        )
        .map_err(|e| store_error(&e))?;
        let mut result = self.result(stored.outcome.as_str());
        result.document = u64::try_from(stored.document).ok();
        result.masked_examples = stored.masked;
        let (closed, marked) = closed.unwrap_or_default();
        result.leads_closed = closed;
        Ok((result, marked))
    }
}

// ---- The reply --------------------------------------------------------------------

/// The reply. `host` is the first host the operations are on.
fn reply(result: ApiImported, host: Option<String>) -> Reply<ApiImported> {
    let mut advice = Vec::new();
    if result.dry_run {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "dry-run",
            format!(
                "nothing was written; an import would be `{}` with {} operations",
                result.result, result.operations
            ),
        ));
    }
    if result.operations == 0 {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "no-operations",
            "the description names no operation teapot can store",
        ));
    }
    if result.unplaced > 0 {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "unplaced",
            format!(
                "{} operations are on no origin (the description names none, or only a \
                 relative one), so `sitemap show` cannot list them; import again with \
                 `--server URL`",
                result.unplaced
            ),
        ));
    }
    if result.external_refs > 0 {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "external-refs",
            format!(
                "{} references to other files or URLs were not followed: what they stand \
                 for is not stored",
                result.external_refs
            ),
        ));
    }
    if result.skipped > 0 {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "skipped",
            format!(
                "{} operations or parameters were left out (a method that is not HTTP, a \
                 name or path over its limit, or only a reference to another file)",
                result.skipped
            ),
        ));
    }
    if result.masked_examples > 0 {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "examples-masked",
            format!(
                "{} example values look like credentials and were not stored",
                result.masked_examples
            ),
        ));
    }
    if result.leads_closed > 0 {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "leads-closed",
            format!(
                "{} open leads of `api diff` were closed: with the new server the imported \
                 descriptions no longer raise them (`leads show` says why); `teapot api diff` \
                 compares again",
                result.leads_closed
            ),
        ));
    }
    let next = if result.dry_run {
        Some(match result.source.as_str() {
            "file" => {
                CommandLine::with_classed("teapot api import {}", &[(ArgClass::Kept, &result.file)])
            }
            "graphql" => CommandLine::with_classed(
                "teapot api import --graphql {}",
                &[(ArgClass::Url, &result.file)],
            ),
            _ => {
                CommandLine::with_classed("teapot api import {}", &[(ArgClass::Url, &result.file)])
            }
        })
    } else {
        host.map(|host| {
            CommandLine::with_classed("teapot sitemap show {}", &[(ArgClass::Url, &host)])
        })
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

// ---- Handlers ---------------------------------------------------------------------

/// Offline: read, then write under the engine lock.
fn offline(ctx: &Offline, args: ApiImportArgs) -> Result<Reply<ApiImported>, CommandError> {
    check_args(&args)?;
    if api_fetch::is_url(&args.file) {
        return Err(CommandError::system(
            "engine-not-running",
            "a URL is fetched by the engine, through the scope and the pass, and no engine \
             runs for this project; nothing was sent",
        )
        .with_fix("teapot proxy start"));
    }
    let path = file_path(ctx, &args.file)?;
    let dir = existing(ctx)?;
    let parsed = parse(&path, args)?;
    let host = parsed.first_host();
    let result = if parsed.args.dry_run {
        let conn = open::open_read(&dir).map_err(|e| super::findings::open_error(&e))?;
        parsed.dry_run(&conn)?
    } else {
        let lock = dir.lock_offline("api-import").map_err(|e| lock_error(&e))?;
        let mut conn =
            open::open_write(&dir, &lock).map_err(|e| super::findings::open_error(&e))?;
        let at_ns = nanos(SystemClock::shared().now_utc());
        parsed.store(&mut conn, at_ns)?.0
    };
    Ok(reply(result, host))
}

impl Handler<Offline> for ApiImport {
    fn run(
        ctx: &Offline,
        args: ApiImportArgs,
    ) -> impl Future<Output = Result<Reply<ApiImported>, CommandError>> + Send {
        ready(offline(ctx, args))
    }
}

impl Handler<EngineCtx> for ApiImport {
    fn run(
        ctx: &EngineCtx,
        args: ApiImportArgs,
    ) -> impl Future<Output = Result<Reply<ApiImported>, CommandError>> + Send {
        let url = api_fetch::is_url(&args.file);
        let prepared = check_args(&args).and_then(|()| {
            let path = if url {
                None
            } else {
                Some(file_path(ctx, &args.file)?)
            };
            Ok((path, existing(ctx)?))
        });
        let capture = ctx.capture.clone();
        let bus = ctx.bus.clone();
        let replay = ctx.replay.clone();
        let at_ns = nanos(ctx.clock.now_utc());
        async move {
            let (path, dir) = prepared?;
            // Reading and normalizing a large description is blocking work:
            // its own thread, so the runtime's workers keep relaying.
            let running = if let Some(path) = path {
                on_thread(move || parse(&path, args))
            } else {
                // Everything about the arguments is checked before the
                // fetch, so a bad one sends nothing.
                let target = api_fetch::target(&args.file)?;
                server_of(&args)?;
                let kind = if args.graphql {
                    Kind::GraphQl
                } else {
                    Kind::Document
                };
                let cx = super::writer::current_cx()?;
                let fetched =
                    api_fetch::fetch(&replay, &cx, &target, kind, Limits::DEFAULT.max_bytes)
                        .await?;
                on_thread(move || parse_fetched(fetched, &target, kind, args))
            }
            .map_err(|e| {
                CommandError::system("thread-failed", format!("cannot start the import: {e}"))
            })?;
            let parsed = running.await.map_err(|()| {
                CommandError::system("import-failed", "the import stopped unexpectedly")
            })??;
            let host = parsed.first_host();
            if parsed.args.dry_run {
                let conn = open::open_read(&dir).map_err(|e| super::findings::open_error(&e))?;
                return Ok(reply(parsed.dry_run(&conn)?, host));
            }
            let cx = super::writer::current_cx()?;
            let result = crate::capture::writer_wait(
                &cx,
                capture.run_on_writer_async(move |conn, _, _, _| {
                    let stored = parsed.store(conn, at_ns);
                    let marked = stored.as_ref().map_or_else(|_| Vec::new(), |s| s.1.clone());
                    crate::leads::Leads::publish_lead_flows(&bus, marked.clone());
                    teapot_store::writer::WriterJobOutcome::changed(stored.map(|s| s.0), marked)
                }),
            )
            .await
            .map_err(|e| match e {
                GcError::WriterGone => CommandError::system(
                    "capture-not-running",
                    "the store writer is not running, so the engine cannot store the description",
                )
                .with_fix("teapot proxy capture resume"),
                GcError::Busy | GcError::Timeout => CommandError::system(
                    "writer-busy",
                    "the store writer did not answer in time; importing again is safe",
                ),
                GcError::Blob(e) => CommandError::system("store-error", e.to_string()),
            })??;
            Ok(reply(result, host))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::process::Command;
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_fifo_is_refused_without_waiting_for_a_writer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fifo = dir.path().join("pipe.yaml");
        assert!(
            Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo")
                .success()
        );
        let link = dir.path().join("link.yaml");
        symlink(&fifo, &link).expect("symlink");
        for path in [fifo, link] {
            let (done, result) = mpsc::channel();
            std::thread::spawn(move || {
                let _ = done.send(open_source("x", &path, 1024).map(|s| s.identity));
            });
            // A blocking open would wait here for a writer that never comes.
            let refused = result
                .recv_timeout(Duration::from_secs(10))
                .expect("the open did not wait")
                .expect_err("a FIFO is refused");
            assert_eq!(refused.reason(), "cannot-read-file");
            assert!(
                refused.message().contains("not a regular file"),
                "{}",
                refused.message()
            );
        }
    }

    #[test]
    fn the_identity_and_the_bytes_are_of_the_file_that_was_opened() {
        let dir = tempfile::tempdir().expect("tempdir");
        let first = dir.path().join("first.yaml");
        let second = dir.path().join("second.yaml");
        std::fs::write(&first, "first").expect("write");
        std::fs::write(&second, "second").expect("write");
        let link = dir.path().join("api.yaml");
        symlink(&first, &link).expect("symlink");
        let opened = open_source("api.yaml", &link, 1024).expect("opens");
        // The path is pointed elsewhere after the open.
        std::fs::remove_file(&link).expect("unlink");
        symlink(&second, &link).expect("symlink");
        let bytes = read_bounded("api.yaml", opened.file, 1024).expect("reads");
        assert_eq!(bytes, b"first");
        let want = std::fs::canonicalize(&first).expect("canonical");
        assert_eq!(Path::new(&opened.identity), want);
    }

    #[test]
    fn a_file_over_the_limit_is_refused_by_its_size_and_by_the_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let big = dir.path().join("big.json");
        std::fs::write(&big, "x".repeat(2048)).expect("write");
        let refused = open_source("big.json", &big, 1024)
            .err()
            .expect("refused by its size");
        assert_eq!(refused.reason(), "api-doc-too-large");
        // A file that grows after the size check is cut at the bound.
        let opened = open_source("big.json", &big, 4096).expect("opens");
        let refused = read_bounded("big.json", opened.file, 1024).expect_err("cut");
        assert_eq!(refused.reason(), "api-doc-too-large");
    }
}
