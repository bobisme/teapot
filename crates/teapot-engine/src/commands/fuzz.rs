//! Handlers of `fuzz start|status|results|stop`.
//!
//! Over `crate::fuzz`
//! (`status` and `results` offline from the store too). Sequential edits of
//! this file: bn-1hcj, then bn-2b2e's `--preset content`, then bn-2ouu's
//! macro arguments.
//!
//! Owner: bn-1hcj (M5, notes/m5-layout.md). Types:
//! `teapot_api::commands::fuzz`.
//!
//! # `start`
//!
//! Everything that can be checked is checked before a job exists, in this
//! order, each refusal a usage error naming the fix: the options; the
//! `--payloads` sources, `--match` and `--extract` (parsed, not yet run); the
//! positions (`--at` against the flow's points, or the `--raw-file` template); the
//! method (`state-changing`: not GET or HEAD needs `--methods all`, which is
//! level 2); the session; the payload lists (opened, counted exactly, bounded
//! in bytes); the budget. Then the job starts from a task on the engine's
//! runtime, so the command answers with the job id at once and a client that
//! goes away leaves the run going; `--wait` polls (counted in polls, never the
//! wall clock) until the job's end row is written.
//!
//! # `status` and `results` are cheap
//!
//! They read the job's row, the result rows' counts and one page of rows from
//! the store; never a flow. A finished run reads the same way with or without
//! an engine.

use std::fs::File;
use std::future::Future;
use std::io::{self, Read as _};
use std::path::Path;
use std::time::Duration;
use teapot_api::registry::{ArgClass, CommandLine};

use crate::text::stamp;
use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::time::sleep;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use teapot_api::commands::fuzz::{
    BASELINE_SAMPLES, DEFAULT_LIMIT, FuzzPosition, FuzzReport, FuzzResults, FuzzResultsArgs,
    FuzzResultsCommand, FuzzRow, FuzzSort, FuzzStart, FuzzStartArgs, FuzzStatus, FuzzStatusArgs,
    FuzzStop, FuzzStopArgs, JOB_KIND, MAX_BASELINE, Methods, StatusCount, reasons,
};
use teapot_api::commands::sessions::SessionUsed;
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, ErrorClass, Failure as _, Handler, Reply, reason,
};
use teapot_core::codec_text::jwt::Refusal as JwtRefusal;
use teapot_core::flow::{
    BodyRef, Completeness, Destination, Flow, FlowId, Headers, Request, Scheme, Timing, WireBytes,
};
use teapot_core::fuzz::payloads::{
    FileInput, FileOpener, MAX_PAYLOADS, Payload, PayloadError, PayloadSpec, is_project_secret_path,
};
use teapot_core::fuzz::rules::{ExtractRule, MatchRule, Mode, Shape};
use teapot_core::html::Url;
use teapot_core::points::spec::{SelectError, Spec, Template};
use teapot_core::session::SessionRef;
use teapot_core::token::sign::json::JsonError;
use teapot_store::fuzz::{self as results, Query, Sort, Totals};
use teapot_store::jobs::{self as store, ENGINE_CRASHED, JobFilter, JobRow, JobState};
use teapot_store::open;
use teapot_store::project::ProjectDir;
use teapot_store::record::MessageKind;
use time::OffsetDateTime;

use super::Offline;
use super::flows::{open_reader, written};
use super::flows_replay::{destination, incomplete, resolve, stored_body};
use super::jobs::{JobsCtx, challenge_advice, challenge_error, challenge_result, counters_shown};
use super::projects::existing;
use super::session_flag::choose;
use crate::authz::is_safe_method;
use crate::clock::Clock as _;
use crate::engine::EngineCtx;
use crate::fuzz::build::{PointSet, Positions, point_options};
use crate::fuzz::content::{self, Built};
use crate::fuzz::{
    Env, MAX_LIST_BYTES, MacroEach, MacroPlan, Plan, Refusal, RunOutcome, Stop, StoreSink, Target,
    run, run_macro,
};
use crate::jobs::JobCounters;
use crate::jobs::{JobSpec, StartError};
use crate::macros::run::StoreSecrets;
use crate::replay::replay_source;
use crate::stop::JobId;

/// How often `--wait` and `fuzz stop` look whether the job ended.
pub const POLL: Duration = Duration::from_millis(25);

/// How long `fuzz stop` waits for the end row.
pub const STOP_WAIT_SECS: u64 = 10;

/// `--wait` gives up this long after the run's time budget.
const WAIT_GRACE_SECS: u64 = 60;

/// Bytes of target text quoted in a message or shown as a path.
const CLIP: usize = 200;

/// Largest `--limit`.
const MAX_LIMIT: u64 = results_max_page();

const fn results_max_page() -> u64 {
    teapot_store::fuzz::MAX_PAGE as u64
}

fn clip(text: &str) -> String {
    // bn-13yf: recorded before it is cut, so a cut never hides a credential
    // from the rules (user information past the cut, half an AWS key).
    let recorded = teapot_api::registry::message_for_record(text);
    let text = recorded.as_str();
    let mut out: String = text
        .chars()
        .take(CLIP)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if text.chars().count() > CLIP {
        out.push_str("...");
    }
    out
}

fn at(ns: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ns))
        .unwrap_or_else(|_| OffsetDateTime::new_utc(time::Date::MIN, time::Time::MIDNIGHT))
}

fn usage(reason: &'static str, message: impl Into<String>) -> CommandError {
    CommandError::usage(reason, message).with_fix("teapot fuzz start --help")
}

/// What the job row's `settings` hold: everything about a run that does not
/// change while it goes on.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    session: SessionUsed,
    flow: Option<u64>,
    method: String,
    path: String,
    mode: String,
    source: String,
    #[serde(default)]
    macro_name: Option<String>,
    #[serde(default)]
    step: Option<u32>,
    #[serde(default)]
    macro_each: Option<String>,
    #[serde(default)]
    earlier_steps: u64,
    /// `--raw-payloads` (bn-1iab).
    #[serde(default)]
    raw_payloads: bool,
    positions: Vec<FuzzPosition>,
    payloads: Vec<String>,
    planned: u64,
    baseline_samples: u64,
    max_requests: u64,
    state_changing: u64,
    #[serde(rename = "match")]
    matching: Option<String>,
    extract: Vec<String>,
    notes: Vec<String>,
}

/// A run's report with nothing happened yet.
fn base(stored: &Stored) -> FuzzReport {
    FuzzReport {
        job: None,
        state: "planned".to_owned(),
        reason: None,
        session: stored.session.clone(),
        flow: stored.flow,
        method: stored.method.clone(),
        path: stored.path.clone(),
        mode: stored.mode.clone(),
        source: stored.source.clone(),
        macro_name: stored.macro_name.clone(),
        step: stored.step,
        macro_each: stored.macro_each.clone(),
        earlier_steps: stored.earlier_steps,
        raw_payloads: stored.raw_payloads,
        positions: stored.positions.clone(),
        payloads: stored.payloads.clone(),
        planned: stored.planned,
        baseline_samples: stored.baseline_samples,
        max_requests: stored.max_requests,
        units: 0,
        units_left: None,
        within_ceiling: None,
        state_changing: stored.state_changing,
        sent: 0,
        rows: 0,
        matched: 0,
        different: 0,
        refused: 0,
        unknown: 0,
        skipped: 0,
        statuses: Vec::new(),
        matching: stored.matching.clone(),
        extract: stored.extract.clone(),
        started: None,
        ended: None,
        results: CommandLine::fixed(""),
        notes: stored.notes.clone(),
    }
}

// ---- start: the checks before the job -------------------------------------------------

/// Everything decided before a send.
struct Prepared {
    stored: Stored,
    plan: Plan,
    spec: JobSpec,
    session: Option<SessionRef>,
    max_time_secs: u64,
    would_send: u64,
    ceiling_left: Option<u64>,
    advice: Vec<Advice>,
}

/// What a refusal's fix changes in the call it repeats.
enum Rerun {
    /// `--methods all --yes`.
    MethodsAllYes,
    /// `--max-requests N`.
    MaxRequests(u64),
    /// `--baseline 0`.
    NoBaseline,
}

/// The command a person would run to start the same run with the change,
/// built from the arguments as the audit log records them (the target,
/// `--match`, `--at` and the payload sources).
fn rerun(args: &FuzzStartArgs, change: &Rerun) -> CommandLine {
    let mut again = FuzzStartArgs {
        wait: false,
        dry_run: false,
        methods: Methods::default(),
        ..args.clone()
    };
    match change {
        Rerun::MaxRequests(n) => again.max_requests = Some(*n),
        Rerun::NoBaseline => again.baseline = Some(0),
        Rerun::MethodsAllYes => {}
    }
    let line = teapot_api::registry::call_command::<FuzzStart>(&again)
        .unwrap_or_else(|| CommandLine::fixed("teapot fuzz start --help"));
    match change {
        Rerun::MethodsAllYes => line.with_tail("--methods all --yes"),
        _ => line,
    }
}

/// Opens payload files with `std::fs` (the contract of
/// [`teapot_core::fuzz::payloads::FileOpener`]): symlinks resolved and the
/// result refused inside a `.teapot/` directory, regular files only.
struct FsOpener;

impl FileOpener for FsOpener {
    fn open<'a>(&'a self, path: &Path) -> io::Result<FileInput<'a>> {
        let resolved = std::fs::canonicalize(path)?;
        if is_project_secret_path(&resolved) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let meta = std::fs::metadata(&resolved)?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        Ok(FileInput {
            reader: Box::new(File::open(&resolved)?),
            len: Some(meta.len()),
        })
    }
}

/// The `--raw-file`, at most [`teapot_core::points::spec::template::MAX_TEMPLATE`]
/// bytes.
fn read_template(path: &str) -> Result<Vec<u8>, CommandError> {
    let bad = |why: String| {
        CommandError::usage(reasons::BAD_RAW, why).with_fix("teapot fuzz start --help")
    };
    let path = Path::new(path);
    if is_project_secret_path(path) {
        return Err(bad(format!(
            "{}: a template may not be inside .teapot/ (it holds the project's secrets)",
            clip(&path.display().to_string())
        )));
    }
    let resolved = std::fs::canonicalize(path).map_err(|e| {
        bad(format!(
            "cannot read {}: {}",
            clip(&path.display().to_string()),
            e.kind()
        ))
    })?;
    if is_project_secret_path(&resolved) {
        return Err(bad(format!(
            "{}: a template may not be inside .teapot/ (it holds the project's secrets)",
            clip(&path.display().to_string())
        )));
    }
    let mut bytes = Vec::new();
    File::open(&resolved)
        .map_err(|e| bad(format!("cannot open the template: {}", e.kind())))?
        .take(teapot_core::points::spec::template::MAX_TEMPLATE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| bad(format!("cannot read the template: {}", e.kind())))?;
    Ok(bytes)
}

/// A list returned by a Lua command, as payloads.
fn payloads_of(name: &str, value: &Value) -> Result<Vec<Payload>, String> {
    let Value::Array(items) = value else {
        return Err(format!(
            "cmd:{name} returned something that is not a list of strings or numbers"
        ));
    };
    items
        .iter()
        .take(MAX_PAYLOADS)
        .map(|item| match item {
            Value::String(s) => Ok(s.clone().into_bytes()),
            Value::Number(n) => Ok(n.to_string().into_bytes()),
            _ => Err(format!(
                "cmd:{name} returned a list with an item that is not a string or a number"
            )),
        })
        .collect()
}

fn payload_error(e: &PayloadError) -> CommandError {
    usage(reasons::BAD_PAYLOADS, e.to_string())
}

/// Parses the sources, runs the `cmd:` ones, opens the rest and collects
/// every list, exactly and within [`MAX_LIST_BYTES`] in all.
async fn collect_lists(
    ctx: &EngineCtx,
    sources: &[String],
    notes: &mut Vec<String>,
) -> Result<Vec<Vec<Payload>>, CommandError> {
    let specs: Vec<PayloadSpec> = sources
        .iter()
        .map(|s| PayloadSpec::parse(s).map_err(|e| payload_error(&e)))
        .collect::<Result<_, _>>()?;
    // A `cmd:` source is a script command: it runs here, once, before the
    // run (the engine's Lua call is async and the source's generator seam is
    // not).
    let mut generated: Vec<(String, Vec<Payload>)> = Vec::new();
    for spec in &specs {
        if let PayloadSpec::Cmd(name) = spec
            && !generated.iter().any(|(n, _)| n == name)
        {
            // bn-200o: as a pure producer, which sends nothing (`lua::payload`).
            let envelope = crate::lua::payload::run(ctx, name)
                .await
                .map_err(|e| crate::lua::payload::source_error(name, reasons::BAD_PAYLOADS, &e))?;
            let list = payloads_of(name, &envelope.value)
                .map_err(|why| usage(reasons::BAD_PAYLOADS, why))?;
            generated.push((name.clone(), list));
        }
    }
    let generator = |name: &str| -> Result<Vec<Payload>, String> {
        generated
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, list)| list.clone())
            .ok_or_else(|| format!("cmd:{name} was not run"))
    };
    let mut lists = Vec::new();
    let mut bytes = 0usize;
    for (spec, source) in specs.iter().zip(sources) {
        let mut opened = spec
            .open(&FsOpener, Some(&generator))
            .map_err(|e| payload_error(&e))?;
        let mut list = Vec::new();
        for payload in opened.by_ref() {
            bytes = bytes.saturating_add(payload.len());
            if bytes > MAX_LIST_BYTES {
                return Err(usage(
                    reasons::PAYLOADS_TOO_LARGE,
                    format!(
                        "the payload lists hold more than {MAX_LIST_BYTES} bytes in all (at {}); use shorter lists",
                        clip(source)
                    ),
                ));
            }
            list.push(payload);
        }
        for note in opened.notes() {
            notes.push(format!("{}: {note}", clip(source)));
        }
        lists.push(list);
    }
    Ok(lists)
}

/// The stored body of `flow`'s request, whole, or why it is not.
fn request_body(
    reader: &teapot_store::query::FlowReader,
    id: FlowId,
    flow: &Flow,
) -> Result<Option<Vec<u8>>, CommandError> {
    let Some(body) = &flow.request.body else {
        return Ok(None);
    };
    if body.completeness != Completeness::Complete {
        return Err(incomplete(body.completeness)
            .with_fix(CommandLine::with_ids("teapot flows show {}", &[&id])));
    }
    match &body.content {
        BodyRef::Bytes(held) => Ok(Some(held.as_bytes().to_vec())),
        _ => stored_body(reader, id, MessageKind::Request),
    }
}

/// A request with nothing in it, for a template that names no flow.
fn empty_request(now: OffsetDateTime) -> Request {
    Request {
        line: None,
        headers: Headers::new(),
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: Timing::starting(now),
    }
}

/// `scheme://host:port` of an `http(s)` URL as a destination.
fn url_destination(text: &str) -> Result<Destination, CommandError> {
    let bad = || {
        usage(
            reasons::BAD_TARGET,
            format!(
                "`{}` is not an http:// or https:// URL, and not a flow",
                clip(text)
            ),
        )
    };
    let url = Url::parse(text).map_err(|_| bad())?;
    let scheme = match url.scheme() {
        "http" => Scheme::Http,
        "https" => Scheme::Https,
        _ => return Err(bad()),
    };
    let host = url.host_str().ok_or_else(bad)?;
    let port = url.port_or_known_default().ok_or_else(bad)?;
    Destination::of_authority(format!("{host}:{port}").as_bytes(), scheme).ok_or_else(bad)
}

/// The method word of a raw request text.
fn method_of(bytes: &[u8]) -> String {
    let word = bytes
        .split(u8::is_ascii_whitespace)
        .next()
        .unwrap_or_default();
    // bn-13yf: never cut before the record: a long first word that could
    // hide a credential is withheld whole.
    teapot_core::redact::cut_for_message(&String::from_utf8_lossy(word), 16)
}

/// The options of `--preset content` that make no run (bn-2b2e).
fn check_preset(args: &FuzzStartArgs, preset: &str) -> Result<(), CommandError> {
    let bad = |why: String| usage(reasons::BAD_OPTION, why);
    if preset != content::PRESET {
        return Err(bad(format!(
            "--preset takes `{}`, not `{}`",
            content::PRESET,
            clip(preset)
        )));
    }
    if let Some(session) = args.session.as_deref()
        && !session.eq_ignore_ascii_case("anon")
        && !session.eq_ignore_ascii_case("none")
    {
        return Err(usage(
            reasons::BAD_OPTION,
            "content discovery accepts only --session anon or none to protect shared logins",
        ));
    }
    if !args.at.is_empty() || args.raw_file.is_some() {
        return Err(bad(
            "--preset content names its own position (a path segment after the directory): leave out --at and --raw-file"
                .to_owned(),
        ));
    }
    if args.mode != Mode::Sniper || args.payloads.len() > 1 {
        return Err(bad(
            "--preset content has one position: one --payloads source and --mode sniper".to_owned(),
        ));
    }
    if let Some(n) = args.baseline
        && n < content::MIN_BASELINE
    {
        return Err(bad(format!(
            "--baseline takes {} to {MAX_BASELINE} with --preset content: the made-up names are what a missing path looks like, and one cannot show what varies",
            content::MIN_BASELINE
        )));
    }
    Ok(())
}

/// `--macro-each once|request`; `once` by default.
fn parse_macro_each(each: Option<&str>) -> Result<MacroEach, CommandError> {
    MacroEach::parse(each).map_err(|e| e.with_fix("teapot fuzz start --help"))
}

/// The options `--macro NAME --step N` needs (bn-2ouu): it fuzzes a macro
/// step's insertion points, so it takes `--at` and no target, template or
/// preset.
fn check_macro_options(args: &FuzzStartArgs) -> Result<(), CommandError> {
    if args.target.is_some() {
        return Err(usage(
            reasons::BAD_MACRO,
            "give a target or --macro NAME --step N, not both: with --macro the request is step N of the macro",
        ));
    }
    if args.preset.is_some() {
        return Err(usage(
            reasons::BAD_MACRO,
            "--preset and --macro are two ways to choose the request: give one",
        ));
    }
    if args.raw_file.is_some() {
        return Err(usage(
            reasons::BAD_MACRO,
            "--macro fuzzes the insertion points of step N: give --at, not --raw-file",
        ));
    }
    if args.at.is_empty() {
        return Err(usage(
            reasons::NO_POSITION,
            "no position to fuzz: --macro needs --at (`query:id`, `json:user.role`, ...), the points of step N",
        ));
    }
    if args.payloads.is_empty() {
        return Err(usage(
            reasons::BAD_PAYLOADS,
            "no payloads: give --payloads (a file, range:1-100, list:NAME or cmd:NAME)",
        ));
    }
    if args.step.is_none() {
        return Err(usage(
            reasons::BAD_MACRO,
            "--macro NAME needs --step N (from 1)",
        ));
    }
    parse_macro_each(args.macro_each.as_deref())?;
    Ok(())
}

fn check_options(args: &FuzzStartArgs) -> Result<(), CommandError> {
    let bad = |why: String| usage(reasons::BAD_OPTION, why);
    if args.headed && args.no_solve {
        return Err(usage(
            "headed-without-solve",
            "--headed shows the contained solve browser, so it cannot be combined with --no-solve",
        ));
    }
    if args.baseline.is_some_and(|n| n > MAX_BASELINE) {
        return Err(bad(format!("--baseline takes 0 to {MAX_BASELINE}")));
    }
    if args.max_requests == Some(0) {
        return Err(bad("--max-requests must be at least 1".to_owned()));
    }
    if args.max_time == Some(0) {
        return Err(bad("--max-time must be at least 1 second".to_owned()));
    }
    if args.rate == Some(0) {
        return Err(bad("--rate must be at least 1".to_owned()));
    }
    // bn-1iab: raw payload mode is for the point writer's payloads only.
    if args.raw_payloads {
        let other = if args.macro_name.is_some() {
            Some("--macro")
        } else if args.preset.is_some() {
            Some("--preset")
        } else if args.raw_file.is_some() {
            Some("--raw-file (a template is already written exactly)")
        } else {
            None
        };
        if let Some(other) = other {
            return Err(bad(format!(
                "--raw-payloads is for --at positions on a flow, not with {other}"
            )));
        }
    }
    // bn-2ouu: --macro NAME --step N fuzzes a macro step's points.
    if args.macro_name.is_some() {
        return check_macro_options(args);
    }
    if args.step.is_some() {
        return Err(usage(reasons::BAD_MACRO, "--step needs --macro NAME"));
    }
    if args.macro_each.is_some() {
        return Err(usage(reasons::BAD_MACRO, "--macro-each needs --macro NAME"));
    }
    // bn-2b2e: --preset content names its own position and, unless given,
    // its own list.
    if let Some(preset) = &args.preset {
        return check_preset(args, preset);
    }
    if args.raw_file.is_some() && !args.at.is_empty() {
        return Err(bad(
            "--at and --raw-file are two ways to name positions: give one".to_owned(),
        ));
    }
    if args.raw_file.is_none() && args.at.is_empty() {
        return Err(usage(
            reasons::NO_POSITION,
            "no position to fuzz: give --at (`query:id`, `json:user.role`, `header:X-Api`, ...) or a --raw-file template with § markers",
        ));
    }
    if args.payloads.is_empty() {
        return Err(usage(
            reasons::BAD_PAYLOADS,
            "no payloads: give --payloads (a file, range:1-100, list:NAME or cmd:NAME)",
        ));
    }
    Ok(())
}

/// `--preset content`: the directory to look in, the names, the made-up names
/// of the baseline (module docs of [`crate::fuzz::content`]).
async fn content_inputs(
    ctx: &EngineCtx,
    args: &FuzzStartArgs,
    target_text: &str,
    list: Vec<Payload>,
    notes: &mut Vec<String>,
) -> Result<Built, CommandError> {
    let bad = |e: content::BuildError| usage(reasons::BAD_TARGET, e.to_string());
    let (flow, destination, dir) = if target_text.contains("://") {
        let destination = url_destination(target_text)?;
        let url = Url::parse(target_text).map_err(|_| {
            usage(
                reasons::BAD_TARGET,
                format!("`{}` is not an http:// or https:// URL", clip(target_text)),
            )
        })?;
        let dir = content::directory_of_url(&url).map_err(bad)?;
        (None, destination, dir)
    } else {
        let written = written(ctx).await?;
        let reader = open_reader(ctx)?;
        let (id, flow, _) = resolve(&reader, &written, target_text)
            .map_err(|e| usage(reasons::BAD_TARGET, e.message().to_owned()))?;
        drop(reader);
        let destination = destination(id, &flow)?;
        let target = flow.request.line.as_ref().map_or_else(String::new, |l| {
            String::from_utf8_lossy(l.target.as_bytes()).into_owned()
        });
        let dir = content::directory_of_target(&target).map_err(bad)?;
        (Some(id), destination, dir)
    };
    let known = content::known_names(&existing(ctx)?, &destination, &dir);
    let mut seed = [0_u8; 8];
    getrandom::fill(&mut seed).map_err(|e| {
        CommandError::system(
            reason::INTERNAL,
            format!("no random seed for the names: {e}"),
        )
    })?;
    let baseline = args.baseline.unwrap_or(content::DEFAULT_BASELINE);
    let built = content::build(content::Inputs {
        flow,
        destination,
        dir: &dir,
        list,
        known: &known,
        seed: u64::from_le_bytes(seed),
        baseline,
        now: ctx.clock.now_utc(),
    })
    .map_err(bad)?;
    let names = built.lists.first().map_or(0, Vec::len);
    notes.push(format!(
        "content discovery of {}: {names} name(s) to try, {} already known to exist in the site map left out; {baseline} made-up name(s) first show what a missing path looks like",
        clip(&dir),
        built.left_out
    ));
    notes.push(
        "found = not a challenge, different from the made-up names, status 2xx, 3xx, 401, 403 or 405; one directory, no recursion"
            .to_owned(),
    );
    Ok(built)
}

#[allow(
    clippy::too_many_lines,
    reason = "one ordered sequence of refusals; each step needs the one before"
)]
async fn prepare(ctx: &EngineCtx, args: &FuzzStartArgs) -> Result<Prepared, CommandError> {
    check_options(args)?;
    // Parsed first: a typo costs no store read.
    let matching = args
        .matching
        .as_deref()
        .map(|text| {
            MatchRule::parse(text).map_err(|e| {
                usage(reasons::BAD_MATCH, format!("--match: {e}"))
                    .with_fix("teapot fuzz start --help")
            })
        })
        .transpose()?;
    let extract = ExtractRule::parse_all(&args.extract)
        .map_err(|e| usage(reasons::BAD_EXTRACT, e.to_string()))?;
    let specs =
        Spec::parse_all(&args.at).map_err(|e| usage(reasons::BAD_AT, format!("--at: {e}")))?;
    let template = args
        .raw_file
        .as_deref()
        .map(|path| {
            let bytes = read_template(path)?;
            Template::parse(&bytes).map_err(|e| {
                CommandError::usage(reasons::BAD_RAW, format!("--raw-file: {e}"))
                    .with_fix("teapot fuzz start --help")
            })
        })
        .transpose()?;
    if let Some(t) = &template
        && t.is_empty()
    {
        return Err(usage(
            reasons::NO_POSITION,
            "the --raw-file template has no § marker: mark each position with a pair, `§default§`",
        ));
    }
    let mut notes = Vec::new();
    // bn-2b2e: the preset's list is the bundled one unless --payloads names
    // another.
    let sources: Vec<String> = if args.preset.is_some() && args.payloads.is_empty() {
        vec![content::DEFAULT_LIST.to_owned()]
    } else {
        args.payloads.clone()
    };
    let mut lists = collect_lists(ctx, &sources, &mut notes).await?;
    let mut content_plan = None;

    // bn-2ouu: `--macro NAME --step N` fuzzes step N of a macro; the request
    // comes from the step, not a flow or a URL.
    if args.macro_name.is_some() {
        return prepare_macro(ctx, args, matching, extract, &specs, lists, &sources, notes);
    }
    let target_text = args.target.as_deref().ok_or_else(|| {
        usage(
            reasons::BAD_TARGET,
            "give the flow or http(s) URL to fuzz (an id, @last or a URL), or --macro NAME --step N",
        )
    })?;

    // The request and where it goes.
    let now = ctx.clock.now_utc();
    let by_url = template.is_some() && target_text.contains("://");
    let (target, positions, method) = if args.preset.is_some() {
        // bn-2b2e: a path segment after the directory, GET only.
        let first = lists.pop().unwrap_or_default();
        let built = content_inputs(ctx, args, target_text, first, &mut notes).await?;
        lists = built.lists;
        content_plan = Some(built.content);
        (built.target, built.positions, "GET".to_owned())
    } else if by_url {
        let template = template
            .ok_or_else(|| CommandError::system(reason::INTERNAL, "a template went missing"))?;
        let destination = url_destination(target_text)?;
        let defaults = template.render_defaults();
        let method = method_of(&defaults);
        let listed = format!("{} {}", clip(&method), destination.host);
        (
            Target {
                flow: None,
                request: empty_request(now),
                body: None,
                destination,
                listed,
            },
            Positions::Template(template),
            method,
        )
    } else {
        let written = written(ctx).await?;
        let reader = open_reader(ctx)?;
        let (id, flow, _) = resolve(&reader, &written, target_text)
            .map_err(|e| usage(reasons::BAD_TARGET, e.message().to_owned()))?;
        let body = request_body(&reader, id, &flow)?;
        drop(reader);
        let (flow_method, flow_target) = flow.request.line.as_ref().map_or_else(
            || (String::new(), String::new()),
            |l| {
                (
                    String::from_utf8_lossy(l.method.as_bytes()).into_owned(),
                    String::from_utf8_lossy(l.target.as_bytes()).into_owned(),
                )
            },
        );
        let destination = destination(id, &flow)?;
        // bn-2phr: every payload is a new send from the stored flow; the
        // points are read from the same request the sends are built from.
        let source = replay_source(&flow);
        let positions = if let Some(template) = template {
            Positions::Template(template)
        } else {
            let mut set = PointSet::of(&source, body.as_deref(), point_options(&args.at));
            set.write.raw = args.raw_payloads;
            set.choose(&specs).map_err(|e| {
                usage(reasons::BAD_AT, at_error(&e, &set)).with_fix(CommandLine::with_classed(
                    "teapot params list --host {}",
                    &[(ArgClass::Filter, &destination.host)],
                ))
            })?;
            Positions::Points(set)
        };
        // A template's method is the template's own, not the flow's.
        let method = match &positions {
            Positions::Template(t) => method_of(&t.render_defaults()),
            Positions::Points(_) => flow_method.clone(),
        };
        let listed = format!("{} {}", clip(&flow_method), clip(&flow_target));
        (
            Target {
                flow: Some(id),
                request: source,
                body,
                destination,
                listed,
            },
            positions,
            method,
        )
    };
    let path = target
        .listed
        .split_once(' ')
        .map_or_else(|| target.listed.clone(), |(_, rest)| rest.to_owned());

    // The method: every payload repeats the action.
    if args.methods == Methods::Get && !is_safe_method(&method) {
        return Err(CommandError::usage(
            reasons::STATE_CHANGING,
            format!(
                "the request is a {} request: every payload would repeat it, and a method other than GET or HEAD may change state on the target each time",
                clip(&method)
            ),
        )
        .with_fix(rerun(args, &Rerun::MethodsAllYes)));
    }

    // Raw templates and content discovery do not inherit a login.
    let raw = matches!(positions, Positions::Template(_));
    let discovery = content_plan.is_some();
    let chosen = choose(
        ctx.sessions.sessions(),
        args.session.as_deref(),
        raw || discovery,
    )?;
    if discovery {
        notes.push(
            "Content discovery sends without login credentials to protect shared sessions."
                .to_owned(),
        );
    }

    if args.raw_payloads {
        notes.push(format!(
            "raw payload mode: payloads are written as they are, even where the request becomes ambiguous to teapot's readers; each payload flow is tagged `{}` and redacted exports mask its doubtful query and body whole",
            teapot_core::flow::RAW_PAYLOAD_TAG
        ));
    }

    // The shape and the budget.
    let lens: Vec<usize> = lists.iter().map(Vec::len).collect();
    let shape = Shape::new(args.mode, positions.len(), lens)
        .map_err(|e| usage(reasons::BAD_MODE, e.to_string()))?;
    let default_baseline = if content_plan.is_some() {
        content::DEFAULT_BASELINE
    } else {
        BASELINE_SAMPLES
    };
    let baseline = args.baseline.unwrap_or(default_baseline);
    let planned = shape.total();
    let estimate = baseline.saturating_add(planned);
    let job_plan = ctx.jobs.plan(estimate, args.max_requests);
    let max_requests = job_plan.max_requests;
    if max_requests <= baseline {
        return Err(usage(
            reasons::BUDGET_TOO_SMALL,
            format!(
                "--max-requests {max_requests} leaves no payload after the {baseline} answers to the original: give more than {baseline}, or --baseline 0"
            ),
        )
        .with_fix(if content_plan.is_some() {
            // --baseline 0 is no fix for a preset: the made-up names are
            // what it judges by.
            rerun(args, &Rerun::MaxRequests(baseline + 1))
        } else {
            rerun(args, &Rerun::NoBaseline)
        }));
    }
    let would_send = job_plan
        .would_send
        .min(crate::fuzz::MAX_ROWS.saturating_add(baseline));
    let state_changing = if is_safe_method(&method) {
        0
    } else {
        would_send
    };
    if planned > max_requests - baseline {
        notes.push(format!(
            "the lists make {planned} request(s) and the budget has room for {}: the run ends `budget` after that",
            max_requests - baseline
        ));
    }
    let max_time_secs = ctx
        .jobs
        .budget(args.max_requests, args.max_time.map(Duration::from_secs))
        .max_time
        .as_secs();

    let stored = Stored {
        session: chosen.used.clone(),
        flow: target.flow.map(|f| f.0),
        method: clip(&method),
        path,
        mode: args.mode.as_str().to_owned(),
        macro_name: None,
        step: None,
        macro_each: None,
        earlier_steps: 0,
        raw_payloads: args.raw_payloads,
        source: if content_plan.is_some() {
            content::PRESET.to_owned()
        } else {
            positions.source().to_owned()
        },
        positions: positions.describe(),
        payloads: sources.iter().map(|p| clip(p)).collect(),
        planned,
        baseline_samples: baseline,
        max_requests,
        state_changing,
        matching: if content_plan.is_some() {
            Some(content::rule_text(matching.as_ref().map(MatchRule::text)))
        } else {
            matching.as_ref().map(|m| m.text().to_owned())
        },
        extract: extract.iter().map(|e| e.name().to_owned()).collect(),
        notes,
    };
    let mut spec = JobSpec::new(JOB_KIND, json!(stored))
        .max_requests(max_requests)
        .headed_solve(args.headed);
    if !args.no_solve {
        spec = spec.solve();
    }
    if let Some(SessionRef::Named(name)) = &chosen.reference {
        spec = spec.session(name.as_str());
    }
    if let Some(rate) = args.rate {
        spec = spec.rate(rate);
    }
    if let Some(secs) = args.max_time {
        spec = spec.max_time(Duration::from_secs(secs));
    }
    if let Some(reference) = &args.job_reference {
        spec = spec.reference(ctx.project_id.to_string(), reference);
    }
    if let Some(run) = &args.run {
        spec = spec.run(run);
    }
    // bn-2b2e: `--preset content` builds `positions` and `lists` in `content_inputs`.
    // bn-2ouu: `--macro NAME --step N` runs the earlier steps before the job.
    // bn-1u5ys: a JWT the token reader refused is said, never left out.
    let advice = positions_advice(&positions);
    Ok(Prepared {
        stored,
        plan: Plan {
            target,
            positions,
            shape,
            lists,
            baseline,
            matching,
            extract,
            content: content_plan,
            macro_plan: None,
            raw_payloads: args.raw_payloads,
        },
        spec,
        session: if raw { None } else { chosen.reference },
        max_time_secs,
        would_send,
        ceiling_left: job_plan.ceiling_left,
        advice,
    })
}

/// `--macro NAME --step N` (bn-2ouu): step N is the varied request. The steps
/// before it are not run here (a dry run sends nothing and a real run runs
/// them in the job); the structure of step N comes from a placeholder render,
/// so its points and the budget are known before anything is sent.
#[allow(
    clippy::too_many_arguments,
    reason = "the pieces prepare() already parsed, threaded to the macro branch"
)]
#[allow(
    clippy::too_many_lines,
    reason = "one ordered sequence of refusals, as the non-macro prepare()"
)]
fn prepare_macro(
    ctx: &EngineCtx,
    args: &FuzzStartArgs,
    matching: Option<MatchRule>,
    extract: Vec<ExtractRule>,
    specs: &[Spec],
    lists: Vec<Vec<Payload>>,
    sources: &[String],
    mut notes: Vec<String>,
) -> Result<Prepared, CommandError> {
    let name = args.macro_name.as_deref().unwrap_or_default();
    let step_no = args
        .step
        .ok_or_else(|| usage(reasons::BAD_MACRO, "--macro NAME needs --step N (from 1)"))?;
    let each = parse_macro_each(args.macro_each.as_deref())?;
    let chosen = choose(ctx.sessions.sessions(), args.session.as_deref(), false)?;
    let super::macro_step::Loaded {
        mac,
        step,
        checked,
        built,
        alt,
        method,
        path,
    } = super::macro_step::load(ctx, name, step_no, chosen.reference.as_ref(), "fuzz")?;
    let destination = built.url.destination.clone();
    let point_opts = point_options(&args.at);
    let mut set = PointSet::of(&built.request, built.body.as_deref(), point_opts.clone());
    set.choose(specs).map_err(|e| {
        usage(reasons::BAD_AT, at_error(&e, &set)).with_fix(CommandLine::with_classed(
            "teapot macros show {}",
            &[(ArgClass::Filter, &name)],
        ))
    })?;
    // bn-1899: the planned positions, which every fresh build must keep.
    let empty = Vec::new();
    let planned_step = crate::fuzz::PlannedStep {
        request: built.request.clone(),
        destination: destination.clone(),
        set: set.clone(),
        route: crate::scan::fresh::Route::of(
            &teapot_core::points::Parts::of(&built.request, built.body.as_ref().unwrap_or(&empty)),
            &teapot_core::points::Parts::of(&alt.request, alt.body.as_ref().unwrap_or(&empty)),
        ),
    };
    let positions = Positions::Points(set);

    // A state-changing step before the fuzzed one runs again for every
    // request, so --methods all is needed (refused before any send).
    let step_changing = mac.state_changing_steps().contains(&step) || !is_safe_method(&method);
    let earlier_changing = crate::macros::step::earlier_changing(&mac, step);
    if args.methods == Methods::Get {
        if !earlier_changing.is_empty() {
            let numbers: Vec<String> = earlier_changing.iter().map(ToString::to_string).collect();
            return Err(CommandError::usage(
                reasons::MACRO_STATE_CHANGING,
                format!(
                    "step{} {} of macro {name} change state and run before step {step}: every tested request runs them again, so each may change state on the target more than once",
                    if earlier_changing.len() == 1 { "" } else { "s" },
                    numbers.join(", "),
                ),
            )
            .with_fix(rerun(args, &Rerun::MethodsAllYes)));
        }
        if step_changing {
            return Err(CommandError::usage(
                reasons::STATE_CHANGING,
                format!(
                    "step {step} of macro {name} is a {} request: every payload would repeat it, and a method other than GET or HEAD may change state each time",
                    clip(&method)
                ),
            )
            .with_fix(rerun(args, &Rerun::MethodsAllYes)));
        }
    }

    // The shape and the budget: the steps before step N spend units too.
    let lens: Vec<usize> = lists.iter().map(Vec::len).collect();
    let shape = Shape::new(args.mode, positions.len(), lens)
        .map_err(|e| usage(reasons::BAD_MODE, e.to_string()))?;
    let baseline = args.baseline.unwrap_or(BASELINE_SAMPLES);
    let planned = shape.total();
    let requests = baseline.saturating_add(planned);
    let earlier = (step - 1) as u64;
    let earlier_units = if each == MacroEach::Request {
        earlier.saturating_mul(requests)
    } else {
        earlier
    };
    let estimate = earlier_units.saturating_add(requests);
    let job_plan = ctx.jobs.plan(estimate, args.max_requests);
    let max_requests = job_plan.max_requests;
    if max_requests <= earlier.saturating_add(baseline) {
        return Err(usage(
            reasons::BUDGET_TOO_SMALL,
            format!(
                "--max-requests {max_requests} leaves no tested request after the {earlier} earlier step(s) and {baseline} baseline sample(s): give more"
            ),
        )
        .with_fix(rerun(
            args,
            &Rerun::MaxRequests(earlier.saturating_add(baseline).saturating_add(1)),
        )));
    }
    let would_send = job_plan
        .would_send
        .min(estimate)
        .min(crate::fuzz::MAX_ROWS.saturating_add(requests));
    let state_changing = if is_safe_method(&method) { 0 } else { planned };
    let max_time_secs = ctx
        .jobs
        .budget(args.max_requests, args.max_time.map(Duration::from_secs))
        .max_time
        .as_secs();
    notes.push(format!(
        "step {step} of macro {name} is fuzzed; the {earlier} step(s) before it run {} and bind the values step {step} needs",
        if each == MacroEach::Request {
            "again for every tested request"
        } else {
            "once, and again whenever step N's answer class changes (an expired value)"
        }
    ));

    let stored = Stored {
        session: chosen.used.clone(),
        flow: None,
        method: clip(&method),
        path: clip(&path),
        mode: args.mode.as_str().to_owned(),
        source: "macro".to_owned(),
        macro_name: Some(name.to_owned()),
        step: Some(step_no),
        macro_each: Some(each.as_str().to_owned()),
        earlier_steps: earlier,
        raw_payloads: false,
        positions: positions.describe(),
        payloads: sources.iter().map(|p| clip(p)).collect(),
        planned,
        baseline_samples: baseline,
        max_requests,
        state_changing,
        matching: matching.as_ref().map(|m| m.text().to_owned()),
        extract: extract.iter().map(|e| e.name().to_owned()).collect(),
        notes,
    };
    let mut spec = JobSpec::new(JOB_KIND, json!(stored))
        .max_requests(max_requests)
        .headed_solve(args.headed);
    if !args.no_solve {
        spec = spec.solve();
    }
    if let Some(SessionRef::Named(named)) = &chosen.reference {
        spec = spec.session(named.as_str());
    }
    if let Some(rate) = args.rate {
        spec = spec.rate(rate);
    }
    if let Some(secs) = args.max_time {
        spec = spec.max_time(Duration::from_secs(secs));
    }
    if let Some(reference) = &args.job_reference {
        spec = spec.reference(ctx.project_id.to_string(), reference);
    }
    if let Some(run) = &args.run {
        spec = spec.run(run);
    }
    let listed = format!("{} {}", clip(&method), clip(&path));
    // bn-1u5ys: a JWT the token reader refused is said, never left out.
    let advice = positions_advice(&positions);
    Ok(Prepared {
        stored,
        plan: Plan {
            target: Target {
                flow: None,
                request: built.request,
                body: built.body,
                destination,
                listed,
            },
            positions,
            shape,
            lists,
            baseline,
            matching,
            extract,
            content: None,
            macro_plan: Some(MacroPlan {
                mac,
                step,
                checked,
                each,
                specs: specs.to_vec(),
                point_opts,
                earlier,
                planned: Some(planned_step),
            }),
            raw_payloads: false,
        },
        spec,
        session: chosen.reference,
        max_time_secs,
        would_send,
        ceiling_left: job_plan.ceiling_left,
        advice,
    })
}

/// bn-1u5ys: the note on a value that is a JWT the shared token reader
/// refuses (a key twice, nesting too deep), so no point inside it is
/// listed, with the reader's word ([`JwtRefusal::reason`]). Only a key
/// twice leaves a server two values to choose from, so only that refusal
/// says so (th-2tt9ze).
fn jwt_refused_note(refusal: JwtRefusal) -> String {
    let choice = if refusal.error == JsonError::Duplicate {
        "; a server may read either of two keys"
    } else {
        ""
    };
    format!(
        "a value is a JWT the token reader refuses: {refusal}, so no point inside it is listed{choice} ({})",
        refusal.reason()
    )
}

/// An `--at` error, with the note on a refused JWT when the request has
/// one: a spec into such a token says why it matches nothing.
fn at_error(error: &SelectError, set: &PointSet) -> String {
    match set.jwt_refused {
        Some(refusal) if matches!(error, SelectError::NoMatch { .. }) => {
            // The note first, then the error with its quoted spec (a
            // selector the recorder keeps as written, bn-1mmnk).
            format!("--at: {}; {error}", jwt_refused_note(refusal))
        }
        _ => format!("--at: {error}"),
    }
}

/// The advice on the chosen positions: a warning for a JWT the shared
/// token reader refused, whose inner points are not listed.
fn positions_advice(positions: &Positions) -> Vec<Advice> {
    match positions {
        Positions::Points(PointSet {
            jwt_refused: Some(refusal),
            ..
        }) => vec![Advice::new(
            AdviceLevel::Warn,
            refusal.reason(),
            jwt_refused_note(*refusal),
        )],
        _ => Vec::new(),
    }
}

fn dry_run(prepared: &Prepared) -> Reply<FuzzReport> {
    let mut report = base(&prepared.stored);
    report.units = prepared.would_send;
    report.units_left = prepared.ceiling_left;
    report.within_ceiling = prepared
        .ceiling_left
        .map(|left| prepared.would_send <= left);
    let mut reply = Reply::new(report.clone());
    for note in &prepared.advice {
        reply = reply.advise(note.clone());
    }
    let state = if report.state_changing > 0 {
        format!(
            "; every one repeats a state-changing {} request: {} of them",
            report.method, report.state_changing
        )
    } else {
        String::new()
    };
    let first = if report.source == content::PRESET {
        "answers to made-up names"
    } else {
        "answers to the original"
    };
    reply = reply.advise(Advice::new(
        AdviceLevel::Info,
        "dry-run",
        format!(
            "nothing was sent; the run sends at most {} request(s) ({} {first}, then {} payload request(s)) and spends a unit for each{state}; {}",
            report.units,
            report.baseline_samples,
            report.units.saturating_sub(report.baseline_samples),
            report
                .units_left
                .map_or_else(
                    || "unmetered (no pass ceiling)".to_owned(),
                    |left| format!("{left} unit(s) left of the pass ceiling"),
                ),
        ),
    ));
    if let Some(left) = report.units_left.filter(|left| report.units > *left) {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "budget-over-pass",
            format!(
                "the run may send {} request(s) and the pass has {left} unit(s) left: it ends at the ceiling (ceiling-reached) after that; lower --max-requests to stay within it",
                report.units
            ),
        ));
    }
    for note in &report.notes {
        reply = reply.advise(Advice::new(AdviceLevel::Info, "payload-note", clip(note)));
    }
    reply
}

fn start_error(e: &StartError) -> CommandError {
    let mut error = CommandError::new(e.class(), e.reason(), e.to_string());
    error = error.with_failure_fix(e);
    error
}

/// The job's stored result: counts, never a value.
fn result_of(done: &RunOutcome) -> Value {
    json!({
        "sent": done.sent,
        "rows": done.rows,
        "stored": done.stored,
        "unstored": done.unstored,
        "baseline": done.baseline,
        "baseline_notes": done.notes,
        "stopped": done.stop.as_ref().map(stop_word),
    })
}

const fn stop_word(stop: &Stop) -> &'static str {
    match stop {
        Stop::Refused(_) => reasons::SEND_REFUSED,
        Stop::HostBlocked => reasons::HOST_BLOCKED,
        Stop::Unknown { .. } => reasons::OUTCOME_UNKNOWN,
        Stop::Paused => "session-paused",
        Stop::Ended(_) => "job-ended",
        Stop::RowLimit => "row-limit",
    }
}

/// How the job ends for a run's outcome.
fn end_job(job: crate::jobs::JobHandle, done: &RunOutcome) -> crate::jobs::JobOutcome {
    let result = result_of(done);
    match (&done.refusal, &done.stop) {
        (Some(Refusal { reason, message }), _) => job.fail(reason, message, result),
        (None, Some(Stop::Refused(e))) => job.fail(e.reason(), e.message(), result),
        (None, Some(Stop::HostBlocked)) => job.fail(
            reasons::HOST_BLOCKED,
            "the job stopped work on the host after challenges",
            result,
        ),
        (None, Some(Stop::Unknown { .. })) => job.fail(
            reasons::OUTCOME_UNKNOWN,
            "the original request got no whole answer",
            result,
        ),
        (None, Some(Stop::Paused)) => job.fail("session-paused", "the session is paused", result),
        (None, Some(Stop::RowLimit)) => job.fail(
            "row-limit",
            "the run made the most rows one run keeps",
            result,
        ),
        _ => job.finish(result),
    }
}

/// Starts the job from a task of the engine's runtime and answers its id
/// (module docs).
async fn spawn(
    ctx: &EngineCtx,
    prepared: Prepared,
    cx: &Cx,
    wait: bool,
) -> Result<(u64, Option<crate::jobs::WaitOwner>), CommandError> {
    let is_macro = prepared.plan.macro_plan.is_some();
    let engine = ctx.lua.engine().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "the engine is not ready to run fuzz")
    })?;
    let (tx, mut rx) =
        oneshot::channel::<Result<(u64, Option<crate::jobs::WaitOwner>), CommandError>>();
    let (finished, mut completion) = oneshot::channel();
    let Prepared {
        plan,
        spec,
        session,
        ..
    } = prepared;
    ctx.tasks
        .0
        .try_spawn_with_cx(move |cx| async move {
            let job = match engine.jobs.start(&cx, spec).await {
                Ok(job) => job,
                Err(e) => {
                    let _ = tx.send_blocking(Err(start_error(&e)));
                    return;
                }
            };
            let id = job.id().0;
            // A macro always waits for its result. Transfer its caller guard
            // with the acknowledgement, even if the connection has already gone.
            let owner =
                (wait || is_macro).then(|| crate::jobs::WaitOwner::new(&engine.jobs, job.id()));
            let _ = tx.send_blocking(Ok((id, owner)));
            let sink = StoreSink::new(engine.capture.clone());
            let env = Env {
                sender: &engine.sessions,
                matcher: engine.challenges.matcher(),
                session,
                sink: Some(&sink),
                clock: &engine.clock,
                settle: true,
            };
            let jr = job.job_ref();
            let done = if is_macro {
                let secrets = StoreSecrets(engine.project.clone());
                Box::pin(run_macro(
                    &cx,
                    &env,
                    &jr,
                    &plan,
                    &secrets,
                    Some(&engine.lua),
                ))
                .await
            } else {
                Box::pin(run(&cx, &env, &jr, &plan)).await
            };
            // The flows the rows name can be read once the job has ended.
            engine.sessions.committed().await;
            let _ = end_job(job, &done);
            let _ = finished.send_blocking(());
        })
        .map_err(|e| {
            CommandError::system(
                reason::INTERNAL,
                format!("the fuzz run could not be started on the engine's runtime: {e}"),
            )
        })?;
    let started = rx.recv(cx).await.unwrap_or_else(|_| {
        Err(CommandError::system(
            reason::INTERNAL,
            "the fuzz run's task ended before its job started",
        ))
    })?;
    if is_macro {
        completion.recv(cx).await.map_err(|_| {
            CommandError::system(
                reason::INTERNAL,
                "the macro fuzz task ended without a result",
            )
        })?;
    }
    Ok(started)
}

/// True once the run `id`'s end row is written.
fn ended(dir: &ProjectDir, id: u64) -> bool {
    open::open_read(dir)
        .ok()
        .and_then(|conn| store::get(&conn, id).ok().flatten())
        .is_some_and(|row| row.state != JobState::Running.as_str())
}

/// Waits (counted in polls) at most `secs` for the run `id` to end.
async fn wait_end(cx: &Cx, dir: &ProjectDir, id: u64, secs: u64) -> bool {
    let polls = Duration::from_secs(secs).as_millis() / POLL.as_millis();
    for _ in 0..polls {
        if ended(dir, id) {
            return true;
        }
        sleep(cx.now(), POLL).await;
    }
    ended(dir, id)
}

async fn start(ctx: &EngineCtx, args: FuzzStartArgs) -> Result<Reply<FuzzReport>, CommandError> {
    let prepared = prepare(ctx, &args).await?;
    if args.dry_run {
        return Ok(dry_run(&prepared));
    }
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "fuzz start has no runtime context")
    })?;
    let max_time = prepared.max_time_secs;
    let is_macro = prepared.plan.macro_plan.is_some();
    let mut notes = prepared.advice.clone();
    for note in &prepared.stored.notes {
        notes.push(Advice::new(AdviceLevel::Info, "payload-note", clip(note)));
    }
    let (id, mut owner) = spawn(ctx, prepared, &cx, args.wait).await?;
    if args.wait && !is_macro {
        let dir: ProjectDir = existing(ctx).map_err(|error| challenge_error(ctx, id, error))?;
        if !wait_end(&cx, &dir, id, max_time.saturating_add(WAIT_GRACE_SECS)).await {
            notes.push(Advice::new(
                AdviceLevel::Warn,
                "still-running",
                format!("fuzz run {id} has not ended after its time budget; it is still shown as running"),
            ));
        }
    }
    let _ = ctx.jobs.end_written(&cx, id).await;
    // A bounded wait can answer while the job remains running; in that case
    // it becomes independent as the command prepares its result.
    if let Some(owner) = &mut owner {
        owner.disarm();
    }
    let report = report_of(ctx, id).map_err(|error| challenge_error(ctx, id, error))?;
    if (args.wait || is_macro)
        && let Some(error) = failure(&report)
    {
        return Err(challenge_error(ctx, id, error));
    }
    let mut reply = Reply::new(report.clone());
    if !args.wait && !is_macro {
        notes.push(Advice::new(
            AdviceLevel::Info,
            "fuzz-started",
            format!(
                "fuzz run {id} runs in the engine; `teapot fuzz status {id}` shows its progress, `teapot fuzz results {id}` its rows and `teapot fuzz stop {id}` stops it"
            ),
        ));
    }
    for note in notes {
        reply = reply.advise(note);
    }
    challenge_result(
        ctx,
        id,
        Ok(if args.wait || is_macro {
            reply.next(report.results)
        } else {
            reply.next(CommandLine::with_ids("teapot fuzz status {}", &[&id]))
        }),
    )
}

/// The error a `--wait` run that did not finish well makes (module docs of
/// the types: exit 3 for a baseline that cannot be judged, 4 for a refusal,
/// 2 for a stop or any other failure). The rows stored so far are kept.
fn failure(report: &FuzzReport) -> Option<CommandError> {
    let id = report.job?;
    let why = report.reason.clone().unwrap_or_default();
    let (class, name): (ErrorClass, &'static str) = match (report.state.as_str(), why.as_str()) {
        ("completed" | "budget", _) => return None,
        (_, "original-blocked") => (ErrorClass::GateFailed, reasons::ORIGINAL_BLOCKED),
        (_, "host-blocked") => (ErrorClass::Refused, reasons::HOST_BLOCKED),
        ("pass-stop" | "refused-limit", _) => (ErrorClass::Refused, reasons::SEND_REFUSED),
        ("failed", w) if is_refusal(w) => (ErrorClass::Refused, reasons::SEND_REFUSED),
        ("stopped", _) => (ErrorClass::System, "job-stopped"),
        _ => (ErrorClass::System, "job-failed"),
    };
    Some(
        CommandError::new(
            class,
            name,
            format!(
                "fuzz run {id} ended {} ({}); {} request(s) sent, {} row(s) stored",
                report.state,
                clip(if why.is_empty() { "no reason" } else { &why }),
                report.sent,
                report.rows
            ),
        )
        .with_fix(CommandLine::with_ids("teapot fuzz results {}", &[&id])),
    )
}

fn is_refusal(why: &str) -> bool {
    matches!(
        why,
        "out-of-scope" | "ceiling-reached" | "window-closed" | "pass-stopped" | "send-refused"
    ) || why.starts_with("out-of-")
}

// ---- status ----------------------------------------------------------------------------

/// A store that could not be read: the fix is the integrity check.
fn unreadable(error: &impl std::fmt::Display) -> CommandError {
    CommandError::system("store-unreadable", error.to_string()).with_fix("teapot projects verify")
}

fn store_error(error: &store::JobsError) -> CommandError {
    CommandError::system("store-unreadable", error.to_string()).with_fix("teapot projects verify")
}

/// The fuzz job `id`, or the latest one; `running` only the running ones.
fn row_of(ctx: &impl JobsCtx, id: Option<u64>, running: bool) -> Result<JobRow, CommandError> {
    let dir: ProjectDir = existing(ctx)?;
    let conn = open::open_read(&dir).map_err(|e| {
        CommandError::system("store-unreadable", e.to_string()).with_fix("teapot projects verify")
    })?;
    if let Some(id) = id {
        return match store::get(&conn, id).map_err(|e| store_error(&e))? {
            Some(row) if row.kind == JOB_KIND => Ok(row),
            Some(row) => Err(CommandError::usage(
                reasons::NOT_A_FUZZ,
                format!("job {id} is a {} job, not a fuzz run", clip(&row.kind)),
            )
            .with_fix("teapot jobs list --kind fuzz")),
            None => Err(
                CommandError::usage(reasons::NO_SUCH_JOB, format!("no job {id}"))
                    .with_fix("teapot jobs list --kind fuzz"),
            ),
        };
    }
    let rows = store::list(
        &conn,
        &JobFilter {
            state: running.then_some(JobState::Running),
            kind: Some(JOB_KIND.to_owned()),
            before: None,
            limit: 1,
        },
    )
    .map_err(|e| store_error(&e))?;
    rows.into_iter().next().ok_or_else(|| {
        let what = if running {
            "no fuzz run is running"
        } else {
            "no fuzz run has run in this project yet"
        };
        CommandError::usage(reasons::NO_FUZZ, what).with_fix("teapot fuzz start --help")
    })
}

fn totals_of(ctx: &impl JobsCtx, id: u64) -> Result<Totals, CommandError> {
    let dir: ProjectDir = existing(ctx)?;
    let conn = open::open_read(&dir).map_err(|e| {
        CommandError::system("store-unreadable", e.to_string()).with_fix("teapot projects verify")
    })?;
    results::totals(&conn, id).map_err(|e| unreadable(&e))
}

/// The run as its row and its result rows say.
///
/// `counters` are [`counters_shown`] read after `totals` were (bn-2i7m), so
/// a row never outruns the send it came from.
fn shown(
    row: &JobRow,
    totals: &Totals,
    engine: bool,
    counters: JobCounters,
    units_left: Option<u64>,
) -> FuzzReport {
    let stored: Option<Stored> = serde_json::from_value(row.settings.clone()).ok();
    let mut report = stored.as_ref().map_or_else(
        || {
            // A row from another version: what the row itself knows.
            base(&Stored {
                session: SessionUsed {
                    name: row.session.clone(),
                    source: teapot_api::commands::sessions::SessionSource::None,
                },
                flow: None,
                method: String::new(),
                path: String::new(),
                mode: Mode::Sniper.as_str().to_owned(),
                source: "points".to_owned(),
                macro_name: None,
                step: None,
                macro_each: None,
                earlier_steps: 0,
                raw_payloads: false,
                positions: Vec::new(),
                payloads: Vec::new(),
                planned: 0,
                baseline_samples: 0,
                max_requests: row.max_requests.unwrap_or(0),
                state_changing: 0,
                matching: None,
                extract: Vec::new(),
                notes: Vec::new(),
            })
        },
        base,
    );
    report.job = Some(row.id);
    report.results = CommandLine::with_ids("teapot fuzz results {}", &[&row.id]);
    report.started = Some(stamp(at(row.started_at_ns)));
    report.units = counters.units;
    report.units_left = units_left;
    report.within_ceiling = None;
    report.sent = counters.sent;
    report.rows = totals.rows;
    report.matched = totals.matched;
    report.different = totals.different;
    report.refused = counters.refused.max(totals.refused);
    report.unknown = totals.unknown;
    report.skipped = totals.skipped;
    report.statuses = totals
        .statuses
        .iter()
        .map(|&(status, count)| StatusCount { status, count })
        .collect();
    if row.state == JobState::Running.as_str() {
        if engine {
            "running".clone_into(&mut report.state);
        } else {
            "interrupted".clone_into(&mut report.state);
            report.reason = Some(ENGINE_CRASHED.to_owned());
        }
        report.ended = None;
    } else {
        report.state.clone_from(&row.state);
        report.reason.clone_from(&row.end_reason);
        report.ended = row.ended_at_ns.map(|ns| stamp(at(ns)));
    }
    report
}

/// [`shown`] with the counters the context's engine shows for the job.
fn shown_by(ctx: &impl JobsCtx, row: &JobRow, totals: &Totals) -> FuzzReport {
    let live = ctx.live();
    let counters = counters_shown(row, live.as_ref());
    shown(row, totals, live.is_some(), counters, left_of(ctx))
}

fn left_of(ctx: &impl JobsCtx) -> Option<u64> {
    ctx.live().and_then(|l| l.jobs.plan(0, None).ceiling_left)
}

fn report_of(ctx: &impl JobsCtx, id: u64) -> Result<FuzzReport, CommandError> {
    let row = row_of(ctx, Some(id), false)?;
    let totals = totals_of(ctx, id)?;
    Ok(shown_by(ctx, &row, &totals))
}

fn status(ctx: &impl JobsCtx, args: &FuzzStatusArgs) -> Result<Reply<FuzzReport>, CommandError> {
    let row = row_of(ctx, args.job, false)?;
    let totals = totals_of(ctx, row.id)?;
    let report = shown_by(ctx, &row, &totals);
    let mut reply = Reply::new(report.clone());
    if report.state == "interrupted" {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            ENGINE_CRASHED,
            "the engine that ran this fuzz run is gone; the numbers are those of its last write",
        ));
    }
    Ok(challenge_advice(ctx, row.id, reply).next(report.results))
}

// ---- results ---------------------------------------------------------------------------

const fn sort_of(sort: FuzzSort) -> Sort {
    match sort {
        FuzzSort::Seq => Sort::Seq,
        FuzzSort::Status => Sort::Status,
        FuzzSort::Length => Sort::Length,
        FuzzSort::Time => Sort::Time,
        FuzzSort::Similarity => Sort::Similarity,
    }
}

/// Milliseconds with three decimals.
#[allow(
    clippy::cast_precision_loss,
    reason = "a time to the last byte is far below 2^52 nanoseconds"
)]
fn millis(ns: u64) -> f64 {
    (ns as f64 / 1_000.0).round() / 1_000.0
}

fn results_of(
    ctx: &impl JobsCtx,
    args: &FuzzResultsArgs,
) -> Result<Reply<FuzzResults>, CommandError> {
    let row = row_of(ctx, args.job, false)?;
    let limit = args.limit.unwrap_or(DEFAULT_LIMIT);
    if limit == 0 || limit > MAX_LIMIT {
        return Err(usage(
            reasons::BAD_OPTION,
            format!("--limit takes 1 to {MAX_LIMIT}"),
        )
        .with_fix(CommandLine::with_ids(
            "teapot fuzz results {} --limit 100",
            &[&row.id],
        )));
    }
    let offset = args.offset.unwrap_or(0);
    let dir: ProjectDir = existing(ctx)?;
    let conn = open::open_read(&dir).map_err(|e| {
        CommandError::system("store-unreadable", e.to_string()).with_fix("teapot projects verify")
    })?;
    let query = Query {
        job: row.id,
        sort: sort_of(args.sort),
        descending: args.desc,
        matched_only: args.matched,
        offset,
        limit: usize::try_from(limit).unwrap_or(1),
    };
    let rows = results::rows(&conn, &query).map_err(|e| unreadable(&e))?;
    let total = results::count(&conn, row.id, args.matched).map_err(|e| unreadable(&e))?;
    let stored: Option<Stored> = serde_json::from_value(row.settings.clone()).ok();
    let state = if row.state == JobState::Running.as_str() && ctx.live().is_none() {
        "interrupted".to_owned()
    } else {
        row.state.clone()
    };
    let shown_rows: Vec<FuzzRow> = rows
        .into_iter()
        .map(|r| FuzzRow {
            seq: r.seq,
            payloads: r.payloads,
            status: r.status,
            length: r.length,
            time_ms: r.time_ns.map(millis),
            similarity: r.similarity,
            diff: r.diff_class,
            matched: r.matched,
            extracted: r.extracted,
            outcome: r.outcome,
            reason: r.reason,
            flow: r.flow,
        })
        .collect();
    let more = offset.saturating_add(shown_rows.len() as u64) < total;
    let first_flow = shown_rows.iter().find_map(|r| r.flow);
    let out = FuzzResults {
        job: row.id,
        state,
        sort: args.sort.as_str().to_owned(),
        desc: args.desc,
        matched_only: args.matched,
        total,
        offset,
        rows: shown_rows,
        more,
        positions: stored.map_or_default(|s| s.positions),
    };
    let mut reply = Reply::new(out);
    if reply.value.rows.iter().any(|row| row.similarity.is_some()) {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "body-similarity",
            "Similarity compares stable body content. The diff classification also considers HTTP status and headers.",
        ));
    }
    if more {
        let mut line = CommandLine::with_ids(
            "teapot fuzz results {} --offset {}",
            &[&row.id, &(offset + limit)],
        );
        if args.sort != FuzzSort::Seq {
            line = line.with_tail_classed("--sort {}", &[(ArgClass::Filter, &args.sort.as_str())]);
        }
        if args.desc {
            line = line.with_tail("--desc");
        }
        if args.matched {
            line = line.with_tail("--matched");
        }
        if limit != DEFAULT_LIMIT {
            line = line.with_tail_ids("--limit {}", &[&limit]);
        }
        reply = reply.next(line);
    } else if let Some(flow) = first_flow {
        reply = reply.next(CommandLine::with_ids("teapot flows show {}", &[&flow]));
    }
    Ok(reply)
}

// ---- stop ------------------------------------------------------------------------------

async fn stop(ctx: &EngineCtx, args: FuzzStopArgs) -> Result<Reply<FuzzReport>, CommandError> {
    // bn-3mhv: with no id, the running fuzz; with none running, the latest
    // one, so a stop that races the job's natural end is the documented
    // no-op that says how it ended (it was `no-fuzz`, exit 1). `no-fuzz` is
    // left for a project where none ever ran. Same shape as `crawl stop`.
    let row = match args.job {
        Some(_) => row_of(ctx, args.job, false)?,
        None => row_of(ctx, None, true).or_else(|_| row_of(ctx, None, false))?,
    };
    let id = row.id;
    if row.state != JobState::Running.as_str() {
        let totals = totals_of(ctx, id)?;
        let report = shown_by(ctx, &row, &totals);
        let reply = Reply::new(report.clone()).advise(Advice::new(
            AdviceLevel::Info,
            "already-ended",
            format!(
                "fuzz run {id} already ended: {}; nothing to stop",
                report.state
            ),
        ));
        return Ok(challenge_advice(ctx, id, reply).next(report.results));
    }
    let stopped = ctx.jobs.stop_job(JobId(id), "fuzz stop").is_some();
    let dir: ProjectDir = existing(ctx)?;
    let gone = match Cx::current() {
        Some(cx) if stopped => wait_end(&cx, &dir, id, STOP_WAIT_SECS).await,
        _ => ended(&dir, id),
    };
    let report = report_of(ctx, id)?;
    let mut reply = Reply::new(report.clone());
    if stopped && gone {
        let what = format!("fuzz run {id}");
        let (state, reason) = (&report.state, report.reason.as_deref());
        if let Some(note) = super::jobs::end_kept_advice(&what, state, reason) {
            reply = reply.advise(note);
        }
    }
    if !gone {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "still-ending",
            format!(
                "fuzz run {id} was cut and has not ended after {STOP_WAIT_SECS} s; it ends after its request in flight"
            ),
        ));
    }
    Ok(challenge_advice(ctx, id, reply).next(report.results))
}

impl Handler<EngineCtx> for FuzzStart {
    fn run(
        ctx: &EngineCtx,
        args: FuzzStartArgs,
    ) -> impl Future<Output = Result<Reply<FuzzReport>, CommandError>> + Send {
        let checked = teapot_api::commands::requests::check_run_ref(
            args.run.as_deref(),
            args.job_reference.as_deref(),
        );
        async move {
            checked?;
            start(ctx, args).await
        }
    }

    /// `--methods all` is level 2: its confirmation says what it repeats and
    /// how often at most.
    fn confirm_detail(ctx: &EngineCtx, args: &FuzzStartArgs) -> Option<String> {
        (args.methods == Methods::All && !args.dry_run).then(|| {
            let budget = ctx.jobs.budget(args.max_requests, None);
            format!(
                "fuzz start --methods all sends the base request again for every payload, up to the request budget of {}: a method other than GET or HEAD repeats its action on the target each time",
                budget.max_requests
            )
        })
    }
}

impl Handler<EngineCtx> for FuzzStop {
    fn run(
        ctx: &EngineCtx,
        args: FuzzStopArgs,
    ) -> impl Future<Output = Result<Reply<FuzzReport>, CommandError>> + Send {
        stop(ctx, args)
    }
}

impl Handler<EngineCtx> for FuzzStatus {
    fn run(
        ctx: &EngineCtx,
        args: FuzzStatusArgs,
    ) -> impl Future<Output = Result<Reply<FuzzReport>, CommandError>> + Send {
        std::future::ready(status(ctx, &args))
    }
}

impl Handler<Offline> for FuzzStatus {
    fn run(
        ctx: &Offline,
        args: FuzzStatusArgs,
    ) -> impl Future<Output = Result<Reply<FuzzReport>, CommandError>> + Send {
        std::future::ready(status(ctx, &args))
    }
}

impl Handler<EngineCtx> for FuzzResultsCommand {
    fn run(
        ctx: &EngineCtx,
        args: FuzzResultsArgs,
    ) -> impl Future<Output = Result<Reply<FuzzResults>, CommandError>> + Send {
        std::future::ready(results_of(ctx, &args))
    }
}

impl Handler<Offline> for FuzzResultsCommand {
    fn run(
        ctx: &Offline,
        args: FuzzResultsArgs,
    ) -> impl Future<Output = Result<Reply<FuzzResults>, CommandError>> + Send {
        std::future::ready(results_of(ctx, &args))
    }
}

#[cfg(test)]
mod tests;
