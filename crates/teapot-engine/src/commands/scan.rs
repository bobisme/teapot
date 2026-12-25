//! Handlers of `scan start|status|stop`.
//!
//! Types: `teapot_api::commands::scan`. The job: `crate::scan::run`.
//!
//! # Before a job exists
//!
//! `scan start` checks every flag, reads the selection from history (at
//! most [`MAX_FLOWS`] flows, newest first; teapot's own active flows,
//! `Origin::ACTIVE`, never seed and are left out before that limit),
//! loads each endpoint's representative with its body, reads its insertion
//! points with `[scan] headers`, takes the active checks of the profile
//! from the registry (`--checks` narrows them), and builds the plan
//! (`teapot_core::scan`). A dry run answers here and sends nothing. A real
//! scan that cannot finish inside the pass's units left even when nothing
//! reacts is refused whole (`ceiling-reached`) before a job starts.
//!
//! # The job outlives the command
//!
//! As `crawl start` does: the job is started from a task on the engine's
//! runtime and the command answers with its id; `--wait` polls (every
//! [`POLL`], counted in polls, never the wall clock) until the end row is
//! written, then applies `--fail-on` and the completeness gate (exit 3).
//!
//! # Status is cheap
//!
//! `scan status` reads one job row and, while the scan runs, its live
//! report (`crate::scan::run::Live`). The job's stored result is the same
//! report.
//!
//! # Seams left
//!
//! `FlowMeta::name_restricted` is the gate's `host_names_restricted`
//! (bn-3vn4): a check that declares `foreign_host` is skipped where a
//! destination of the pass lists names for the flow's host. The
//! session's cookie names are not given to the points reader
//! (`points::Options::session_cookies`): no ambient cookie points yet.
//! `--macro` and `--step` are refused until bn-2ouu.
//!
//! Owner: bn-8gw9 (M5, notes/m5-layout.md).

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use teapot_api::registry::redacted_note;
use teapot_api::registry::{ArgClass, CommandLine, Known};

use crate::text::{display_safe, stamp};
use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::time::sleep;
use serde_json::json;
use teapot_api::commands::crawl::ReasonCount;
use teapot_api::commands::scan::{
    LISTED, MethodSkips, OOB_WAIT_MAX, OOB_WINDOW_DEFAULT, OOB_WINDOW_MAX, STALL_AFTER_SECS,
    ScanFindings, ScanOob, ScanPlanned, ScanProbe, ScanProgress, ScanReadback, ScanReport,
    ScanSelection, ScanSettings, ScanStart, ScanStartArgs, ScanStatus, ScanStatusArgs, ScanStop,
    ScanStopArgs, ScanWaiting, ScanWall, reasons,
};
use teapot_api::commands::sessions::{SessionSource, SessionUsed};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Failure as _, Handler, REQUESTS_SENT, Reply, reason,
};
use teapot_api::registry::{filter_for_record, url_for_record};
use teapot_core::filter::Filter;
use teapot_core::findings::{FindingState, Severity};
use teapot_core::flow::{FlowId, FlowState, Origin};
use teapot_core::html::Url;
use teapot_core::points::{self, Parts, PointClass};
use teapot_core::scan::{
    CheckSpec, FlowInput, FlowMeta, Methods, OverLevel, Profile, READBACK_PER_RUN,
    READBACK_PER_SCAN, ScanPlan, representatives,
};
use teapot_core::shape::{Input, Shape};
use teapot_lua::handoff::FlowSnapshot;
use teapot_lua::ops::OpValue;
use teapot_store::config::Config;
use teapot_store::config::scan::Scan as ScanConfig;
use teapot_store::findings::{self as store_findings, FindingQuery};
use teapot_store::jobs::{self as store, ENGINE_CRASHED, JobFilter, JobRow, JobState};
use teapot_store::open;
use teapot_store::project::ProjectDir;
use teapot_store::query::ListOptions;
use time::OffsetDateTime;

use super::Offline;
use super::flows::{filter_error, open_reader, query_error, written};
use super::flows_replay::resolve;
use super::jobs::{
    JobsCtx, Live as LiveJobs, backend_refused, challenge_advice, challenge_error,
    challenge_result, counters_shown,
};
use super::projects::existing;
use super::sessions::SessionHost;
use crate::clock::Clock as _;
use crate::engine::EngineCtx;
use crate::jobs::JobSpec;
use crate::lua::ops::check::ActiveTarget;
use crate::macros::step::MacroEach;
use crate::scan::fresh::MacroLink;
use crate::scan::run::{JOB_KIND, Live, ScanCheck, ScanJob, conclude, end, endpoint_row};
use crate::stop::JobId;

/// How often `--wait` and `scan stop` look whether the job ended.
pub const POLL: Duration = Duration::from_millis(25);
/// How long `scan stop` waits for the end row.
pub const STOP_WAIT_SECS: u64 = 10;
/// `--wait` gives up this long after the scan's time budget.
const WAIT_GRACE_SECS: u64 = 60;
/// Most flows of history a scan reads (newest first).
pub const MAX_FLOWS: usize = 2_000;
/// Bytes of target text quoted in a message or a listed row.
const CLIP: usize = 200;
/// bn-3bhm: the reason of a second-order check named without `--stored`.
pub const STORED_NOT_ASKED: &str = "stored-not-asked";
/// bn-3bhm: the advice of a scan that runs the second-order checks.
pub const STORED_LEAVES_DATA: &str = "stored-leaves-data";
/// Rounds of picking representatives again when one cannot be loaded.
const LOAD_ROUNDS: usize = 8;

fn clip(text: &str) -> String {
    // bn-13yf: recorded before it is cut (a name or a word may be typed).
    teapot_api::registry::message_for_record(text)
        .chars()
        .take(CLIP)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn at(ns: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ns))
        .unwrap_or_else(|_| OffsetDateTime::new_utc(time::Date::MIN, time::Time::MIDNIGHT))
}

fn usage(reason: &'static str, message: impl Into<String>) -> CommandError {
    CommandError::usage(reason, message).with_fix("teapot scan start --help")
}

// ---- The flags ----------------------------------------------------------------------

/// `--fail-on`: a severity, or bn-3ba1's `new` (with `--baseline`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailOn {
    /// An open finding of this severity or worse.
    At(Severity),
    /// The run judged against `--baseline` (`super::scan_baseline`).
    New,
}

impl FailOn {
    const fn as_str(self) -> &'static str {
        match self {
            Self::At(s) => s.as_str(),
            Self::New => "new",
        }
    }
}

/// bn-3ba1: what goes with `--fail-on new`, `--baseline` and
/// `--allow-unevaluated` (usage, exit 1; nothing read, nothing sent).
fn baseline_flags(args: &ScanStartArgs, fail_on: Option<FailOn>) -> Result<(), CommandError> {
    let new = fail_on == Some(FailOn::New);
    if new && args.baseline.is_none() {
        return Err(usage(
            reasons::NEW_WITHOUT_BASELINE,
            "--fail-on new judges the run against a saved baseline, so it needs --baseline NAME",
        )
        .with_fix("teapot baselines list"));
    }
    if !new && (args.baseline.is_some() || args.allow_unevaluated.is_some()) {
        return Err(usage(
            reasons::BASELINE_WITHOUT_NEW,
            "--baseline and --allow-unevaluated judge the run for --fail-on new, so they need \
             --wait --fail-on new",
        ));
    }
    Ok(())
}

/// The options after the flags and `[scan]`.
struct Flags {
    profile: Profile,
    classes: Option<Vec<PointClass>>,
    methods: Methods,
    headers: Vec<String>,
    // bn-zjj3: `[scan] repro-max`.
    repro_max: u32,
    fail_on: Option<FailOn>,
    active: bool,
    passive: bool,
    /// bn-283t: `--oob-wait`; `None`: the default bound (bn-76hd).
    oob_wait: Option<Duration>,
    /// bn-76hd: `--oob-window`.
    oob_window: Duration,
}

fn flags(ctx: &EngineCtx, args: &ScanStartArgs) -> Result<Flags, CommandError> {
    if args.headed && args.no_solve {
        return Err(usage(
            "headed-without-solve",
            "--headed shows the contained solve browser, so it cannot be combined with --no-solve",
        ));
    }
    // bn-3w0b: what goes with --macro, before anything is read.
    macro_flags(args)?;
    let fail_on = args
        .fail_on
        .as_deref()
        .map(|w| {
            let w = w.trim();
            if w.eq_ignore_ascii_case("new") {
                return Ok(FailOn::New);
            }
            w.parse::<Severity>().map(FailOn::At).map_err(|_| {
                usage(
                    "bad-severity",
                    format!(
                        "--fail-on takes info, low, medium, high, critical or new (with \
                         --baseline), not `{}`",
                        clip(w)
                    ),
                )
            })
        })
        .transpose()?;
    // bn-3ba1:
    baseline_flags(args, fail_on)?;
    let oob_wait = oob_wait(args)?;
    let oob_window = oob_window(args)?;
    if fail_on.is_some() && !args.wait {
        return Err(usage(
            "fail-on-without-wait",
            "--fail-on judges the scan's findings when it ends, so it needs --wait",
        ));
    }
    let config = Config::load(&ctx.project.config_path())
        .and_then(|c| c.section::<ScanConfig>())
        .map_err(|e| {
            CommandError::usage("config-invalid", e.to_string()).with_fix("teapot config list")
        })?;
    let profile = match args.profile.as_deref() {
        None => config.profile(),
        Some(word) if word.trim().eq_ignore_ascii_case("light") => {
            return Err(usage(
                "bad-profile",
                "`light` is not a scan profile: quick is the lightest (quick, standard, thorough)",
            ));
        }
        Some(word) => word.trim().parse::<Profile>().map_err(|_| {
            usage(
                "bad-profile",
                format!(
                    "--profile takes quick, standard or thorough, not `{}`",
                    clip(word)
                ),
            )
        })?,
    };
    let classes = args
        .points
        .as_deref()
        .map(|text| {
            PointClass::parse_list(text).map_err(|e| usage("bad-points", format!("--points: {e}")))
        })
        .transpose()?;
    let methods = match args.methods.as_deref().map(str::trim) {
        None => Methods::Get,
        Some(m) if m.eq_ignore_ascii_case("get") => Methods::Get,
        Some(m) if m.eq_ignore_ascii_case("all") => Methods::All,
        Some(m) => {
            return Err(usage(
                "bad-methods",
                format!("--methods takes get or all, not `{}`", clip(m)),
            ));
        }
    };
    let headers = config.headers().map_err(|e| {
        CommandError::usage("config-invalid", e.to_string()).with_fix("teapot config list")
    })?;
    Ok(Flags {
        profile,
        classes,
        methods,
        headers,
        // bn-zjj3:
        repro_max: config.repro_max(),
        fail_on,
        active: args.active || !args.passive,
        passive: args.passive,
        oob_wait,
        oob_window,
    })
}

/// bn-76hd: `--oob-window`, how long after the first send a blind check's
/// callback counts: 1 second to [`OOB_WINDOW_MAX`]. A wait longer than the
/// window is allowed: it lets the scan's end decide its points.
fn oob_window(args: &ScanStartArgs) -> Result<Duration, CommandError> {
    let secs = args.oob_window.unwrap_or(OOB_WINDOW_DEFAULT);
    if secs == 0 || secs > OOB_WINDOW_MAX {
        return Err(usage(
            "bad-oob-window",
            format!(
                "--oob-window takes 1 to {OOB_WINDOW_MAX} seconds, not {secs}: a callback after the window from the first send is no finding"
            ),
        ));
    }
    Ok(Duration::from_secs(secs))
}

/// bn-283t: `--oob-wait`, the most the end waits for its blind points to
/// be decided, bounded. bn-76hd: `None` when not given: the end then
/// waits at most the window, the server's storage delay and
/// [`teapot_api::commands::scan::OOB_WAIT_MARGIN`] (`oob_blind::end_stage`).
fn oob_wait(args: &ScanStartArgs) -> Result<Option<Duration>, CommandError> {
    match args.oob_wait {
        None => Ok(None),
        Some(secs) if secs <= OOB_WAIT_MAX => Ok(Some(Duration::from_secs(secs))),
        Some(secs) => Err(usage(
            "bad-oob-wait",
            format!(
                "--oob-wait is at most {OOB_WAIT_MAX} seconds, not {secs}; a callback that comes later is still collected by `teapot oob poll`"
            ),
        )),
    }
}

/// bn-3w0b: `--macro NAME --step N [--macro-each once|request]`: what may
/// go with it (usage, exit 1; nothing read, nothing sent).
fn macro_flags(args: &ScanStartArgs) -> Result<(), CommandError> {
    let Some(_) = args.macro_name.as_deref() else {
        if args.step.is_some() || args.macro_each.is_some() {
            return Err(usage(
                reasons::BAD_MACRO,
                "--step and --macro-each go with --macro NAME (the macro whose step is scanned)",
            ));
        }
        return Ok(());
    };
    if args.step.is_none() {
        return Err(usage(
            reasons::BAD_MACRO,
            "--macro NAME needs --step N (from 1): the step whose request is scanned",
        ));
    }
    if args.target.is_some() {
        return Err(usage(
            reasons::BAD_MACRO,
            "--macro scans step N of the macro, not flows of history: give no flow, URL or \
             filter with it",
        ));
    }
    if args.passive {
        return Err(usage(
            reasons::BAD_MACRO,
            "--passive reads flows of history and --macro scans one macro step: run them as two \
             scans",
        ));
    }
    if args.sessions.is_some() {
        return Err(usage(
            reasons::BAD_MACRO,
            "--sessions compares sessions at each endpoint, and the values a macro binds are \
             one session's (--session)",
        ));
    }
    // bn-3bhm: a read-back sends pages of history, which would not carry
    // the values the macro bound.
    if args.stored {
        return Err(usage(
            reasons::BAD_MACRO,
            "--stored reads pages of history back, and they would not carry the values a macro \
             binds: scan the macro step without --stored",
        ));
    }
    MacroEach::parse(args.macro_each.as_deref())
        .map(|_| ())
        .map_err(|e| e.with_fix("teapot scan start --help"))
}

/// bn-3w0b: the scan's one endpoint, step N of a macro: loaded and built
/// with placeholders (its points and method; nothing sent), refused before
/// any send when an earlier step changes state without `--methods all`.
struct MacroEndpoint {
    link: Arc<MacroLink>,
    input: FlowInput,
    target: Arc<ActiveTarget>,
    shown: ScanSelection,
}

fn macro_endpoint(
    ctx: &EngineCtx,
    args: &ScanStartArgs,
    flags: &Flags,
    session: Option<&teapot_core::session::SessionRef>,
    options: &points::Options,
) -> Result<MacroEndpoint, CommandError> {
    let name = args.macro_name.as_deref().unwrap_or_default();
    let step_no = args.step.unwrap_or_default();
    let each = MacroEach::parse(args.macro_each.as_deref())?;
    let super::macro_step::Loaded {
        mac,
        step,
        checked,
        built,
        alt,
        ..
    } = super::macro_step::load(ctx, name, step_no, session, "scan")?;
    let changing = crate::macros::step::earlier_changing(&mac, step);
    if flags.methods != Methods::All && !changing.is_empty() {
        let numbers: Vec<String> = changing.iter().map(ToString::to_string).collect();
        let mut error = CommandError::usage(
            reasons::MACRO_STATE_CHANGING,
            format!(
                "step(s) {} of macro {} change state and run before step {step} (again when a \
                 value expires), so the scan needs --methods all; nothing was sent",
                numbers.join(", "),
                clip(name)
            ),
        );
        if let Some(line) = methods_command(args, &super::known_names(ctx)) {
            error = error.with_fix(line);
        }
        return Err(error);
    }
    let link = Arc::new(MacroLink::new(mac, step, checked, each, options.clone()));
    let planned = link.planned(built, &alt).map_err(|e| {
        CommandError::usage(reasons::BAD_MACRO, e.message().to_owned()).with_fix(
            CommandLine::with_classed("teapot macros show {}", &[(ArgClass::Filter, &name)]),
        )
    })?;
    let request = &planned.request;
    let dest = &planned.destination;
    let shape = Input::from_request(dest, request, &[])
        .map(|i| Shape::of(&i))
        .ok_or_else(|| {
            CommandError::usage(
                reasons::BAD_MACRO,
                format!(
                    "step {step} of macro {} has no request line to scan",
                    clip(name)
                ),
            )
        })?;
    let reader = open_reader(ctx)?;
    let in_scope = reader.flow_in_scope(&planned.flow.flow).unwrap_or(false);
    drop(reader);
    if !in_scope {
        let host = dest.host.clone();
        return Err(CommandError::refused(
            "out-of-scope",
            format!(
                "step {step} of macro {} goes to {}, which is not in scope, so the scan would \
                 send nothing; nothing was sent; adding it to the scope (the fix) is right only \
                 if {} belongs to the engagement",
                clip(name),
                clip(&host),
                clip(&host)
            ),
        )
        .with_fix(CommandLine::with_classed(
            "teapot scope add {}",
            &[(ArgClass::Filter, &host)],
        ))
        // bn-e3up: refused before the scan sent anything.
        .with_advice(Advice::new(AdviceLevel::Info, REQUESTS_SENT, "0")));
    }
    let extraction = points::extract(&Parts::of(request, &planned.body), options);
    let input = FlowInput {
        meta: FlowMeta {
            id: 0,
            shape,
            answered: true,
            in_scope,
            session: None,
            name_restricted: ctx.gate.host_names_restricted(&dest.host, dest.port),
            // bn-36jp: a macro step has no recorded answer to judge.
            error_answer: false,
            send_dir: send_dir_of(request),
            send_context: send_context_of(&planned),
        },
        extraction,
    };
    let mut target = planned;
    target.macro_link = Some(Arc::clone(&link));
    Ok(MacroEndpoint {
        link,
        input,
        target: Arc::new(target),
        shown: ScanSelection {
            asked: clip(&format!("macro {name} step {step}")),
            kind: "macro".to_owned(),
            flows: 0,
            cut: false,
        },
    })
}

// ---- The selection ------------------------------------------------------------------

/// What the positional argument named.
enum Asked {
    All,
    Flow(String),
    Url(Url),
    Filter(String),
}

fn asked(target: Option<&str>) -> Result<Asked, CommandError> {
    let Some(text) = target.map(str::trim).filter(|t| !t.is_empty()) else {
        return Ok(Asked::All);
    };
    if text.starts_with('@') || text.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(Asked::Flow(text.to_owned()));
    }
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        let url = Url::parse(text).map_err(|e| {
            usage(
                "bad-url",
                format!("`{}` is not a URL: {e}", clip(&filter_for_record(text))),
            )
        })?;
        if url.host_str().is_none() {
            return Err(usage(
                "bad-url",
                format!("`{}` has no host", clip(&filter_for_record(text))),
            ));
        }
        return Ok(Asked::Url(url));
    }
    Ok(Asked::Filter(text.to_owned()))
}

/// A host or path that a filter word takes as is.
fn plain(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~/".contains(&b))
}

/// The host of a URL without IPv6 brackets.
fn bare_host(url: &Url) -> String {
    url.host_str()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

/// The `flows list` filter of a URL prefix: as narrow as the filter words
/// take it as is (the flows are matched exactly afterwards).
fn url_filter(url: &Url) -> String {
    let host = bare_host(url);
    let mut words = vec![format!("scheme:{}", url.scheme())];
    if let Some(port) = url.port_or_known_default() {
        words.push(format!("port:{port}"));
    }
    if plain(&host) {
        words.push(format!("host:{host}"));
    }
    let path = url.path();
    if path != "/" && plain(path) {
        words.push(format!("path:{path}"));
    }
    words.join(" ")
}

/// Whether a stored flow is under the URL prefix.
fn under(url: &Url, summary: &teapot_store::query::Summary) -> bool {
    let host = bare_host(url);
    summary.scheme.as_deref() == Some(url.scheme())
        && summary.host.as_deref().is_some_and(|h| {
            h.trim_start_matches('[')
                .trim_end_matches(']')
                .eq_ignore_ascii_case(&host)
        })
        && summary.port == url.port_or_known_default()
        && summary
            .path
            .as_deref()
            .unwrap_or("/")
            .starts_with(url.path())
}

/// One flow of the selection.
struct Selected {
    meta: FlowMeta,
}

/// The selection: its flows (metadata only), what it was, whether it was
/// cut, and the passive filter for the same flows.
struct Selection {
    flows: Vec<Selected>,
    shown: ScanSelection,
    passive: String,
}

/// The selected flows' metadata. Synchronous: the reader never lives
/// across an `await`.
fn select(
    ctx: &EngineCtx,
    asked: &Asked,
    written: &super::flows::Written,
    text: &str,
) -> Result<Selection, CommandError> {
    let reader = open_reader(ctx)?;
    let mut ids: Vec<(FlowId, Option<String>)> = Vec::new();
    let mut cut = false;
    let (kind, passive) = match asked {
        Asked::Flow(given) => {
            let (id, flow, _) = resolve(&reader, written, given)?;
            let passive = flow.destination.as_ref().map_or_else(
                || "in:scope".to_owned(),
                |d| {
                    let host = d.host.trim_start_matches('[').trim_end_matches(']');
                    let scheme = d.scheme.as_str();
                    if plain(host) {
                        format!("scheme:{scheme} port:{} host:{host}", d.port)
                    } else {
                        format!("scheme:{scheme} port:{}", d.port)
                    }
                },
            );
            ids.push((id, None));
            ("flow", passive)
        }
        other => {
            let (source, kind) = match other {
                Asked::Url(url) => (url_filter(url), "url"),
                Asked::Filter(text) => (text.clone(), "filter"),
                _ => ("in:scope".to_owned(), "all"),
            };
            let filter = Filter::parse(&source).map_err(|e| filter_error(&source, &e, "list"))?;
            let page = reader
                .list(
                    &filter,
                    &ListOptions {
                        limit: MAX_FLOWS * 2,
                        // bn-3a33: left out in SQL, before the limit, so a
                        // history a scan filled still yields its seeds.
                        skip_origins: Origin::ACTIVE,
                        ..ListOptions::default()
                    },
                )
                .map_err(query_error)?;
            cut = page.next.is_some() || page.scan.stopped.is_some();
            for s in &page.flows {
                if let Asked::Url(url) = other
                    && !under(url, s)
                {
                    continue;
                }
                if ids.len() == MAX_FLOWS {
                    cut = true;
                    break;
                }
                ids.push((s.id, s.session.clone()));
            }
            (kind, source)
        }
    };
    let mut flows = Vec::with_capacity(ids.len());
    for (id, session) in ids {
        let Some(flow) = reader.get(id).map_err(query_error)? else {
            continue;
        };
        let Some(dest) = flow.destination.as_ref() else {
            continue;
        };
        let Some(input) = Input::from_request(dest, &flow.request, &[]) else {
            continue;
        };
        let shape = Shape::of(&input);
        let in_scope = reader
            .id_in_scope(id)
            .map_err(query_error)?
            .unwrap_or(false);
        flows.push(Selected {
            meta: FlowMeta {
                id: id.0,
                shape,
                answered: flow.state == FlowState::Complete && flow.response.is_some(),
                in_scope,
                session,
                // bn-3vn4: the gate's own answer, with no name lookup.
                name_restricted: ctx.gate.host_names_restricted(&dest.host, dest.port),
                error_answer: flow
                    .response
                    .as_ref()
                    .and_then(|r| r.line.as_ref())
                    .is_some_and(|l| l.status >= 400),
                // bn-8ejx: `load` fills both from the loaded target, whose
                // body is the one the check sends.
                send_dir: None,
                send_context: None,
            },
        });
    }
    let count = flows.len() as u64;
    Ok(Selection {
        flows,
        shown: ScanSelection {
            asked: clip(&teapot_api::registry::filter_for_record(text)),
            kind: kind.to_owned(),
            flows: count,
            cut,
        },
        passive,
    })
}

/// The representatives' targets and the planner's inputs. A flow whose
/// body was not kept whole cannot be a target: it is left out and the
/// shape's next flow stands for it.
fn load(
    ctx: &EngineCtx,
    mut flows: Vec<Selected>,
    options: &points::Options,
) -> (Vec<FlowInput>, BTreeMap<u64, Arc<ActiveTarget>>, u64) {
    let mut targets: BTreeMap<u64, Arc<ActiveTarget>> = BTreeMap::new();
    let mut extractions: BTreeMap<u64, points::Extraction> = BTreeMap::new();
    let mut unusable = 0u64;
    for _ in 0..LOAD_ROUNDS {
        let metas: Vec<FlowMeta> = flows.iter().map(|f| f.meta.clone()).collect();
        let mut dropped = Vec::new();
        for id in representatives(&metas) {
            if targets.contains_key(&id) {
                continue;
            }
            let Ok(OpValue::Flow(snapshot)) = crate::lua::ops::flows::get(ctx, FlowId(id)) else {
                dropped.push(id);
                continue;
            };
            let snapshot: FlowSnapshot = *snapshot;
            match ActiveTarget::from_snapshot(Arc::new(snapshot), options) {
                Ok(target) => {
                    let extraction =
                        points::extract(&Parts::of(&target.request, &target.body), options);
                    extractions.insert(id, extraction);
                    targets.insert(id, Arc::new(target));
                }
                Err(_) => dropped.push(id),
            }
        }
        if dropped.is_empty() {
            break;
        }
        unusable += dropped.len() as u64;
        flows.retain(|f| !dropped.contains(&f.meta.id));
    }
    let inputs = flows
        .into_iter()
        .map(|mut f| {
            let extraction = extractions.get(&f.meta.id).cloned().unwrap_or_default();
            // bn-8ejx: a representative's directory and kept request bytes,
            // from the request and body its checks send. Another flow has
            // neither: it never claims a directory.
            if let Some(target) = targets.get(&f.meta.id) {
                f.meta.send_dir = send_dir_of(&target.request);
                f.meta.send_context = send_context_of(target);
            }
            FlowInput {
                meta: f.meta,
                extraction,
            }
        })
        .collect();
    (inputs, targets, unusable)
}

/// The active checks of the profile, narrowed by `--checks`. bn-3bhm: a
/// second-order check (`stored = true`) is in the set only with `stored`
/// (`--stored`); naming one in `--checks` without it is refused
/// (`stored-not-asked`).
fn checks(
    ctx: &EngineCtx,
    profile: Profile,
    wanted: Option<&str>,
    stored: bool,
) -> Result<(Vec<CheckSpec>, BTreeMap<String, ScanCheck>), CommandError> {
    let registry = ctx.checks.registry(&ctx.lua.scripts());
    let lua_profile = teapot_lua::api::check::Profile::parse(profile.as_str())
        .unwrap_or(teapot_lua::api::check::Profile::Standard);
    let words: Vec<String> = wanted.map_or_else(Vec::new, |w| {
        w.split(',')
            .map(str::trim)
            .filter(|w| !w.is_empty())
            .map(str::to_owned)
            .collect()
    });
    let matches = |id: &str, word: &str| {
        id == word
            || id
                .strip_prefix(word)
                .is_some_and(|rest| rest.starts_with('.'))
    };
    for word in &words {
        if registry
            .active(lua_profile)
            .any(|e| matches(&e.check.id, word) && (stored || !e.check.stored))
        {
            continue;
        }
        // bn-3bhm: a word that names only second-order checks.
        if let Some(e) = registry
            .active(lua_profile)
            .find(|e| matches(&e.check.id, word) && e.check.stored)
        {
            return Err(CommandError::usage(
                STORED_NOT_ASKED,
                format!(
                    "{} is a second-order check: it saves a marker on the target and leaves it \
                     there, so it runs only with --stored",
                    clip(&e.check.id)
                ),
            )
            .with_fix("teapot scan start --help"));
        }
        let other = registry.running().find(|e| {
            e.check.kind == teapot_lua::api::check::CheckKind::Active && matches(&e.check.id, word)
        });
        let error = other.map_or_else(
            || {
                CommandError::usage(
                    "unknown-check",
                    format!("no active check is named `{}` or under it", clip(word)),
                )
            },
            |e| {
                CommandError::usage(
                    "check-not-in-profile",
                    format!(
                        "{} runs only in profile {} and up; this scan's profile is {}",
                        clip(&e.check.id),
                        e.check.profile.as_str(),
                        profile.as_str()
                    ),
                )
            },
        );
        return Err(error.with_fix("teapot checks list"));
    }
    let mut specs = Vec::new();
    let mut by_id = BTreeMap::new();
    for entry in registry.active(lua_profile) {
        if !words.is_empty() && !words.iter().any(|w| matches(&entry.check.id, w)) {
            continue;
        }
        // bn-3bhm: never in the default set.
        if entry.check.stored && !stored {
            continue;
        }
        // A check written in Rust has no script to run here (bn-3twn runs
        // its own).
        let (Some(script), Some(spec)) = (entry.origin.script(), entry.check.spec()) else {
            continue;
        };
        specs.push(spec);
        by_id.insert(
            entry.check.id.clone(),
            ScanCheck {
                reg: entry.check.clone(),
                script: script.to_owned(),
            },
        );
    }
    Ok((specs, by_id))
}

/// bn-283t: the advice of a scan whose blind checks are not planned.
pub const OOB_NOT_PLANNED: &str = "oob-not-planned";

/// bn-283t: the blind checks selected (`oob = true`). Without a whole
/// `[oob]` binding they leave the plan (`specs`, `by_id`).
///
/// bn-bpe4: the report's oob part is there only when the scan selects a
/// blind check: it plans one (`ready`), or `--checks` selected one and
/// `[oob]` is not whole (`not-configured`, with the advice). A scan that
/// takes the profile's checks without `[oob]` (the blind ones among them)
/// has no oob part: it never meant to test out of band. `not-configured`
/// keeps its meaning: the blind checks were not run, and that alone does
/// not make the scan incomplete (`scan::run::conclude`).
fn blind_checks(
    ctx: &EngineCtx,
    active: bool,
    wanted: Option<&str>,
    specs: &mut Vec<CheckSpec>,
    by_id: &mut BTreeMap<String, ScanCheck>,
) -> (Option<ScanOob>, Option<Advice>) {
    let ids: Vec<String> = by_id
        .iter()
        .filter(|(_, c)| c.reg.oob)
        .map(|(id, _)| id.clone())
        .collect();
    if ids.is_empty() || !active {
        return (None, None);
    }
    let Err(failure) = crate::oob::binding(&ctx.project) else {
        return (
            Some(ScanOob {
                state: "ready".to_owned(),
                checks: ids,
                ..ScanOob::default()
            }),
            None,
        );
    };
    specs.retain(|s| !ids.contains(&s.id));
    by_id.retain(|id, _| !ids.contains(id));
    if wanted.is_none_or(|w| w.trim().is_empty()) {
        return (None, None);
    }
    let advice = Some(Advice::new(
        AdviceLevel::Warn,
        OOB_NOT_PLANNED,
        format!(
            "{} need the project's out-of-band server and were not planned: {}",
            ids.iter().map(|id| clip(id)).collect::<Vec<_>>().join(", "),
            failure.error.message()
        ),
    ));
    (
        Some(ScanOob {
            state: "not-configured".to_owned(),
            checks: ids,
            reason: Some(failure.error.reason().to_owned()),
            ..ScanOob::default()
        }),
        advice,
    )
}

// ---- start: the plan -----------------------------------------------------------------

/// Everything `start` decided before a job exists.
struct Prepared {
    report: ScanReport,
    job: ScanJob,
    spec: JobSpec,
    advice: Vec<Advice>,
    fail_on: Option<FailOn>,
    exact: u64,
}

/// The same scan with every method (the lead's rule: always said, with
/// the command that includes them). bn-36jp: in its recorded form, and
/// whether that changed it ([`teapot_api::registry::call_command`]).
/// bn-1fva: built with the project's `known` names, so a line that names a
/// session the project has or registered checks is stored.
fn methods_command(args: &ScanStartArgs, known: &Known) -> Option<CommandLine> {
    teapot_api::registry::call_command_known::<ScanStart>(
        &ScanStartArgs {
            methods: Some("all".to_owned()),
            dry_run: false,
            wait: false,
            fail_on: None,
            baseline: None,
            allow_unevaluated: None,
            ..args.clone()
        },
        known,
    )
    .map(|line| line.with_tail("--yes"))
}

/// bn-36jp: the same scan in the thorough profile, which sends the checks
/// that wait for a probe reaction to every point; `None` when no planned
/// work item waits for one. In its recorded form (never a credential of
/// the target), and whether that changed it.
fn thorough_command(args: &ScanStartArgs, plan: &ScanPlan, known: &Known) -> Option<CommandLine> {
    if !plan.work().any(|w| w.gated) {
        return None;
    }
    teapot_api::registry::call_command_known::<ScanStart>(
        &ScanStartArgs {
            profile: Some(Profile::Thorough.as_str().to_owned()),
            dry_run: false,
            wait: false,
            fail_on: None,
            baseline: None,
            allow_unevaluated: None,
            ..args.clone()
        },
        known,
    )
    .map(|line| line.with_tail("--yes"))
}

/// bn-8ejx: the time one serialized timing screen holds its host, in
/// milliseconds: one round trip, the least a screen takes. (A screen that
/// goes on into a measurement holds the host for the delays too, which the
/// estimate does not know: they come on top.) A run may screen once per
/// payload (`ctx:timing{screen = true}` spends one), so the estimate counts
/// a screen for each payload of a timing check's work item.
const SCREEN_ROUND_TRIP_MS: u64 = 200;

/// bn-36jp: the plan's wall time at `rate` requests a second per host: the
/// busiest host's requests (hosts are paced side by side), under the
/// request budget, divided by the rate.
///
/// bn-8ejx: a timing screen runs alone on its host's timing lane, so the
/// screens of one host are not overlapped by the pacing: each screen adds
/// one round trip ([`SCREEN_ROUND_TRIP_MS`]) to its own host and to no
/// other. A screen is one payload, and a run may screen at every payload,
/// so a work item of a timing check counts as many screens as its payload
/// ceiling for the profile (at least one), in both figures: when nothing
/// reacts every payload of a check that does not wait is sent, and each
/// may be a screen. The checks that wait for a probe reaction send no
/// screen when nothing reacts.
fn wall_of(plan: &ScanPlan, rate: u32, max_requests: u64) -> ScanWall {
    // Requests (silent, at most) and serialized screens (silent, at most).
    type Load = ((u64, u64), (u64, u64));
    let mut by_host: BTreeMap<(&str, &str, u16), Load> = BTreeMap::new();
    for e in &plan.endpoints {
        let total = e.requests.total();
        let host = by_host
            .entry((e.scheme.as_str(), e.host.as_str(), e.port))
            .or_default();
        host.0.0 = host.0.0.saturating_add(total.exact_if_silent);
        host.0.1 = host.0.1.saturating_add(total.at_most);
    }
    for w in plan.work().filter(|w| w.check.timing > 0) {
        let e = w.endpoint;
        let host = by_host
            .entry((e.scheme.as_str(), e.host.as_str(), e.port))
            .or_default();
        let screens = u64::from(w.payloads.max(1));
        host.1.1 = host.1.1.saturating_add(screens);
        if !w.gated {
            host.1.0 = host.1.0.saturating_add(screens);
        }
    }
    let rate = rate.max(1);
    let secs = |requests: u64, screens: u64| {
        let millis = requests
            .min(max_requests)
            .saturating_mul(1000)
            .div_ceil(u64::from(rate))
            .saturating_add(screens.saturating_mul(SCREEN_ROUND_TRIP_MS));
        millis.div_ceil(1000)
    };
    ScanWall {
        rate,
        secs_if_silent: by_host
            .values()
            .map(|h| secs(h.0.0, h.1.0))
            .max()
            .unwrap_or(0),
        secs_at_most: by_host
            .values()
            .map(|h| secs(h.0.1, h.1.1))
            .max()
            .unwrap_or(0),
    }
}

/// bn-36jp: seconds as a person reads them (`45 s`, `4 min 20 s`,
/// `2 h 05 min`).
fn duration_words(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs} s"),
        60..3600 => format!("{} min {} s", secs / 60, secs % 60),
        _ => format!("{} h {:02} min", secs / 3600, secs % 3600 / 60),
    }
}

fn planned_of(plan: &ScanPlan, max_requests: u64, left: Option<u64>) -> ScanPlanned {
    let e = plan.estimate();
    let mut skipped: Vec<ReasonCount> = plan
        .skipped_counts
        .iter()
        .map(|(reason, count)| ReasonCount {
            reason: reason.as_str().to_owned(),
            count: *count,
        })
        .collect();
    let skipped_omitted = skipped.len().saturating_sub(LISTED) as u64;
    skipped.truncate(LISTED);
    let mut notes: Vec<ReasonCount> = e
        .notes
        .iter()
        .map(|n| ReasonCount {
            reason: serde_json::to_value(n.note)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default(),
            count: n.endpoints,
        })
        .collect();
    let notes_omitted = notes.len().saturating_sub(LISTED) as u64;
    notes.truncate(LISTED);
    ScanPlanned {
        endpoints: e.endpoints,
        flows: e.flows,
        points: e.points,
        work: e.work,
        stages: e.stages,
        requests: e.requests,
        units: e.units_under(max_requests, left),
        units_left: left,
        state_changing: e.state_changing,
        methods_all_adds: e.methods_all_adds,
        skipped,
        skipped_omitted,
        notes,
        notes_omitted,
        wall: None,
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "every check of the command line in the order the help gives them"
)]
async fn prepare(ctx: &EngineCtx, args: &ScanStartArgs) -> Result<Prepared, CommandError> {
    let flags = flags(ctx, args)?;
    let asked = asked(args.target.as_deref())?;
    let chosen =
        super::session_flag::choose(ctx.sessions.sessions(), args.session.as_deref(), false)?;
    let point_options = points::Options {
        headers: flags.headers.clone(),
        // Module docs: no session cookie names yet.
        session_cookies: Vec::new(),
    };
    // bn-3w0b: a macro step instead of flows of history.
    if args.macro_name.is_some() {
        let m = macro_endpoint(ctx, args, &flags, chosen.reference.as_ref(), &point_options)?;
        let targets = BTreeMap::from([(0, Arc::clone(&m.target))]);
        let source = Source {
            shown: m.shown,
            passive: String::new(),
            inputs: vec![m.input],
            targets,
            unusable: 0,
            link: Some(m.link),
        };
        return finish(ctx, args, flags, chosen, source);
    }
    let written = written(ctx).await?;
    let text = args.target.clone().unwrap_or_default();
    let selection = select(ctx, &asked, &written, &text)?;
    if let Asked::Url(url) = &asked
        && selection.flows.is_empty()
    {
        // bn-36jp: the URL as the audit log records it, never its
        // credentials.
        let recorded = url_for_record(url.as_str());
        return Err(CommandError::usage(
            reasons::NO_HISTORY,
            format!(
                "no flow of history is under {}: a scan tests what was captured and never \
                 crawls on its own; crawl it (or browse it through the proxy) first",
                clip(&recorded)
            ),
        )
        .with_fix(CommandLine::with_classed(
            "teapot crawl start {}",
            &[(ArgClass::Filter, &recorded)],
        )));
    }
    if !selection.flows.is_empty() && selection.flows.iter().all(|f| !f.meta.in_scope) {
        let host = selection
            .flows
            .first()
            .map_or_else(String::new, |f| f.meta.shape.host().to_owned());
        return Err(CommandError::refused(
            "out-of-scope",
            format!(
                "no selected flow is in scope ({} is not), so the scan would send nothing; \
                 nothing was sent; adding it to the scope (the fix) is right only if {} belongs \
                 to the engagement",
                clip(&host),
                clip(&host)
            ),
        )
        .with_fix(CommandLine::with_classed(
            "teapot scope add {}",
            &[(ArgClass::Filter, &host)],
        ))
        // bn-e3up: refused before the scan sent anything.
        .with_advice(Advice::new(AdviceLevel::Info, REQUESTS_SENT, "0")));
    }
    let shown = selection.shown;
    let passive = selection.passive;
    let (inputs, targets, unusable) = load(ctx, selection.flows, &point_options);
    let source = Source {
        shown,
        passive,
        inputs,
        targets,
        unusable,
        link: None,
    };
    finish(ctx, args, flags, chosen, source)
}

/// What a scan tests: flows of history, or (bn-3w0b) a macro step.
struct Source {
    shown: ScanSelection,
    passive: String,
    inputs: Vec<FlowInput>,
    targets: BTreeMap<u64, Arc<ActiveTarget>>,
    unusable: u64,
    link: Option<Arc<MacroLink>>,
}

/// The plan, the report and the job of `source`.
#[allow(
    clippy::too_many_lines,
    reason = "every check of the command line in the order the help gives them"
)]
#[allow(
    clippy::needless_pass_by_value,
    reason = "the pieces prepare() decided, taken whole"
)]
fn finish(
    ctx: &EngineCtx,
    args: &ScanStartArgs,
    flags: Flags,
    chosen: super::session_flag::Chosen,
    source: Source,
) -> Result<Prepared, CommandError> {
    let Source {
        shown,
        passive: passive_source,
        inputs,
        targets,
        unusable,
        link,
    } = source;
    let (mut specs, mut by_id) = checks(ctx, flags.profile, args.checks.as_deref(), args.stored)?;
    // bn-3twn: the built-in authz.idor, planned only with two --sessions.
    let authz_skip = crate::checks::authz::plan(
        ctx,
        args.sessions.as_deref(),
        args.checks.as_deref(),
        flags.active,
        &mut specs,
        &mut by_id,
    )?;
    // bn-283t: the blind checks, planned only when the project names an
    // `[oob]` server: without one they are said, not run.
    let (oob, oob_advice) = blind_checks(
        ctx,
        flags.active,
        args.checks.as_deref(),
        &mut specs,
        &mut by_id,
    );
    let options = teapot_core::scan::Options {
        profile: flags.profile,
        points: flags.classes.clone(),
        methods: flags.methods,
        // bn-zjj3:
        repro_max: flags.repro_max,
        ..teapot_core::scan::Options::default()
    };
    let active_specs = if flags.active { specs } else { Vec::new() };
    let mut plan = ScanPlan::build(&inputs, &active_specs, &options);
    // bn-3w0b: the steps before step N, in the estimate.
    if let Some(link) = &link {
        plan.add_macro_steps(link.earlier_steps(), link.each() == MacroEach::Request);
    }
    let budget = ctx
        .jobs
        .budget(args.max_requests, args.max_time.map(Duration::from_secs));
    let left = ctx.allocator.left();
    let mut advice = Vec::new();
    if shown.cut {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "selection-cut",
            format!(
                "more flows match than a scan reads; the newest {} were used",
                shown.flows
            ),
        ));
    }
    if unusable > 0 {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "flows-unusable",
            format!(
                "{unusable} representative flow(s) could not be read whole (a body too large or \
                 not kept); the next flow of the same endpoint stands for each"
            ),
        ));
    }
    advice.extend(oob_advice);
    if flags.active && by_id.is_empty() {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "no-active-checks",
            format!(
                "no active check runs in profile {}; `teapot checks list` lists them",
                flags.profile.as_str()
            ),
        ));
    }
    // bn-3twn: why authz.idor did not run, said.
    advice.extend(
        authz_skip
            .as_ref()
            .map(crate::checks::authz::Skipped::advice),
    );
    // bn-3bhm: the second-order checks, said in the dry run and the start.
    let stored_ids: Vec<&String> = by_id
        .iter()
        .filter(|(_, c)| c.reg.stored)
        .map(|(id, _)| id)
        .collect();
    let stored_planned = flags.active && plan.work().any(|w| w.check.readback > 0);
    if !stored_ids.is_empty() {
        advice.push(Advice::new(
            AdviceLevel::Info,
            STORED_LEAVES_DATA,
            format!(
                "--stored: {} save a marker on the target with each submission and leave it \
                 there, then read back at most {READBACK_PER_RUN} page(s) a run and \
                 {READBACK_PER_SCAN} a scan; a run that leaves a known page unread is \
                 unevaluated",
                stored_ids
                    .iter()
                    .map(|id| clip(id))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    }
    // bn-3bhm: the pages the second-order checks read back, from history,
    // per origin of a planned endpoint.
    let readback = if stored_planned {
        let origins = plan
            .endpoints
            .iter()
            .filter_map(|e| targets.get(&e.flow))
            .map(|t| crate::scan::readback::origin_of(&t.destination))
            .collect();
        let reader = open_reader(ctx)?;
        Some(Arc::new(crate::scan::readback::ReadbackSet::load(
            &reader, &origins,
        )))
    } else {
        None
    };
    // bn-1fva: the names the record keeps on the derived lines, read now.
    let known = super::known_names(ctx);
    let skipped_method = plan.skipped_for_method();
    let method_endpoints = plan.skipped_method_endpoints;
    let (method_command, method_redacted, method_held) = (skipped_method > 0
        || method_endpoints > 0)
        .then(|| methods_command(args, &known))
        .flatten()
        .map_or((None, false, false), |c| {
            let (redacted, held) = (c.is_redacted(), c.is_unstored() && !c.is_redacted());
            (Some(c), redacted, held)
        });
    let methods = MethodSkips {
        points: skipped_method,
        endpoints: method_endpoints,
        command: method_command,
        command_redacted: method_redacted,
        command_held: method_held,
    };
    let passive_filter = if flags.passive {
        Some(
            Filter::parse(&passive_source)
                .map_err(|e| filter_error(&passive_source, &e, "list"))?,
        )
    } else {
        None
    };
    let work = work_counts(&plan);
    let report = ScanReport {
        job: None,
        state: "planned".to_owned(),
        reason: None,
        stage: "planned".to_owned(),
        complete: false,
        incomplete: None,
        session: chosen.used.clone(),
        // bn-36jp: the selection as the audit log records a URL, in the
        // reply as in the job row and the stored result.
        selection: ScanSelection {
            asked: teapot_api::registry::filter_for_record(&shown.asked),
            ..shown
        },
        settings: ScanSettings {
            profile: flags.profile.as_str().to_owned(),
            active: flags.active,
            passive: flags.passive,
            checks: by_id.keys().take(LISTED).cloned().collect(),
            classes: plan.classes.iter().map(|c| c.as_str().to_owned()).collect(),
            methods: match flags.methods {
                Methods::Get => "get",
                Methods::All => "all",
            }
            .to_owned(),
            max_requests: budget.max_requests,
            max_time_secs: budget.max_time.as_secs(),
            rate: args.rate,
            fail_on: flags.fail_on.map(|f| f.as_str().to_owned()),
            sessions: args.sessions.as_deref().map_or_else(Vec::new, |s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .take(LISTED)
                    .map(clip)
                    .collect()
            }),
            stored: args.stored,
        },
        plan: ScanPlanned {
            // bn-36jp: the wall time at the rate this job is paced by.
            wall: Some(wall_of(
                &plan,
                args.rate.unwrap_or_else(|| ctx.jobs.lanes().limits().rate),
                budget.max_requests,
            )),
            ..crate::checks::authz::with_skip(
                planned_of(&plan, budget.max_requests, left),
                authz_skip.as_ref(),
            )
        },
        endpoints: plan
            .endpoints
            .iter()
            .zip(&work)
            .take(LISTED)
            .map(|(e, w)| {
                let mut row = endpoint_row(e, *w);
                row.template = clip(&row.template);
                row
            })
            .collect(),
        endpoints_omitted: plan.endpoints.len().saturating_sub(LISTED) as u64,
        progress: ScanProgress::default(),
        check_error_details: Vec::new(),
        check_errors_omitted: 0,
        probe: {
            let (command, command_redacted, command_held) = thorough_command(args, &plan, &known)
                .map_or((None, false, false), |c| {
                    let (redacted, held) = (c.is_redacted(), c.is_unstored() && !c.is_redacted());
                    (Some(c), redacted, held)
                });
            ScanProbe {
                command_redacted,
                command_held,
                command,
                ..ScanProbe::default()
            }
        },
        sent: 0,
        errors: 0,
        blocked: 0,
        refused_by_reason: Vec::new(),
        refused_total: 0,
        backend_refused: Vec::new(),
        refused_hosts: Vec::new(),
        not_tested: Vec::new(),
        refused_hosts_omitted: 0,
        blocked_hosts: Vec::new(),
        challenged_not_cleared: Vec::new(),
        identity_refused: Vec::new(),
        challenged_not_cleared_omitted: 0,
        unreachable: Vec::new(),
        unreachable_omitted: 0,
        unreachable_targets: Vec::new(),
        unreachable_overflow: false,
        waiting: None,
        units: 0,
        units_left: left,
        methods,
        findings: ScanFindings::default(),
        // bn-zjj3:
        reproductions: teapot_api::commands::scan::ScanRepros::default(),
        passive: None,
        started: None,
        ended: None,
        macro_run: link.as_ref().map(|l| l.counts()),
        baseline: None,
        readback: stored_planned.then(|| ScanReadback {
            per_run: READBACK_PER_RUN,
            per_scan: READBACK_PER_SCAN,
            ..ScanReadback::default()
        }),
        oob,
    };
    let exact = plan
        .estimate()
        .requests
        .exact_if_silent
        .min(budget.max_requests);
    // bn-37b2, bn-36jp: the report already holds the selection and every
    // derived command as the audit log records a URL (`scan start <url>`:
    // no user information, no secret parameter value), so the job row
    // stores it as it is.
    // bn-3rkk (review th-3kjdw9): the report lists the first LISTED checks
    // of the check set; the job row keeps the whole of it beside the report,
    // for a run baseline to say which checks the scan evaluated.
    let mut settings = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
    if let serde_json::Value::Object(map) = &mut settings {
        map.insert(
            CHECKS_ALL.to_owned(),
            json!(by_id.keys().collect::<Vec<_>>()),
        );
    }
    let mut spec = JobSpec::new(JOB_KIND, settings)
        .max_requests(budget.max_requests)
        .max_time(budget.max_time)
        .headed_solve(args.headed);
    if !args.no_solve {
        spec = spec.solve();
    }
    if let Some(rate) = args.rate {
        spec = spec.rate(rate);
    }
    if let Some(s) = &chosen.reference {
        spec = spec.session(s.as_str());
    }
    if let Some(reference) = &args.job_reference {
        spec = spec.reference(ctx.project_id.to_string(), reference);
    }
    if let Some(run) = &args.run {
        spec = spec.run(run);
    }
    Ok(Prepared {
        report: report.clone(),
        job: ScanJob {
            plan,
            targets,
            checks: by_id,
            session: chosen.reference,
            active: flags.active,
            passive: passive_filter,
            // bn-zjj3:
            repro_max: flags.repro_max,
            report,
            macro_link: link,
            readback,
            oob_wait: flags.oob_wait,
            oob_window: flags.oob_window,
        },
        spec,
        advice,
        fail_on: flags.fail_on,
        exact,
    })
}

/// Work items per planned endpoint, in plan order.
fn work_counts(plan: &ScanPlan) -> Vec<u64> {
    plan.endpoints
        .iter()
        .map(|e| {
            let at_points: usize = e.points.iter().map(|p| p.checks.len()).sum();
            (at_points + e.checks.len()) as u64
        })
        .collect()
}

/// The pass advice of a plan (`budget-over-pass`, two levels).
fn over_pass_advice(plan: &ScanPlan, max_requests: u64, left: Option<u64>) -> Option<Advice> {
    plan.estimate().over_pass(max_requests, left).map(|over| {
        let level = match over.level {
            OverLevel::Warn => AdviceLevel::Warn,
            OverLevel::Info => AdviceLevel::Info,
        };
        Advice::new(level, teapot_core::scan::ADVICE_OVER_PASS, over.message())
    })
}

/// How a message names a derived rerun command (bn-3o32): the line in
/// backticks when the report holds it (a redacted one is only text there),
/// and, when a stored report holds none because it was redacted or held what
/// was typed (bn-13yf round 10), a phrase that says the line is not stored
/// (bn-1fva: never that it holds a credential, which a size-only or
/// left-out value does not show); `flags` are what the rerun adds.
fn rerun_words(
    command: Option<&CommandLine>,
    redacted: bool,
    held: bool,
    flags: &str,
) -> Option<String> {
    // bn-1fva: a stored line not checked against the project's names is no
    // command: it stands as not stored.
    let held = held || command.is_some_and(CommandLine::is_unverified);
    command.filter(|c| !c.is_unverified()).map_or_else(
        || {
            if redacted {
                Some(format!(
                    "the same call with `{flags}` (its line is not stored: the record left \
                     values of it out)"
                ))
            } else {
                // bn-13yf round 10: stored as null because it repeats what
                // the caller typed.
                held.then(|| {
                    format!(
                        "the same call with `{flags}` (its line repeats what you typed, which \
                         is not stored)"
                    )
                })
            }
        },
        |command| Some(format!("`{command}`")),
    )
}

fn method_advice(report: &ScanReport) -> Option<Advice> {
    rerun_words(
        report.methods.command.as_ref(),
        report.methods.command_redacted,
        report.methods.command_held,
        "--methods all --yes",
    )
    .map(|command| {
        Advice::new(
            AdviceLevel::Info,
            "methods-skipped",
            if report.methods.endpoints > 0 {
                format!(
                    "{} endpoint(s) were skipped because their method is not GET or HEAD ({} \
                     point(s) not tested); {command} includes them (state-changing requests \
                     are repeated){}",
                    report.methods.endpoints,
                    report.methods.points,
                    redacted_note(report.methods.command_redacted)
                )
            } else {
                // A report stored before endpoints were counted.
                format!(
                    "{} point(s) of endpoints that are not GET or HEAD were not tested; \
                     {command} includes them (state-changing requests are repeated){}",
                    report.methods.points,
                    redacted_note(report.methods.command_redacted)
                )
            },
        )
    })
}

/// bn-36jp: the plan's wall time at the rate in force, and whether the
/// time budget ends it first.
fn wall_advice(report: &ScanReport) -> Option<Advice> {
    let wall = report.plan.wall?;
    let mut text = format!(
        "at {} request(s) a second per host the plan takes about {} if nothing reacts and at \
         most {} (the busiest host's requests divided by the rate, and one round trip for \
         each timing screen of the host, which run one at a time, counted as one for each \
         payload of a timing check; timing delays and slow answers add to it)",
        wall.rate,
        duration_words(wall.secs_if_silent),
        duration_words(wall.secs_at_most)
    );
    let budget = report.settings.max_time_secs;
    if budget > 0 && wall.secs_if_silent > budget {
        text = format!(
            "{text}; its time budget of {} ends it first: raise --max-time, or --rate up to \
             [jobs] rate",
            duration_words(budget)
        );
    }
    Some(Advice::new(AdviceLevel::Info, "wall-time", text))
}

/// bn-36jp: the dry run's word on the work that waits for a reaction.
fn gated_advice(report: &ScanReport, plan: &ScanPlan) -> Option<Advice> {
    let command = rerun_words(
        report.probe.command.as_ref(),
        report.probe.command_redacted,
        report.probe.command_held,
        "--profile thorough --yes",
    )?;
    let gated = plan.work().filter(|w| w.gated).count();
    Some(Advice::new(
        AdviceLevel::Info,
        "reaction-gated",
        format!(
            "{gated} work item(s) wait for a reaction: their payloads go only to points where \
             the probe stage sees the point reflect, error or change the answer, so they count \
             in the upper bound only; {command} sends them to every point{}",
            redacted_note(report.probe.command_redacted)
        ),
    ))
}

/// bn-36jp: the silent points a check that waits for a reaction skipped,
/// and the command that sends to them.
fn silent_advice(report: &ScanReport) -> Option<Advice> {
    let command = rerun_words(
        report.probe.command.as_ref(),
        report.probe.command_redacted,
        report.probe.command_held,
        "--profile thorough --yes",
    )?;
    (report.probe.skipped_silent > 0).then(|| {
        Advice::new(
            AdviceLevel::Info,
            "skipped-silent",
            format!(
                "{} silent point(s) were not sent the payloads of the checks that wait for a \
                 probe reaction; {command} sends them{}",
                report.probe.skipped_silent,
                redacted_note(report.probe.command_redacted)
            ),
        )
    })
}

/// bn-76hd: what the blind checks' verdicts at the scan's end tell.
fn oob_advice(report: &ScanReport) -> Vec<Advice> {
    report
        .oob
        .as_ref()
        .map_or_else(Vec::new, crate::oob_blind::scan_advice)
}

/// bn-1u5ys: once per session whose token the shared token reader refused,
/// as `authz compare` says it (`identity-token-refused`), with the reader's
/// word: the identity is partial, never clean.
fn identity_refused_advice(report: &ScanReport) -> Vec<Advice> {
    report
        .identity_refused
        .iter()
        .map(|r| {
            Advice::new(
                AdviceLevel::Warn,
                "identity-token-refused",
                format!(
                    "the identity of {} is partial: a token it sends is not read ({}); no value of it is taken, so authz.idor cells and findings with {} are identity_partial",
                    r.session, r.reason, r.session
                ),
            )
        })
        .collect()
}

fn check_error_advice(report: &ScanReport) -> Option<Advice> {
    (report.progress.check_errors > 0).then(|| {
        Advice::new(
            AdviceLevel::Warn,
            "check-errors",
            "See the engine log for check errors. To lint a user check, run `teapot scripts check <file>`.",
        )
    })
}

fn passive_advice(report: &ScanReport) -> Option<Advice> {
    let Some(passive) = report.passive else {
        return (report.incomplete.as_deref() == Some("passive-unavailable")).then(|| {
            Advice::new(
                AdviceLevel::Warn,
                "passive-unavailable",
                "Passive replay did not produce a result. Check the project store and engine logs.",
            )
            .with_command("teapot projects verify")
        });
    };
    if passive.queue_skips > 0 {
        return Some(Advice::new(
            AdviceLevel::Warn,
            "passive-queue-overload",
            format!(
                "Passive replay is incomplete. {} check call(s) across {} flow(s) expired \
                 waiting for the Lua thread. Rerun the scan when the Lua thread is available.",
                passive.queue_skips, passive.partial_flows
            ),
        ));
    }
    let history = passive.history?;
    if history.unreadable > 0 {
        return Some(
            Advice::new(
                AdviceLevel::Warn,
                "unreadable-flows",
                format!(
                    "Passive replay is incomplete. It could not read {} history row(s).",
                    history.unreadable
                ),
            )
            .with_command("teapot projects verify"),
        );
    }
    if !history.exhausted && report.state == "completed" {
        return Some(Advice::new(
            AdviceLevel::Warn,
            "passive-history-incomplete",
            "Passive replay stopped before reaching the end of history. Try a narrower filter.",
        ));
    }
    if passive.open_flows > 0 {
        return Some(Advice::new(
            AdviceLevel::Info,
            "passive-open-flows",
            format!(
                "{} flow(s) had not ended. This scan made no finding from what was still to \
                 come of them (a body still arriving). The passive checks judge each when it \
                 ends. See `teapot proxy status --fields health.pending.passive_waiting`, then \
                 `teapot findings list`.",
                passive.open_flows
            ),
        ));
    }
    if passive.incomplete_calls > 0 {
        return Some(Advice::new(
            AdviceLevel::Info,
            "passive-coverage",
            format!(
                "{} passive check call(s) could not fully judge their flow (a size, count or \
                 parser bound); no finding was made from that gap. `teapot checks list` shows \
                 which checks and why (health.coverage).",
                passive.incomplete_calls
            ),
        ));
    }
    if !history.complete() || passive.checked > 0 || !report.complete {
        return None;
    }
    let message = if passive.skipped == 0 {
        "No flows matched the passive scan's selection."
    } else {
        "The passive scan skipped every matching flow. Check the scope and flow origins."
    };
    Some(Advice::new(
        AdviceLevel::Info,
        "passive-no-flows",
        format!(
            "{message} Enabled passive checks also run on capture. See their findings with \
             `teapot findings list`."
        ),
    ))
}

fn dry_run(prepared: &Prepared) -> Reply<ScanReport> {
    let report = prepared.report.clone();
    let plan = &prepared.job.plan;
    let mut reply = Reply::new(report.clone());
    for note in &prepared.advice {
        reply = reply.advise(note.clone());
    }
    let e = plan.estimate();
    reply = reply.advise(Advice::new(
        AdviceLevel::Info,
        "dry-run",
        format!(
            "{}; {}",
            e.describe(),
            report.plan.units_left.map_or_else(
                || "unmetered (no pass ceiling)".to_owned(),
                |left| format!("{left} unit(s) left of the pass ceiling"),
            ),
        ),
    ));
    if let Some(note) = over_pass_advice(plan, report.settings.max_requests, report.plan.units_left)
    {
        reply = reply.advise(note);
    }
    if plan.methods == Methods::All {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "state-changing",
            format!(
                "with --methods all, {} request(s) go to endpoints that are not GET or HEAD if \
                 nothing reacts, at most {}: each repeats a state-changing request",
                e.state_changing.exact_if_silent, e.state_changing.at_most
            ),
        ));
    }
    if let Some(note) = method_advice(&report) {
        reply = reply.advise(note);
    }
    for note in [wall_advice(&report), gated_advice(&report, plan)]
        .into_iter()
        .flatten()
    {
        reply = reply.advise(note);
    }
    if let Some(m) = &report.macro_run {
        let b = e.stages.macro_steps;
        let text = if m.each == MacroEach::Request.as_str() {
            format!(
                "steps 1 to {} of macro {} run before every request to step {} (--macro-each \
                 request): {} request(s) of them if nothing reacts, at most {}",
                m.earlier_steps, m.name, m.step, b.exact_if_silent, b.at_most
            )
        } else {
            format!(
                "steps 1 to {} of macro {} run first ({} request(s)); at most {} with the allowance \
                 for expired values (per request to step {}: one control, the earlier steps \
                 again and one retry)",
                m.earlier_steps, m.name, b.exact_if_silent, b.at_most, m.step
            )
        };
        reply = reply.advise(Advice::new(AdviceLevel::Info, "macro-steps", text));
    }
    reply
}

fn start_error(e: &crate::jobs::StartError) -> CommandError {
    let mut error = CommandError::new(e.class(), e.reason(), e.to_string());
    error = error.with_failure_fix(&e);
    error
}

/// bn-3rkk: the key of a scan job's `settings` that holds its whole check
/// set, by ID, sorted (the report's `settings.checks` is cut at `LISTED`).
pub const CHECKS_ALL: &str = "checks_all";

/// Starts the job from a task of the engine's runtime and answers its id.
async fn spawn(
    ctx: &EngineCtx,
    prepared: Prepared,
    cx: &Cx,
    wait: bool,
) -> Result<(u64, Option<crate::jobs::WaitOwner>), CommandError> {
    let engine = ctx.lua.engine().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "the engine is not ready to run a scan")
    })?;
    let (tx, mut rx) =
        oneshot::channel::<Result<(u64, Option<crate::jobs::WaitOwner>), CommandError>>();
    let Prepared {
        job: scan, spec, ..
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
            let mut first = scan.report.clone();
            first.job = Some(id);
            "running".clone_into(&mut first.state);
            "planned".clone_into(&mut first.stage);
            first.started = Some(stamp(engine.clock.now_utc()));
            let mut scan = scan;
            scan.report = first.clone();
            let live = Live::register(id, first);
            let owner = wait.then(|| crate::jobs::WaitOwner::new(&engine.jobs, job.id()));
            let _ = tx.send_blocking(Ok((id, owner)));
            let jr = job.job_ref();
            let link = scan.macro_link.clone();
            let report =
                Box::pin(crate::scan::run::run_in_job(&cx, &engine, &jr, scan, &live)).await;
            // The flows can be read (`flows list`, evidence) once it ended.
            engine.sessions.committed().await;
            let failure = link.and_then(|l| l.failure());
            end(&engine, job, report, failure.as_ref());
        })
        .map_err(|e| {
            CommandError::system(
                reason::INTERNAL,
                format!("the scan could not be started on the engine's runtime: {e}"),
            )
        })?;
    rx.recv(cx).await.unwrap_or_else(|_| {
        Err(CommandError::system(
            reason::INTERNAL,
            "the scan's task ended before its job started",
        ))
    })
}

/// True once the scan `id` has no live report and its end row is written.
fn ended(dir: &ProjectDir, id: u64) -> bool {
    Live::of(id).is_none()
        && open::open_read(dir)
            .ok()
            .and_then(|conn| store::get(&conn, id).ok().flatten())
            .is_some_and(|row| row.state != JobState::Running.as_str())
}

/// Waits (counted in polls) at most `secs` for the scan `id` to end.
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

/// Open findings of scan `job` at `threshold` or worse.
fn failing(ctx: &impl JobsCtx, job: u64, threshold: Severity) -> Result<u64, CommandError> {
    let dir: ProjectDir = existing(ctx)?;
    let conn = open::open_read(&dir).map_err(|e| {
        CommandError::system("store-unreadable", e.to_string()).with_fix("teapot projects verify")
    })?;
    let open_only = [FindingState::Open];
    store_findings::count(
        &conn,
        &FindingQuery {
            job: Some(job),
            states: &open_only,
            min_severity: Some(threshold),
            ..FindingQuery::default()
        },
    )
    .map_err(|e| {
        CommandError::system("store-unreadable", e.to_string()).with_fix("teapot projects verify")
    })
}

/// A real scan whose plan has no work: refused before a job, with the
/// skips by reason and the command that would include the most.
fn nothing_to_scan(prepared: &Prepared) -> CommandError {
    // bn-283t: the blind checks were the selection, and left the plan for
    // want of an `[oob]` server: that is the reason, with its fix.
    if let Some(oob) = &prepared.report.oob
        && oob.state == "not-configured"
        && prepared.job.checks.is_empty()
    {
        return CommandError::usage(
            // The binding's two words: the config does not load, or `[oob]`
            // is not whole.
            if oob.reason.as_deref() == Some("config-invalid") {
                "config-invalid"
            } else {
                "oob-not-configured"
            },
            format!(
                "{} need the project's out-of-band server, and this project names none in [oob]; nothing was sent",
                oob.checks.iter().map(|id| clip(id)).collect::<Vec<_>>().join(", ")
            ),
        )
        .with_fix("teapot guide oob");
    }
    let skipped = prepared
        .report
        .plan
        .skipped
        .iter()
        .map(|r| format!("{} {}", r.count, r.reason))
        .collect::<Vec<_>>()
        .join(", ");
    let why = if skipped.is_empty() {
        String::new()
    } else {
        format!(" (skipped: {skipped})")
    };
    CommandError::usage(
        reasons::NOTHING_TO_SCAN,
        format!(
            "the selection gives no work: {} flow(s), {} endpoint(s) planned, no point with a \
             check{why}; nothing was sent",
            prepared.report.selection.flows, prepared.report.plan.endpoints
        ),
    )
    .with_fix(
        prepared
            .report
            .methods
            .command
            .clone()
            .unwrap_or_else(|| CommandLine::fixed("teapot checks list")),
    )
}

/// bn-3ba1: `--baseline NAME`, read before the scan starts.
struct Judged {
    baseline: teapot_core::run_baseline::Sealed,
    /// The work items of the plan the job runs (review th-38zkag: taken
    /// from the plan, never inferred from rows).
    planned: super::scan_baseline::Planned,
    allowed: u64,
}

/// Hosts the gate's message names; the report's `refused_hosts` has more.
const REFUSED_HOSTS_NAMED: usize = 10;

/// What the selected backends kept the scan from, for the gate's message
/// (bn-228o): neither the target's doing nor a clean result.
///
/// One clause for each reason, then the hosts of the endpoints whose state is
/// `refused`. The job's record of refusals cannot name those: it is bounded,
/// and has the refused requests of tested endpoints too (bn-2dm1e).
fn refused_text(report: &ScanReport) -> String {
    // Each clause follows one before it.
    let mut clauses = vec![String::new()];
    let planned = report.plan.work;
    clauses.extend((report.not_tested.iter()).map(|row| row.describe(planned)));
    let hosts = &report.refused_hosts;
    if !hosts.is_empty() {
        let list: Vec<_> = hosts
            .iter()
            .take(REFUSED_HOSTS_NAMED)
            .map(|host| display_safe(host))
            .collect();
        let more = match (hosts.len() - list.len()) as u64 + report.refused_hosts_omitted {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        clauses.push(format!("not tested at all: {}{more}", list.join(", ")));
    }
    clauses.join("; ")
}

/// `--wait`'s gates on the ended scan: `findings` first, then
/// `incomplete`. With `--fail-on new` (bn-3ba1), the run judged against
/// the baseline instead: one gate for each cause, in the verdict's order
/// (`super::scan_baseline`).
fn gated(
    ctx: &EngineCtx,
    mut reply: Reply<ScanReport>,
    report: &ScanReport,
    fail_on: Option<FailOn>,
    judged: Option<&Judged>,
) -> Result<Reply<ScanReport>, CommandError> {
    let id = report.job.unwrap_or_default();
    if let Some(j) = judged {
        let verdict = super::scan_baseline::judge(
            ctx,
            id,
            &j.baseline,
            &j.planned,
            j.allowed,
            ctx.clock.now_utc(),
        );
        for (reason, message) in super::scan_baseline::causes(id, &verdict) {
            reply = reply.fail_gate(reason, message);
        }
        reply.value.baseline = Some(Box::new(verdict));
        return Ok(reply);
    }
    let failing = match fail_on {
        Some(FailOn::At(threshold)) => Some((threshold, failing(ctx, id, threshold)?)),
        Some(FailOn::New) | None => None,
    };
    if let Some((threshold, n)) = failing.filter(|(_, n)| *n > 0) {
        reply = reply.fail_gate(
            reasons::FINDINGS,
            format!(
                "scan {id}: {n} open finding(s) of severity {} or worse",
                threshold.as_str()
            ),
        );
    } else if !report.complete {
        let mut lost = String::new();
        for u in &report.unreachable {
            lost.push_str("; ");
            lost.push_str(&u.describe());
        }
        lost.push_str(&refused_text(report));
        if report.unreachable_overflow {
            // bn-3rvui: the job could not track every target it met.
            lost.push_str("; the list of unreachable targets may be partial");
        }
        // Gone through is not tested: what nothing could be judged of is out.
        let p = &report.progress;
        let untested = p.endpoints_blocked + p.endpoints_refused + p.endpoints_unanswered;
        let tested = p.endpoints_done.saturating_sub(untested);
        reply = reply.fail_gate(
            reasons::INCOMPLETE,
            format!(
                "scan {id} is incomplete ({}); {tested} of {} endpoint(s) tested, {} request(s) sent{lost}; its \
                 findings so far are kept",
                report.incomplete.as_deref().unwrap_or("unknown"),
                report.plan.endpoints,
                report.sent
            ),
        );
    }
    Ok(reply)
}

// bn-3o32: the command lines are typed `CommandLine`s, which takes lines.
#[allow(clippy::too_many_lines)]
async fn start(ctx: &EngineCtx, args: ScanStartArgs) -> Result<Reply<ScanReport>, CommandError> {
    let prepared = prepare(ctx, &args).await?;
    // bn-3ba1: the baseline is read before anything is sent, so a CI run
    // that cannot be judged sends nothing. Boxed: it is held across the
    // wait, and the start future stays small.
    let judged = match args.baseline.as_deref() {
        Some(name) if prepared.fail_on == Some(FailOn::New) => Some(Box::new(Judged {
            baseline: super::scan_baseline::load(ctx, name)?,
            planned: super::scan_baseline::Planned::of(&prepared.job.plan),
            allowed: args.allow_unevaluated.unwrap_or(0),
        })),
        _ => None,
    };
    if args.dry_run {
        return Ok(dry_run(&prepared));
    }
    let plan = &prepared.job.plan;
    if prepared.job.active && prepared.job.passive.is_none() && plan.estimate().work == 0 {
        return Err(nothing_to_scan(&prepared));
    }
    let left = ctx.allocator.left();
    if let Some(left) = left.filter(|&l| prepared.exact > l) {
        return Err(CommandError::refused(
            reasons::CEILING_REACHED,
            format!(
                "the scan sends {} request(s) even if nothing reacts and the pass has {left} \
                 unit(s) left, so it cannot finish; nothing was sent (a scan over the ceiling is \
                 refused whole); lower --max-requests to scan part of it",
                prepared.exact
            ),
        )
        .with_fix("teapot pass show"));
    }
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "scan start has no runtime context")
    })?;
    let mut notes = prepared.advice.clone();
    if let Some(note) = over_pass_advice(plan, prepared.report.settings.max_requests, left) {
        notes.push(note);
    }
    let max_time = prepared.report.settings.max_time_secs;
    let fail_on = prepared.fail_on;
    let (id, mut owner) = spawn(ctx, prepared, &cx, args.wait).await?;
    if args.wait {
        let dir: ProjectDir = existing(ctx).map_err(|error| challenge_error(ctx, id, error))?;
        if !wait_end(&cx, &dir, id, max_time.saturating_add(WAIT_GRACE_SECS)).await {
            notes.push(Advice::new(
                AdviceLevel::Warn,
                "still-running",
                format!(
                    "scan {id} has not ended after its time budget; it is still shown as running"
                ),
            ));
        }
    }
    // A completed wait, including its bounded timeout, returns ownership to
    // the engine; a still-running scan remains available through status.
    if let Some(owner) = &mut owner {
        owner.disarm();
    }
    let report = report_of(ctx, id).map_err(|error| challenge_error(ctx, id, error))?;
    let mut reply = Reply::new(report.clone());
    if let Some(note) = method_advice(&report) {
        notes.push(note);
    }
    if let Some(note) = silent_advice(&report) {
        notes.push(note);
    }
    if !args.wait
        && let Some(note) = wall_advice(&report)
    {
        notes.push(note);
    }
    if let Some(note) = passive_advice(&report) {
        notes.push(note);
    }
    if let Some(note) = check_error_advice(&report) {
        notes.push(note);
    }
    notes.extend(oob_advice(&report));
    notes.extend(identity_refused_advice(&report));
    if !args.wait {
        notes.push(Advice::new(
            AdviceLevel::Info,
            "scan-started",
            format!(
                "scan {id} runs in the engine; `teapot scan status {id}` shows its progress and \
                 `teapot scan stop {id}` stops it"
            ),
        ));
    }
    if args.wait
        && let Some(note) = session_logged_out(ctx, &reply)
    {
        notes.push(note);
    }
    for note in notes {
        reply = reply.advise(note);
    }
    if !args.wait {
        return challenge_result(
            ctx,
            id,
            Ok(reply.next(CommandLine::with_ids("teapot scan status {}", &[&id]))),
        );
    }
    challenge_result(
        ctx,
        id,
        gated(ctx, reply, &report, fail_on, judged.as_deref()).map(|reply| {
            reply.next(CommandLine::with_ids(
                "teapot findings list --job {}",
                &[&id],
            ))
        }),
    )
}

// ---- status -----------------------------------------------------------------------

/// Every scan lifecycle reply passes through this one retained-notice seam.
fn scan_reply(
    ctx: &(impl JobsCtx + SessionHost),
    id: u64,
    mut reply: Reply<ScanReport>,
    next: CommandLine,
) -> Reply<ScanReport> {
    if let Some(note) = session_logged_out(ctx, &reply) {
        reply = reply.advise(note);
    }
    challenge_advice(ctx, id, reply).next(next)
}

/// bn-2ted: the scan's session is logged out now (its rule matched an
/// answer and no login restored it): the warning and the command that logs
/// it in again.
fn session_logged_out(ctx: &impl SessionHost, reply: &Reply<ScanReport>) -> Option<Advice> {
    let name = reply.value.session.name.as_deref()?;
    super::sessions::logged_out_now(ctx, name)
}

/// The scan as its row and (if it runs here) its live report say.
fn shown(row: &JobRow, live_jobs: Option<&LiveJobs<'_>>, known: &Known) -> ScanReport {
    let engine = live_jobs.is_some();
    let counters = counters_shown(row, live_jobs);
    let live = (row.state == JobState::Running.as_str() && engine)
        .then(|| Live::of(row.id))
        .flatten();
    let mut report = live
        .or_else(|| {
            row.result
                .clone()
                .and_then(|r| serde_json::from_value::<ScanReport>(r).ok())
        })
        .or_else(|| serde_json::from_value::<ScanReport>(row.settings.clone()).ok())
        .unwrap_or_else(|| empty(row));
    report.job = Some(row.id);
    // bn-3o32: a row is untrusted until the current rules have classed it.
    report.settle(known);
    report.started = Some(stamp(at(row.started_at_ns)));
    // bn-2i7m: the job's live account, not the row's last periodic write,
    // and not the live report (it is set between tests).
    report.sent = report.sent.max(counters.sent);
    report.errors = report.errors.max(counters.errors);
    report.blocked = report.blocked.max(counters.blocked);
    report.refused_total = report.refused_total.max(counters.refused);
    report.units = report.units.max(counters.units);
    if row.state == JobState::Running.as_str() {
        if !engine {
            conclude(&mut report, "interrupted");
            report.reason = Some(ENGINE_CRASHED.to_owned());
        } else if Live::of(row.id).is_none() {
            conclude(&mut report, "ending");
        } else {
            conclude(&mut report, "running");
            report.waiting = live_jobs.and_then(|live| waiting(live.jobs, row.id));
        }
        report.ended = None;
    } else {
        report.waiting = None;
        let state = row.state.clone();
        conclude(&mut report, &state);
        report.reason.clone_from(&row.end_reason);
        report.ended = row.ended_at_ns.map(|ns| stamp(at(ns)));
    }
    report
}

/// bn-29t8: what running scan `id` waits on, once it has sent nothing for
/// [`STALL_AFTER_SECS`]: the limiter's reasons per host, or what is left
/// when no request waits for a turn.
fn waiting(jobs: &crate::jobs::Jobs, id: u64) -> Option<ScanWaiting> {
    let stall = jobs.stall_of(
        crate::stop::JobId(id),
        Duration::from_secs(STALL_AFTER_SECS),
    )?;
    let mut on = stall.waits;
    if on.is_empty() {
        on.push(if stall.admitted == 0 {
            "no request is in flight or waits for a turn: the scan's checks are sending nothing"
                .to_owned()
        } else {
            let s = if stall.admitted == 1 { "" } else { "s" };
            format!("{} request{s} in flight with no answer yet", stall.admitted)
        });
    }
    Some(ScanWaiting {
        idle_secs: stall.idle.as_secs(),
        admitted: stall.admitted,
        on,
    })
}

/// A scan whose row holds nothing readable (a row written by another
/// version).
fn empty(row: &JobRow) -> ScanReport {
    ScanReport {
        job: Some(row.id),
        state: row.state.clone(),
        reason: None,
        stage: "planned".to_owned(),
        complete: false,
        incomplete: None,
        session: SessionUsed {
            name: row.session.clone(),
            source: SessionSource::None,
        },
        selection: ScanSelection::default(),
        settings: ScanSettings {
            max_requests: row.max_requests.unwrap_or(0),
            max_time_secs: row.max_time_ns.map_or(0, |ns| ns / 1_000_000_000),
            ..ScanSettings::default()
        },
        plan: ScanPlanned::default(),
        endpoints: Vec::new(),
        endpoints_omitted: 0,
        progress: ScanProgress::default(),
        check_error_details: Vec::new(),
        check_errors_omitted: 0,
        probe: ScanProbe::default(),
        sent: row.counters.sent,
        errors: row.counters.errors,
        blocked: row.counters.blocked,
        refused_by_reason: Vec::new(),
        refused_total: row.counters.refused,
        backend_refused: Vec::new(),
        refused_hosts: Vec::new(),
        not_tested: Vec::new(),
        refused_hosts_omitted: 0,
        blocked_hosts: Vec::new(),
        challenged_not_cleared: Vec::new(),
        identity_refused: Vec::new(),
        challenged_not_cleared_omitted: 0,
        unreachable: Vec::new(),
        unreachable_omitted: 0,
        unreachable_targets: Vec::new(),
        unreachable_overflow: false,
        waiting: None,
        units: row.counters.units,
        units_left: None,
        methods: MethodSkips::default(),
        findings: ScanFindings::default(),
        // bn-zjj3:
        reproductions: teapot_api::commands::scan::ScanRepros::default(),
        passive: None,
        started: None,
        ended: None,
        readback: None,
        oob: None,
        macro_run: None,
        baseline: None,
    }
}

fn store_error(error: &store::JobsError) -> CommandError {
    CommandError::system("store-unreadable", error.to_string()).with_fix("teapot projects verify")
}

/// The scan `id`, or the latest one; `running` only the running ones.
fn row_of(ctx: &impl JobsCtx, id: Option<u64>, running: bool) -> Result<JobRow, CommandError> {
    let dir: ProjectDir = existing(ctx)?;
    let conn = open::open_read(&dir).map_err(|e| {
        CommandError::system("store-unreadable", e.to_string()).with_fix("teapot projects verify")
    })?;
    if let Some(id) = id {
        return match store::get(&conn, id).map_err(|e| store_error(&e))? {
            Some(row) if row.kind == JOB_KIND => Ok(row),
            Some(row) => Err(CommandError::usage(
                "not-a-scan",
                format!("job {id} is a {} job, not a scan", clip(&row.kind)),
            )
            .with_fix("teapot jobs list --kind scan")),
            None => Err(CommandError::usage("no-such-job", format!("no job {id}"))
                .with_fix("teapot jobs list --kind scan")),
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
            "no scan is running"
        } else {
            "no scan has run in this project yet"
        };
        CommandError::usage("no-scan", what).with_fix("teapot scan start --help")
    })
}

/// [`shown`] with what the scan's backends refused, as of now (bn-228o).
fn shown_by(ctx: &impl JobsCtx, row: &JobRow) -> ScanReport {
    let mut report = shown(row, ctx.live().as_ref(), &ctx.known_names());
    report.backend_refused = backend_refused(ctx, row.id, row.result.as_ref());
    report
}

fn report_of(ctx: &impl JobsCtx, id: u64) -> Result<ScanReport, CommandError> {
    Ok(shown_by(ctx, &row_of(ctx, Some(id), false)?))
}

fn status(
    ctx: &(impl JobsCtx + SessionHost),
    args: &ScanStatusArgs,
) -> Result<Reply<ScanReport>, CommandError> {
    let row = row_of(ctx, args.job, false)?;
    let report = shown_by(ctx, &row);
    let id = row.id;
    let mut reply = Reply::new(report.clone());
    if report.state == "interrupted" {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            ENGINE_CRASHED,
            "the engine that ran this scan is gone; the numbers are those of its last write",
        ));
    }
    if let Some(note) = method_advice(&report) {
        reply = reply.advise(note);
    }
    if let Some(note) = silent_advice(&report) {
        reply = reply.advise(note);
    }
    if report.state == JobState::Running.as_str()
        && let Some(note) = wall_advice(&report)
    {
        reply = reply.advise(note);
    }
    if let Some(note) = passive_advice(&report) {
        reply = reply.advise(note);
    }
    if let Some(note) = check_error_advice(&report) {
        reply = reply.advise(note);
    }
    for note in oob_advice(&report) {
        reply = reply.advise(note);
    }
    for note in identity_refused_advice(&report) {
        reply = reply.advise(note);
    }
    Ok(scan_reply(
        ctx,
        id,
        reply,
        CommandLine::with_ids("teapot findings list --job {}", &[&id]),
    ))
}

// ---- stop -------------------------------------------------------------------------

async fn stop(ctx: &EngineCtx, args: ScanStopArgs) -> Result<Reply<ScanReport>, CommandError> {
    // bn-3mhv: with no id, the running scan; with none running, the latest
    // one, so a stop that races the job's natural end is the documented
    // no-op that says how it ended (it was `no-scan`, exit 1). `no-scan` is
    // left for a project where none ever ran. Same shape as `crawl stop`.
    let row = match args.job {
        Some(_) => row_of(ctx, args.job, false)?,
        None => row_of(ctx, None, true).or_else(|_| row_of(ctx, None, false))?,
    };
    let id = row.id;
    if row.state != JobState::Running.as_str() {
        let report = shown_by(ctx, &row);
        let reply = Reply::new(report.clone()).advise(Advice::new(
            AdviceLevel::Info,
            "already-ended",
            format!("scan {id} already ended: {}; nothing to stop", report.state),
        ));
        return Ok(scan_reply(
            ctx,
            id,
            reply,
            CommandLine::with_ids("teapot findings list --job {}", &[&id]),
        ));
    }
    let stopped = ctx.jobs.stop_job(JobId(id), "teapot scan stop").is_some();
    let dir: ProjectDir = existing(ctx)?;
    let gone = match Cx::current() {
        Some(cx) if stopped => wait_end(&cx, &dir, id, STOP_WAIT_SECS).await,
        _ => ended(&dir, id),
    };
    let report = report_of(ctx, id)?;
    let mut reply = Reply::new(report.clone());
    if stopped && gone {
        let what = format!("scan {id}");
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
                "scan {id} was cut and has not ended after {STOP_WAIT_SECS} s; it ends after its \
                 request in flight"
            ),
        ));
    }
    Ok(scan_reply(
        ctx,
        id,
        reply,
        CommandLine::with_ids("teapot findings list --job {}", &[&id]),
    ))
}

impl Handler<EngineCtx> for ScanStart {
    fn run(
        ctx: &EngineCtx,
        args: ScanStartArgs,
    ) -> impl Future<Output = Result<Reply<ScanReport>, CommandError>> + Send {
        let checked = teapot_api::commands::requests::check_run_ref(
            args.run.as_deref(),
            args.job_reference.as_deref(),
        );
        async move {
            checked?;
            Box::pin(start(ctx, args)).await
        }
    }

    /// What the confirmation says: active payloads, the budget, and the
    /// methods.
    fn confirm_detail(ctx: &EngineCtx, args: &ScanStartArgs) -> Option<String> {
        let budget = ctx
            .jobs
            .budget(args.max_requests, args.max_time.map(Duration::from_secs));
        let all = args
            .methods
            .as_deref()
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("all"));
        let methods = if all {
            "; with --methods all, state-changing requests (POST, PUT, DELETE, ...) are repeated \
             with payloads"
        } else {
            "; GET and HEAD endpoints only"
        };
        Some(format!(
            "active checks send payloads to the selected endpoints of history, up to the request \
             budget of {}{methods}",
            budget.max_requests
        ))
    }
}

impl Handler<EngineCtx> for ScanStop {
    fn run(
        ctx: &EngineCtx,
        args: ScanStopArgs,
    ) -> impl Future<Output = Result<Reply<ScanReport>, CommandError>> + Send {
        stop(ctx, args)
    }
}

impl Handler<EngineCtx> for ScanStatus {
    fn run(
        ctx: &EngineCtx,
        args: ScanStatusArgs,
    ) -> impl Future<Output = Result<Reply<ScanReport>, CommandError>> + Send {
        std::future::ready(status(ctx, &args))
    }
}

impl Handler<Offline> for ScanStatus {
    fn run(
        ctx: &Offline,
        args: ScanStatusArgs,
    ) -> impl Future<Output = Result<Reply<ScanReport>, CommandError>> + Send {
        std::future::ready(status(ctx, &args))
    }
}

/// bn-8ejx: the directory a last-segment check sends to from `request`.
fn send_dir_of(request: &teapot_core::flow::Request) -> Option<String> {
    let line = request.line.as_ref()?;
    teapot_core::scan::send_directory(line.method.as_bytes(), line.target.as_bytes())
}

/// bn-8ejx: every byte of `target`'s request that a last-segment check keeps
/// ([`teapot_core::scan::send_context`]): the start line but the path, the
/// headers, the trailers, and the body the sends carry (none when the
/// request has no body section). `None` with no request line (which has
/// no directory either) or past `MAX_SEND_CONTEXT`.
fn send_context_of(target: &ActiveTarget) -> Option<Vec<u8>> {
    use teapot_core::scan::SendBody;
    let request = &target.request;
    let line = request.line.as_ref()?;
    let body = if matches!(
        target.flow.request_body,
        teapot_lua::handoff::BodyState::None
    ) {
        SendBody::Absent
    } else {
        SendBody::Kept {
            decoded: &target.body,
            raw: target.raw_body.as_deref(),
        }
    };
    teapot_core::scan::send_context(line, &request.headers, request.trailers.as_ref(), body)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A planned scan of `GET` flows on `hosts`, each with `per_host`
    /// endpoints of one query point, and a check of `payloads` payloads that
    /// declares a timing confirmation of `timing` requests (0: none).
    fn wall_plan(hosts: &[&str], per_host: usize, timing: u32, payloads: u32) -> ScanPlan {
        use teapot_core::flow::Headers;
        use teapot_core::scan::{Options, Payloads};
        let mut flows = Vec::new();
        let mut id = 0;
        for host in hosts {
            for n in 0..per_host {
                id += 1;
                let target = format!("/item{n}?q=1");
                let headers = Headers::new();
                let shape = Shape::of(
                    &Input::new(b"GET", "http", host, 80, target.as_bytes()).with_headers(&headers),
                );
                let extraction = points::extract(
                    &Parts {
                        method: b"GET",
                        target: target.as_bytes(),
                        headers: &headers,
                        body: b"",
                    },
                    &points::Options::default(),
                );
                flows.push(FlowInput {
                    meta: FlowMeta {
                        id,
                        shape,
                        answered: true,
                        in_scope: true,
                        session: None,
                        name_restricted: false,
                        error_answer: false,
                        send_dir: teapot_core::scan::send_directory(b"GET", target.as_bytes()),
                        send_context: Some(Vec::new()),
                    },
                    extraction,
                });
            }
        }
        let check = CheckSpec {
            classes: vec![PointClass::Query],
            timing,
            ..CheckSpec::new("lab.timed", Payloads::flat(payloads))
        };
        ScanPlan::build(&flows, &[check], &Options::default())
    }

    /// bn-8ejx: the screens of one host run one at a time: a timing check
    /// at many points of one host adds a round trip for each point to that
    /// host's wall time; hosts are not serialized together; a check with no
    /// timing adds nothing.
    #[test]
    fn the_wall_estimate_serializes_timing_screens_per_host() {
        // So fast that the requests themselves take no whole second.
        let rate = 1_000_000;
        // Whole seconds of `n` round trips.
        let trips = |n: u64| (n * SCREEN_ROUND_TRIP_MS).div_ceil(1000);
        let untimed = wall_of(&wall_plan(&["a.test"], 100, 0, 1), rate, 1_000_000);
        let timed = wall_of(&wall_plan(&["a.test"], 100, 12, 1), rate, 1_000_000);
        assert_eq!(timed.rate, rate);
        // 100 points, one screen each: 100 round trips more.
        assert_eq!(
            timed.secs_if_silent - untimed.secs_if_silent,
            trips(100),
            "{timed:?} vs {untimed:?}"
        );
        assert_eq!(
            timed.secs_at_most - untimed.secs_at_most,
            trips(100),
            "{timed:?} vs {untimed:?}"
        );
        // The same 100 points over ten hosts: ten screens a host.
        let hosts = [
            "a.test", "b.test", "c.test", "d.test", "e.test", "f.test", "g.test", "h.test",
            "i.test", "j.test",
        ];
        let spread = wall_of(&wall_plan(&hosts, 10, 12, 1), rate, 1_000_000);
        let spread_untimed = wall_of(&wall_plan(&hosts, 10, 0, 1), rate, 1_000_000);
        assert_eq!(
            spread.secs_at_most - spread_untimed.secs_at_most,
            trips(10),
            "hosts are not serialized together: {spread:?}"
        );
        assert!(spread.secs_at_most < timed.secs_at_most);
    }

    /// bn-8ejx: a run may call `ctx:timing{screen = true}` once per
    /// payload, each screen alone on the host's lane: a timing check of 5
    /// payloads at 100 points of one host counts 500 screens, not 100, in
    /// both figures.
    #[test]
    fn the_wall_estimate_counts_a_screen_per_timing_payload() {
        let rate = 1_000_000;
        let trips = |n: u64| (n * SCREEN_ROUND_TRIP_MS).div_ceil(1000);
        let untimed = wall_of(&wall_plan(&["a.test"], 100, 0, 5), rate, 1_000_000);
        let timed = wall_of(&wall_plan(&["a.test"], 100, 12, 5), rate, 1_000_000);
        assert_eq!(
            timed.secs_at_most - untimed.secs_at_most,
            trips(500),
            "{timed:?} vs {untimed:?}"
        );
        assert_eq!(
            timed.secs_if_silent - untimed.secs_if_silent,
            trips(500),
            "{timed:?} vs {untimed:?}"
        );
    }

    #[test]
    fn start_status_and_stop_all_use_the_retained_challenge_notice_seam() {
        let notice = crate::challenge::SwitchNotice {
            host: "app.example.test".to_owned(),
            vendor: "cloudflare".to_owned(),
            outcome: crate::challenge::SwitchOutcome::Switched,
            undo: Some(teapot_api::registry::CommandLine::fixed(
                crate::challenge::AUTO_IMPERSONATE_OFF,
            )),
            flow: None,
            missing: None,
        };
        let advice = crate::challenge::switch_advice(&notice);
        assert_eq!(advice.kind, "challenge-backend");
        assert_eq!(
            advice.command.as_deref(),
            Some(crate::challenge::AUTO_IMPERSONATE_OFF)
        );

        let source = include_str!("scan.rs");
        for (name, start, end) in [
            ("start", "async fn start(", "// ---- status"),
            ("status", "fn status(", "// ---- stop"),
            (
                "stop",
                "async fn stop(",
                "impl Handler<EngineCtx> for ScanStart",
            ),
        ] {
            let (_, tail) = source
                .split_once(start)
                .unwrap_or_else(|| panic!("scan {name} source start"));
            let (body, _) = tail
                .split_once(end)
                .unwrap_or_else(|| panic!("scan {name} source end"));
            let finalizer = if name == "start" {
                "challenge_result("
            } else {
                "scan_reply("
            };
            assert!(
                body.contains(finalizer),
                "scan {name} must surface retained challenge advice and its undo command"
            );
        }
    }

    #[test]
    fn the_target_is_a_flow_a_url_or_a_filter() {
        assert!(matches!(asked(None), Ok(Asked::All)));
        assert!(matches!(asked(Some("  ")), Ok(Asked::All)));
        assert!(matches!(asked(Some("412")), Ok(Asked::Flow(_))));
        assert!(matches!(asked(Some("@last")), Ok(Asked::Flow(_))));
        assert!(matches!(
            asked(Some("https://app.example.test/a/")),
            Ok(Asked::Url(_))
        ));
        assert!(matches!(
            asked(Some("host:app.example.test")),
            Ok(Asked::Filter(_))
        ));
    }

    #[test]
    fn a_url_filter_takes_only_plain_words() {
        let url = Url::parse("http://127.0.0.1:8080/app/vuln/").expect("url");
        assert_eq!(
            url_filter(&url),
            "scheme:http port:8080 host:127.0.0.1 path:/app/vuln/"
        );
        let odd = Url::parse("https://app.example.test/a b\"c/").expect("url");
        assert_eq!(
            url_filter(&odd),
            "scheme:https port:443 host:app.example.test"
        );
    }

    /// The row of a completed scan that stored no result.
    fn completed_row() -> JobRow {
        use serde_json::Value;
        JobRow {
            id: 1,
            kind: "scan".to_owned(),
            state: "completed".to_owned(),
            instance: "test".to_owned(),
            started_at_ns: 0,
            ended_at_ns: Some(1),
            session: None,
            scope: Value::Null,
            settings: Value::Null,
            pass: None,
            max_requests: None,
            max_time_ns: None,
            counters: teapot_store::jobs::JobCounters::default(),
            end_reason: None,
            result: None,
            reference: None,
            run: None,
            accounting: None,
            pass_path: None,
            charges: Vec::new(),
            charge_next: 0,
        }
    }

    #[test]
    fn hostile_text_is_clipped_and_has_no_controls() {
        let text = format!("\u{1b}[31m{}", "a".repeat(500));
        let out = clip(&text);
        assert!(!out.contains('\u{1b}'));
        assert_eq!(out.chars().count(), CLIP);
    }

    /// bn-3m6r, the race: the failure threshold is reached, a baseline
    /// admission is refused (the target is down), then an answer already in
    /// flight comes, and only then is the endpoint classified and the scan
    /// concluded. The refusal is what counts: the scan is
    /// `target-unreachable`, not complete, and the saved result shows it.
    /// bn-3rvui: the answer's connect is older than the failures, so the
    /// stop holds and the result shows the count that reached the limit.
    #[test]
    fn an_answer_in_flight_at_the_stop_does_not_make_the_scan_complete() {
        use crate::jobs::unreachable::{DownVerdict, HostDowns, target_key};
        use crate::scan::probe::{EndpointProbes, Interrupted};
        use teapot_api::commands::scan::ScanUnreachable;

        let key = target_key("app.test", 3000);
        let mut downs = HostDowns::new(2);
        let in_flight = downs.mark();
        assert!(matches!(
            downs.failed(&key, "connect-failed"),
            DownVerdict::Failing { .. }
        ));
        assert!(matches!(
            downs.failed(&key, "connect-failed"),
            DownVerdict::Down(_)
        ));
        // The baseline admission is refused: what the probe stage records.
        let probes = EndpointProbes {
            flow: 1,
            baseline: None,
            probes: Vec::new(),
            sent: 0,
            interrupted: Some(Interrupted::TargetUnreachable {
                host: "app.test".to_owned(),
                port: 3000,
            }),
            base: None,
        };
        // A request admitted before the failures answers: the stop holds.
        downs.answered(&key, in_flight);
        assert!(downs.get(&key).is_some(), "the stop holds");
        // Classification reads the refusal, not the job's state.
        assert!(crate::scan::run::target_lost(&probes));
        let (failures, last_error) = downs.state(&key).expect("the stop");
        assert_eq!(failures, 2, "the count that reached the limit");
        let row = completed_row();
        let mut report = empty(&row);
        report.plan.endpoints = 3;
        report.progress.endpoints_done = 2;
        report.progress.endpoints_unreachable = 1;
        report.unreachable.push(ScanUnreachable {
            host: "app.test".to_owned(),
            port: 3000,
            failures: u64::from(failures),
            last_error,
            untested_endpoints: 1,
            untested_checks: 4,
        });
        conclude(&mut report, "completed");
        assert!(!report.complete);
        assert_eq!(report.incomplete.as_deref(), Some("target-unreachable"));
        // The saved result, as `scan status` shows it later.
        let mut saved = row;
        saved.result = Some(serde_json::to_value(&report).expect("result"));
        let shown = shown(&saved, None, &Known::EMPTY);
        assert!(!shown.complete);
        assert_eq!(shown.incomplete.as_deref(), Some("target-unreachable"));
        assert_eq!(shown.unreachable.len(), 1);
        assert_eq!(shown.unreachable[0].failures, 2);
    }

    /// bn-2dm1e: why and what in a person's words, a reason once; the hosts are
    /// those of the refused endpoints, never the job's bounded record.
    #[test]
    fn the_gate_says_what_was_not_tested_and_why_and_names_the_hosts() {
        use teapot_api::commands::scan::ScanNotTested;
        let mut report = empty(&completed_row());
        assert_eq!(refused_text(&report), "");
        let reason = "cloudflare challenged 1 of 1096 requests";
        report.plan.work = 241;
        report.not_tested = vec![ScanNotTested {
            reason: reason.to_owned(),
            endpoints: 1,
            points: 1,
            runs: 1,
            checks: vec!["sqli.boolean".to_owned()],
            ..ScanNotTested::default()
        }];
        // One lost run reads like one.
        assert_eq!(
            refused_text(&report),
            format!(
                "; {reason}, so 1 point(s) of 1 endpoint(s) were not fully tested (1 of 241 check runs lost or cut short: sqli.boolean)"
            )
        );

        let row = &mut report.not_tested[0];
        row.endpoints_untested = 1;
        row.checks = (0..50).map(|n| format!("lab.c{n:02}")).collect();
        row.checks_omitted = 3;
        report.refused_hosts = (0..50).map(|n| format!("h{n:02}.example.test")).collect();
        report.refused_hosts_omitted = 3;
        let many = refused_text(&report);
        for said in [
            "so 1 endpoint(s) were not tested, and 1 point(s) of 1 endpoint(s) were not fully",
            "lab.c09 and 43 more); not tested at all: h00.example.test, ",
            "h09.example.test and 43 more",
        ] {
            assert!(many.contains(said), "{said:?} in {many}");
        }
    }

    /// bn-34b72: any challenge that cost something leaves a scan incomplete;
    /// what is stored of an older one speaks by its skipped work.
    #[test]
    fn a_scan_that_a_challenge_or_no_answer_cost_a_run_is_not_complete() {
        use teapot_api::commands::crawl::ReasonCount;
        use teapot_api::commands::scan::ScanNotTested;
        let row = |code: &str| ScanNotTested {
            code: code.to_owned(),
            ..ScanNotTested::default()
        };
        let mut report = empty(&completed_row());
        report.plan.endpoints = 100;
        report.progress.endpoints_done = 100;
        conclude(&mut report, "completed");
        assert_eq!(report.incomplete, None);
        for code in [
            "unanswered-endpoints",
            "blocked-endpoints",
            "backend-refused",
        ] {
            // The worst first, whatever the order of the rows.
            report.not_tested.push(row(code));
            conclude(&mut report, "completed");
            assert_eq!(report.incomplete.as_deref(), Some(code));
        }
        report.not_tested.clear();
        report.progress.work_skipped = vec![ReasonCount {
            reason: "blocked".to_owned(),
            count: 1,
        }];
        conclude(&mut report, "completed");
        assert_eq!(report.incomplete.as_deref(), Some("blocked-endpoints"));
    }

    /// th-2aeh2q and th-xj2y98 of cr-39o2bp: what a report of an older version says
    /// it lost makes it incomplete still, and names the checks: a row with no code,
    /// or a counter alone. So does work "not run because the job ended" in a job
    /// that did not (bn-3hyqs).
    #[test]
    fn a_report_stored_by_an_older_version_stays_incomplete() {
        use teapot_api::commands::crawl::ReasonCount;
        use teapot_api::commands::scan::ScanNotTested;
        let row = completed_row();
        let status = |change: &dyn Fn(&mut ScanReport)| {
            let mut report = empty(&row);
            report.settings.active = true;
            report.plan.endpoints = 1;
            report.progress.endpoints_done = 1;
            change(&mut report);
            let stored = JobRow {
                result: serde_json::to_value(report).ok(),
                ..row.clone()
            };
            let report = shown(&stored, None, &Known::EMPTY);
            assert_eq!(report.complete, report.incomplete.is_none());
            (report.incomplete.clone(), refused_text(&report))
        };
        assert_eq!(status(&|_| {}), (None, String::new()));
        let refused = serde_json::json!({"reason": "the impersonate backend cannot send `<` in a URL",
                             "endpoints": 1, "points": 1, "checks": ["xss.reflected"]});
        let refused = serde_json::from_value::<ScanNotTested>(refused).expect("an old row");
        let (incomplete, said) = status(&|report| report.not_tested = vec![refused.clone()]);
        assert_eq!(incomplete.as_deref(), Some("backend-refused"));
        assert!(
            said.ends_with(
                "were not fully tested (these checks did not run, or not in full: xss.reflected)"
            ),
            "{said}"
        );
        let word = |change: &dyn Fn(&mut teapot_api::commands::scan::ScanProgress)| {
            status(&|report| change(&mut report.progress)).0
        };
        let refused = Some("backend-refused".to_owned());
        assert_eq!(word(&|p| p.endpoints_refused = 1), refused);
        assert_eq!(word(&|p| p.endpoints_partly_refused = 1), refused);
        let blocked = word(&|p| p.endpoints_blocked = 1);
        assert_eq!(blocked.as_deref(), Some("blocked-endpoints"));
        let ended = ReasonCount {
            reason: "ended".to_owned(),
            count: 1,
        };
        let ended = word(&|p| p.work_skipped = vec![ended.clone()]);
        assert_eq!(ended.as_deref(), Some("stopped"));
    }

    #[test]
    fn passive_queue_overload_stays_incomplete_in_saved_scan_results() {
        use serde_json::Value;
        use teapot_api::commands::scan::{ScanPassive, ScanPassiveHistory};

        let mut row = JobRow {
            id: 1,
            kind: "scan".to_owned(),
            state: "completed".to_owned(),
            instance: "test".to_owned(),
            started_at_ns: 0,
            ended_at_ns: Some(1),
            session: None,
            scope: Value::Null,
            settings: Value::Null,
            pass: None,
            max_requests: None,
            max_time_ns: None,
            counters: teapot_store::jobs::JobCounters::default(),
            end_reason: None,
            result: None,
            reference: None,
            run: None,
            accounting: None,
            pass_path: None,
            charges: Vec::new(),
            charge_next: 0,
        };
        for checked in [0, 1] {
            let mut report = empty(&row);
            report.settings.passive = true;
            report.passive = Some(ScanPassive {
                checked,
                partial_flows: 1,
                queue_skips: 2,
                history: Some(ScanPassiveHistory {
                    exhausted: true,
                    ..ScanPassiveHistory::default()
                }),
                ..ScanPassive::default()
            });
            conclude(&mut report, "completed");
            row.result = Some(serde_json::to_value(&report).expect("persisted result"));
            let shown = shown(&row, None, &Known::EMPTY);
            let advice = passive_advice(&shown).expect("queue overload advice");
            assert!(!report.complete && !shown.complete);
            assert_eq!(shown.incomplete.as_deref(), Some("passive-queue-overload"));
            assert_eq!(shown.passive, report.passive);
            assert_eq!(advice.kind, "passive-queue-overload");
            assert!(advice.message.contains("2 check call(s) across 1 flow(s)"));
        }
        let legacy: ScanPassive = serde_json::from_value(serde_json::json!({
            "checked": 3, "skipped": 0, "limited": false,
        }))
        .expect("older scan report");
        assert_eq!(
            (legacy.checked, legacy.partial_flows, legacy.queue_skips),
            (3, 0, 0)
        );
    }
}
