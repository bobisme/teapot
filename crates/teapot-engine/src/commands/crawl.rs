//! Handlers of `crawl start|status|stop`.
//!
//! `start` dispatches on the mode: HTTP to `crate::crawl::http` (bn-32p3),
//! browser to `crate::crawl::browser` (bn-11yf, one match arm under its
//! slot), and with no `--mode` the guess (bn-3572: fetch the seed once,
//! `teapot_core::crawl::shell`, print what was guessed and the override).
//! Sequential edits of this file: bn-32p3, then bn-11yf's arm, then
//! bn-3572's guess.
//!
//! Owner: bn-32p3 (M4, notes/m4-layout.md). Types:
//! `teapot_api::commands::crawl`.
//!
//! # The job outlives the command
//!
//! `crawl start` checks everything it can before a job exists (the mode,
//! the seeds and their scope, the session, `[crawl]` and the flags), then
//! starts the job from a task on the engine's runtime: the job is that
//! task's, not the command's, so the command answers with the job id at
//! once, and a client that goes away (Ctrl-C on `--wait`) leaves the crawl
//! running. `--wait` polls (every [`POLL`], counted in polls, never the
//! wall clock) until the job's end row is written.
//!
//! # Status is cheap
//!
//! `crawl status` reads one job row and, while the crawl runs, the crawl's
//! live report (`crate::crawl::http::Live`, kept by the crawl after each
//! step). It never reads flows. The job's stored result is the same report,
//! so a finished crawl reads the same way with or without an engine.

use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use teapot_api::registry::{ArgClass, CommandLine, Known};

use crate::text::stamp;
use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::time::sleep;
use serde::{Deserialize, Serialize};
use serde_json::json;
use teapot_api::commands::crawl::{
    ApiCrawl, ApiMethods, BrowserCrawl, CrawlAuth, CrawlMode, CrawlReport, CrawlSettings,
    CrawlStart, CrawlStartArgs, CrawlStatus, CrawlStatusArgs, CrawlStop, CrawlStopArgs,
    DEFAULT_MAX_ACTIONS, FROM_API_ALL, FormsChoice, JOB_KIND, MAX_MAX_ACTIONS, ModeGuess,
    RobotsChoice,
};
use teapot_api::commands::sessions::SessionUsed;
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Failure as _, Handler, Reply, reason,
};
use teapot_core::crawl::{FormsMode, Frontier, Options, RobotsMode};
use teapot_core::filter::Filter;
use teapot_core::flow::Origin;
use teapot_core::html::Url;
use teapot_store::api_docs;
use teapot_store::config::Config;
use teapot_store::config::crawl::Crawl as CrawlConfig;
use teapot_store::jobs::{self as store, ENGINE_CRASHED, JobFilter, JobRow, JobState};
use teapot_store::open;
use teapot_store::project::ProjectDir;
use teapot_store::query::ListOptions;
use time::OffsetDateTime;

use super::Offline;
use super::browser::{CrawlBrowser, crawl_browser};
use super::flows::{filter_error, open_reader, query_error};
use super::jobs::{
    JobsCtx, Live as LiveJobs, challenge_advice, challenge_error, challenge_result, counters_shown,
};
use super::projects::existing;
use crate::browser::launch::{self, Purpose};
use crate::browser::listener::BrowserListeners;
use crate::clock::{Clock as _, SharedClock};
use crate::crawl::browser::auth::{self, AuthMode, auth_of};
use crate::crawl::browser::driver::DriverConfig;
use crate::crawl::browser::explore::{ExploreConfig, Forms};
use crate::crawl::browser::{
    self, BrowserEnv, BrowserPlan, Chromium, OPEN_TIMEOUT, WATCHDOG, cookies_for,
};
use crate::crawl::from_api::{self, ApiPlan, PlanError, Selection};
use crate::crawl::guess;
use crate::crawl::http::{
    Auto, CrawlEnv, CrawlFailure, CrawlPlan, Live, blank, host_in_scope, run_in_job,
    run_in_job_auto,
};
use crate::engine::EngineCtx;
use crate::gate::scope::ScopeSnapshot;
use crate::jobs::listener::origin_of;
use crate::jobs::{JobRef, JobSpec};
use crate::sessions::Sessions;
use crate::stop::JobId;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// How often `--wait` and `crawl stop` look whether the job ended.
pub const POLL: Duration = Duration::from_millis(25);
/// How long `crawl stop` waits for the end row.
pub const STOP_WAIT_SECS: u64 = 10;
/// `--wait` gives up this long after the crawl's time budget (the job is
/// over by then, unless its end row could not be written).
const WAIT_GRACE_SECS: u64 = 60;
/// Most seeds `--from` takes.
pub const MAX_FROM_SEEDS: usize = 1_000;
/// Bytes of a seed quoted in an error.
const CLIP: usize = 200;

/// What the job row's `settings` hold: enough to show a crawl with no live
/// report and no stored result (an interrupted one).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    seeds: Vec<String>,
    session: SessionUsed,
    settings: CrawlSettings,
    /// bn-2jcp: the guess before the seed is read (no `--mode`).
    #[serde(default)]
    mode_guess: Option<ModeGuess>,
    /// bn-3pp4: how the session authenticates (names, never values).
    #[serde(default)]
    auth: Option<CrawlAuth>,
    /// bn-2ted: whether a logged-out answer can be told
    /// (`CrawlReport::logged_out_detection`).
    #[serde(default)]
    logged_out_detection: Option<String>,
    /// bn-35go: `--from-api` and `--api-methods`, as given (the opt-in to
    /// state-changing methods is on the job's row).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    from_api: Option<StoredApi>,
}

/// bn-35go: a crawl from an API description, on the job's row.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredApi {
    /// `all` or a document ID.
    from: String,
    /// `safe` or `all`.
    methods: String,
}

fn clip(text: &str) -> String {
    // bn-13yf: recorded before it is cut, so a cut never hides a credential
    // from the rules (user information past the cut, half an AWS key).
    let recorded = teapot_api::registry::message_for_record(text);
    let text = recorded.as_str();
    text.chars()
        .take(CLIP)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn at(ns: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ns))
        .unwrap_or_else(|_| OffsetDateTime::new_utc(time::Date::MIN, time::Time::MIDNIGHT))
}

fn usage(reason: &'static str, message: impl Into<String>) -> CommandError {
    CommandError::usage(reason, message).with_fix("teapot crawl start --help")
}

/// The `sitemap show` command for what a crawl from `seeds` found.
fn sitemap_command(seeds: &[String]) -> CommandLine {
    let host = seeds
        .first()
        .and_then(|s| Url::parse(s).ok())
        .and_then(|u| u.host_str().map(str::to_owned));
    host.map_or_else(
        || CommandLine::fixed("teapot sitemap show"),
        |h| {
            CommandLine::with_classed(
                "teapot sitemap show {}",
                &[(
                    ArgClass::Filter,
                    &h.trim_start_matches('[').trim_end_matches(']'),
                )],
            )
        },
    )
}

/// An empty report of a crawl that has not started.
fn base(stored: &Stored) -> CrawlReport {
    let mut report = blank(
        stored.session.clone(),
        stored.seeds.clone(),
        stored.settings.clone(),
        sitemap_command(&stored.seeds),
    );
    report.mode_guess.clone_from(&stored.mode_guess);
    report.auth.clone_from(&stored.auth);
    report
        .logged_out_detection
        .clone_from(&stored.logged_out_detection);
    report
}

// ---- start: checks before the job -----------------------------------------------------

/// One seed URL, `http` or `https`.
fn seed_url(text: &str) -> Result<Url, CommandError> {
    let url = Url::parse(text)
        .map_err(|e| usage("bad-seed", format!("`{}` is not a URL: {e}", clip(text))))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(usage(
            "bad-seed",
            format!(
                "`{}`: a crawl starts from an http:// or https:// URL",
                clip(text)
            ),
        ));
    }
    Ok(url)
}

/// Seed URLs, each with the captured flow it came from (`--from`).
type Seeds = Vec<(Url, Option<u64>)>;

/// The URL of a captured flow, if it has a destination.
fn flow_url(summary: &teapot_store::query::Summary) -> Option<Url> {
    let (scheme, host, port) = (
        summary.scheme.as_deref()?,
        summary.host.as_deref()?,
        summary.port?,
    );
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let path = summary.path.as_deref().unwrap_or("/");
    let query = summary
        .query
        .as_deref()
        .filter(|q| !q.is_empty())
        .map_or_else(String::new, |q| format!("?{q}"));
    let url = Url::parse(&format!("{scheme}://{host}:{port}{path}{query}")).ok()?;
    matches!(url.scheme(), "http" | "https").then_some(url)
}

/// The seeds of `--from`: the URLs of the flows the filter matches, at most
/// [`MAX_FROM_SEEDS`], each once. Synchronous: the reader never lives
/// across an `await`.
fn from_filter(ctx: &EngineCtx, source: &str) -> Result<(Seeds, bool), CommandError> {
    let filter = Filter::parse(source).map_err(|e| filter_error(source, &e, "crawl"))?;
    let reader = open_reader(ctx)?;
    let page = reader
        .list(
            &filter,
            &ListOptions {
                limit: MAX_FROM_SEEDS * 4,
                // bn-1tfk: teapot's own payload traffic never seeds a crawl,
                // and is left out in SQL, before the limit counts it.
                skip_origins: Origin::ACTIVE,
                ..ListOptions::default()
            },
        )
        .map_err(query_error)?;
    let cut = page.next.is_some() || page.scan.stopped.is_some();
    let mut seeds: Vec<(Url, Option<u64>)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for flow in &page.flows {
        if seeds.len() == MAX_FROM_SEEDS {
            return Ok((seeds, true));
        }
        if let Some(url) = flow_url(flow)
            && seen.insert(url.as_str().to_owned())
        {
            seeds.push((url, Some(flow.id.0)));
        }
    }
    Ok((seeds, cut))
}

/// The frontier's options: `[crawl]`, then the flags.
fn options(ctx: &EngineCtx, args: &CrawlStartArgs) -> Result<Options, CommandError> {
    let config = Config::load(&ctx.project.config_path())
        .and_then(|c| c.section::<CrawlConfig>())
        .map_err(|e| {
            CommandError::usage("config-invalid", e.to_string()).with_fix("teapot config list")
        })?;
    let mut options = config.options().map_err(|e| {
        CommandError::usage("config-invalid", e.to_string()).with_fix("teapot config list")
    })?;
    if let Some(depth) = args.depth {
        options.max_depth = depth;
    }
    if let Some(pages) = args.max_pages {
        options.max_pages = pages;
    }
    match args.forms {
        Some(FormsChoice::Get) => options.forms = FormsMode::Get,
        Some(FormsChoice::All) => options.forms = FormsMode::All,
        None => {}
    }
    match args.robots {
        Some(RobotsChoice::List) => options.robots = RobotsMode::List,
        Some(RobotsChoice::Follow) => options.robots = RobotsMode::Follow,
        None => {}
    }
    if args.include_destructive {
        options.avoid = teapot_core::crawl::Avoid::none();
    }
    options.check().map_err(|e| {
        let flag = match e.key {
            "max-depth" => "--depth",
            "max-pages" => "--max-pages",
            other => other,
        };
        usage(
            "bad-option",
            format!("{flag} must be {} to {}, not {}", e.min, e.max, e.value),
        )
    })?;
    Ok(options)
}

/// Everything `start` decided before a job exists.
struct Prepared {
    stored: Stored,
    plan: CrawlPlan,
    spec: JobSpec,
    advice: Vec<Advice>,
    /// `--mode browser` (bn-11yf).
    browser: Option<BrowserPrep>,
    /// No `--mode`: the guess (bn-2jcp).
    auto: Option<AutoPrep>,
    /// bn-35go: `--from-api`: what the frontier made of the operations.
    api: Option<ApiCrawl>,
}

/// What a crawl with no `--mode` carries (bn-2jcp).
struct AutoPrep {
    /// The browser crawl, ready, when a Chromium is usable; the crawl
    /// switches to it on a shell.
    prep: Option<BrowserPrep>,
    /// The guess before the seed is read.
    pending: ModeGuess,
}

/// `--max-actions` is 1 to [`MAX_MAX_ACTIONS`].
fn check_max_actions(args: &CrawlStartArgs) -> Result<u64, CommandError> {
    let max_actions = args.max_actions.unwrap_or(DEFAULT_MAX_ACTIONS);
    if max_actions == 0 || max_actions > MAX_MAX_ACTIONS {
        return Err(usage(
            "bad-option",
            format!("--max-actions must be 1 to {MAX_MAX_ACTIONS}, not {max_actions}"),
        ));
    }
    Ok(max_actions)
}

/// The mode guess's side of `prepare` (bn-2jcp): the probe for a Chromium
/// (the one `--mode browser` uses, `browser_prep`; its refusal is not an
/// error here, it is the reason browser mode cannot be used) and the
/// commands that force either mode.
fn auto_prep(ctx: &EngineCtx, args: &CrawlStartArgs) -> Result<AutoPrep, CommandError> {
    check_max_actions(args)?;
    // bn-2u5h: the call's own words and arguments (its session and budgets
    // with it; secret arguments left out) with --mode set, so the line run
    // as printed is the same crawl in the mode it names.
    // bn-3o32: the line keeps its redaction state: a target that recording
    // changed makes both overrides non-runnable (null in the result).
    // The line is the call itself with `mode` set, in the registry's own
    // word order, so the row that stores it classes it again to the same text.
    // bn-1fva: a session the project has is kept on the stored line.
    let known = super::known_names(ctx);
    let overrides = [CrawlMode::Http, CrawlMode::Browser]
        .into_iter()
        .map(|mode| {
            teapot_api::registry::call_command_known::<CrawlStart>(
                &CrawlStartArgs {
                    mode: Some(mode),
                    ..args.clone()
                },
                &known,
            )
            .unwrap_or_else(|| CommandLine::fixed("teapot crawl start"))
        })
        .collect();
    let (prep, unavailable) = match browser_prep(ctx, args) {
        Ok(prep) => (Some(prep), None),
        Err(e) => {
            let fix = e.fix().map_or_else(String::new, |f| format!("; fix: {f}"));
            (None, Some(format!("{}{fix}", e.message())))
        }
    };
    Ok(AutoPrep {
        prep,
        pending: guess::pending(unavailable, overrides),
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "every check of the command line in the order the help gives them"
)]
fn prepare(ctx: &EngineCtx, args: &CrawlStartArgs) -> Result<Prepared, CommandError> {
    let browser_mode = args.mode == Some(CrawlMode::Browser);
    // With no `--mode` these two apply if the guess picks the browser.
    let http_mode = args.mode == Some(CrawlMode::Http);
    if args.headed && args.no_solve && http_mode {
        return Err(usage(
            "headed-without-browser",
            "--headed shows a browser window, while --no-solve leaves an HTTP crawl with none",
        ));
    }
    if args.max_actions.is_some() && http_mode {
        return Err(usage(
            "actions-without-browser",
            "--max-actions bounds a browser crawl's clicks and fills, and an HTTP crawl has none",
        ));
    }
    // bn-35go: --from-api seeds the crawl with imported operations; its
    // checks (`api-needs-http` among them) come before the browser's.
    let api = api_prep(ctx, args)?;
    // bn-11yf: crawl start --mode browser.
    let mut browser = if browser_mode {
        Some(browser_prep(ctx, args)?)
    } else {
        None
    };
    let mut advice = Vec::new();
    let seeds: Vec<(Url, Option<u64>)> = match (args.url.as_deref(), args.from.as_deref()) {
        _ if api.is_some() => Vec::new(),
        (Some(_), Some(_)) => {
            return Err(usage("seed-and-from", "give a URL or --from, not both"));
        }
        (None, None) => {
            return Err(usage(
                "no-seed",
                "give the URL to start from, or --from with a filter of captured flows",
            ));
        }
        (Some(url), None) => vec![(seed_url(url)?, None)],
        (None, Some(source)) => {
            let (seeds, cut) = from_filter(ctx, source)?;
            if seeds.is_empty() {
                return Err(CommandError::usage(
                    "no-seed",
                    format!("no captured flow with a URL matches `{}`", clip(source)),
                )
                .with_fix("teapot flows list"));
            }
            if cut {
                advice.push(Advice::new(
                    AdviceLevel::Warn,
                    "seeds-cut",
                    format!(
                        "more flows match than are read; the crawl starts from the first {} URLs",
                        seeds.len()
                    ),
                ));
            }
            seeds
        }
    };
    let (inside, outside): (Vec<_>, Vec<_>) = seeds
        .into_iter()
        .partition(|(url, _)| host_in_scope(&ctx.scope, url));
    if inside.is_empty() && api.is_none() {
        let host = outside
            .first()
            .and_then(|(u, _)| u.host_str().map(str::to_owned))
            .unwrap_or_default();
        let host = host.trim_start_matches('[').trim_end_matches(']');
        return Err(CommandError::refused(
            "out-of-scope",
            format!(
                // bn-slr6 (bn-7121): the engagement caution every
                // out-of-scope fix has (gate/scope.rs `out_of_scope`).
                "{} is not in scope, so the crawl would send nothing; nothing was sent; adding it \
                 to the scope (the fix) is right only if {} belongs to the engagement",
                clip(host),
                clip(host)
            ),
        )
        .with_fix(CommandLine::with_classed(
            "teapot scope add {}",
            &[(ArgClass::Filter, &host)],
        )));
    }
    if !outside.is_empty() {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "seeds-out-of-scope",
            format!(
                "{} seed(s) are not in scope and are left out",
                outside.len()
            ),
        ));
    }
    let chosen =
        super::session_flag::choose(ctx.sessions.sessions(), args.session.as_deref(), false)?;
    let options = options(ctx, args)?;
    let budget = ctx
        .jobs
        .budget(args.max_requests, args.max_time.map(Duration::from_secs));
    let api = match api {
        Some(plan) => {
            let report = api_report(ctx, &plan, &options)?;
            check_api(&report, args.dry_run)?;
            Some((plan, report))
        }
        None => None,
    };
    // bn-2jcp: no `--mode`: the probe for a Chromium and the guess. A crawl
    // from an API description is HTTP (bn-35go).
    let mut auto = if args.mode.is_none() && api.is_none() {
        Some(auto_prep(ctx, args)?)
    } else {
        None
    };
    for prep in browser
        .iter_mut()
        .chain(auto.iter_mut().filter_map(|a| a.prep.as_mut()))
    {
        prep.explore.forms = match options.forms {
            FormsMode::All => Forms::All,
            FormsMode::Get => Forms::Get,
        };
    }
    let settings = CrawlSettings {
        mode: if browser_mode {
            CrawlMode::Browser.as_str()
        } else if auto.is_some() {
            // Decided at the first fetch (`mode_guess`).
            "auto"
        } else {
            CrawlMode::Http.as_str()
        }
        .to_owned(),
        max_requests: budget.max_requests,
        max_time_secs: budget.max_time.as_secs(),
        depth: options.max_depth,
        max_pages: options.max_pages,
        rate: args.rate,
        forms: match options.forms {
            FormsMode::All => "all",
            FormsMode::Get => "get",
        }
        .to_owned(),
        robots: match options.robots {
            RobotsMode::Follow => "follow",
            RobotsMode::List => "list",
        }
        .to_owned(),
        include_destructive: args.include_destructive,
    };
    // bn-3pp4: how the session authenticates in this mode. bn-35go: a crawl
    // from an API description, at the origins of its requests.
    let origins: Seeds = api.as_ref().map_or_else(Vec::new, |(plan, _)| {
        let mut seen: Vec<Url> = Vec::new();
        for entry in plan.entries() {
            let mut origin = entry.url.clone();
            origin.set_path("/");
            origin.set_query(None);
            if !seen.contains(&origin) {
                seen.push(origin);
            }
        }
        seen.into_iter().map(|u| (u, None)).collect()
    });
    let auth_seeds = if api.is_some() { &origins } else { &inside };
    let authenticates = session_auth(
        ctx.sessions.sessions(),
        &chosen,
        auth_seeds,
        args,
        &mut advice,
    )?;
    // bn-2ted: whether a logged-out answer can be told, said up front.
    let detection = logged_out::detection(ctx.sessions.sessions(), chosen.reference.as_ref());
    if let Some(note) = logged_out::undetected(chosen.used.name.as_deref(), detection) {
        advice.push(note);
    }
    // bn-37b2, bn-td0z: every record and echo of the seeds (the job row, the
    // live and stored result, the dry run and the answer of `start`) holds
    // them as the audit log records a URL: no user information, no sensitive
    // or secret-format query value. The crawl itself sends `inside`, the
    // seeds as typed.
    let stored = Stored {
        seeds: inside
            .iter()
            .map(|(u, _)| teapot_api::registry::url_for_record(u.as_str()))
            .collect(),
        session: chosen.used.clone(),
        settings,
        mode_guess: auto.as_ref().map(|a| a.pending.clone()),
        auth: Some(authenticates),
        logged_out_detection: Some(detection.to_owned()),
        from_api: args.from_api.as_ref().map(|from| StoredApi {
            from: from.clone(),
            methods: args.api_methods.unwrap_or_default().as_str().to_owned(),
        }),
    };
    let mut spec = JobSpec::new(
        JOB_KIND,
        serde_json::to_value(&stored).unwrap_or_else(|_| json!({})),
    )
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
    let (api_plan, api_report) = api.map_or((None, None), |(p, r)| (Some(p), Some(r)));
    Ok(Prepared {
        stored,
        plan: CrawlPlan {
            seeds: inside,
            options,
            session: chosen.reference,
            api: api_plan,
        },
        spec,
        advice,
        browser,
        auto,
        api: api_report,
    })
}

// ---- --from-api (bn-35go) --------------------------------------------------------------

/// The operations of `--from-api` (`crate::crawl::from_api`), or `None`
/// without it. Checks the flags that go with it first.
fn api_prep(ctx: &EngineCtx, args: &CrawlStartArgs) -> Result<Option<ApiPlan>, CommandError> {
    let Some(from) = args.from_api.as_deref() else {
        if args.api_methods.is_some() {
            return Err(usage(
                "api-methods-without-from-api",
                "--api-methods picks the methods of imported API operations; give it with \
                 --from-api",
            ));
        }
        return Ok(None);
    };
    if args.url.is_some() || args.from.is_some() {
        return Err(usage(
            "seed-and-from",
            "give a URL, --from or --from-api, not more than one",
        ));
    }
    if args.mode == Some(CrawlMode::Browser) {
        return Err(usage(
            "api-needs-http",
            "a crawl from an API description sends its operations as plain requests: use \
             --mode http or no --mode",
        ));
    }
    let selection = if from == FROM_API_ALL {
        Selection::All
    } else {
        match from.parse::<i64>() {
            Ok(id) if id > 0 => Selection::Document(id),
            _ => {
                return Err(usage(
                    "bad-from-api",
                    format!(
                        "--from-api takes `all` or an imported document's ID, not `{}`",
                        clip(from)
                    ),
                ));
            }
        }
    };
    let dir: ProjectDir = existing(ctx)?;
    let conn = open::open_read(&dir).map_err(|e| {
        CommandError::system("store-unreadable", e.to_string()).with_fix("teapot projects verify")
    })?;
    let scope = ctx.scope.clone();
    let in_scope = move |url: &Url| host_in_scope(&scope, url);
    from_api::read(
        &conn,
        selection,
        args.api_methods.unwrap_or_default(),
        &in_scope,
    )
    .map_err(|e| match e {
        PlanError::NoDocument => CommandError::usage(
            "no-api-document",
            "no API description is imported, so --from-api has nothing to crawl",
        )
        .with_fix("teapot api import --help"),
        PlanError::UnknownDocument(id) => CommandError::usage(
            "unknown-api-document",
            format!("no imported API description has ID {id}; nothing was sent"),
        )
        .with_fix("teapot crawl start --from-api all --dry-run"),
        PlanError::Read(api_docs::CrawlReadError::TooLarge { what, limit }) => CommandError::usage(
            "api-too-large",
            format!(
                "the imported operations are over the crawl's limit of {limit} {what}; \
                     nothing was sent; crawl one document at a time (--from-api ID)"
            ),
        ),
        PlanError::Read(api_docs::CrawlReadError::Sqlite(e)) => {
            CommandError::system("store-unreadable", e.to_string())
                .with_fix("teapot projects verify")
        }
    })
    .map(Some)
}

/// What the frontier makes of `plan` under `options` and the scope in force:
/// the same pushes, in the same order, as the crawl makes first.
///
/// # Errors
///
/// `bad-option` when the frontier refuses `options` ([`options`] checks
/// them first, so this does not happen): nothing is sent.
fn api_report(
    ctx: &EngineCtx,
    plan: &ApiPlan,
    options: &Options,
) -> Result<ApiCrawl, CommandError> {
    let scope = ctx.scope.clone();
    let in_scope = move |url: &Url| host_in_scope(&scope, url);
    let mut frontier = Frontier::new(options.clone(), in_scope).map_err(|e| {
        usage(
            "bad-option",
            format!("{} must be {} to {}, not {}", e.key, e.min, e.max, e.value),
        )
    })?;
    let verdicts = from_api::queue(&mut frontier, plan);
    Ok(from_api::report(plan, &verdicts))
}

/// A crawl from an API description that would queue nothing: refused
/// before a job (a dry run shows the plan). Every operation out of scope:
/// `out-of-scope` (exit 4), as for seeds.
fn check_api(report: &ApiCrawl, dry_run: bool) -> Result<(), CommandError> {
    if report.planned > 0 || dry_run {
        return Ok(());
    }
    let out = report
        .skipped
        .iter()
        .find(|s| s.reason == from_api::skip::OUT_OF_SCOPE)
        .map_or(0, |s| s.count);
    if out > 0 && out == report.read {
        let origin = report
            .operations
            .iter()
            .find_map(|o| o.origin.clone())
            .unwrap_or_default();
        let host = Url::parse(&origin)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_default();
        let host = host.trim_start_matches('[').trim_end_matches(']');
        return Err(CommandError::refused(
            "out-of-scope",
            format!(
                "the imported operations are on {} and none is in scope, so the crawl would send \
                 nothing; nothing was sent; adding it to the scope (the fix) is right only if {} \
                 belongs to the engagement",
                clip(host),
                clip(host)
            ),
        )
        .with_fix(CommandLine::with_classed(
            "teapot scope add {}",
            &[(ArgClass::Filter, &host)],
        )));
    }
    let reasons: Vec<String> = report
        .skipped
        .iter()
        .map(|s| format!("{} {}", s.count, s.reason))
        .collect();
    Err(CommandError::usage(
        "no-operation",
        format!(
            "none of the {} imported operation(s) can be requested ({}); nothing was sent",
            report.read,
            if reasons.is_empty() {
                "none read".to_owned()
            } else {
                reasons.join(", ")
            }
        ),
    )
    .with_fix("teapot crawl start --from-api all --dry-run --json"))
}

/// bn-3pp4: how the chosen session authenticates the crawl from `seeds` in
/// its mode (`crate::crawl::browser::auth`). A browser crawl (`--mode
/// browser`) as a session with no cookie and no header for any seed is
/// refused (`session-no-credential`) before anything is sent: it would
/// crawl unauthenticated while its flows are recorded as the session's. A
/// header session some seeds are outside the origins of is told so.
fn session_auth(
    sessions: &Sessions,
    chosen: &super::session_flag::Chosen,
    seeds: &Seeds,
    args: &CrawlStartArgs,
    advice: &mut Vec<Advice>,
) -> Result<CrawlAuth, CommandError> {
    let urls: Vec<Url> = seeds.iter().map(|(u, _)| u.clone()).collect();
    let mode = match args.mode {
        Some(CrawlMode::Browser) => AuthMode::Browser,
        Some(CrawlMode::Http) => AuthMode::Http,
        None => AuthMode::Auto,
    };
    let auth = auth_of(sessions, chosen.reference.as_ref(), &urls, mode);
    let name = chosen.used.name.as_deref().unwrap_or_default();
    if mode == AuthMode::Browser && auth.using == auth::NOTHING {
        return Err(CommandError::usage(
            "session-no-credential",
            format!("{}; nothing was sent", auth.how),
        )
        .with_fix(CommandLine::with_classed(
            "teapot sessions show {}",
            &[(ArgClass::Filter, &name)],
        )));
    }
    let seeds_n = u64::try_from(urls.len()).unwrap_or(u64::MAX);
    if !auth.headers.is_empty() && auth.header_seeds < seeds_n && mode != AuthMode::Http {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "seeds-outside-origins",
            format!(
                "{} of {seeds_n} seed(s) are not at session {name}'s origins ({}); a browser \
                 crawl sends {} to none of their requests",
                seeds_n - auth.header_seeds,
                auth.origins.join(", "),
                auth.headers.join(", ")
            ),
        ));
    }
    Ok(auth)
}

/// What a browser crawl adds to [`Prepared`] (bn-11yf).
struct BrowserPrep {
    setup: CrawlBrowser,
    headless: bool,
    explore: ExploreConfig,
    max_actions: u64,
}

impl BrowserPrep {
    /// The browser part of the report before a launch: the flags with the
    /// profile and listener shown as placeholders until one runs.
    fn shown(&self) -> BrowserCrawl {
        let args = launch::launch_args(
            Path::new("<profile>/profile"),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            &self.setup.spki_pin,
            self.headless,
            &self.setup.config_args,
            None,
            Purpose::Crawl,
        )
        .unwrap_or_default();
        BrowserCrawl {
            executable: self.setup.found.executable.display().to_string(),
            found_by: self.setup.found.found_by.as_str().to_owned(),
            headless: self.headless,
            args,
            max_actions: self.max_actions,
            ..BrowserCrawl::default()
        }
    }
}

/// The browser crawl's checks before a job (bn-11yf): the browser
/// (`browser-not-found`, exit 2), its approved config, the display for
/// `--headed`, the CA, the flags, `--max-actions` and `[crawl] quiet-max`.
/// Runs before the seeds are read, so a machine with no browser hears so
/// first; the forms are set once the options are known.
fn browser_prep(ctx: &EngineCtx, args: &CrawlStartArgs) -> Result<BrowserPrep, CommandError> {
    let headless = !args.headed;
    let setup = crawl_browser(ctx, headless)?;
    // The same check the launch makes, as a usage error before a job.
    launch::launch_args(
        Path::new("/"),
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &setup.spki_pin,
        headless,
        &setup.config_args,
        None,
        Purpose::Crawl,
    )
    .map_err(|e| {
        CommandError::usage("browser-args-refused", e.to_string())
            .with_fix("teapot config get browser.args")
    })?;
    let max_actions = check_max_actions(args)?;
    let quiet = Config::load(&ctx.project.config_path())
        .and_then(|c| c.section::<CrawlConfig>())
        .map_err(|e| {
            CommandError::usage("config-invalid", e.to_string()).with_fix("teapot config list")
        })?
        .quiet_max_secs()
        .map_err(|e| {
            CommandError::usage("config-invalid", e.to_string()).with_fix("teapot config list")
        })?;
    let explore = ExploreConfig {
        quiet_max: Duration::from_secs(quiet),
        ..ExploreConfig::default()
    };
    Ok(BrowserPrep {
        setup,
        headless,
        explore,
        max_actions,
    })
}

// ---- start ------------------------------------------------------------------------

fn dry_run(ctx: &EngineCtx, prepared: Prepared) -> Reply<CrawlReport> {
    let mut report = base(&prepared.stored);
    let all = prepared.stored.settings.forms == "all";
    let plan = ctx.jobs.plan(
        prepared.stored.settings.max_pages,
        Some(prepared.stored.settings.max_requests),
    );
    // bn-32pm: the most the crawl may spend: its budget, or what the pass
    // has left when that is less (a dry run's units are not a cost).
    let budget = plan.would_send;
    let most = plan.ceiling_left.map_or(budget, |left| budget.min(left));
    report.units = most;
    report.units_left = plan.ceiling_left;
    // Forms are found as pages are read: with `--forms all`, every request
    // may be a POST form, so the most is the whole budget.
    report.state_changing = if all { most } else { 0 };
    report.browser = prepared.browser.as_ref().map(BrowserPrep::shown);
    // bn-35go: the operations, as the frontier queues them; the
    // state-changing ones are counted exactly.
    let api_note = prepared.api.as_ref().map(|api| {
        if !all {
            report.state_changing = api.state_changing;
        }
        let per: Vec<String> = api
            .estimate
            .iter()
            .map(|e| format!("{} {} to {}", e.count, e.method, e.origin))
            .collect();
        format!(
            "from the API descriptions: {} of {} operation(s) queued ({}), {} state-changing \
             (--api-methods {}); the operations not requested are in api.skipped",
            api.planned,
            api.read,
            if per.is_empty() {
                "none".to_owned()
            } else {
                per.join(", ")
            },
            api.state_changing,
            api.methods
        )
    });
    report.api.clone_from(&prepared.api);
    let mut reply = Reply::new(report.clone());
    if let Some(note) = api_note {
        reply = reply.advise(Advice::new(AdviceLevel::Info, "from-api", note));
    }
    if prepared.browser.is_some() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "browser-not-launched",
            "no browser was launched; `browser.args` shows the flags it would start with (the \
             profile and the listener are made when it starts)",
        ));
    }
    if let Some(auto) = &prepared.auto {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "mode-guess",
            guess::describe(&auto.pending),
        ));
    }
    // bn-3pp4: how the session will authenticate in this mode.
    if let Some(auth) = &prepared.stored.auth {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "session-auth",
            auth.how.clone(),
        ));
    }
    for note in prepared.advice {
        reply = reply.advise(note);
    }
    let forms = if all {
        format!(
            // bn-slr6 (lead item 9): an upper bound, not a count.
            "; with --forms all every POST form found is sent: at most {} state-changing \
             request(s) (an upper bound: the forms are found as pages are read, so every \
             request of the budget may be one)",
            report.state_changing
        )
    } else {
        "; POST forms are not sent (--forms get)".to_owned()
    };
    reply = reply.advise(Advice::new(
        AdviceLevel::Info,
        "dry-run",
        format!(
            "nothing was sent; the crawl sends at most {} request(s) and spends a unit for each{forms}",
            report.units
        ),
    ));
    if let Some(left) = plan.ceiling_left.filter(|left| budget > *left) {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "budget-over-pass",
            format!(
                "the crawl's budget is {budget} request(s) and the pass has {left} unit(s) left: \
                 it sends at most {left}, and ends when the pass's ceiling does"
            ),
        ));
    }
    reply
}

fn start_error(e: &crate::jobs::StartError) -> CommandError {
    let mut error = CommandError::new(e.class(), e.reason(), e.to_string());
    error = error.with_failure_fix(&e);
    error
}

/// Starts the job from a task of the engine's runtime and answers its id
/// (module docs).
async fn spawn(
    ctx: &EngineCtx,
    prepared: Prepared,
    cx: &Cx,
    wait: bool,
) -> Result<(u64, Option<crate::jobs::WaitOwner>), CommandError> {
    let (tx, mut rx) =
        oneshot::channel::<Result<(u64, Option<crate::jobs::WaitOwner>), CommandError>>();
    let jobs = ctx.jobs.clone();
    let sender = ctx.sessions.clone();
    let scope = ctx.scope.clone();
    let allocator = ctx.allocator.clone();
    let clock = ctx.clock.clone();
    let listeners = Arc::clone(&ctx.browser);
    let Prepared {
        stored,
        plan,
        spec,
        browser,
        auto,
        ..
    } = prepared;
    ctx.tasks
        .0
        .try_spawn_with_cx(move |cx| async move {
            let job = match jobs.start(&cx, spec).await {
                Ok(job) => job,
                Err(e) => {
                    let _ = tx.send_blocking(Err(start_error(&e)));
                    return;
                }
            };
            let id = job.id().0;
            let mut first = base(&stored);
            first.job = Some(id);
            "running".clone_into(&mut first.state);
            first.started = Some(stamp(clock.now_utc()));
            first.units_left = allocator.left();
            let live = Live::register(id, first);
            let owner = wait.then(|| crate::jobs::WaitOwner::new(&jobs, job.id()));
            let _ = tx.send_blocking(Ok((id, owner)));
            let env = CrawlEnv {
                sender: &sender,
                scope: &scope,
            };
            let browser_env = BrowserRun {
                listeners: &listeners,
                sessions: sender.sessions(),
                scope: &scope,
                clock: &clock,
            };
            let jr = job.job_ref();
            let (mut report, failure) = if let Some(prep) = browser {
                // bn-11yf: crawl start --mode browser.
                Box::pin(run_browser(&cx, &browser_env, &jr, plan, prep, &live, 0)).await
            } else if let Some(auto) = auto {
                // bn-2jcp: no `--mode`.
                Box::pin(run_auto(&cx, &env, &browser_env, &jr, plan, auto, &live)).await
            } else {
                Box::pin(run_in_job(&cx, &env, &jr, plan, &live)).await
            };
            // The flows can be read (`sitemap show`) once the job has ended.
            sender.committed().await;
            report.units_left = allocator.left();
            report.ended = Some(stamp(clock.now_utc()));
            let ending = job.ending();
            report.state = ending.map_or_else(
                || {
                    if failure.is_some() {
                        "failed"
                    } else {
                        "completed"
                    }
                    .to_owned()
                },
                |s| s.as_str().to_owned(),
            );
            report.reason = failure.as_ref().map(|f| f.reason.clone());
            // bn-37b2, bn-td0z: the stored result holds every URL as the
            // audit log records a URL.
            let recorded = report.clone().for_record();
            let stored = serde_json::to_value(&recorded).unwrap_or_else(|_| json!({}));
            // The end row is written by `fail`/`finish`; the live report
            // goes after it, so `crawl status` always finds one of them.
            let _ = match &failure {
                Some(f) => job.fail(&f.reason, &f.message, stored),
                None => job.finish(stored),
            };
            Live::unregister(id);
        })
        .map_err(|e| {
            CommandError::system(
                reason::INTERNAL,
                format!("the crawl could not be started on the engine's runtime: {e}"),
            )
        })?;
    rx.recv(cx).await.unwrap_or_else(|_| {
        Err(CommandError::system(
            reason::INTERNAL,
            "the crawl's task ended before its job started",
        ))
    })
}

/// Where a browser crawl runs (bn-11yf).
struct BrowserRun<'a> {
    listeners: &'a BrowserListeners,
    sessions: &'a Sessions,
    scope: &'a ScopeSnapshot,
    clock: &'a SharedClock,
}

/// A crawl with no `--mode` in its job (bn-2jcp): HTTP mode sends the seed;
/// a shell and a usable Chromium go on in browser mode in this job, with
/// the seed's fetch counted as a page.
async fn run_auto<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &CrawlEnv<'_, R, D>,
    browser_env: &BrowserRun<'_>,
    job: &JobRef,
    plan: CrawlPlan,
    auto: AutoPrep,
    live: &Live,
) -> (CrawlReport, Option<CrawlFailure>) {
    let guess = Auto {
        may_switch: auto.prep.is_some(),
        pending: auto.pending,
    };
    let (report, failure, switch) =
        Box::pin(run_in_job_auto(cx, env, job, plan.clone(), live, &guess)).await;
    match auto.prep {
        Some(prep) if switch && failure.is_none() && job.ending().is_none() => {
            let carried = report.pages;
            Box::pin(run_browser(cx, browser_env, job, plan, prep, live, carried)).await
        }
        _ => (report, failure),
    }
}

/// The browser crawl in its job (bn-11yf): the job's listener, then
/// `crate::crawl::browser::run_in_job`.
async fn run_browser(
    cx: &Cx,
    env: &BrowserRun<'_>,
    job: &JobRef,
    plan: CrawlPlan,
    prep: BrowserPrep,
    live: &Live,
    carried_pages: u64,
) -> (CrawlReport, Option<CrawlFailure>) {
    let listener = match env
        .listeners
        .open_job(job, origin_of(job.kind()), Some(env.sessions))
    {
        Ok(listener) => listener,
        Err(e) => {
            return (
                live.snapshot(),
                Some(CrawlFailure {
                    reason: "browser-listener".to_owned(),
                    message: format!("cannot open the job's proxy listener for the browser: {e}"),
                }),
            );
        }
    };
    let proxy = listener.addr();
    // bn-3a3c: the listener lets nothing through until the browser's
    // sandbox is verified; a browser's job listener always has the gate.
    let Some(gate) = listener.sandbox_gate().cloned() else {
        return (
            live.snapshot(),
            Some(CrawlFailure {
                reason: "browser-listener".to_owned(),
                message: "the job's proxy listener has no sandbox gate".to_owned(),
            }),
        );
    };
    let seeds: Vec<Url> = plan.seeds.iter().map(|(u, _)| u.clone()).collect();
    let shown = prep.shown();
    let budget = job.budget();
    let browser_plan = BrowserPlan {
        cookies: cookies_for(env.sessions, plan.session.as_ref(), &seeds),
        seeds,
        options: plan.options,
        explore: prep.explore,
        max_actions: prep.max_actions,
        max_time: budget.max_time,
        driver: DriverConfig::default(),
        watchdog: WATCHDOG,
        open_timeout: OPEN_TIMEOUT,
        shown,
        carried_pages,
    };
    let CrawlBrowser {
        found,
        config_args,
        spki_pin,
        cache,
        extra_env,
    } = prep.setup;
    let launcher = Box::new(Chromium {
        executable: found.executable,
        found_by: found.found_by,
        cache,
        spki_pin,
        headless: prep.headless,
        config_args,
        extra_env,
        clock: env.clock.clone(),
    });
    let scope = env.scope.clone();
    let sessions = env.sessions.clone();
    let header_sessions = env.sessions.clone();
    let browser_env = BrowserEnv {
        proxy,
        scope: Arc::new(move |url: &Url| host_in_scope(&scope, url)),
        clock: env.clock.clone(),
        logged_out: Box::new(move || sessions.listener_logged_out(proxy)),
        // bn-3pp4: the listener's use of the session's headers.
        headers: Box::new(move || header_sessions.listener_headers(proxy)),
        gate,
    };
    let ran = browser::run_in_job(cx, browser_env, job, browser_plan, launcher, live).await;
    // The listener lives as long as the job's region; it closes when the
    // job ends.
    drop(listener);
    ran
}

/// True once the crawl `id` has no live report and its end row is
/// written.
fn ended(dir: &ProjectDir, id: u64) -> bool {
    Live::of(id).is_none()
        && open::open_read(dir)
            .ok()
            .and_then(|conn| store::get(&conn, id).ok().flatten())
            .is_some_and(|row| row.state != JobState::Running.as_str())
}

/// Waits (counted in polls) at most `secs` for the crawl `id` to end.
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

/// bn-3pp4: the `--wait` error of crawl `id` when it ended because the
/// origin answered `401` to the session's header (exit 2, as a logged-out
/// end). Names the URL, never a value.
fn header_rejected(id: u64, report: &CrawlReport) -> Option<CommandError> {
    if report.reason.as_deref() != Some(crate::sessions::stage::HEADER_REJECTED) {
        return None;
    }
    let at = report
        .browser
        .as_ref()
        .and_then(|b| b.session_headers.as_ref())
        .and_then(|h| h.rejected_at.as_deref())
        .map_or_else(String::new, |u| format!(" at {}", clip(u)));
    let session = report.session.name.as_deref().unwrap_or("the session");
    Some(
        CommandError::system(
            crate::sessions::stage::HEADER_REJECTED,
            format!(
                "crawl {id} stopped: the origin answered 401{at} to session {session}'s header, \
                 so it does not accept it; nothing more was sent to the session's origins; {} \
                 page(s) were read",
                report.pages
            ),
        )
        .with_fix(CommandLine::with_classed(
            "teapot sessions show {}",
            &[(ArgClass::Filter, &session)],
        )),
    )
}

async fn start(ctx: &EngineCtx, args: CrawlStartArgs) -> Result<Reply<CrawlReport>, CommandError> {
    let prepared = prepare(ctx, &args)?;
    if args.dry_run {
        return Ok(dry_run(ctx, prepared));
    }
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "crawl start has no runtime context")
    })?;
    let advice = prepared.advice.clone();
    let max_time = prepared.stored.settings.max_time_secs;
    let (id, mut owner) = spawn(ctx, prepared, &cx, args.wait).await?;
    let mut notes = advice;
    if args.wait {
        let dir: ProjectDir = existing(ctx).map_err(|error| challenge_error(ctx, id, error))?;
        if !wait_end(&cx, &dir, id, max_time.saturating_add(WAIT_GRACE_SECS)).await {
            notes.push(Advice::new(
                AdviceLevel::Warn,
                "still-running",
                format!(
                    "crawl {id} has not ended after its time budget; it is still shown as running"
                ),
            ));
        }
    }
    // bn-slr6 (lead item 13): `Jobs::start` returns only once the start row
    // is readable (bn-2tqj), so the row is there; the live-report fallback
    // that covered an unwritten row is gone (it could only hide a real
    // store error now).
    // The bounded wait may return while the crawl is still running; the
    // engine retains it as the command prepares its result.
    if let Some(owner) = &mut owner {
        owner.disarm();
    }
    let report = report_of(ctx, id).map_err(|error| challenge_error(ctx, id, error))?;
    if args.wait
        && let Some(mut error) = waited_failure(id, &report)
    {
        for note in logged_out::advice(&report) {
            error = error.with_advice(note);
        }
        return Err(challenge_error(ctx, id, error));
    }
    let mut reply = Reply::new(report.clone());
    if let Some(guess) = &report.mode_guess {
        // bn-2jcp: the guess, or "decided at the first fetch" while the
        // seed is still on its way; `crawl status` shows the outcome.
        notes.push(Advice::new(
            AdviceLevel::Info,
            "mode-guess",
            guess::describe(guess),
        ));
    }
    notes.extend(
        report
            .backend_refused
            .iter()
            .map(crate::challenge::backend_refusal_advice),
    );
    if args.wait {
        notes.extend(logged_out::advice(&report));
    } else {
        notes.push(Advice::new(
            AdviceLevel::Info,
            "crawl-started",
            format!(
                "crawl {id} runs in the engine; `teapot crawl status {id}` shows its progress and \
                 `teapot crawl stop {id}` stops it"
            ),
        ));
    }
    for note in notes {
        reply = reply.advise(note);
    }
    if args.wait
        && let Some(message) = cut_short(id, &report)
    {
        reply = reply.fail_gate(teapot_api::commands::crawl::INCOMPLETE, message);
    }
    challenge_result(
        ctx,
        id,
        Ok(if args.wait {
            reply.next_opt(report.sitemap)
        } else {
            reply.next(CommandLine::with_ids("teapot crawl status {}", &[&id]))
        }),
    )
}

/// bn-1ee6v: what a waited crawl says that did not end by itself: the pass,
/// a stop, the refusals or a failure cut it short, so its report is not of
/// the whole site. A budget of its own is an end it was given.
fn cut_short(id: u64, report: &CrawlReport) -> Option<String> {
    let state = report.state.as_str();
    if ["completed", "budget", "planned", "running", "ending"].contains(&state) {
        return None;
    }
    let why = report
        .reason
        .as_deref()
        .map_or_else(String::new, |why| format!(": {}", clip(why)));
    Some(format!(
        "crawl {id} is incomplete ({state}{why}); {} page(s) were read, and what it found so far is kept",
        report.pages
    ))
}

fn waited_failure(id: u64, report: &CrawlReport) -> Option<CommandError> {
    if report.reason.as_deref() == Some("session-logged-out") {
        let evidence = report.logged_out.as_ref().map_or_else(String::new, |l| {
            let flow = l.flow.map_or_else(String::new, |f| format!(", flow {f}"));
            format!(" at {}{flow} (rule {})", clip(&l.url), clip(&l.rule))
        });
        return Some(
            CommandError::system(
                "session-logged-out",
                format!(
                    "crawl {id} stopped: the session answered logged out{evidence}; {} page(s) were read",
                    report.pages
                ),
            )
            .with_fix(CommandLine::with_ids("teapot crawl status {}", &[&id])),
        );
    }
    if let Some(error) = header_rejected(id, report) {
        return Some(error);
    }
    let reason = report
        .reason
        .as_deref()
        .filter(|reason| reason.starts_with("browser-sandbox"))?;
    let detail = report
        .browser
        .as_ref()
        .and_then(|browser| browser.sandbox.as_ref())
        .map_or_else(String::new, |sandbox| format!(": {}", sandbox.detail));
    let reason = if reason == "browser-sandbox-off" {
        "browser-sandbox-off"
    } else {
        "browser-sandbox-unavailable"
    };
    Some(
        CommandError::system(
            reason,
            format!(
                "crawl {id} was refused: the browser ran without its sandbox, so it was ended \
                 before any page{detail}"
            ),
        )
        .with_fix(crate::browser::sandbox::SANDBOX_FIX),
    )
}

// ---- status -----------------------------------------------------------------------

/// The crawl as its row and (if it runs here) its live report say.
fn shown(row: &JobRow, live_jobs: Option<&LiveJobs<'_>>, known: &Known) -> CrawlReport {
    let engine = live_jobs.is_some();
    let counters = counters_shown(row, live_jobs);
    let stored: Option<Stored> = serde_json::from_value(row.settings.clone()).ok();
    let report = if row.state == JobState::Running.as_str()
        && engine
        && let Some(live) = Live::of(row.id)
    {
        live
    } else if let Some(result) = row
        .result
        .clone()
        // bn-1nc4: evidence is kept only with its provenance.
        .and_then(|r| CrawlReport::read(r).ok())
    {
        result
    } else {
        let stored = stored.unwrap_or_else(|| Stored {
            seeds: Vec::new(),
            session: SessionUsed {
                name: row.session.clone(),
                source: teapot_api::commands::sessions::SessionSource::None,
            },
            settings: CrawlSettings {
                mode: CrawlMode::Http.as_str().to_owned(),
                max_requests: row.max_requests.unwrap_or(0),
                max_time_secs: row.max_time_ns.map_or(0, |ns| ns / 1_000_000_000),
                depth: 0,
                max_pages: 0,
                rate: None,
                forms: "get".to_owned(),
                robots: "list".to_owned(),
                include_destructive: false,
            },
            mode_guess: None,
            auth: None,
            logged_out_detection: None,
            from_api: None,
        });
        let mut r = base(&stored);
        r.pages = counters.sent;
        r
    };
    // bn-td0z: what a row holds, or the settings it falls back to, was
    // written by an older teapot that kept URLs as they came: it is recorded
    // by the current rules before it is shown (nothing stored is rewritten).
    let mut report = report.for_record();
    report.job = Some(row.id);
    // bn-3o32: a row is untrusted until the current rules have classed it.
    if let Some(guess) = &mut report.mode_guess {
        guess.settle(known);
    }
    // bn-zpj2: the same for the command back to native a refusal kept.
    for refused in &mut report.backend_refused {
        refused.fix = refused
            .fix
            .take()
            .and_then(|fix| fix.runnable_known(known).0);
        // bn-1bws5: a runtime override's clear is live-only. Once the
        // override is gone (no engine, a restart, a clear) it is not offered,
        // and the kept message, which names it, says the override ended.
        let clear = crate::challenge::override_clear_command(&refused.host);
        let clears_override = refused.message.contains(clear.as_str())
            || refused
                .fix
                .as_ref()
                .is_some_and(|fix| fix.as_str() == clear.as_str());
        if clears_override
            && let Some(now) = crate::challenge::OverrideNow::of(
                live_jobs.map(|live| live.backends),
                &refused.host,
            )
        {
            refused.fix = None;
            refused.message = format!(
                "{}. Since then {}, so the host uses its configured backend",
                refused.message.trim_end_matches('.'),
                now.why()
            );
        }
    }
    // bn-1fva: the sitemap line is made again from the recorded seeds, not
    // taken from the row (a stored line is unverified until checked).
    if report
        .sitemap
        .as_ref()
        .is_some_and(CommandLine::is_unverified)
    {
        report.sitemap = Some(sitemap_command(&report.seeds));
    }
    report.started = Some(stamp(at(row.started_at_ns)));
    // bn-2i7m: the job's live account, not the row's last periodic write.
    report.refused_total = report.refused_total.max(counters.refused);
    report.units = report.units.max(counters.units);
    if row.state == JobState::Running.as_str() {
        if !engine {
            "interrupted".clone_into(&mut report.state);
            report.reason = Some(ENGINE_CRASHED.to_owned());
        } else if Live::of(row.id).is_none() {
            "ending".clone_into(&mut report.state);
        }
        report.ended = None;
    } else {
        report.state.clone_from(&row.state);
        report.reason.clone_from(&row.end_reason);
        report.ended = row.ended_at_ns.map(|ns| stamp(at(ns)));
    }
    report
}

fn store_error(error: &store::JobsError) -> CommandError {
    CommandError::system("store-unreadable", error.to_string()).with_fix("teapot projects verify")
}

/// The crawl `id`, or the latest one; `running` only the running ones.
fn row_of(ctx: &impl JobsCtx, id: Option<u64>, running: bool) -> Result<JobRow, CommandError> {
    let dir: ProjectDir = existing(ctx)?;
    let conn = open::open_read(&dir).map_err(|e| {
        CommandError::system("store-unreadable", e.to_string()).with_fix("teapot projects verify")
    })?;
    if let Some(id) = id {
        return match store::get(&conn, id).map_err(|e| store_error(&e))? {
            Some(row) if row.kind == JOB_KIND => Ok(row),
            Some(row) => Err(CommandError::usage(
                "not-a-crawl",
                format!("job {id} is a {} job, not a crawl", clip(&row.kind)),
            )
            .with_fix("teapot jobs list --kind crawl")),
            None => Err(CommandError::usage("no-such-job", format!("no job {id}"))
                .with_fix("teapot jobs list --kind crawl")),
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
            "no crawl is running"
        } else {
            "no crawl has run in this project yet"
        };
        CommandError::usage("no-crawl", what)
            // bn-slr6: a fix runs as printed (it was a made-up seed URL).
            .with_fix("teapot crawl start --help")
    })
}

fn report_of(ctx: &impl JobsCtx, id: u64) -> Result<CrawlReport, CommandError> {
    let row = row_of(ctx, Some(id), false)?;
    Ok(shown(&row, ctx.live().as_ref(), &ctx.known_names()))
}

fn status(ctx: &impl JobsCtx, args: &CrawlStatusArgs) -> Result<Reply<CrawlReport>, CommandError> {
    let row = row_of(ctx, args.job, false)?;
    let report = shown(&row, ctx.live().as_ref(), &ctx.known_names());
    let mut reply = Reply::new(report.clone());
    if report.state == "interrupted" {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            ENGINE_CRASHED,
            "the engine that ran this crawl is gone; the numbers are those of its last write",
        ));
    }
    for note in logged_out::advice(&report) {
        reply = reply.advise(note);
    }
    for refused in &report.backend_refused {
        reply = reply.advise(crate::challenge::backend_refusal_advice(refused));
    }
    Ok(challenge_advice(ctx, row.id, reply).next_opt(report.sitemap))
}

// ---- stop -------------------------------------------------------------------------

async fn stop(ctx: &EngineCtx, args: CrawlStopArgs) -> Result<Reply<CrawlReport>, CommandError> {
    // bn-3mwa: with no id, the running crawl; with none running, the latest
    // one, so a crawl that ended just before the stop is the documented
    // no-op that says how it ended (it was `no-crawl`, exit 1). `no-crawl`
    // is left for a project where no crawl ever ran.
    let row = match args.job {
        Some(_) => row_of(ctx, args.job, false)?,
        None => row_of(ctx, None, true).or_else(|_| row_of(ctx, None, false))?,
    };
    let id = row.id;
    if row.state != JobState::Running.as_str() {
        let report = shown(&row, ctx.live().as_ref(), &ctx.known_names());
        let mut reply = Reply::new(report.clone()).advise(Advice::new(
            AdviceLevel::Info,
            "already-ended",
            format!(
                "crawl {id} already ended: {}; nothing to stop",
                report.state
            ),
        ));
        for refused in &report.backend_refused {
            reply = reply.advise(crate::challenge::backend_refusal_advice(refused));
        }
        return Ok(challenge_advice(ctx, id, reply).next_opt(report.sitemap));
    }
    let stopped = ctx.jobs.stop_job(JobId(id), "teapot crawl stop").is_some();
    let dir: ProjectDir = existing(ctx)?;
    let gone = match Cx::current() {
        Some(cx) if stopped => wait_end(&cx, &dir, id, STOP_WAIT_SECS).await,
        _ => ended(&dir, id),
    };
    let report = report_of(ctx, id)?;
    let mut reply = Reply::new(report.clone());
    if stopped && gone {
        let what = format!("crawl {id}");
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
                "crawl {id} was cut and has not ended after {STOP_WAIT_SECS} s; it ends after its \
                 request in flight"
            ),
        ));
    }
    for note in logged_out::advice(&report) {
        reply = reply.advise(note);
    }
    for refused in &report.backend_refused {
        reply = reply.advise(crate::challenge::backend_refusal_advice(refused));
    }
    Ok(challenge_advice(ctx, id, reply).next_opt(report.sitemap))
}

impl Handler<EngineCtx> for CrawlStart {
    fn run(
        ctx: &EngineCtx,
        args: CrawlStartArgs,
    ) -> impl Future<Output = Result<Reply<CrawlReport>, CommandError>> + Send {
        let checked = teapot_api::commands::requests::check_run_ref(
            args.run.as_deref(),
            args.job_reference.as_deref(),
        );
        async move {
            checked?;
            start(ctx, args).await
        }
    }

    /// bn-slr6 (lead items 6, 7): `--forms all` is level 2; its
    /// confirmation says what it will do and how much of it.
    fn confirm_detail(ctx: &EngineCtx, args: &CrawlStartArgs) -> Option<String> {
        let budget = || {
            ctx.jobs
                .budget(args.max_requests, args.max_time.map(Duration::from_secs))
                .max_requests
        };
        let mut parts = Vec::new();
        // bn-35go: the exact requests per method and origin, as the frontier
        // queues them, before anything is sent.
        if args.api_methods == Some(ApiMethods::All)
            && let Ok(Some(plan)) = api_prep(ctx, args)
            && let Ok(options) = options(ctx, args)
            && let Ok(report) = api_report(ctx, &plan, &options)
        {
            // When any of these fails, `prepare` refuses with the same
            // error after the prompt, and nothing is sent.
            parts.push(from_api::will_send(&report));
        }
        if args.forms == Some(FormsChoice::All) {
            parts.push(format!(
                "POST forms found on crawled pages are submitted with dummy values, up to the \
                 request budget of {}",
                budget()
            ));
        }
        if args.include_destructive {
            parts.push(format!(
                "links and forms that look state-changing (logout, delete, settings, password \
                 forms) are requested too, up to the request budget of {}; a logout link can end \
                 the session",
                budget()
            ));
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }
}

impl Handler<EngineCtx> for CrawlStop {
    fn run(
        ctx: &EngineCtx,
        args: CrawlStopArgs,
    ) -> impl Future<Output = Result<Reply<CrawlReport>, CommandError>> + Send {
        stop(ctx, args)
    }
}

impl Handler<EngineCtx> for CrawlStatus {
    fn run(
        ctx: &EngineCtx,
        args: CrawlStatusArgs,
    ) -> impl Future<Output = Result<Reply<CrawlReport>, CommandError>> + Send {
        std::future::ready(status(ctx, &args))
    }
}

impl Handler<Offline> for CrawlStatus {
    fn run(
        ctx: &Offline,
        args: CrawlStatusArgs,
    ) -> impl Future<Output = Result<Reply<CrawlReport>, CommandError>> + Send {
        std::future::ready(status(ctx, &args))
    }
}

// ---- logged out (bn-2ted) ---------------------------------------------------------

/// Whether a crawl can tell that its session's login no longer holds, and
/// what it says when it could not, or did.
///
/// The rule: a session is reported and marked logged out only when an
/// answer matches the session's own logged-out rule (`sessions set
/// --logged-out`, or the rule `sessions check --save` proposes) and no
/// login restores it. A redirect to a sign-in page on its own is weaker
/// evidence (a link to the sign-in page answers the same): with no rule it
/// is reported as a warning and nothing is marked.
pub(crate) mod logged_out {
    use teapot_api::commands::crawl::CrawlReport;
    use teapot_api::registry::{Advice, AdviceLevel, ArgClass, CommandLine};
    use teapot_core::session::SessionRef;

    use crate::sessions::Sessions;

    /// The session's rule judges every answer.
    pub(super) const RULE: &str = "rule";
    /// The session has no logged-out rule.
    pub const NOT_CONFIGURED: &str = "not-configured";
    /// No session, or `anon`: no login to lose.
    pub(super) const NO_SESSION: &str = "no-session";

    /// `CrawlReport::logged_out_detection` for a crawl as `session`.
    pub(super) fn detection(sessions: &Sessions, session: Option<&SessionRef>) -> &'static str {
        match session {
            Some(SessionRef::Named(name)) => {
                if sessions
                    .with(name, |s| s.logged_out.is_some())
                    .unwrap_or(false)
                {
                    RULE
                } else {
                    NOT_CONFIGURED
                }
            }
            Some(SessionRef::Anon) | None => NO_SESSION,
        }
    }

    /// The note a crawl as a session with no logged-out rule starts with.
    pub fn undetected(session: Option<&str>, detection: &str) -> Option<Advice> {
        let name = session.filter(|_| detection == NOT_CONFIGURED)?;
        let word = teapot_api::shell::word(name);
        Some(
            Advice::new(
                AdviceLevel::Info,
                "logged-out-not-detected",
                format!(
                    "session {name} has no logged-out rule, so this crawl cannot tell when its \
                     login stops holding (logged_out stays null); while the session is logged in, \
                     `teapot sessions check {word} --save` proposes a rule and saves it"
                ),
            )
            .with_command(CommandLine::with_classed(
                "teapot sessions check {} --save",
                &[(ArgClass::Filter, &name)],
            )),
        )
    }

    /// The command that logs `name` in again.
    pub(super) fn capture(name: &str) -> CommandLine {
        CommandLine::with_classed(
            "teapot sessions capture {} --wait --replace",
            &[(ArgClass::Filter, &name)],
        )
    }

    /// What an ended (or running) crawl says about its session's login:
    /// logged out by its rule, or sign-in redirects that no rule judged.
    pub(super) fn advice(report: &CrawlReport) -> Vec<Advice> {
        let mut out = Vec::new();
        let Some(name) = report.session.name.as_deref() else {
            return out;
        };
        if let Some(seen) = &report.logged_out
            && report.reason.as_deref() == Some("session-logged-out")
        {
            let flow = seen
                .flow
                .map_or_else(String::new, |f| format!(", flow {f}"));
            out.push(
                Advice::new(
                    AdviceLevel::Warn,
                    "session-logged-out",
                    format!(
                        "session {name}'s login no longer holds: {} answered logged out{flow} \
                         (rule {}); `teapot sessions list` shows it; log in again with `{}`",
                        super::clip(&seen.url),
                        super::clip(&seen.rule),
                        capture(name)
                    ),
                )
                .with_command(capture(name)),
            );
            return out;
        }
        if report.logged_out_detection.as_deref() == Some(NOT_CONFIGURED)
            && let Some(first) = report.login_redirects.first()
        {
            let flow = first
                .flow
                .map_or_else(String::new, |f| format!(", flow {f}"));
            out.push(
                Advice::new(
                    AdviceLevel::Warn,
                    "login-redirects-unjudged",
                    format!(
                        "answers as session {name} redirected to a sign-in page (the first: {} \
                         to {}{flow}); with no logged-out rule they were read as pages and the \
                         session was not marked logged out; if its login no longer holds, log in \
                         again with `{}`",
                        super::clip(&first.from),
                        super::clip(&first.location),
                        capture(name)
                    ),
                )
                .with_command(capture(name)),
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sitemap_command_names_the_first_seed_host() {
        assert_eq!(
            sitemap_command(&["http://127.0.0.1:8080/app/".to_owned()]),
            "teapot sitemap show 127.0.0.1"
        );
        assert_eq!(
            sitemap_command(&["http://[::1]:80/".to_owned()]),
            "teapot sitemap show ::1"
        );
        assert_eq!(sitemap_command(&[]), "teapot sitemap show");
    }

    #[test]
    fn a_seed_must_be_http_or_https() {
        assert!(seed_url("https://app.example.test/").is_ok());
        assert_eq!(
            seed_url("ftp://app.example.test/")
                .map(|_| ())
                .map_err(|e| e.reason().to_owned()),
            Err("bad-seed".to_owned())
        );
        assert!(seed_url("not a url").is_err());
    }

    /// bn-1bws5: a stored refusal whose way back to native was a runtime
    /// override's clear says, read with no engine, that the override ended,
    /// and offers no clear that would fail.
    #[test]
    fn a_stored_override_refusal_read_with_no_engine_says_the_override_ended() {
        let message = "the impersonate backend carries no request body; profile.example.test uses the impersonate backend on every port because a challenge switched it for this engine. To send it with native, run `teapot upstream override clear profile.example.test`; nothing falls back to native on its own";
        let mut report = crate::crawl::http::blank(
            SessionUsed {
                name: None,
                source: teapot_api::commands::sessions::SessionSource::Flag,
            },
            vec!["https://profile.example.test/".to_owned()],
            CrawlSettings {
                mode: "http".to_owned(),
                max_requests: 50,
                max_time_secs: 600,
                depth: 5,
                max_pages: 100,
                rate: None,
                forms: "all".to_owned(),
                robots: "list".to_owned(),
                include_destructive: false,
            },
            sitemap_command(&["https://profile.example.test/".to_owned()]),
        );
        report
            .backend_refused
            .push(teapot_api::commands::crawl::BackendRefused {
                host: "profile.example.test".to_owned(),
                reason: "backend-refused".to_owned(),
                count: 1,
                requests: Vec::new(),
                message: message.to_owned(),
                fix: Some(crate::challenge::override_clear_command(
                    "profile.example.test",
                )),
            });
        let row = JobRow {
            id: 3,
            kind: "crawl".to_owned(),
            state: JobState::Completed.as_str().to_owned(),
            instance: "previous-engine".to_owned(),
            started_at_ns: 0,
            ended_at_ns: Some(1),
            session: None,
            scope: serde_json::json!([]),
            settings: serde_json::json!({}),
            pass: None,
            max_requests: None,
            max_time_ns: None,
            counters: teapot_store::jobs::JobCounters::default(),
            end_reason: None,
            result: Some(serde_json::to_value(&report).expect("report")),
            reference: None,
            run: None,
            accounting: None,
            pass_path: None,
            charges: Vec::new(),
            charge_next: 0,
        };
        let shown = shown(&row, None, &Known::EMPTY);
        let refused = shown.backend_refused.first().expect("kept refusal");
        assert_eq!(refused.fix, None);
        assert!(refused.message.starts_with(&message[..40]), "{refused:?}");
        assert!(
            refused.message.ends_with(
                "Since then that runtime override ended when the engine that set it stopped, and no engine is running, so the host uses its configured backend"
            ),
            "{refused:?}"
        );
        let advice = crate::challenge::backend_refusal_advice(refused);
        assert_eq!(advice.command, None);
    }
}
