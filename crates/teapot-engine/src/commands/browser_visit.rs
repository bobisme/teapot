//! Handler of `browser visit` (bn-32o40, bn-34q2l). Types:
//! `teapot_api::commands::browser_visit`.
//!
//! Everything that can be checked is checked before a job exists: the URL
//! and its scope, the actions, the binding and the caps, the session, and
//! the browser (`browser-not-found`, approval, the CA, the flags). Then the
//! visit runs as a job ([`JOB_KIND`]) from a task of the engine's runtime:
//! the job sets its origin limit, opens its listener (bound to the session,
//! applied), runs `crate::crawl::browser::visit`, and ends with the report
//! as its stored result. The command waits for that report; the visit is
//! bounded by its `--timeout`, so the wait is too. A client that goes away
//! leaves the task to end the job.
//!
//! A visit that ran answers its report even when it failed (`state`
//! `failed`, `reason`, with a warning): the actions done, the flows and the
//! calls are the evidence either way.

use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::channel::oneshot;
use serde_json::json;
use teapot_api::commands::browser_visit::{
    BindingCall, BrowserVisit, BrowserVisitArgs, BrowserVisitCommand, DEFAULT_MAX_ARG_BYTES,
    DEFAULT_MAX_CALLS, DEFAULT_TIMEOUT_SECS, JOB_KIND, MAX_ACTIONS, MAX_BINDING, MAX_FLOWS,
    MAX_MAX_ARG_BYTES, MAX_MAX_CALLS, MAX_SELECTOR, MAX_TIMEOUT_SECS, MAX_WAIT_MS, OFF_ORIGIN,
    VisitBrowser, VisitCaps, VisitDialog,
};
use teapot_api::commands::crawl::{LISTED, RefusedSeen};
use teapot_api::registry::{
    Advice, AdviceLevel, ArgClass, CommandError, CommandLine, Failure as _, Handler, Reply, reason,
};
use teapot_core::discover::Url;
use teapot_core::flow::{Destination, Scheme};
use teapot_core::redact::RecordedUrl;
use teapot_store::project::ProjectDir;
use teapot_store::query::FlowReader;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::browser::{CrawlBrowser, crawl_browser};
use super::projects::existing;
use crate::browser::launch::{self, Purpose};
use crate::clock::{Clock as _, SharedClock};
use crate::crawl::browser::driver::DriverConfig;
use crate::crawl::browser::visit::{self, Action, VisitEnv, VisitOutcome, VisitPlan};
use crate::crawl::browser::{Chromium, OPEN_TIMEOUT};
use crate::crawl::http::host_in_scope;
use crate::engine::EngineCtx;
use crate::jobs::JobSpec;
use crate::jobs::listener::origin_of;
use crate::text::stamp;

/// Bytes of a value quoted in an error.
const CLIP: usize = 200;

/// How much longer than the visit's `--timeout` the job's time budget is:
/// the launch, the blank tab and the browser's end.
const JOB_SLACK: Duration = Duration::from_secs(90);

fn clip(text: &str) -> String {
    let recorded = teapot_api::registry::message_for_record(text);
    recorded
        .as_str()
        .chars()
        .take(CLIP)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn usage(reason: &'static str, message: impl Into<String>) -> CommandError {
    CommandError::usage(reason, message).with_fix("teapot browser visit --help")
}

/// The scheme, host and port of `url`, as a destination of the listener.
fn origin_of_url(url: &Url) -> Option<Destination> {
    let scheme = match url.scheme() {
        "http" => Scheme::Http,
        "https" => Scheme::Https,
        _ => return None,
    };
    let host = url.host_str()?;
    let port = url.port_or_known_default()?;
    Destination::of_authority(format!("{host}:{port}").as_bytes(), scheme)
}

fn origin_text(origin: &Destination) -> String {
    let host = if origin.host.contains(':') {
        format!("[{}]", origin.host)
    } else {
        origin.host.clone()
    };
    let default = match origin.scheme {
        Scheme::Http => Some(80),
        Scheme::Https => Some(443),
        _ => None,
    };
    // As a browser serializes an origin, so a call's origin compares equal.
    if Some(origin.port) == default {
        format!("{}://{host}", origin.scheme.as_str())
    } else {
        format!("{}://{host}:{}", origin.scheme.as_str(), origin.port)
    }
}

/// One `--action` (module docs of the types).
fn parse_action(text: &str, origin: &Destination) -> Result<Action, CommandError> {
    let Some((kind, value)) = text.split_once('=') else {
        return Err(usage(
            "bad-action",
            format!(
                "`{}` is not an action: give click=SELECTOR, wait=MS or navigate=URL",
                clip(text)
            ),
        ));
    };
    match kind {
        "click" => {
            if value.is_empty() || value.len() > MAX_SELECTOR || value.chars().any(char::is_control)
            {
                return Err(usage(
                    "bad-action",
                    format!(
                        "a click's selector is 1 to {MAX_SELECTOR} bytes with no control \
                         characters, not {} bytes",
                        value.len()
                    ),
                ));
            }
            Ok(Action::Click(value.to_owned()))
        }
        "wait" => match value.parse::<u64>() {
            Ok(ms) if (1..=MAX_WAIT_MS).contains(&ms) => {
                Ok(Action::Wait(Duration::from_millis(ms)))
            }
            _ => Err(usage(
                "bad-action",
                format!(
                    "a wait is 1 to {MAX_WAIT_MS} milliseconds, not `{}`",
                    clip(value)
                ),
            )),
        },
        "navigate" => {
            let url = Url::parse(value)
                .map_err(|e| usage("bad-action", format!("`{}` is not a URL: {e}", clip(value))))?;
            if origin_of_url(&url).as_ref() != Some(origin) {
                return Err(usage(
                    "action-off-origin",
                    format!(
                        "navigate={} is outside the visit's origin {}; the browser could not \
                         reach it",
                        clip(value),
                        origin_text(origin)
                    ),
                ));
            }
            Ok(Action::Navigate(url))
        }
        _ => Err(usage(
            "bad-action",
            format!(
                "`{}` is not an action: give click=SELECTOR, wait=MS or navigate=URL",
                clip(kind)
            ),
        )),
    }
}

/// A binding name: a JavaScript identifier of ASCII letters, digits, `_`
/// and `$`, not starting with a digit, at most [`MAX_BINDING`] bytes.
fn check_binding(name: &str) -> Result<(), CommandError> {
    let ok = !name.is_empty()
        && name.len() <= MAX_BINDING
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
    if ok {
        Ok(())
    } else {
        Err(usage(
            "bad-binding",
            format!(
                "`{}` is not a binding name: ASCII letters, digits, _ and $, not starting with a \
                 digit, at most {MAX_BINDING} bytes",
                clip(name)
            ),
        ))
    }
}

fn bounded(value: Option<u64>, default: u64, max: u64, flag: &str) -> Result<u64, CommandError> {
    let value = value.unwrap_or(default);
    if (1..=max).contains(&value) {
        Ok(value)
    } else {
        Err(usage(
            "bad-option",
            format!("{flag} must be 1 to {max}, not {value}"),
        ))
    }
}

/// Everything decided before a job exists.
struct Prepared {
    url: Url,
    origin: Destination,
    plan: VisitPlan,
    setup: CrawlBrowser,
    session: super::session_flag::Chosen,
    timeout: Duration,
    dir: ProjectDir,
}

#[allow(
    clippy::too_many_lines,
    reason = "every check of the command line in the order the help gives them"
)]
fn prepare(ctx: &EngineCtx, args: &BrowserVisitArgs) -> Result<Prepared, CommandError> {
    let url = Url::parse(&args.url).map_err(|e| {
        usage(
            "bad-url",
            format!("`{}` is not a URL: {e}", clip(&args.url)),
        )
    })?;
    let Some(origin) = origin_of_url(&url) else {
        return Err(usage(
            "bad-url",
            format!(
                "`{}`: a visit starts from an http:// or https:// URL",
                clip(&args.url)
            ),
        ));
    };
    if args.action.len() > MAX_ACTIONS {
        return Err(usage(
            "too-many-actions",
            format!(
                "a visit takes at most {MAX_ACTIONS} actions after its first page, not {}",
                args.action.len()
            ),
        ));
    }
    let mut actions = vec![Action::Navigate(url.clone())];
    for text in &args.action {
        actions.push(parse_action(text, &origin)?);
    }
    if let Some(name) = &args.binding {
        check_binding(name)?;
    }
    let max_calls = bounded(
        args.max_calls,
        DEFAULT_MAX_CALLS,
        MAX_MAX_CALLS,
        "--max-calls",
    )?;
    let max_arg_bytes = bounded(
        args.max_arg_bytes,
        DEFAULT_MAX_ARG_BYTES,
        MAX_MAX_ARG_BYTES,
        "--max-arg-bytes",
    )?;
    let timeout = bounded(
        args.timeout,
        DEFAULT_TIMEOUT_SECS,
        MAX_TIMEOUT_SECS,
        "--timeout",
    )?;
    if let Some(call) = &args.call {
        if args.binding.is_none() {
            return Err(usage(
                "call-without-binding",
                "--call calls the sentinel binding: give --binding NAME too",
            ));
        }
        if call.len() as u64 > max_arg_bytes {
            return Err(usage(
                "bad-option",
                format!(
                    "--call is {} bytes, over --max-arg-bytes {max_arg_bytes}: its report would \
                     be cut",
                    call.len()
                ),
            ));
        }
    }
    if !host_in_scope(&ctx.scope, &url) {
        let host = url.host_str().unwrap_or_default();
        let host = host.trim_start_matches('[').trim_end_matches(']');
        return Err(CommandError::refused(
            "out-of-scope",
            format!(
                "{} is not in scope, so the visit would send nothing; nothing was sent; adding \
                 it to the scope (the fix) is right only if {} belongs to the engagement",
                clip(host),
                clip(host)
            ),
        )
        .with_fix(CommandLine::with_classed(
            "teapot scope add {}",
            &[(ArgClass::Filter, &host)],
        )));
    }
    let session =
        super::session_flag::choose(ctx.sessions.sessions(), args.session.as_deref(), false)?;
    let setup = crawl_browser(ctx, true)?;
    launch::launch_args(
        Path::new("/"),
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &setup.spki_pin,
        true,
        &setup.config_args,
        None,
        Purpose::Crawl,
    )
    .map_err(|e| {
        CommandError::usage("browser-args-refused", e.to_string())
            .with_fix("teapot config get browser.args")
    })?;
    let dir = existing(ctx)?;
    let timeout = Duration::from_secs(timeout);
    let driver = DriverConfig {
        load_timeout: DriverConfig::default().load_timeout.min(timeout),
        ..DriverConfig::default()
    };
    Ok(Prepared {
        url,
        origin,
        plan: VisitPlan {
            actions,
            binding: args.binding.clone(),
            call: args.call.clone(),
            max_calls: usize::try_from(max_calls).unwrap_or(usize::MAX),
            max_arg_bytes: usize::try_from(max_arg_bytes).unwrap_or(usize::MAX),
            timeout,
            open_timeout: OPEN_TIMEOUT,
            driver,
        },
        setup,
        session,
        timeout,
        dir,
    })
}

fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).unwrap_or_else(|_| stamp(at))
}

/// The report from the outcome and the job's numbers.
fn report(
    base: BrowserVisit,
    outcome: VisitOutcome,
    job: &crate::jobs::JobRef,
    flows: Result<(Vec<u64>, u64), String>,
) -> (BrowserVisit, Option<String>) {
    let mut r = base;
    r.actions = outcome.actions;
    r.verifier_call = outcome.verifier;
    let mut caps = VisitCaps {
        max_calls: r.caps.max_calls,
        max_arg_bytes: r.caps.max_arg_bytes,
        ..VisitCaps::default()
    };
    if let Some(watch) = &outcome.watch {
        r.calls = watch
            .calls()
            .iter()
            .map(|c| BindingCall {
                seq: c.seq,
                arg: c.arg.clone(),
                arg_bytes: c.arg_bytes,
                arg_cut: c.arg_cut,
                world: c.world.to_owned(),
                origin: c.origin.clone(),
                frame_url: c
                    .frame_url
                    .as_deref()
                    .map(|u| RecordedUrl::record(u).into_string()),
                top: c.top,
                at: rfc3339(c.at),
                at_ms: u64::try_from(c.after.as_millis()).unwrap_or(u64::MAX),
            })
            .collect();
        r.calls_total = watch.calls_total();
        r.dialogs = watch
            .dialogs()
            .iter()
            .map(|d| VisitDialog {
                kind: d.kind.clone(),
                message: d.message.clone(),
                url: RecordedUrl::record(&d.url).into_string(),
                at: rfc3339(d.at),
            })
            .collect();
        r.dialogs_total = watch.dialogs_total();
        caps.calls_dropped = watch.calls_dropped();
        caps.args_cut = watch.args_cut();
        caps.dialogs_dropped = watch.dialogs_total().saturating_sub(r.dialogs.len() as u64);
    }
    let counters = job.counters();
    let (by_reason, listed) = job.refusals();
    r.requests = counters.sent;
    r.own_traffic = counters.own_traffic_refused;
    r.refused_total = counters.refused;
    r.off_origin = by_reason
        .iter()
        .find(|(reason, _)| reason == OFF_ORIGIN)
        .map_or(0, |(_, n)| *n);
    r.refused = listed
        .iter()
        .take(LISTED)
        .map(|x| RefusedSeen {
            reason: x.reason.clone(),
            what: x.what.clone(),
        })
        .collect();
    let mut flows_error = None;
    match flows {
        Ok((ids, total)) => {
            caps.flows_dropped = total.saturating_sub(ids.len() as u64);
            r.flows = ids;
            r.flows_total = total;
        }
        Err(e) => flows_error = Some(e),
    }
    caps.reached = caps.calls_dropped > 0
        || caps.args_cut > 0
        || caps.dialogs_dropped > 0
        || caps.flows_dropped > 0;
    r.caps = caps;
    r.browser.sandbox = outcome.sandbox;
    r.browser.cleaned_up = Some(outcome.cleaned_up);
    if let Some(failure) = outcome.failure {
        r.reason = Some(failure.reason);
        r.message = Some(failure.message);
    }
    (r, flows_error)
}

/// Runs the visit's job from a task of the engine (module docs); its
/// report.
#[allow(
    clippy::too_many_lines,
    reason = "the job's life in order: start, listener, visit, flows, end"
)]
async fn run(ctx: &EngineCtx, args: BrowserVisitArgs) -> Result<Reply<BrowserVisit>, CommandError> {
    let prepared = prepare(ctx, &args)?;
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "browser visit has no runtime context")
    })?;
    let Prepared {
        url,
        origin,
        plan,
        setup,
        session,
        timeout,
        dir,
    } = prepared;
    let budget = ctx.jobs.budget(None, Some(timeout + JOB_SLACK));
    let mut spec = JobSpec::new(
        JOB_KIND,
        json!({
            "url": RecordedUrl::record(url.as_str()).into_string(),
            "origin": origin_text(&origin),
            "actions": plan.actions.len().saturating_sub(1),
            "binding": plan.binding,
            "timeout_secs": timeout.as_secs(),
        }),
    )
    .max_requests(budget.max_requests)
    .max_time(budget.max_time);
    if let Some(s) = &session.reference {
        spec = spec.session(s.as_str());
    }
    if let Some(reference) = &args.job_reference {
        spec = spec.reference(ctx.project_id.to_string(), reference);
    }
    if let Some(run) = &args.run {
        spec = spec.run(run);
    }
    let base = BrowserVisit {
        state: "running".to_owned(),
        url: RecordedUrl::record(url.as_str()).into_string(),
        origin: origin_text(&origin),
        session: Some(session.used.clone()),
        binding: plan.binding.clone(),
        caps: VisitCaps {
            max_calls: plan.max_calls as u64,
            max_arg_bytes: plan.max_arg_bytes as u64,
            ..VisitCaps::default()
        },
        browser: VisitBrowser {
            executable: setup.found.executable.display().to_string(),
            found_by: setup.found.found_by.as_str().to_owned(),
            ..VisitBrowser::default()
        },
        ..BrowserVisit::default()
    };
    let (tx, mut rx) = oneshot::channel::<Result<(BrowserVisit, Vec<Advice>), CommandError>>();
    let jobs = ctx.jobs.clone();
    let sender = ctx.sessions.clone();
    let clock: SharedClock = ctx.clock.clone();
    let listeners = Arc::clone(&ctx.browser);
    ctx.tasks
        .0
        .try_spawn_with_cx(move |cx| async move {
            let job = match jobs.start(&cx, spec).await {
                Ok(job) => job,
                Err(e) => {
                    let error = CommandError::new(e.class(), e.reason(), e.to_string())
                        .with_failure_fix(&e);
                    let _ = tx.send_blocking(Err(error));
                    return;
                }
            };
            let jr = job.job_ref();
            let mut cookies_withheld = 0;
            let mut base = base;
            base.job = Some(jr.id().0);
            base.started = Some(rfc3339(clock.now_utc()));
            // The origin limit holds before the listener accepts anything.
            jr.set_origin_limit(origin.clone());
            let outcome =
                match listeners.open_job(&jr, origin_of(jr.kind()), Some(sender.sessions())) {
                    Ok(listener) => {
                        if let Some(gate) = listener.sandbox_gate().cloned() {
                            let CrawlBrowser {
                                found,
                                config_args,
                                spki_pin,
                                cache,
                                extra_env,
                            } = setup;
                            let launcher = Box::new(Chromium {
                                executable: found.executable,
                                found_by: found.found_by,
                                cache,
                                spki_pin,
                                headless: true,
                                config_args,
                                extra_env,
                                clock: clock.clone(),
                            });
                            let env = VisitEnv {
                                proxy: listener.addr(),
                                gate,
                                clock: clock.clone(),
                            };
                            let outcome =
                                Box::pin(visit::run_in_job(&cx, env, &jr, plan, launcher)).await;
                            cookies_withheld = listener.cookies_withheld();
                            drop(listener);
                            outcome
                        } else {
                            VisitOutcome {
                                failure: Some(crate::crawl::http::CrawlFailure {
                                    reason: "browser-listener".to_owned(),
                                    message: "the job's proxy listener has no sandbox gate"
                                        .to_owned(),
                                }),
                                cleaned_up: true,
                                ..VisitOutcome::default()
                            }
                        }
                    }
                    Err(e) => VisitOutcome {
                        failure: Some(crate::crawl::http::CrawlFailure {
                            reason: "browser-listener".to_owned(),
                            message: format!(
                                "cannot open the job's proxy listener for the browser: {e}"
                            ),
                        }),
                        cleaned_up: true,
                        ..VisitOutcome::default()
                    },
                };
            // Every flow of the visit is written before it is listed.
            sender.committed().await;
            let id = jr.id().0;
            let flows = FlowReader::open(&dir)
                .map_err(|e| e.to_string())
                .and_then(|r| r.flow_ids_of_job(id, MAX_FLOWS).map_err(|e| e.to_string()));
            let (mut report, flows_error) = report(base, outcome, &jr, flows);
            report.cookies_withheld = cookies_withheld;
            report.ended = Some(rfc3339(clock.now_utc()));
            report.state = jr.ending().map_or_else(
                || {
                    if report.reason.is_some() {
                        "failed"
                    } else {
                        "completed"
                    }
                    .to_owned()
                },
                |s| s.as_str().to_owned(),
            );
            let mut advice = Vec::new();
            if let Some(e) = flows_error {
                advice.push(Advice::new(
                    AdviceLevel::Warn,
                    "flows-unreadable",
                    format!("the visit's flows could not be listed: {}", clip(&e)),
                ));
            }
            if let (Some(reason), Some(message)) = (&report.reason, &report.message) {
                advice.push(Advice::new(
                    AdviceLevel::Warn,
                    "visit-failed",
                    format!("the visit did not run to its end: {message} ({reason})"),
                ));
            }
            let stored = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
            let _ = match (&report.reason, &report.message) {
                (Some(reason), Some(message)) => job.fail(reason, message, stored),
                _ => job.finish(stored),
            };
            let _ = tx.send_blocking(Ok((report, advice)));
        })
        .map_err(|e| {
            CommandError::system(
                reason::INTERNAL,
                format!("the visit could not be started on the engine's runtime: {e}"),
            )
        })?;
    let (report, advice) = rx.recv(&cx).await.unwrap_or_else(|_| {
        Err(CommandError::system(
            reason::INTERNAL,
            "the visit's task ended before it reported",
        ))
    })?;
    let mut reply = Reply::new(report);
    for note in advice {
        reply = reply.advise(note);
    }
    Ok(reply)
}

impl Handler<EngineCtx> for BrowserVisitCommand {
    fn run(
        ctx: &EngineCtx,
        args: BrowserVisitArgs,
    ) -> impl Future<Output = Result<Reply<BrowserVisit>, CommandError>> + Send {
        let checked = teapot_api::commands::requests::check_run_ref(
            args.run.as_deref(),
            args.job_reference.as_deref(),
        );
        async move {
            checked?;
            run(ctx, args).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin() -> Destination {
        origin_of_url(&Url::parse("http://127.0.0.1:8080/board/1").expect("url")).expect("origin")
    }

    #[test]
    fn actions_parse_within_their_bounds() {
        let o = origin();
        assert_eq!(
            parse_action("click=#show-post", &o).expect("click"),
            Action::Click("#show-post".to_owned())
        );
        assert_eq!(
            parse_action("click=a[href=x]", &o).expect("a selector with ="),
            Action::Click("a[href=x]".to_owned())
        );
        assert_eq!(
            parse_action("wait=5000", &o).expect("wait"),
            Action::Wait(Duration::from_millis(5000))
        );
        for bad in [
            "wait=0",
            "wait=5001",
            "wait=x",
            "click=",
            "type=x",
            "click",
            "navigate=http://127.0.0.1:8081/",
            "navigate=https://127.0.0.1:8080/",
        ] {
            assert!(parse_action(bad, &o).is_err(), "{bad}");
        }
        let long = format!("click={}", "a".repeat(MAX_SELECTOR + 1));
        assert!(parse_action(&long, &o).is_err());
        let ok = format!("click={}", "a".repeat(MAX_SELECTOR));
        assert!(parse_action(&ok, &o).is_ok());
        assert!(matches!(
            parse_action("navigate=http://127.0.0.1:8080/other", &o),
            Ok(Action::Navigate(_))
        ));
    }

    #[test]
    fn a_binding_name_is_an_identifier() {
        for good in ["s1", "_x", "$t", "scourge_sentinel_3f"] {
            assert!(check_binding(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "1s",
            "a-b",
            "a b",
            "a.b",
            "é",
            &"a".repeat(MAX_BINDING + 1),
        ] {
            assert!(check_binding(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_default_port_is_the_same_origin() {
        let a = origin_of_url(&Url::parse("https://Example.test/").expect("url"));
        let b = origin_of_url(&Url::parse("https://example.test:443/x").expect("url"));
        assert_eq!(a, b);
        assert!(a.is_some());
        assert_eq!(origin_text(&a.expect("origin")), "https://example.test");
    }
}
