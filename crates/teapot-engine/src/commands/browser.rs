//! `browser` handler, and doctor's `browser` and `browser-sandbox` checks.
//!
//! The engine starts the browser (plan 9.1: so that under enforcement it is
//! inside the sandbox): it picks the executable, makes the throwaway
//! profile, opens the session's own proxy listener (bn-2bfz,
//! `browser::listener`), builds the flags from that listener and the CA, and
//! runs a [`Session`], serving the listener in the same task until the
//! browser is gone; then the listener is closed. The command streams the launch and returns when the browser
//! is gone and its profile removed. A cancelled command (the client went
//! away, the engine is stopping) ends the browser.
//!
//! The browser's sandbox is never turned off: when it cannot start, or a
//! renderer runs without its seccomp filter, the command fails with the fix
//! (`browser-sandbox-unavailable`, `browser-sandbox-off`). There is no
//! `--unsafe-no-sandbox` in M1.
//!
//! Owner: bn-1a5.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use asupersync::Cx;
use asupersync::time::sleep;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest as _, Sha256};
use teapot_api::commands::browser::{
    Browser, BrowserArgs, BrowserClosed, BrowserLaunched, SandboxReport,
};
use teapot_api::commands::doctor::CheckStatus;
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Items, Reply, StreamHandler, reason,
};
use teapot_core::dirs::{self, Env};
use teapot_core::session::Secret;
use teapot_store::config::Config;
use teapot_store::config::browser::Browser as BrowserConfig;

use super::doctor::{Check, DoctorCx, Outcome, ProbeLimits};
use crate::browser::approval;
use crate::browser::discover::{self, Found, NOT_FOUND_FIX};
use crate::browser::launch::{
    self, LaunchError, LaunchSpec, Purpose, Session, SessionEvent, SessionSpec,
};
use crate::browser::listener::SessionListener;
use crate::browser::profile::{self, Profile};
use crate::browser::sandbox::{SANDBOX_FIX, sandbox_off_fix};
use crate::clock::{SharedClock, SystemClock};
use crate::engine::EngineCtx;

/// How often the handler looks at its session.
const POLL: Duration = Duration::from_millis(50);

/// The fix for a refused `browser.path`/`browser.args`.
pub const APPROVE_FIX: &str =
    "teapot browser --approve-config (at a terminal: it asks you to type 'browser')";

/// No browser was found: doctor's warning and the browser crawl's
/// `browser-not-found` (exit 2) say this.
pub const NO_BROWSER: &str = "no Chromium, Chrome, Brave or Edge found; teapot browser and the browser crawl cannot run (HTTP mode works)";

fn capture_window_advice() -> Advice {
    Advice::new(
        AdviceLevel::Warn,
        "browser-clearance-capture-window",
        format!(
            "manual browser clearance capture is available for at most {} seconds from private listener creation; {}",
            crate::clearance::capture::CAPABILITY_LIFETIME.as_secs(),
            crate::clearance::capture::REARM_INSTRUCTION
        ),
    )
    .with_command("teapot browser")
}

/// What the browser crawl (bn-11yf) launches with: the same choice of
/// executable, approval, CA pin and profile directory as `teapot browser`.
#[derive(Debug)]
pub struct CrawlBrowser {
    /// The browser.
    pub found: Found,
    /// The approved `browser.args`.
    pub config_args: Vec<String>,
    /// The CA pin.
    pub spki_pin: String,
    /// Where throwaway profiles go (stale ones were swept).
    pub cache: PathBuf,
    /// `XAUTHORITY` for a headed browser.
    pub extra_env: Vec<(String, PathBuf)>,
}

/// The browser for a crawl (module docs of `crate::crawl::browser`):
/// `browser-not-found` (exit 2, [`NO_BROWSER`]) when there is none.
///
/// # Errors
///
/// The [`CommandError`] the crawl refuses with; nothing was launched.
pub fn crawl_browser(ctx: &EngineCtx, headless: bool) -> Result<CrawlBrowser, CommandError> {
    let env = process_env();
    let config = Config::load(&ctx.project.config_path())
        .and_then(|c| c.section::<BrowserConfig>())
        .map_err(|e| {
            CommandError::usage("config-invalid", e.to_string()).with_fix("teapot config list")
        })?;
    let found = match executable(&env, &config) {
        Ok(found) => found,
        Err(e) if e.reason() == "browser-not-found" => {
            return Err(system("browser-not-found", NO_BROWSER, NOT_FOUND_FIX));
        }
        Err(e) => return Err(e),
    };
    approved(ctx, &env, &config, &BrowserArgs::default())?;
    check_display(&env, headless, ctx.enforced)?;
    let minter = ctx.minter.get().ok_or_else(|| {
        system(
            "ca-unavailable",
            "the engine runs without a CA, so the browser could not trust it",
            "teapot ca show",
        )
    })?;
    let spki_pin = spki_pin(&minter.authority().spki_der());
    let cache = dirs::cache_dir(&env).map_err(|e| {
        system(
            "cache-dir-unknown",
            e.to_string(),
            "set HOME or XDG_CACHE_HOME",
        )
    })?;
    let swept = profile::sweep(&cache);
    if !swept.is_empty() {
        tracing::info!(count = swept.len(), "removed stale browser profiles");
    }
    let mut extra_env = Vec::new();
    if !headless
        && env.get("XAUTHORITY").is_none()
        && let Some(home) = env.get("HOME").map(PathBuf::from)
        && home.join(".Xauthority").is_file()
    {
        extra_env.push(("XAUTHORITY".to_owned(), home.join(".Xauthority")));
    }
    Ok(CrawlBrowser {
        found,
        config_args: config.args,
        spki_pin,
        cache,
        extra_env,
    })
}

/// The base64 SHA-256 of a DER `SubjectPublicKeyInfo`: what
/// `--ignore-certificate-errors-spki-list` takes.
#[must_use]
pub fn spki_pin(spki_der: &[u8]) -> String {
    STANDARD.encode(Sha256::digest(spki_der))
}

fn process_env() -> Env {
    std::env::vars_os().collect()
}

fn system(reason: &'static str, message: impl Into<String>, fix: &str) -> CommandError {
    CommandError::system(reason, message).with_fix(fix)
}

/// The browser to start: `browser.path` when set, else discovery.
fn executable(env: &Env, config: &BrowserConfig) -> Result<Found, CommandError> {
    if let Some(path) = &config.path {
        return discover::configured(Path::new(path)).map_err(|e| {
            CommandError::usage("browser-path-invalid", e.to_string())
                .with_fix("teapot config set browser.path /path/to/chrome, or teapot config unset browser.path")
        });
    }
    discover::discover(env).ok_or_else(|| {
        system(
            "browser-not-found",
            "no Chromium, Chrome, Brave or Edge was found (PATH, then ~/.cache/ms-playwright)",
            NOT_FOUND_FIX,
        )
    })
}

/// Whether this engine can discover the configured Chromium executable.
///
/// Missing Chromium leaves challenge handling in its ordinary blocked-host
/// path instead of installing a solver that would stop the host on first use.
#[must_use]
pub fn clearance_solver_available(ctx: &EngineCtx) -> bool {
    let Ok(config) = Config::load(&ctx.project.config_path())
        .and_then(|config| config.section::<BrowserConfig>())
    else {
        return false;
    };
    executable(&process_env(), &config).is_ok()
}

fn check_url(args: &BrowserArgs) -> Result<(), CommandError> {
    if args.headless && args.url.is_none() {
        return Err(CommandError::usage(
            "headless-needs-url",
            "a headless browser has no window: give the page to load",
        )
        .with_fix("teapot browser --headless https://example.com"));
    }
    if let Some(url) = &args.url
        && !(url.starts_with("http://") || url.starts_with("https://") || url == "about:blank")
    {
        return Err(CommandError::usage(
            "invalid-url",
            format!("{url:?} is not an http:// or https:// URL"),
        )
        .with_fix("teapot browser https://example.com"));
    }
    if args.timeout == 0 {
        return Err(
            CommandError::usage("invalid-timeout", "--timeout must be at least 1 second")
                .with_fix("teapot browser --headless --timeout 30 URL"),
        );
    }
    Ok(())
}

/// `browser.path`/`browser.args` are used only once approved (plan 13).
/// Returns advice when this call recorded the approval.
fn approved(
    ctx: &EngineCtx,
    env: &Env,
    config: &BrowserConfig,
    args: &BrowserArgs,
) -> Result<Option<Advice>, CommandError> {
    if !config.is_set() {
        return Ok(args.approve_config.then(|| {
            Advice::new(
                AdviceLevel::Info,
                "nothing-to-approve",
                "browser.path and browser.args are not set; there was nothing to approve",
            )
        }));
    }
    let state = dirs::state_dir(env).map_err(|e| {
        system(
            "state-dir-unknown",
            e.to_string(),
            "set HOME or XDG_STATE_HOME",
        )
    })?;
    let project = ctx.project_id.to_string();
    if args.approve_config {
        approval::approve(&state, &project, config).map_err(|e| {
            system(
                "approval-not-saved",
                format!("cannot record the approval: {e}"),
                "teapot doctor",
            )
        })?;
        return Ok(Some(Advice::new(
            AdviceLevel::Info,
            "browser-config-approved",
            format!(
                "approved for this project: browser.path {}, browser.args {:?}",
                config.path.as_deref().unwrap_or("(discovery)"),
                config.args
            ),
        )));
    }
    if approval::is_approved(&state, &project, config) {
        Ok(None)
    } else {
        Err(CommandError::refused(
            "browser-config-not-approved",
            format!(
                "this project's config.toml sets browser.path {} and browser.args {:?}, which choose the program teapot runs; they are used only once you approve them",
                config.path.as_deref().unwrap_or("(unset)"),
                config.args
            ),
        )
        .with_fix(APPROVE_FIX))
    }
}

/// A headed browser needs a display in the engine's environment.
///
/// Under enforcement a headed browser is refused whatever the variables say:
/// playpen keeps the environment, so `DISPLAY` is still set inside, but
/// without `--display` (bn-wzw: the launcher passes none yet) the display
/// socket is not reachable from the sandbox and the browser would fail to
/// start instead of being refused with the fix (bn-3mn).
fn check_display(env: &Env, headless: bool, enforced: bool) -> Result<(), CommandError> {
    if headless
        || (!enforced && (env.get("DISPLAY").is_some() || env.get("WAYLAND_DISPLAY").is_some()))
    {
        return Ok(());
    }
    let why = if enforced {
        "the engine runs under playpen without the display socket"
    } else {
        "the engine has no DISPLAY or WAYLAND_DISPLAY"
    };
    Err(CommandError::usage(
        "no-display",
        format!("a browser window needs a display, and {why}"),
    )
    .with_fix("teapot browser --headless URL"))
}

/// Everything up to a running [`Session`] and its listener.
#[allow(
    clippy::too_many_lines,
    reason = "browser approval, listener arming and launch setup are one fail-closed operation"
)]
fn prepare(
    ctx: &EngineCtx,
    args: &BrowserArgs,
) -> Result<(Session, SessionListener, Vec<Advice>), CommandError> {
    check_url(args)?;
    let env = process_env();
    let config = Config::load(&ctx.project.config_path())
        .and_then(|c| c.section::<BrowserConfig>())
        .map_err(|e| {
            CommandError::usage("config-invalid", e.to_string()).with_fix("teapot config list")
        })?;
    let mut advice: Vec<Advice> = approved(ctx, &env, &config, args)?.into_iter().collect();
    let found = executable(&env, &config)?;
    check_display(&env, args.headless, ctx.enforced)?;
    let minter = ctx.minter.get().ok_or_else(|| {
        system(
            "ca-unavailable",
            "the engine runs without a CA, so the browser could not trust it",
            "teapot ca show",
        )
    })?;
    let pin = spki_pin(&minter.authority().spki_der());
    let cache = dirs::cache_dir(&env).map_err(|e| {
        system(
            "cache-dir-unknown",
            e.to_string(),
            "set HOME or XDG_CACHE_HOME",
        )
    })?;
    let swept = profile::sweep(&cache);
    if !swept.is_empty() {
        tracing::info!(count = swept.len(), "removed stale browser profiles");
    }
    let profile = Profile::create(&cache).map_err(|e| {
        system(
            "browser-profile",
            format!(
                "cannot make the browser profile under {}: {e}",
                cache.display()
            ),
            "teapot doctor",
        )
    })?;
    // bn-2bfz: the session's own listener.
    let listener = ctx.browser.open(config.refuse_own_traffic).map_err(|e| {
        system(
            "browser-listener",
            format!("cannot open a proxy listener for the browser: {e}"),
            "teapot doctor",
        )
    })?;
    if listener.capture_capability().is_some() {
        advice.push(capture_window_advice());
    }
    // Both headed and headless sessions navigate over CDP only after their
    // private proxy capability is installed. No target URL is allowed on the
    // process command line, where Chromium could fetch it first.
    let start_url = None;
    // Checked here for the usage error; the launch builds the same list.
    launch::launch_args(
        &profile.user_data_dir(),
        listener.addr(),
        &pin,
        args.headless,
        &config.args,
        start_url.as_deref(),
        Purpose::Browse,
    )
    .map_err(|e| {
        CommandError::usage("browser-args-refused", e.to_string())
            .with_fix("teapot config get browser.args")
    })?;
    let mut extra_env = Vec::new();
    if !args.headless
        && env.get("XAUTHORITY").is_none()
        && let Some(home) = env.get("HOME").map(PathBuf::from)
        && home.join(".Xauthority").is_file()
    {
        // The profile's HOME would hide the X cookie.
        extra_env.push(("XAUTHORITY".to_owned(), home.join(".Xauthority")));
    }
    if found.found_by == discover::FoundBy::Playwright {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "playwright-browser",
            format!(
                "using Playwright's Chromium at {}",
                found.executable.display()
            ),
        ));
    }
    let session = Session::start(SessionSpec {
        launch: LaunchSpec {
            executable: found.executable,
            found_by: found.found_by,
            profile,
            proxy: listener.addr(),
            spki_pin: pin,
            headless: args.headless,
            config_args: config.args,
            start_url,
            purpose: Purpose::Browse,
            extra_env,
            clock: ctx.clock.clone(),
        },
        url: args.url.clone(),
        timeout: Duration::from_secs(args.timeout),
        capture_capability: listener
            .capture_capability()
            .map(|capability| Secret::new(capability.header_value())),
        keep_open: false,
    });
    Ok((session, listener, advice))
}

/// A failed session as the command's error.
fn launch_error(error: &LaunchError, removed: bool) -> CommandError {
    let mut message = error.to_string();
    if !removed {
        message.push_str("; the profile directory could not be removed");
    }
    match error {
        LaunchError::SandboxUnavailable { .. } => {
            system("browser-sandbox-unavailable", message, SANDBOX_FIX)
        }
        LaunchError::SandboxOff { report, .. } => {
            system("browser-sandbox-off", message, sandbox_off_fix(report))
        }
        LaunchError::Spawn { .. } => system("browser-start-failed", message, "teapot doctor"),
        LaunchError::Exited { .. } => system("browser-exited", message, "teapot doctor"),
        LaunchError::Cdp(_) => system("browser-devtools", message, "teapot doctor"),
    }
}

fn finish(
    result: Result<BrowserClosed, (LaunchError, bool)>,
    advice: Vec<Advice>,
) -> Result<Reply<BrowserClosed>, CommandError> {
    let closed = result.map_err(|(e, removed)| launch_error(&e, removed))?;
    let refused = closed.refused_own_traffic;
    if let Some(error) = closed.page.as_ref().and_then(|p| p.error.clone()) {
        let url = closed.page.as_ref().map_or("", |p| p.url.as_str());
        return Err(system(
            "page-load-failed",
            format!("the browser did not load {url}: {error}"),
            "teapot proxy status (is the target reachable through the proxy?)",
        ));
    }
    let mut reply = Reply::new(closed);
    for a in advice {
        reply = reply.advise(a);
    }
    if !reply.value.profile_removed {
        let line = format!(
            "the profile {} could not be removed; the next launch sweeps it",
            reply.value.launched.profile
        );
        reply = reply.advise(Advice::new(AdviceLevel::Warn, "profile-left", line));
    }
    if !reply.value.sandbox.verified {
        let detail = reply.value.sandbox.detail.clone();
        reply = reply.advise(Advice::new(AdviceLevel::Info, "sandbox-unverified", detail));
    }
    if refused > 0 {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "browser-own-traffic-refused",
            format!(
                "the browser's own service calls refused and not sent: {refused} (teapot flows list tag:browser-own)"
            ),
        ));
    }
    // bn-1hox: a refused call no page led to is loud: it may be browsing
    // the person wants, and the fix is one command.
    if let Some(first) = reply.value.refused_unknown_hosts.first() {
        let hosts = reply.value.refused_unknown_hosts.join(", ");
        let add = teapot_core::names::canonical::canonicalize_server_name(first.as_bytes())
            .map_or_else(
                |_| format!("teapot scope add {first}"),
                |host| teapot_core::scope::ScopeEntry::exact(&host).add_command(),
            );
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "browser-unknown-call-refused",
            format!(
                "unknown browser calls refused and not sent, to {hosts}: no page you browsed led to them (teapot flows list tag:browser-own-unknown); if one is your browsing, add it to scope: {add}"
            ),
        ));
    }
    Ok(reply.next("teapot proxy status"))
}

impl StreamHandler<EngineCtx> for Browser {
    fn run(
        ctx: &EngineCtx,
        args: BrowserArgs,
        mut items: Items<'_, BrowserLaunched>,
    ) -> impl Future<Output = Result<Reply<BrowserClosed>, CommandError>> + Send {
        let prepared = prepare(ctx, &args);
        async move {
            let (mut session, mut listener, advice) = prepared?;
            let cx = Cx::current().ok_or_else(|| {
                CommandError::system(
                    reason::INTERNAL,
                    "the browser handler has no runtime context",
                )
            })?;
            let result = loop {
                let mut done = None;
                while let Some(event) = session.try_next() {
                    match event {
                        SessionEvent::Launched(launched) => {
                            // A gone client cancels this future; nothing to do here.
                            let _ = items.send(&launched);
                        }
                        SessionEvent::Done(result) => {
                            done = Some(*result);
                            break;
                        }
                    }
                }
                if let Some(result) = done {
                    break result;
                }
                if session.vanished() {
                    return Err(CommandError::system(
                        "browser-thread-lost",
                        "the browser's thread ended without a result",
                    ));
                }
                // bn-2bfz: the session's listener is served while waiting.
                listener.serve_while(sleep(cx.now(), POLL)).await;
            };
            // The browser is gone: close its listener before answering, so
            // status no longer lists it once the command has returned.
            let refused = listener.refused();
            let unknown = listener.unknown_hosts();
            listener.close().await;
            finish(
                result.map(|mut closed| {
                    closed.refused_own_traffic = refused;
                    closed.refused_unknown_hosts = unknown;
                    closed
                }),
                advice,
            )
        }
    }
}

// ---- doctor ---------------------------------------------------------------

fn outcome(status: CheckStatus, detail: impl Into<String>, fix: Option<&str>) -> Outcome {
    Outcome {
        status,
        detail: detail.into(),
        fix: fix.map(str::to_owned),
    }
}

/// Doctor's `browser`: a Chromium-based browser was found, and its version.
#[derive(Debug, Clone, Copy)]
pub struct BrowserCheck;

impl Check for BrowserCheck {
    fn id(&self) -> &'static str {
        "browser"
    }

    fn run(&self, cx: &DoctorCx) -> Outcome {
        let Some(found) = discover::discover(&cx.env) else {
            return outcome(CheckStatus::Warn, NO_BROWSER, Some(NOT_FOUND_FIX));
        };
        let exe = found.executable.display();
        match cx.system.version_of(&found.executable, &cx.probe) {
            Ok(version) => outcome(
                CheckStatus::Ok,
                format!("{version} at {exe} (found by {})", found.found_by.as_str()),
                None,
            ),
            Err(why) => outcome(
                CheckStatus::Warn,
                format!("{exe} was found but `--version` failed: {why}"),
                Some("check that it runs: <browser> --version"),
            ),
        }
    }
}

/// Keep the probe's reason while omitting crash dumps and register listings.
fn sandbox_detail(message: &str) -> String {
    let first = message.lines().map(str::trim).find(|line| !line.is_empty());
    let mut chars = first.unwrap_or("no diagnostic from the browser").chars();
    let mut summary: String = chars.by_ref().take(320).collect();
    if chars.next().is_some() {
        summary.push('…');
    }
    summary
}

/// How often the probe looks at its session and cancel flag.
const PROBE_POLL: Duration = Duration::from_millis(20);

/// Doctor's `browser-sandbox`: the found browser starts its sandbox. A
/// headless start on `about:blank`; every renderer must run seccomp mode 2.
#[derive(Debug, Clone, Copy)]
pub struct BrowserSandboxCheck;

impl Check for BrowserSandboxCheck {
    fn id(&self) -> &'static str {
        "browser-sandbox"
    }

    fn run(&self, cx: &DoctorCx) -> Outcome {
        let Some(found) = discover::discover(&cx.env) else {
            return outcome(
                CheckStatus::Warn,
                "not checked: no browser found",
                Some(NOT_FOUND_FIX),
            );
        };
        match cx
            .system
            .browser_sandbox(&found.executable, &cx.env, &cx.probe)
        {
            Ok(report) if report.verified => outcome(
                CheckStatus::Ok,
                format!("{}: {}", found.executable.display(), report.detail),
                None,
            ),
            Ok(report) => outcome(
                CheckStatus::Warn,
                format!(
                    "{}: {}; teapot browser launches it, but the sandbox was not confirmed",
                    found.executable.display(),
                    report.detail
                ),
                Some("run teapot doctor again; if it stays, report it"),
            ),
            Err(why) => outcome(
                CheckStatus::Warn,
                format!(
                    "{} did not start with its sandbox, so teapot browser will refuse to run it: {}",
                    found.executable.display(),
                    sandbox_detail(&why)
                ),
                Some(SANDBOX_FIX),
            ),
        }
    }
}

/// Directories that do not exist yet, from `leaf` up: what a probe made and
/// must remove again, so doctor changes nothing on disk.
fn missing_dirs(leaf: &Path) -> Vec<PathBuf> {
    leaf.ancestors()
        .take_while(|p| std::fs::symlink_metadata(p).is_err())
        .map(Path::to_owned)
        .collect()
}

/// Starts `executable` headless on `about:blank` with a throwaway profile
/// and reports its renderers' sandbox. Nothing is left on disk: the profile
/// is removed, and so is every directory the probe had to make.
///
/// # Errors
///
/// Why the browser did not run with its sandbox.
pub fn probe_sandbox(
    executable: &Path,
    env: &Env,
    limits: &ProbeLimits,
) -> Result<SandboxReport, String> {
    if limits.cancel.load(std::sync::atomic::Ordering::SeqCst) {
        return Err("the probe was cancelled before it started".to_owned());
    }
    let cache = dirs::cache_dir(env).map_err(|e| e.to_string())?;
    let made = missing_dirs(&profile::profiles_dir(&cache));
    let result = probe_in(executable, &cache, &SystemClock::shared(), limits);
    for dir in made {
        let _ = std::fs::remove_dir(dir);
    }
    result
}

fn probe_in(
    executable: &Path,
    cache: &Path,
    clock: &SharedClock,
    limits: &ProbeLimits,
) -> Result<SandboxReport, String> {
    let profile = Profile::create(cache).map_err(|e| e.to_string())?;
    // Nothing is fetched: about:blank, and a proxy port nothing listens on
    // (9, discard), so a background request goes nowhere.
    let proxy = std::net::SocketAddr::from(([127, 0, 0, 1], 9));
    let pin = spki_pin(b"teapot doctor");
    let session = Session::start(SessionSpec {
        launch: LaunchSpec {
            executable: executable.to_owned(),
            found_by: discover::FoundBy::Path,
            profile,
            proxy,
            spki_pin: pin,
            headless: true,
            config_args: Vec::new(),
            start_url: None,
            purpose: Purpose::Browse,
            extra_env: Vec::new(),
            clock: clock.clone(),
        },
        url: Some("data:text/html,<title>teapot</title>".to_owned()),
        timeout: limits.timeout,
        capture_capability: None,
        keep_open: false,
    });
    // The browser runs on its own thread; this one polls so the whole probe
    // has one bound (the session's timeout is per DevTools step) and a cancel
    // flag. Leaving this function drops the session, which kills the
    // browser's process group and reaps it (bn-9lrq).
    let mut session = session;
    let deadline = clock.monotonic() + limits.timeout;
    loop {
        while let Some(event) = session.try_next() {
            if let SessionEvent::Done(result) = event {
                return match *result {
                    Ok(closed) => Ok(closed.sandbox),
                    Err((e, _)) => Err(e.to_string()),
                };
            }
        }
        if limits.cancel.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("the probe was cancelled".to_owned());
        }
        if session.vanished() {
            break;
        }
        if clock.monotonic() >= deadline {
            return Err(format!(
                "the browser did not finish its sandbox probe in {} s and was stopped",
                limits.timeout.as_secs_f64().ceil()
            ));
        }
        std::thread::sleep(PROBE_POLL);
    }
    Err("the probe ended without a result".to_owned())
}

#[cfg(test)]
mod tests;
