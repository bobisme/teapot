//! `pass attach|detach|show|check` handlers. `check` uses bn-2mk and the gate.
//!
//! Owner: bn-2sh.
//!
//! - `attach` reads and validates the pass (`hallpass::load`: no symlink, no
//!   group- or world-writable file, at most 1 MiB), then writes only
//!   `[pass] path` of `config.toml` (atomically, keeping the person's
//!   comments). `detach` removes that one key. teapot never writes the pass.
//!   Both are in the policy lock's table by name ([`crate::policy_lock::LOCKED`]);
//!   the registry middleware refuses them with exit 4 while an engine's
//!   policy is locked, before these handlers run.
//! - `show` is `hallpass status` (owner, reference, window, destinations,
//!   ceilings and what is spent) plus how teapot applies the pass: relay
//!   policy, the lock ([`LockStatus`]), enforcement and why not, playpen's last
//!   drop list, who holds names to a rule, and what the
//!   gate's watch did with edits of the pass file: a widening edit waiting for
//!   restart, a narrowing edit already in force (D3).
//! - `check` asks the live gate's own decision ([`Gate::probe_address`]: the
//!   same function as the connector's `Admit`, both passes and any stop, but
//!   counted nowhere, so a question here never shows as a refusal in `proxy
//!   status`) for each address the host resolves to.
//!   The host is read by `teapot_core::names::canonical`, the reader the gate
//!   uses, so upper case, a trailing dot and internationalized spellings
//!   give the gate's answer for the name. The gate also refuses a request
//!   that *writes* a name other than in canonical form (a trailing dot, a
//!   full-stop variant, Unicode) on a destination that lists names
//!   (`name-not-canonical`, bn-nto). That rule is about the request's bytes,
//!   not the name: a browser sends `xn--` for a Unicode URL, so the verdict
//!   stays the name's, and a typed spelling the rule would refuse on an
//!   allowed address gets a `name-not-canonical` warning naming the
//!   canonical spelling.
//!
//! # Seams
//!
//! - bn-wzw (enforcement launcher): the last drop list is read with
//!   `enforce::report::last`; whether `--no-enforce` was given is not recorded anywhere an
//!   engine can read, so `show` reports `not-enforced` for an engine that
//!   runs without playpen where everything needed is present.
//! - bn-1ih (M2): `pass resume` and the stop path.
//!
//! # Known gap (from bn-3p1)
//!
//! A refusal by the policy lock is audited by the offline registry's
//! `ProjectAudit`, which cannot take the engine lock; while a locked engine
//! holds it, an offline refusal is not recorded in the project's `events`
//! table. The CLI normally sends mutating commands to the running engine,
//! whose own audit sink records the refusal (the control-socket test checks
//! the refusal, not the row); the offline path only meets a locked engine
//! when the CLI cannot reach its socket.

use std::fmt::Write as _;
use std::future::{Future, ready};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;
use teapot_api::registry::{ArgClass, CommandLine};

use crate::gate::load::PassSnapshot;
use crate::text::display_safe;
use teapot_api::commands::pass::{
    AddressVerdict, CeilingInfo, DestinationInfo, DropList, DroppedDestination, EnforcementInfo,
    LockReport, NewerPass, PassAttach, PassAttachArgs, PassChange, PassCheck, PassCheckArgs,
    PassDetach, PassDetachArgs, PassReport, PassShow, PassVerdict,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, NoArgs, Reply};
use teapot_core::dirs::Env;
use teapot_core::names::canonical::{
    CanonicalName, WireHost, canonicalize_server_name, spelled_canonically,
};
use teapot_store::config::pass::Pass as PassConfig;
use teapot_store::config::{Config, ConfigError, ConfigLock, SECTIONS};
use teapot_store::project::ProjectDir;
use toml_edit::{Item, Table, Value};

use super::Offline;
use super::hosts::{Lookup, system_lookup};
use super::projects::{ProjectCtx, existing, located};
use crate::clock::{SharedClock, SystemClock};
use crate::enforce::{launcher, report};
use crate::engine::EngineCtx;
use crate::gate::GateSettings;
use crate::gate::decide::Gate;
use crate::gate::diff::compare;
use crate::gate::load::{self, PASS_ENV, PassSource};
use crate::gate::refusal::Refusal;
use crate::gate::status::{GateState, GateStatus};
use crate::policy_lock::{LockReason, LockStatus, PolicyLock, live_status, pass_in_force};
use crate::upstream::proxy::{self as upstream_proxy, AUTH_ENV, ProxyStartError};
use crate::upstream::resolve::PinTable;
use crate::upstream::system_resolver::pin_table;
use teapot_api::commands::pass::UpstreamProxyInfo;
use teapot_core::mode::Mode;
use teapot_store::config::proxy::Proxy as ProxyConfig;

/// Most addresses one `check` asks about.
const CHECK_MAX_ADDRS: usize = 64;

/// What `pass` handlers need from the context they run in: the CLI's own
/// process ([`Offline`]) or a running engine ([`EngineCtx`]).
pub trait PassCtx: ProjectCtx {
    /// The clock the window is judged by.
    fn clock(&self) -> SharedClock;

    /// The gate in force: the engine's own, or, offline, the one a new engine
    /// would start with (`TEAPOT_PASS`, else `[pass] path`), and where its
    /// path came from.
    ///
    /// # Errors
    ///
    /// A project or configuration error.
    fn current_gate(&self) -> Result<(Gate, Option<PassSource>), CommandError>;

    /// The policy lock: the engine's, or that of the locked engine running
    /// for the project, or an unlocked one.
    fn lock_status(&self) -> LockStatus;

    /// The running engine's `requests` accounts (bn-ppz, bn-3akz), or
    /// bn-24i0: the listener mode: the running engine's, or, offline, the one
    /// the next start reads from `config.toml` (regular when it cannot be
    /// read: the start reports that itself).
    fn listener_mode(&self) -> Mode {
        Mode::Regular
    }

    /// bn-24i0: teapot's own listeners (none offline).
    fn own_listeners(&self) -> Vec<SocketAddr> {
        Vec::new()
    }

    /// `None` offline or unmetered.
    fn requests_status(&self) -> Option<crate::allocator::RequestsStatus> {
        None
    }
}

fn process_env() -> Env {
    std::env::vars_os().collect()
}

fn cwd() -> Result<PathBuf, CommandError> {
    std::env::current_dir().map_err(|e| {
        CommandError::system(
            "no-working-directory",
            format!("cannot read the working directory: {e}"),
        )
    })
}

impl PassCtx for Offline {
    fn clock(&self) -> SharedClock {
        SystemClock::shared()
    }

    fn current_gate(&self) -> Result<(Gate, Option<PassSource>), CommandError> {
        let dir = located(self)?.dir;
        let config =
            Config::load_with(&dir.config_path(), SECTIONS).map_err(|e| config_error(&e))?;
        let pass_config = config
            .section::<PassConfig>()
            .map_err(|e| config_error(&e))?;
        let location = load::locate(None, &process_env(), &pass_config, dir.root());
        let gate = load::open(
            location.as_ref(),
            GateSettings::from_config(&pass_config, false),
            self.clock(),
        );
        Ok((gate, location.map(|l| l.source)))
    }

    fn lock_status(&self) -> LockStatus {
        located(self)
            .ok()
            .and_then(|l| live_status(&l.dir))
            .unwrap_or_else(|| PolicyLock::unlocked().status(None))
    }

    fn listener_mode(&self) -> Mode {
        located(self)
            .ok()
            .and_then(|l| Config::load_with(&l.dir.config_path(), SECTIONS).ok())
            .and_then(|c| c.section::<ProxyConfig>().ok())
            .and_then(|p| p.settings().ok())
            .map_or(Mode::Regular, |s| s.mode)
    }
}

impl PassCtx for EngineCtx {
    fn clock(&self) -> SharedClock {
        self.clock.clone()
    }

    fn current_gate(&self) -> Result<(Gate, Option<PassSource>), CommandError> {
        let source = self.policy.reasons().iter().find_map(|r| match r {
            LockReason::PassFlag => Some(PassSource::Flag),
            LockReason::PassEnv => Some(PassSource::Env),
            LockReason::AttachedPass => Some(PassSource::Config),
            _ => None,
        });
        Ok((self.gate.clone(), source))
    }

    fn lock_status(&self) -> LockStatus {
        self.policy.status(pass_in_force(&self.gate))
    }

    fn listener_mode(&self) -> Mode {
        self.mode.clone()
    }

    fn own_listeners(&self) -> Vec<SocketAddr> {
        vec![self.listener]
    }

    fn requests_status(&self) -> Option<crate::allocator::RequestsStatus> {
        self.allocator.status()
    }
}

fn config_error(error: &ConfigError) -> CommandError {
    match error {
        ConfigError::Io { .. } => CommandError::system("config-unreadable", error.to_string()),
        _ => {
            CommandError::usage("config-invalid", error.to_string()).with_fix("teapot config path")
        }
    }
}

fn safe(text: &str) -> String {
    display_safe(text).into_owned()
}

/// The text of a gate refusal without its fix: address, name, rule and
/// message (hallpass's, verbatim and escaped).
fn refusal_text(refusal: &Refusal) -> String {
    let mut out = String::new();
    if let Some(addr) = refusal.address {
        out.push_str(&addr.to_string());
        if let Some(name) = &refusal.name {
            out.push_str(" for ");
            out.push_str(name);
        }
        out.push_str(" refused (");
        out.push_str(refusal.code());
        out.push_str("); ");
    }
    out.push_str(&refusal.message);
    out
}

/// A gate refusal as a command error: exit 4, hallpass's code as the reason.
fn refusal_error(refusal: &Refusal) -> CommandError {
    let error = CommandError::refused(refusal.code(), refusal_text(refusal));
    match &refusal.fix {
        Some(fix) => error.with_fix(fix.clone()),
        None => error,
    }
}

/// The pass the engine is bound to, or `None` when no pass is attached.
///
/// # Errors
///
/// The refusal (exit 4) when the pass named could not be loaded or a stop is
/// latched: nothing is permitted then, so there is no pass to work from.
pub(crate) fn pass_in_use<C: PassCtx>(ctx: &C) -> Result<Option<Arc<PassSnapshot>>, CommandError> {
    let (gate, _) = ctx.current_gate()?;
    let status = gate.status();
    match status.state {
        GateState::Unbound => Ok(None),
        GateState::Invalid | GateState::Stopped => Err(status.stop.as_ref().map_or_else(
            || CommandError::refused("pass-invalid", "the pass cannot be used"),
            |stop| refusal_error(&stop.refusal),
        )),
        GateState::Bound => Ok(gate.start_pass()),
    }
}

// ---- attach and detach -------------------------------------------------------

fn absolute(ctx: &impl ProjectCtx, file: &str) -> Result<PathBuf, CommandError> {
    let path = Path::new(file);
    if path.is_absolute() {
        Ok(path.to_owned())
    } else if ctx.relative_paths_ok() {
        Ok(cwd()?.join(path))
    } else {
        Err(CommandError::usage(
            "relative-path",
            format!(
                "`{}` is relative, and the engine's working directory is not yours",
                safe(file)
            ),
        )
        .with_fix("teapot pass attach /full/path/to/engagement.pass.toml"))
    }
}

/// Writes (or, for `None`, removes) `[pass] path`, touching nothing else.
fn set_pass_path(config: &mut Config, value: Option<&str>) -> Result<(), CommandError> {
    let not_table = || {
        CommandError::usage("config-invalid", "`pass` in config.toml is not a table")
            .with_fix("teapot config path")
    };
    let doc = config.document_mut();
    match value {
        Some(text) => {
            let item = doc
                .entry("pass")
                .or_insert_with(|| Item::Table(Table::new()));
            let table = item.as_table_like_mut().ok_or_else(not_table)?;
            let mut new = Value::from(text);
            if let Some(existing) = table.get_mut("path") {
                if let Item::Value(old) = existing {
                    *new.decor_mut() = old.decor().clone();
                }
                *existing = Item::Value(new);
            } else {
                table.insert("path", Item::Value(new));
            }
        }
        None => {
            if let Some(item) = doc.get_mut("pass") {
                item.as_table_like_mut()
                    .ok_or_else(not_table)?
                    .remove("path");
            }
        }
    }
    Ok(())
}

fn env_advice(next_start: &str) -> Option<Advice> {
    process_env()
        .get(PASS_ENV)
        .filter(|v| !v.is_empty())
        .map(|_| {
            Advice::new(
                AdviceLevel::Warn,
                "env-overrides",
                format!(
                    "{PASS_ENV} is set in this environment and overrides the attached pass for \
                     runs started from it; {next_start}"
                ),
            )
        })
}

fn restart_advice() -> Advice {
    Advice::new(
        AdviceLevel::Warn,
        "restart-to-apply",
        "the running engine fixed its pass at start-up; restart it to apply this \
         (teapot proxy stop, then teapot proxy start)",
    )
}

fn attach<C: PassCtx>(ctx: &C, args: &PassAttachArgs) -> Result<Reply<PassChange>, CommandError> {
    let file = absolute(ctx, &args.file)?;
    let loaded = hallpass::load(&file).map_err(|e| {
        let refusal = load::load_refusal(&e);
        CommandError::usage(
            refusal.code(),
            safe(&format!("{} cannot be attached: {e}", file.display())),
        )
        .with_fix(CommandLine::with_classed(
            "hallpass check --pass {}",
            &[(ArgClass::Filter, &file.display())],
        ))
    })?;
    let dir = existing(ctx)?;
    let _held = ConfigLock::acquire(&dir.config_path()).map_err(|e| config_error(&e))?;
    let mut config =
        Config::load_with(&dir.config_path(), SECTIONS).map_err(|e| config_error(&e))?;
    let previous = config
        .section::<PassConfig>()
        .map_err(|e| config_error(&e))?
        .path
        .map(|p| p.display().to_string());
    let stored = file
        .strip_prefix(dir.root())
        .ok()
        .filter(|rel| !rel.as_os_str().is_empty())
        .unwrap_or(&file)
        .display()
        .to_string();
    set_pass_path(&mut config, Some(&stored))?;
    config.validate().map_err(|e| config_error(&e))?;
    let changed = previous.as_deref() != Some(stored.as_str());
    let saved = changed && !args.dry_run;
    if saved {
        config.save().map_err(|e| config_error(&e))?;
    }
    let pass = &loaded.pass;
    let window = pass.window_at(ctx.clock().now_utc());
    let mut reply = Reply::new(PassChange {
        attached: Some(stored),
        previous,
        saved,
        config: config.path().display().to_string(),
        id: Some(safe(&pass.id)),
        owner: Some(safe(&pass.approval.owner)),
        valid_until: Some(crate::text::stamp(pass.approval.valid_until)),
        window: Some(window.as_str().to_owned()),
    });
    if !window.is_valid() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "window-not-open",
            format!(
                "the pass window is {} now, so the gate permits nothing under it",
                window.as_str()
            ),
        ));
    }
    if saved && ctx.engine_running() {
        reply = reply.advise(restart_advice());
    }
    if let Some(advice) = env_advice("unset it to use the attached pass") {
        reply = reply.advise(advice);
    }
    Ok(reply.next("teapot pass show"))
}

fn detach<C: PassCtx>(ctx: &C, args: &PassDetachArgs) -> Result<Reply<PassChange>, CommandError> {
    let dir = existing(ctx)?;
    let _held = ConfigLock::acquire(&dir.config_path()).map_err(|e| config_error(&e))?;
    let mut config =
        Config::load_with(&dir.config_path(), SECTIONS).map_err(|e| config_error(&e))?;
    let previous = config
        .section::<PassConfig>()
        .map_err(|e| config_error(&e))?
        .path
        .map(|p| p.display().to_string());
    set_pass_path(&mut config, None)?;
    config.validate().map_err(|e| config_error(&e))?;
    let saved = previous.is_some() && !args.dry_run;
    if saved {
        config.save().map_err(|e| config_error(&e))?;
    }
    let mut reply = Reply::new(PassChange {
        attached: None,
        previous: previous.clone(),
        saved,
        config: config.path().display().to_string(),
        id: None,
        owner: None,
        valid_until: None,
        window: None,
    });
    if previous.is_none() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "not-attached",
            "no pass was attached; nothing changed",
        ));
    }
    if saved && ctx.engine_running() {
        reply = reply.advise(restart_advice());
    }
    if let Some(advice) = env_advice("unset it to run with no pass") {
        reply = reply.advise(advice);
    }
    Ok(reply.next("teapot pass show"))
}

// ---- show --------------------------------------------------------------------

/// What `playpen doctor` said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Doctor {
    /// It passed.
    Passed,
    /// It failed, or could not be run, with the reason.
    Failed(String),
}

/// Runs `playpen doctor` (on a helper thread, with a hang guard).
///
/// The program is found as the launcher finds it (bn-2lnm): `TEAPOT_PLAYPEN`,
/// then `PATH`.
pub(crate) fn playpen_doctor() -> Doctor {
    let Some(program) = launcher::find_playpen(&process_env()) else {
        return Doctor::Failed(format!(
            "playpen was not found ({} unset or wrong, and not in PATH)",
            launcher::PLAYPEN_ENV
        ));
    };
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("teapot-doctor".to_owned())
        .spawn(move || {
            let output = crate::spawn_retry::output(crate::plain_text::colour_off(
                teapot_core::child::no_inherited_fds(teapot_core::child::plain_child(
                    std::process::Command::new(program).args(["doctor", "--format", "json"]),
                )),
            ));
            let _ = tx.send(output);
        });
    if spawned.is_err() {
        return Doctor::Failed("could not start a helper thread".to_owned());
    }
    match rx.recv_timeout(super::hosts::LOOKUP_GUARD) {
        Ok(Ok(out)) if out.status.success() => Doctor::Passed,
        Ok(Ok(out)) => {
            let text = crate::plain_text::strip_escapes(&String::from_utf8_lossy(
                if out.stderr.is_empty() {
                    &out.stdout
                } else {
                    &out.stderr
                },
            ))
            .lines()
            .next()
            .unwrap_or("it exited with an error")
            .chars()
            .take(200)
            .collect::<String>();
            Doctor::Failed(safe(&text))
        }
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            Doctor::Failed("playpen is not installed (not on PATH)".to_owned())
        }
        Ok(Err(e)) => Doctor::Failed(safe(&format!("playpen could not be run: {e}"))),
        Err(_) => Doctor::Failed("playpen doctor did not answer".to_owned()),
    }
}

/// What decides whether the engine is under playpen.
#[derive(Debug, Clone, Copy)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "four independent facts, read once"
)]
struct Facts {
    /// The engine runs under playpen.
    on: bool,
    /// A pass is attached.
    has_pass: bool,
    /// An engine is running (not just this command).
    engine_running: bool,
    /// The platform is Linux.
    linux: bool,
}

/// Whether the engine is, or would be, under playpen, and why not.
///
/// `engine_running` is false offline: then the answer is what the next start
/// would do. The doctor is asked only when everything else allows
/// enforcement.
fn enforcement(
    facts: Facts,
    doctor: &dyn Fn() -> Doctor,
    last_drop_list: Option<DropList>,
    not_enforceable: Vec<String>,
) -> EnforcementInfo {
    let Facts {
        on,
        has_pass,
        engine_running,
        linux,
    } = facts;
    let (code, why) = if on {
        (
            "on",
            "the engine runs under playpen: the kernel holds it to the pass".to_owned(),
        )
    } else if !has_pass {
        (
            "no-pass",
            "enforcement needs a pass and none is attached".to_owned(),
        )
    } else if !not_enforceable.is_empty() {
        ("not-enforceable", not_enforceable_why(&not_enforceable))
    } else if !linux {
        (
            "not-linux",
            "playpen needs Linux; only teapot's own gate applies the pass here".to_owned(),
        )
    } else {
        match doctor() {
            Doctor::Failed(reason) => (
                "playpen-unavailable",
                format!(
                    "`playpen doctor` did not pass ({reason}); only teapot's own gate applies the pass"
                ),
            ),
            Doctor::Passed if engine_running => (
                "not-enforced",
                "`playpen doctor` passes, but this engine was started without enforcement \
                 (--no-enforce); restart it without that flag to enforce"
                    .to_owned(),
            ),
            Doctor::Passed => (
                "default-on",
                "no engine is running; with a pass attached and `playpen doctor` passing, the \
                 next `teapot proxy start` runs under playpen (--no-enforce opts out)"
                    .to_owned(),
            ),
        }
    };
    EnforcementInfo {
        on,
        code: code.to_owned(),
        why,
        enforceable: not_enforceable.is_empty(),
        not_enforceable,
        playpen_enforces_names: false,
        last_drop_list,
    }
}

/// bn-2803: why playpen cannot enforce `pass`, one line per destination it
/// refuses (the launcher's own rule, [`launcher::not_enforceable`]); empty
/// when it can, or with no pass.
fn not_enforceable_reasons(pass: Option<&hallpass::Pass>) -> Vec<String> {
    pass.map_or_else(Vec::new, |pass| {
        launcher::not_enforceable(pass, &[])
            .iter()
            .map(|d| safe(&d.describe()))
            .collect()
    })
}

/// The sentence for a pass playpen cannot enforce.
fn not_enforceable_why(reasons: &[String]) -> String {
    format!(
        "playpen cannot enforce this pass: {}. With enforcement on (the default once playpen \
         is found, or --enforce) the engine does not start; --no-enforce runs it on teapot's \
         own gate, and a pass without such a destination can be enforced",
        reasons.join("; ")
    )
}

/// The advice that leads `pass show` and `pass check` when playpen cannot
/// enforce the pass.
fn not_enforceable_advice(reasons: &[String]) -> Option<Advice> {
    (!reasons.is_empty()).then(|| {
        Advice::new(
            AdviceLevel::Warn,
            launcher::PASS_NOT_ENFORCEABLE,
            not_enforceable_why(reasons),
        )
        .with_command("teapot proxy start --no-enforce")
    })
}

/// playpen's last finished enforced run, from the launcher's report
/// (`crate::enforce::report`, the parser the launcher itself uses).
fn read_drop_list(dir: &ProjectDir) -> Option<DropList> {
    let dropped = report::last(dir).ok()?.dropped?;
    Some(DropList {
        packets: dropped.packets,
        destinations: dropped
            .destinations
            .iter()
            .take(report::MAX_DROP_LINES)
            .map(|d| DroppedDestination {
                address: safe(&d.address),
                protocol: safe(&d.protocol),
                port: d.port.map(u64::from),
                packets: d.packets,
            })
            .collect(),
    })
}

/// What the pass file's edits did to the engine, as the gate reports it: a
/// widening edit waiting for restart (`newer_pass_waiting`) and the narrowing
/// the watch has applied (start pass against current pass).
fn newer_pass(gate: &Gate, status: &GateStatus) -> Option<NewerPass> {
    let waiting = status.newer_pass_waiting.as_ref();
    let narrows = match (gate.start_pass(), gate.current_pass()) {
        (Some(start), Some(current)) if start.digest != current.digest => {
            compare(&start.pass, &current.pass).narrows
        }
        _ => Vec::new(),
    };
    if waiting.is_none() && narrows.is_empty() {
        return None;
    }
    Some(NewerPass {
        digest: waiting.map(|w| safe(&w.digest)),
        widens: waiting.map_or_else(Vec::new, |w| w.changes.iter().map(|c| safe(c)).collect()),
        narrows: narrows.iter().map(|c| safe(c)).collect(),
    })
}

fn destination_infos(pass: &hallpass::Pass) -> Vec<DestinationInfo> {
    pass.destinations
        .iter()
        .map(|d| DestinationInfo {
            label: safe(&d.label),
            network: safe(&d.network.to_string()),
            protocol: safe(&d.protocol.to_string()),
            ports: safe(&d.ports.to_string()),
            names: d.names.iter().map(|n| safe(n.as_str())).collect(),
            name_rules: if d.names.is_empty() { "scope" } else { "pass" }.to_owned(),
        })
        .collect()
}

fn names_statement(destinations: &[DestinationInfo]) -> String {
    let listed = destinations.iter().filter(|d| !d.names.is_empty()).count();
    let open = destinations.len() - listed;
    let mut text = String::new();
    if listed > 0 {
        let _ = write!(
            text,
            "{listed} destination(s) list names: the owner's list binds every name teapot puts on the wire. "
        );
    }
    if open > 0 {
        let _ = write!(
            text,
            "{open} destination(s) list no names: only the operator's scope rule holds names there, which is weaker. "
        );
    }
    text.push_str(
        "playpen does not enforce a destination's names: name rules are teapot's alone, enforced or not.",
    );
    text
}

/// The ceilings of `loaded`: the running engine's account for `requests`,
/// else the ledger less what this project's engines noted as never used
/// (bn-3akz), which the next engine uses first (bn-isq4).
fn ceilings_of<C: PassCtx>(
    ctx: &C,
    dir: &ProjectDir,
    gate: &Gate,
    loaded: &PassSnapshot,
) -> Vec<CeilingInfo> {
    let broker = gate.broker();
    let tally = if broker.is_none() {
        crate::gate::load::local_tally(loaded)
    } else {
        None
    };
    let broker_totals = broker.and_then(|broker| broker.totals(loaded).ok());
    let engine = ctx.requests_status();
    loaded
        .pass
        .ceilings
        .iter()
        .map(|(counter, total)| {
            let ledger = broker_totals
                .as_ref()
                .and_then(|totals| totals.get(counter).copied())
                .or_else(|| tally.as_ref().map(|t| t.spent(counter)));
            let requests = counter == crate::allocator::COUNTER;
            match engine.as_ref().filter(|_| requests) {
                // The engine's own accounts: units in hand are left,
                // not spent.
                Some(status) if status.spent.is_some() => CeilingInfo {
                    counter: safe(counter),
                    total: status.total,
                    spent: status.spent,
                    ledger: status.ledger,
                    in_hand: status.in_hand,
                    left: status.left,
                    unused: status.unused,
                },
                _ => {
                    // Offline: the ledger, less what this project's
                    // engines noted they drew and never used. The next
                    // engine starts with those in hand (bn-isq4), so they
                    // are left: `spent + left` is the total.
                    let unused = if requests {
                        ledger.map_or(0, |l| {
                            crate::allocator::stranded::read(dir, &loaded.path, &loaded.pass.id)
                                .min(l)
                        })
                    } else {
                        0
                    };
                    let spent = ledger.map(|l| l - unused);
                    CeilingInfo {
                        counter: safe(counter),
                        total: *total,
                        spent,
                        ledger,
                        in_hand: 0,
                        left: spent.map(|s| total.saturating_sub(s)),
                        unused,
                    }
                }
            }
        })
        .collect()
}

/// bn-24i0: the upstream proxy of `mode` as the engine's start-up check
/// sees it (`upstream_proxy::check`, the same function), and the refusal
/// that start would stop with. `None` when the mode is not upstream.
fn upstream_info(
    mode: &Mode,
    gate: &Gate,
    pins: &PinTable,
    lookup: Lookup<'_>,
    own: &[SocketAddr],
) -> Option<(UpstreamProxyInfo, Option<ProxyStartError>)> {
    let probe =
        |addr: SocketAddr, name: Option<&CanonicalName>| gate.probe_address(addr, None, name);
    let mut info = UpstreamProxyInfo {
        proxy: mode
            .to_string()
            .strip_prefix("upstream:")
            .unwrap_or_default()
            .to_owned(),
        resolved_by: "unresolved".to_owned(),
        addresses: Vec::new(),
        usable: false,
        credentials: process_env().get(AUTH_ENV).is_some(),
        checked: upstream_proxy::CHECKED.to_owned(),
        not_checked: upstream_proxy::NOT_CHECKED.to_owned(),
    };
    match upstream_proxy::check(mode, pins, lookup, &probe, own) {
        Ok(None) => None,
        Ok(Some(found)) => {
            let refusal = found.refusal();
            info.proxy.clone_from(&found.shown);
            found.resolved_by.clone_into(&mut info.resolved_by);
            info.usable = refusal.is_none();
            info.addresses = found
                .addresses
                .iter()
                .map(|a| match &a.verdict {
                    Ok(label) => AddressVerdict {
                        address: a.addr.to_string(),
                        allowed: true,
                        destination: label.as_deref().map(safe),
                        code: None,
                        message: None,
                    },
                    Err(refusal) => AddressVerdict {
                        address: a.addr.to_string(),
                        allowed: false,
                        destination: None,
                        code: Some(refusal.code().to_owned()),
                        message: Some(refusal_text(refusal)),
                    },
                })
                .collect();
            Some((info, refusal))
        }
        Err(e) => Some((info, Some(e))),
    }
}

/// bn-24i0: the command error of a proxy the engine would not start with.
fn upstream_error(e: &ProxyStartError) -> CommandError {
    let message = e.to_string();
    let error = if e.is_refusal() {
        CommandError::refused(e.code(), message)
    } else {
        CommandError::system(e.code(), message)
    };
    error.with_fix(e.fix())
}

/// bn-24i0: the advice that says an upstream proxy is in use.
fn upstream_advice(info: &UpstreamProxyInfo) -> Advice {
    Advice::new(
        AdviceLevel::Info,
        "upstream-proxy",
        format!(
            "every upstream connection goes through the upstream proxy {}: playpen sees only the proxy, not where it forwards; teapot still checks every target by name and address and asks the proxy for the checked address",
            info.proxy
        ),
    )
}

fn show<C: PassCtx>(
    ctx: &C,
    doctor: &dyn Fn() -> Doctor,
) -> Result<Reply<PassReport>, CommandError> {
    let (gate, source) = ctx.current_gate()?;
    let status = gate.status();
    let start = gate.start_pass();
    let lock = ctx.lock_status();
    let dir = located(ctx)?.dir;

    let has_pass = status.state != GateState::Unbound;
    let enforcement = enforcement(
        Facts {
            on: lock.reasons.contains(&LockReason::Enforce),
            has_pass,
            engine_running: ctx.engine_running(),
            linux: cfg!(target_os = "linux"),
        },
        doctor,
        read_drop_list(&dir),
        not_enforceable_reasons(start.as_deref().map(|l| &l.pass)),
    );
    let (destinations, ceilings, newer) = start.as_deref().map_or_else(
        || (Vec::new(), Vec::new(), None),
        |loaded| {
            let ceilings = ceilings_of(ctx, &dir, &gate, loaded);
            (
                destination_infos(&loaded.pass),
                ceilings,
                newer_pass(&gate, &status),
            )
        },
    );
    let info = status.pass.as_ref();
    let report = PassReport {
        state: status.state.as_str().to_owned(),
        pass_file: info
            .map(|p| safe(&p.path))
            .or_else(|| status.failed_path.as_deref().map(safe)),
        source: source.map(|s| {
            match s {
                PassSource::Flag => "flag",
                PassSource::Env => "env",
                PassSource::Config => "config",
            }
            .to_owned()
        }),
        id: info.map(|p| safe(&p.id)),
        name: info.map(|p| safe(&p.name)),
        owner: info.map(|p| safe(&p.owner)),
        reference: info.map(|p| safe(&p.reference)),
        operator: info.map(|p| safe(&p.operator)),
        valid_from: info.map(|p| p.valid_from.clone()),
        valid_until: info.map(|p| p.valid_until.clone()),
        window: info.map(|p| p.window.to_owned()),
        digest: info.map(|p| p.digest.clone()),
        names: names_statement(&destinations),
        destinations,
        ceilings,
        relay: status.settings.relay.as_str().to_owned(),
        required: status.settings.required,
        stop: status.stop.as_ref().map(|s| refusal_text(&s.refusal)),
        refusals: status.refusals_total,
        off_pass: status.off_pass,
        newer_pass: newer,
        enforcement,
        lock: LockReport {
            locked: lock.locked,
            reasons: lock
                .reasons
                .iter()
                .map(|r| r.describe().to_owned())
                .collect(),
            refused: lock.refused.clone(),
            locked_keys: lock.locked_keys.clone(),
            note: lock.note.clone(),
        },
        upstream_proxy: None,
    };
    let mut report = report;
    let mut advice = show_advice(&status, &report);
    show_upstream(ctx, &gate, &mut report, &mut advice)?;
    let mut reply = Reply::new(report);
    reply.advice = advice;
    Ok(reply.next("teapot pass check <url|host:port>"))
}

/// bn-24i0: the upstream proxy in `pass show`, as the engine start checks
/// it: the report's `upstream_proxy`, and its advice (a refusal first).
fn show_upstream<C: PassCtx>(
    ctx: &C,
    gate: &Gate,
    report: &mut PassReport,
    advice: &mut Vec<Advice>,
) -> Result<(), CommandError> {
    let hosts = super::hosts::pins(ctx)?;
    let Some((info, refusal)) = upstream_info(
        &ctx.listener_mode(),
        gate,
        &pin_table(&hosts),
        &system_lookup,
        &ctx.own_listeners(),
    ) else {
        return Ok(());
    };
    advice.push(upstream_advice(&info));
    if let Some(refusal) = refusal {
        advice.insert(
            0,
            Advice::new(
                AdviceLevel::Error,
                refusal.code(),
                format!("{refusal}; fix: {}", refusal.fix()),
            ),
        );
    }
    report.upstream_proxy = Some(info);
    Ok(())
}

/// What `pass show` tells the person beyond the report's fields.
fn show_advice(status: &GateStatus, report: &PassReport) -> Vec<Advice> {
    // bn-2803: first, since every enforced start is refused until it is acted on.
    let mut out: Vec<Advice> = not_enforceable_advice(&report.enforcement.not_enforceable)
        .into_iter()
        .collect();
    match status.state {
        GateState::Unbound => out.push(Advice::new(
            AdviceLevel::Info,
            "unbound",
            if status.settings.required {
                "no pass is attached and pass.required is set: every request is refused"
            } else {
                "no pass is attached: nothing is held to approved addresses"
            },
        )),
        GateState::Invalid | GateState::Stopped => out.push(Advice::new(
            AdviceLevel::Error,
            "pass-not-usable",
            "the gate permits nothing until the pass is valid again; see `stop`",
        )),
        GateState::Bound => {
            if report.window.as_deref().is_some_and(|w| w != "valid") {
                out.push(Advice::new(
                    AdviceLevel::Warn,
                    "window-not-open",
                    "the pass window is not open now, so the gate permits nothing under it",
                ));
            }
        }
    }
    if let Some(newer) = &report.newer_pass {
        out.push(Advice::new(
            AdviceLevel::Warn,
            "newer-pass-waiting",
            newer_text(newer),
        ));
    }
    let enforcement = &report.enforcement;
    if status.state != GateState::Unbound && !enforcement.on && enforcement.enforceable {
        out.push(Advice::new(
            AdviceLevel::Info,
            "not-enforced",
            enforcement.why.clone(),
        ));
    }
    if enforcement
        .last_drop_list
        .as_ref()
        .is_some_and(|d| d.packets > 0)
    {
        out.push(Advice::new(
            AdviceLevel::Warn,
            "playpen-dropped-packets",
            "playpen dropped packets: something got past teapot's gate; see `enforcement.last_drop_list`",
        ));
    }
    out
}

/// The sentence for the edits the gate has seen.
fn newer_text(newer: &NewerPass) -> String {
    let mut parts = Vec::new();
    if !newer.widens.is_empty() {
        parts.push(format!(
            "a newer pass is waiting and is ignored until the engine is started again; it would change: {}",
            newer.widens.join("; ")
        ));
    }
    if !newer.narrows.is_empty() {
        parts.push(format!(
            "a narrowing edit is in force from the next request, with no restart: {}",
            newer.narrows.join("; ")
        ));
    }
    parts.join(". ")
}

// ---- check -------------------------------------------------------------------

/// A target as written: the host text and the port.
#[derive(Debug, PartialEq, Eq)]
struct Target {
    host: String,
    port: u16,
}

fn bad_target(raw: &str, why: &str) -> CommandError {
    CommandError::usage(
        "invalid-target",
        format!("`{}` is not a destination: {why}", safe(raw)),
    )
    .with_fix("teapot pass check https://app.example.test")
}

/// Reads `https://host[:port]/...` or `host:port`.
fn parse_target(raw: &str) -> Result<Target, CommandError> {
    let text = raw.trim();
    let (default_port, rest) = match text.split_once("://") {
        Some((scheme, rest)) => {
            let port = match scheme.to_ascii_lowercase().as_str() {
                "http" | "ws" => 80,
                "https" | "wss" => 443,
                _ => {
                    return Err(bad_target(
                        raw,
                        "the scheme is not http, https, ws or wss; give HOST:PORT",
                    ));
                }
            };
            (Some(port), rest)
        }
        None => (None, text),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err(bad_target(raw, "user information is not a host"));
    }
    let (host, port_text) = if let Some(inner) = authority.strip_prefix('[') {
        let (host, after) = inner
            .split_once(']')
            .ok_or_else(|| bad_target(raw, "a `[` without its `]`"))?;
        match after {
            "" => (host, None),
            _ => (
                host,
                Some(
                    after
                        .strip_prefix(':')
                        .ok_or_else(|| bad_target(raw, "text after `]`"))?,
                ),
            ),
        }
    } else {
        match authority.matches(':').count() {
            0 => (authority, None),
            1 => authority
                .split_once(':')
                .map_or((authority, None), |(h, p)| (h, Some(p))),
            _ => {
                return Err(bad_target(
                    raw,
                    "an IPv6 address needs brackets: [2001:db8::1]:443",
                ));
            }
        }
    };
    let port = match (port_text, default_port) {
        (Some(p), _) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| bad_target(raw, "the port is not a number from 1 to 65535"))?,
        (None, Some(p)) => p,
        (None, None) => return Err(bad_target(raw, "no port; give HOST:PORT or a URL")),
    };
    Ok(Target {
        host: host.to_owned(),
        port,
    })
}

/// A target read and resolved: the name (none for an IP literal), the
/// distinct canonical addresses in the order the connector tries them, and
/// who answered.
struct Resolved {
    name: Option<CanonicalName>,
    /// The host as typed writes the name other than in canonical form.
    noncanonical: bool,
    addrs: Vec<IpAddr>,
    by: &'static str,
    port: u16,
}

/// Reads the target as the gate reads names, and resolves it as the connector
/// does: pinned names first, then `lookup`.
fn resolve_target(
    pins: &PinTable,
    lookup: Lookup<'_>,
    args: &PassCheckArgs,
) -> Result<Resolved, CommandError> {
    let target = parse_target(&args.target)?;
    let host = canonicalize_server_name(target.host.as_bytes())
        .map_err(|e| bad_target(&args.target, &e.to_string()))?;
    let (name, found, by) = match host {
        WireHost::Address(ip) => (None, vec![ip], "literal"),
        WireHost::Name(name) => {
            let (found, by) = match pins.get(name.as_str()) {
                Some(pinned) => (pinned.to_vec(), "pinned"),
                None => match lookup(name.as_str()) {
                    Ok(found) => (found, "system"),
                    Err(e) if e.is_no_such_name() => {
                        return Err(CommandError::system(
                            "name-not-found",
                            format!(
                                "{name} does not resolve; under enforcement an unpinned name never does"
                            ),
                        )
                        .with_fix(CommandLine::with_classed("teapot hosts add {}=ADDR", &[(ArgClass::Filter, &name)])));
                    }
                    Err(e) => {
                        return Err(CommandError::system("lookup-failed", safe(&e.to_string()))
                            .with_fix(CommandLine::with_classed(
                                "teapot hosts add {}=ADDR",
                                &[(ArgClass::Filter, &name)],
                            )));
                    }
                },
            };
            (Some(name), found, by)
        }
        _ => return Err(bad_target(&args.target, "not a host name or address")),
    };
    let mut addrs: Vec<IpAddr> = Vec::new();
    for ip in found.into_iter().map(|ip| ip.to_canonical()) {
        if addrs.len() < CHECK_MAX_ADDRS && !addrs.contains(&ip) {
            addrs.push(ip);
        }
    }
    let noncanonical = name
        .as_ref()
        .is_some_and(|n| !spelled_canonically(target.host.as_bytes(), n));
    Ok(Resolved {
        name,
        noncanonical,
        addrs,
        by,
        port: target.port,
    })
}

/// The refusal of `pass check` when every address is refused: each
/// address's message, and the first refusal's code and fix.
fn refused_everywhere(
    verdicts: &[AddressVerdict],
    first_refusal: Option<&Refusal>,
    by: &str,
    target: &str,
) -> CommandError {
    let lines: Vec<String> = verdicts.iter().filter_map(|v| v.message.clone()).collect();
    let text = lines.join("; ");
    let error = CommandError::refused(
        first_refusal.map_or("pass-invalid", Refusal::code),
        if by == "literal" {
            text
        } else {
            format!("{} resolved by {by}: {text}", safe(target.trim()))
        },
    );
    match first_refusal.and_then(|r| r.fix.clone()) {
        Some(fix) => error.with_fix(fix),
        None => error,
    }
}

/// The answer for `args.target` from `gate`, with `pins` and `lookup` as the
/// connector's resolver (pins first). The gate is asked with
/// [`Gate::probe_address`]: the live decision, both passes and any latched
/// stop, counted nowhere.
pub(crate) fn check_with(
    gate: &Gate,
    pins: &PinTable,
    lookup: Lookup<'_>,
    args: &PassCheckArgs,
) -> Result<Reply<PassVerdict>, CommandError> {
    let Resolved {
        name,
        noncanonical,
        addrs,
        by,
        port,
    } = resolve_target(pins, lookup, args)?;
    let not_enforceable = not_enforceable_reasons(gate.start_pass().as_deref().map(|l| &l.pass));
    let mut verdicts = Vec::new();
    let mut first_refusal: Option<Refusal> = None;
    let mut unbound = true;
    for ip in &addrs {
        let sock = SocketAddr::new(*ip, port);
        match gate.probe_address(sock, None, name.as_ref()) {
            Ok(label) => {
                unbound &= label.is_none();
                verdicts.push(AddressVerdict {
                    address: sock.to_string(),
                    allowed: true,
                    destination: label.map(|l| safe(&l)),
                    code: None,
                    message: None,
                });
            }
            Err(refusal) => {
                verdicts.push(AddressVerdict {
                    address: sock.to_string(),
                    allowed: false,
                    destination: None,
                    code: Some(refusal.code().to_owned()),
                    message: Some(refusal_text(&refusal)),
                });
                first_refusal.get_or_insert(refusal);
            }
        }
    }
    let allowed = verdicts.iter().filter(|v| v.allowed).count();
    if allowed == 0 {
        let error = refused_everywhere(&verdicts, first_refusal.as_ref(), by, &args.target);
        return Err(not_enforceable_advice(&not_enforceable)
            .into_iter()
            .fold(error, CommandError::with_advice));
    }
    let shown_host = name.as_ref().map_or_else(
        || addrs.first().map_or_else(String::new, ToString::to_string),
        |n| n.as_str().to_owned(),
    );
    let spelled_refused = verdicts
        .iter()
        .filter(|v| v.allowed)
        .filter_map(|v| v.address.parse::<SocketAddr>().ok())
        .any(|sock| gate.names_restricted(sock));
    let mut reply = Reply::new(PassVerdict {
        target: safe(args.target.trim()),
        host: shown_host,
        port,
        resolved_by: by.to_owned(),
        verdict: if unbound { "unbound" } else { "allowed" }.to_owned(),
        addresses: verdicts,
        enforceable: not_enforceable.is_empty(),
        not_enforceable: not_enforceable.clone(),
        // bn-24i0: set by `check` in upstream mode.
        via_proxy: None,
    });
    reply = not_enforceable_advice(&not_enforceable)
        .into_iter()
        .fold(reply, Reply::advise);
    if unbound {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "unbound",
            "no pass is attached, so the gate allows everything",
        ));
    }
    if let Some(name) = name.as_ref().filter(|_| noncanonical && spelled_refused) {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "name-not-canonical",
            format!(
                "this destination lists names: a request that writes the host as typed (a trailing dot, a full-stop variant or Unicode) is refused with name-not-canonical; write it as `{name}`"
            ),
        ));
    }
    if allowed < addrs.len() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "some-addresses-refused",
            "some addresses are refused: the connector skips them and uses the allowed ones",
        ));
    }
    Ok(reply.next("teapot pass show"))
}

fn check<C: PassCtx>(ctx: &C, args: &PassCheckArgs) -> Result<Reply<PassVerdict>, CommandError> {
    let (gate, _) = ctx.current_gate()?;
    let hosts = super::hosts::pins(ctx)?;
    let pins = pin_table(&hosts);
    let mut reply = check_with(&gate, &pins, &system_lookup, args)?;
    // bn-24i0: through an upstream proxy, its own address must be permitted
    // too; the answer agrees with the engine's start-up check.
    if let Some((info, refusal)) = upstream_info(
        &ctx.listener_mode(),
        &gate,
        &pins,
        &system_lookup,
        &ctx.own_listeners(),
    ) {
        if let Some(refusal) = refusal {
            return Err(upstream_error(&refusal));
        }
        reply = reply.advise(upstream_advice(&info));
        reply.value.via_proxy = Some(info);
    }
    Ok(reply)
}

macro_rules! pass_handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for PassAttach {
            fn run(
                ctx: &$ctx,
                args: PassAttachArgs,
            ) -> impl Future<Output = Result<Reply<PassChange>, CommandError>> + Send {
                ready(attach(ctx, &args))
            }
        }
        impl Handler<$ctx> for PassDetach {
            fn run(
                ctx: &$ctx,
                args: PassDetachArgs,
            ) -> impl Future<Output = Result<Reply<PassChange>, CommandError>> + Send {
                ready(detach(ctx, &args))
            }
        }
        impl Handler<$ctx> for PassShow {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<PassReport>, CommandError>> + Send {
                ready(show(ctx, &playpen_doctor))
            }
        }
        impl Handler<$ctx> for PassCheck {
            fn run(
                ctx: &$ctx,
                args: PassCheckArgs,
            ) -> impl Future<Output = Result<Reply<PassVerdict>, CommandError>> + Send {
                ready(check(ctx, &args))
            }
        }
    };
}

pass_handlers!(Offline);
pass_handlers!(EngineCtx);

#[cfg(test)]
mod tests;
