//! Handlers of `scripts trust`, `scripts trust --follow` and `scripts
//! untrust` (bn-1s43), over `crate::lua::trust` and `crate::lua::follow`.
//!
//! bn-2o5i wrote the first form: `scripts trust` (level 3 always, with
//! `--dry-run` and `--digest`), `scripts untrust` and `scripts approvals`,
//! with or without an engine. Each reads the project's scripts as the
//! loader does (`teapot_lua::loader::discover_trusted`: the file and every
//! module, once, links refused), so the digest trusted is the digest the
//! loader computes. Every name is checked before anything is recorded. A
//! running engine loads newly trusted scripts at once (a reload) and stops
//! untrusted ones at once (a trust watcher look). bn-1s43 adds level 2 for
//! re-trust, the diff summary, what a script registers and `--follow`.
//!
//! Owner: bn-1s43 (bn-2o5i: the first form). Types:
//! `teapot_api::commands::scripts_trust`.

use std::future::{Future, ready};
use std::path::PathBuf;

use asupersync::Cx;
use hallpass::display_safe;
use teapot_api::commands::scripts_trust::{
    ApprovalRow, ScriptsApprovals, ScriptsTrust, ScriptsTrustArgs, ScriptsUntrust,
    ScriptsUntrustArgs, TrustRow,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, NoArgs, Reply};
use teapot_core::dirs::{self, Env};
use teapot_lua::loader::discover::{EXTENSION, check_name};
use teapot_lua::loader::{Discovered, Places, ScriptFile, discover_opened};
use teapot_store::open;

use super::Offline;
use super::pass::PassCtx;
use super::projects::existing;
use crate::approval::{ApprovalError, ApprovalStore};
use crate::engine::EngineCtx;
use crate::lua::trust::{ScriptTrust, Verdict};
use crate::policy_lock::PolicyLock;

/// First lines shown of a script.
const FIRST_LINES: usize = 8;

/// Longest first line shown, in characters.
const LINE_MAX: usize = 160;

/// What the trust handlers need beyond [`PassCtx`].
trait TrustCtx: PassCtx {
    /// The project's script trust and its scripts directory.
    fn script_trust(&self) -> Result<(ScriptTrust, PathBuf), CommandError>;

    /// The policy lock the approval store judges by.
    fn policy(&self) -> PolicyLock;

    /// Trust changed: put it in force. Offline there is nothing to tell.
    fn trust_changed(&self, _trusted: bool) -> impl Future<Output = Option<Advice>> + Send {
        async { None }
    }
}

impl TrustCtx for Offline {
    fn script_trust(&self) -> Result<(ScriptTrust, PathBuf), CommandError> {
        let env: Env = std::env::vars_os().collect();
        let state = dirs::state_dir(&env).map_err(|e| {
            CommandError::system(
                "state-dir-unknown",
                format!("cannot find the state directory: {e}"),
            )
            .with_fix("set HOME or XDG_STATE_HOME")
        })?;
        let dir = existing(self)?;
        let conn = open::open_read(&dir).map_err(|e| {
            CommandError::system("project-unreadable", e.to_string())
                .with_fix("teapot projects verify")
        })?;
        let id = open::project_id(&conn).map_err(|e| {
            CommandError::system("project-unreadable", e.to_string())
                .with_fix("teapot projects verify")
        })?;
        let scripts = dir.scripts_dir();
        Ok((
            ScriptTrust::new(ApprovalStore::new(state), id.to_string(), &scripts),
            scripts,
        ))
    }

    fn policy(&self) -> PolicyLock {
        // A locked engine's marker is checked through `lock_status`.
        PolicyLock::unlocked()
    }
}

/// The trust check of an offline process, for `scripts list` (bn-2o5i);
/// `None` when the project or its approval store cannot be read.
pub(super) fn offline_trust(ctx: &Offline) -> Option<crate::lua::loader::TrustCheck> {
    ctx.script_trust().ok().map(|(trust, _)| trust.check())
}

impl TrustCtx for EngineCtx {
    fn script_trust(&self) -> Result<(ScriptTrust, PathBuf), CommandError> {
        let scripts = self.project.scripts_dir();
        Ok((
            ScriptTrust::new(
                (*self.approvals).clone(),
                self.project_id.to_string(),
                &scripts,
            ),
            scripts,
        ))
    }

    fn policy(&self) -> PolicyLock {
        self.policy.clone()
    }

    async fn trust_changed(&self, trusted: bool) -> Option<Advice> {
        let Some(cx) = Cx::current() else {
            return Some(reload_advice("the engine could not reload now"));
        };
        if trusted {
            match self.lua.reload_scripts(&cx, Some(&self.bus)).await {
                Ok(_) => None,
                Err(e) => Some(reload_advice(&e.to_string())),
            }
        } else {
            self.lua.trust_tick(&cx, Some(&self.bus)).await;
            None
        }
    }
}

fn reload_advice(why: &str) -> Advice {
    Advice::new(
        AdviceLevel::Warn,
        "reload-needed",
        format!("trust was recorded, but the running engine did not reload ({why})"),
    )
    .with_command("teapot scripts reload")
}

fn approval_error(error: &ApprovalError) -> CommandError {
    match error {
        ApprovalError::PolicyLocked => {
            CommandError::refused("policy-locked", error.to_string()).with_fix("teapot proxy stop")
        }
        _ => {
            CommandError::system("approval-not-saved", error.to_string()).with_fix("teapot doctor")
        }
    }
}

/// The project's scripts as the loader reads them, every one taken.
fn read_scripts(dir: PathBuf) -> Discovered {
    discover_opened(
        &Places {
            bundled: &[],
            user: None,
            project: Some(dir),
        },
        &mut |_| true,
        crate::lua::trust::open_nonblocking,
    )
}

/// The names of `args`, checked, without repeats.
fn names(given: &[String]) -> Result<Vec<String>, CommandError> {
    if given.is_empty() {
        return Err(CommandError::usage(
            "no-script-named",
            "name the project scripts (the file names in .teapot/scripts/ without .lua)",
        )
        .with_fix("teapot scripts list"));
    }
    let mut out: Vec<String> = Vec::with_capacity(given.len());
    for name in given {
        let name = name.strip_suffix(".lua").unwrap_or(name);
        check_name(name).map_err(|why| CommandError::usage("bad-script-name", why))?;
        if !out.iter().any(|n| n == name) {
            out.push(name.to_owned());
        }
    }
    Ok(out)
}

/// The script `name` as read, or why it cannot be trusted.
fn find<'a>(found: &'a Discovered, name: &str) -> Result<&'a ScriptFile, CommandError> {
    if let Some(file) = found.scripts.iter().find(|f| f.id.name == name) {
        return Ok(file);
    }
    if let Some((_, error)) = found
        .problems
        .iter()
        .find(|(id, _)| id.name == name || id.name == "project")
    {
        return Err(CommandError::usage(
            "script-unreadable",
            format!(
                "project script `{name}` cannot be trusted: {}",
                display_safe(&error.message)
            ),
        )
        .with_fix("teapot scripts list"));
    }
    Err(CommandError::usage(
        "no-such-script",
        format!("there is no project script `{name}` (.teapot/scripts/{name}.{EXTENSION})"),
    )
    .with_fix("teapot scripts list"))
}

const fn state_word(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Trusted => "trusted",
        Verdict::Untrusted => "untrusted",
        Verdict::Changed => "changed",
    }
}

/// A row for `file` as read.
fn row(file: &ScriptFile, change: &str, verdict: Verdict) -> TrustRow {
    let text = String::from_utf8_lossy(&file.text);
    let first_lines = text
        .lines()
        .take(FIRST_LINES)
        .map(|line| {
            let line: String = line.chars().take(LINE_MAX).collect();
            display_safe(&line).into_owned()
        })
        .collect();
    TrustRow {
        name: file.id.name.clone(),
        change: change.to_owned(),
        state: state_word(verdict).to_owned(),
        digest: file.digest().to_hex(),
        size: file.size(),
        modules: file.modules.as_ref().map_or(0, |m| m.len() as u64),
        path: file.id.path.as_deref().map_or_else(String::new, |p| {
            display_safe(&p.to_string_lossy()).into_owned()
        }),
        first_lines,
        lines: text.lines().count() as u64,
    }
}

async fn trust<C: TrustCtx>(
    ctx: &C,
    args: ScriptsTrustArgs,
) -> Result<Reply<Vec<TrustRow>>, CommandError> {
    if ctx.lock_status().locked || ctx.policy().is_locked() {
        return Err(approval_error(&ApprovalError::PolicyLocked));
    }
    let wanted = names(&args.names)?;
    for d in &args.digest {
        if teapot_lua::Digest::from_hex(d).is_none() {
            return Err(CommandError::usage(
                "bad-digest",
                format!(
                    "`{}` is not a digest (64 hex digits, from --dry-run)",
                    display_safe(d)
                ),
            ));
        }
    }
    let pinned: Vec<String> = args.digest.iter().map(|d| d.to_ascii_lowercase()).collect();
    let (store, dir) = ctx.script_trust()?;
    let found = read_scripts(dir);
    // Every name is checked before anything is recorded.
    let mut files = Vec::with_capacity(wanted.len());
    for name in &wanted {
        let file = find(&found, name)?;
        let digest = file.digest().to_hex();
        if !pinned.is_empty() && !pinned.contains(&digest) {
            return Err(CommandError::usage(
                "digest-changed",
                format!(
                    "project script `{name}` is not at the digest you gave: it is {digest} now, so it changed since you looked; nothing was trusted"
                ),
            )
            .with_fix(format!("teapot scripts trust {name} --dry-run")));
        }
        files.push((file, store.verdict(file)));
    }
    let mut rows = Vec::with_capacity(files.len());
    let mut recorded = false;
    for (file, verdict) in files {
        let change = if verdict == Verdict::Trusted {
            "already-trusted"
        } else if args.dry_run {
            "would-trust"
        } else {
            store
                .trust(&ctx.policy(), file)
                .map_err(|e| approval_error(&e))?;
            recorded = true;
            "trusted"
        };
        rows.push(row(file, change, verdict));
    }
    let mut reply = Reply::new(rows);
    if args.dry_run {
        let pins: Vec<String> = reply
            .value
            .iter()
            .map(|r| format!("--digest {}", r.digest))
            .collect();
        reply = reply
            .advise(Advice::new(
                AdviceLevel::Info,
                "dry-run",
                "nothing was trusted; read each file before trusting it",
            ))
            .next(format!(
                "teapot scripts trust {} {}",
                wanted.join(" "),
                pins.join(" ")
            ));
        return Ok(reply);
    }
    if recorded && let Some(advice) = ctx.trust_changed(true).await {
        reply = reply.advise(advice);
    }
    Ok(reply.next("teapot scripts list"))
}

async fn untrust<C: TrustCtx>(
    ctx: &C,
    args: ScriptsUntrustArgs,
) -> Result<Reply<Vec<TrustRow>>, CommandError> {
    let wanted = names(&args.names)?;
    let (store, dir) = ctx.script_trust()?;
    let found = read_scripts(dir);
    let mut rows = Vec::with_capacity(wanted.len());
    let mut withdrew = false;
    for name in &wanted {
        let file = found.scripts.iter().find(|f| &f.id.name == name);
        let verdict = file.map_or(Verdict::Untrusted, |f| store.verdict(f));
        let removed = store
            .untrust(&format!("{name}.{EXTENSION}"))
            .map_err(|e| approval_error(&e))?;
        withdrew |= removed > 0;
        let change = if removed > 0 {
            "untrusted"
        } else {
            "not-trusted"
        };
        rows.push(file.map_or_else(
            || TrustRow {
                name: name.clone(),
                change: change.to_owned(),
                state: state_word(verdict).to_owned(),
                digest: String::new(),
                size: 0,
                modules: 0,
                path: String::new(),
                first_lines: Vec::new(),
                lines: 0,
            },
            |f| TrustRow {
                first_lines: Vec::new(),
                ..row(f, change, verdict)
            },
        ));
    }
    if withdrew {
        let _ = ctx.trust_changed(false).await;
    }
    Ok(Reply::new(rows).next("teapot scripts approvals"))
}

fn approvals<C: TrustCtx>(ctx: &C) -> Result<Reply<Vec<ApprovalRow>>, CommandError> {
    let (store, dir) = ctx.script_trust()?;
    let found = read_scripts(dir);
    let listed = store.listing().map_err(|e| approval_error(&e))?;
    let mut rows = Vec::new();
    for item in listed {
        let name = std::path::Path::new(&item.path)
            .file_stem()
            .map_or_else(String::new, |s| s.to_string_lossy().into_owned());
        let now = found
            .scripts
            .iter()
            .find(|f| f.id.name == name)
            .map(|f| f.digest().to_hex());
        for digest in item.digests {
            let state = match &now {
                None => "missing",
                Some(d) if *d == digest => "current",
                Some(_) => "old",
            };
            rows.push(ApprovalRow {
                name: display_safe(&name).into_owned(),
                state: state.to_owned(),
                digest,
                path: display_safe(&item.path).into_owned(),
            });
        }
    }
    Ok(Reply::new(rows).next("teapot scripts list"))
}

macro_rules! trust_handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for ScriptsTrust {
            async fn run(
                ctx: &$ctx,
                args: ScriptsTrustArgs,
            ) -> Result<Reply<Vec<TrustRow>>, CommandError> {
                trust(ctx, args).await
            }
        }

        impl Handler<$ctx> for ScriptsUntrust {
            async fn run(
                ctx: &$ctx,
                args: ScriptsUntrustArgs,
            ) -> Result<Reply<Vec<TrustRow>>, CommandError> {
                untrust(ctx, args).await
            }
        }

        impl Handler<$ctx> for ScriptsApprovals {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<Vec<ApprovalRow>>, CommandError>> + Send {
                ready(approvals(ctx))
            }
        }
    };
}

trust_handlers!(Offline);
trust_handlers!(EngineCtx);
