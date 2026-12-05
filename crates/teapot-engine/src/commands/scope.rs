//! `scope add|remove|list|clear` handlers.
//!
//! Rewrite `[[scope]]` atomically and swap the engine's scope snapshot
//! (`gate::scope`, bn-1xl); offline, write the file directly.
//!
//! Each change is an audit entry: the commands are `mutating`, so the
//! registry's audit middleware (bn-3je) records them with the pass ID and
//! digest in force, in the engine and offline alike.
//!
//! Owner: bn-3hf.
//!
//! # How a change is made
//!
//! The handler loads `config.toml`, reads the `scope` section, changes the
//! list, writes the section back and saves with [`Config::save`] (temp file in
//! the same directory, `fsync`, rename, `fsync` of the directory): a reader or
//! a kill sees the old file or the new one, never half of one. Comments and
//! other sections of the file are kept. In an engine the new scope is then put
//! in force with [`ScopeSnapshot::replace`](crate::gate::scope::ScopeSnapshot::replace),
//! so the gate refuses (or allows) originated traffic from the next check on,
//! before the command returns. One process-wide lock keeps two commands of one
//! engine from interleaving their read, change and write.
//!
//! Scope is not policy (plan 13), so none of this is refused by a locked
//! engine: it is in [`crate::policy_lock::NOT_LOCKED`] with its reason.
//!
//! # `--from-pass`
//!
//! Scope is never filled silently. With a pass attached, `--from-pass` adds
//! one host entry (no subdomains: pass names are exact) for each distinct
//! destination `names` entry and `hostname` hint, in pass order. The result
//! lists every entry with its status; `--dry-run` lists them and adds
//! nothing. With no pass it exits 1 and names `teapot pass attach`.

use std::future::{Future, ready};
use std::sync::{Arc, Mutex, PoisonError};
use teapot_api::registry::{ArgClass, CommandLine};

use crate::text::display_safe;
use teapot_api::commands::scope::{
    ScopeAdd, ScopeAddArgs, ScopeChange, ScopeClear, ScopeClearArgs, ScopeList, ScopeRemove,
    ScopeRemoveArgs, ScopeRow,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, NoArgs, Reply};
use teapot_core::filter::Filter;
use teapot_core::scope::{HostPattern, Scope, ScopeEntry, ScopeError};
use teapot_store::config::scope::Scope as ScopeSection;
use teapot_store::config::{Config, ConfigError, SECTIONS};
use teapot_store::query::ScanLimits;

use super::Offline;
use super::flows::open_reader;
use super::pass::{PassCtx, pass_in_use};
use super::projects::{ProjectCtx, existing, located};
use crate::engine::EngineCtx;

/// Serialises scope changes made inside one process (an engine runs several
/// commands at once; each is a read, a change and a write of one file).
static CHANGING: Mutex<()> = Mutex::new(());

/// Removed entries whose `add` command the `scope clear` advice spells out.
const RESTORE_LISTED: usize = 20;

/// What `scope` handlers need beyond [`PassCtx`]: to put a new scope in force
/// in the process that enforces it.
trait ScopeCtx: PassCtx {
    /// `scope` was saved; make it the scope in force, and return the advice
    /// the change brings. An offline process enforces nothing, so it does
    /// nothing.
    fn put_in_force(&self, _scope: &Scope) -> Vec<Advice> {
        Vec::new()
    }
}

impl ScopeCtx for Offline {}

impl ScopeCtx for EngineCtx {
    fn put_in_force(&self, scope: &Scope) -> Vec<Advice> {
        self.scope.replace(scope.clone());
        self.bus
            .publish_engine(crate::capture::bus::EngineEvent::FlowReset);
        // bn-zir9: a host switched to pass-through that is in scope now is
        // intercepted again; say so, with the command that passes it through.
        self.interception
            .passthrough()
            .rescope(scope, self.clock.now_utc())
            .into_iter()
            .map(|f| {
                Advice::new(
                    AdviceLevel::Warn,
                    f.code,
                    safe(&format!("{}: {}", f.host, f.message)),
                )
                .with_command(f.fix)
            })
            .collect()
    }
}

fn safe(text: &str) -> String {
    display_safe(text).into_owned()
}

fn config_error(error: &ConfigError) -> CommandError {
    match error {
        ConfigError::Io { .. } => CommandError::system("config-unreadable", error.to_string()),
        ConfigError::Section { name, .. } if name == "scope" => {
            CommandError::usage("invalid-scope", error.to_string()).with_fix("teapot scope list")
        }
        _ => {
            CommandError::usage("config-invalid", error.to_string()).with_fix("teapot config path")
        }
    }
}

fn scope_error(error: &ScopeError) -> CommandError {
    match error {
        ScopeError::TooMany => CommandError::usage("scope-full", error.to_string())
            .with_fix("teapot scope remove <entry>"),
        _ => CommandError::usage("invalid-scope", error.to_string()).with_fix("teapot scope list"),
    }
}

/// `config.toml` for editing: the project must exist.
fn load_for_edit(ctx: &impl ProjectCtx) -> Result<Config, CommandError> {
    let path = existing(ctx)?.config_path();
    Config::load_for_edit(&path, SECTIONS).map_err(|e| config_error(&e))
}

/// The scope in force for a read: the engine's own, else what `config.toml`
/// holds (a missing file or project is the empty scope).
fn read(ctx: &impl ProjectCtx) -> Result<Arc<Scope>, CommandError> {
    if let Some(scope) = ctx.scope_in_force() {
        return Ok(scope);
    }
    let path = located(ctx)?.dir.config_path();
    let config = Config::load_with(&path, SECTIONS).map_err(|e| config_error(&e))?;
    let section = config
        .section::<ScopeSection>()
        .map_err(|e| config_error(&e))?;
    Ok(Arc::new(section.0))
}

/// The scope for a flows reader: what [`read`] gives, or the empty scope (in
/// which nothing is in scope) when the file cannot be read, so `flows list`
/// does not start failing over a section it does not otherwise use.
pub(super) fn scope_in_force(ctx: &impl ProjectCtx) -> Arc<Scope> {
    read(ctx).unwrap_or_default()
}

/// Saves `scope` as the `scope` section of `config`, and writes the file.
fn save(config: &mut Config, scope: &Scope) -> Result<(), CommandError> {
    config
        .set_section(&ScopeSection(scope.clone()))
        .map_err(|e| config_error(&e))?;
    config.save().map_err(|e| config_error(&e))
}

const fn subdomains(entry: &ScopeEntry) -> bool {
    matches!(
        entry.host(),
        HostPattern::WithSubdomains(_) | HostPattern::SubdomainsOnly(_)
    )
}

fn row(entry: &ScopeEntry) -> ScopeRow {
    ScopeRow {
        entry: entry.target_text(),
        subdomains: subdomains(entry),
        path: entry.path().as_str().to_owned(),
    }
}

fn change(entry: &ScopeEntry, status: &str, flows: Option<u64>) -> ScopeChange {
    let ScopeRow {
        entry,
        subdomains,
        path,
    } = row(entry);
    ScopeChange {
        entry,
        subdomains,
        path,
        status: status.to_owned(),
        flows,
    }
}

/// The entry an operator typed: target, `--subdomains`, `--path`.
fn parse_entry(
    target: &str,
    with_subdomains: bool,
    path: Option<&str>,
) -> Result<ScopeEntry, CommandError> {
    let bad = |e: &dyn std::fmt::Display| {
        CommandError::usage(
            "invalid-scope-entry",
            format!(
                "`{}` is not a scope entry: {}",
                // bn-3o32: as the audit log records the target (user
                // information, sensitive and secret-formatted values
                // masked); the parser's words may repeat it.
                safe(&teapot_api::registry::url_for_record(target)),
                safe(&teapot_api::registry::redaction::filter_for_record(
                    &e.to_string()
                ))
            ),
        )
        .with_fix("teapot scope add app.example.com --subdomains")
    };
    let mut entry = ScopeEntry::parse(target.trim()).map_err(|e| bad(&e))?;
    if with_subdomains {
        entry = entry.with_subdomains().map_err(|e| bad(&e))?;
    }
    if let Some(path) = path {
        entry = entry.with_path(path).map_err(|e| bad(&e))?;
    }
    Ok(entry)
}

/// How many recorded flows `entry` covers, for `--dry-run`; `None` when the
/// store cannot be read (the preview still shows the entry). The second value
/// is false when the count is a lower bound.
fn flows_covered(ctx: &impl ProjectCtx, entry: &ScopeEntry) -> Option<(u64, bool)> {
    let mut reader = open_reader(ctx).ok()?;
    let mut only = Scope::default();
    only.add(entry.clone()).ok()?;
    reader.set_scope(Arc::new(only));
    let filter = Filter::parse("in:scope").ok()?;
    let count = reader.count(&filter, ScanLimits::default()).ok()?;
    Some((count.matched, count.complete))
}

/// The names `--from-pass` takes from `pass`: each destination's `names`,
/// then its `hostname` hint, no name twice. Names that are not a scope entry
/// are skipped and returned with why.
fn pass_entries(pass: &hallpass::Pass) -> (Vec<ScopeEntry>, Vec<Advice>) {
    let mut seen: Vec<String> = Vec::new();
    let mut entries: Vec<ScopeEntry> = Vec::new();
    let mut skipped = Vec::new();
    for destination in &pass.destinations {
        let names = destination.names.iter().map(hallpass::HostName::as_str);
        let hint = destination.hostname.as_deref();
        for raw in names.chain(hint) {
            if seen.iter().any(|s| s == raw) {
                continue;
            }
            seen.push(raw.to_owned());
            match ScopeEntry::parse(raw) {
                Ok(entry) if !entries.contains(&entry) => entries.push(entry),
                Ok(_) => {}
                Err(e) => skipped.push(Advice::new(
                    AdviceLevel::Warn,
                    "name-skipped",
                    format!(
                        "`{}` in the pass is not a scope entry, so it was not added: {}",
                        safe(raw),
                        safe(&e.to_string())
                    ),
                )),
            }
        }
    }
    (entries, skipped)
}

fn changing() -> std::sync::MutexGuard<'static, ()> {
    CHANGING.lock().unwrap_or_else(PoisonError::into_inner)
}

fn with_advice(mut reply: Reply<Vec<ScopeChange>>, advice: Vec<Advice>) -> Reply<Vec<ScopeChange>> {
    for a in advice {
        reply = reply.advise(a);
    }
    reply
}

// ---- add ----------------------------------------------------------------------

fn add<C: ScopeCtx>(ctx: &C, args: &ScopeAddArgs) -> Result<Reply<Vec<ScopeChange>>, CommandError> {
    let mut advice = Vec::new();
    let wanted: Vec<ScopeEntry> = if args.from_pass {
        if args.target.is_some() || args.subdomains || args.path.is_some() {
            return Err(CommandError::usage(
                "from-pass-alone",
                "--from-pass takes its entries from the pass; give no target, --subdomains or --path with it",
            )
            .with_fix("teapot scope add --from-pass --dry-run"));
        }
        let Some(loaded) = pass_in_use(ctx)? else {
            return Err(CommandError::usage(
                "no-pass",
                "no pass is attached, so there are no names to take",
            )
            .with_fix("teapot pass attach <file>"));
        };
        let (entries, skipped) = pass_entries(&loaded.pass);
        advice.extend(skipped);
        if entries.is_empty() {
            return Ok(with_advice(Reply::new(Vec::new()), advice).advise(Advice::new(
                AdviceLevel::Info,
                "pass-lists-no-names",
                "the attached pass lists no destination names and no hostname hints, so nothing was added",
            ))
            .next("teapot scope add <host>"));
        }
        entries
    } else {
        let Some(target) = &args.target else {
            return Err(CommandError::usage(
                "no-target",
                "name what to add: a host, an origin or a pattern, or use --from-pass",
            )
            .with_fix("teapot scope add app.example.com"));
        };
        vec![parse_entry(target, args.subdomains, args.path.as_deref())?]
    };

    let _guard = changing();
    let mut config = load_for_edit(ctx)?;
    let mut scope = config
        .section::<ScopeSection>()
        .map_err(|e| config_error(&e))?
        .0;
    let mut rows = Vec::new();
    let mut added = 0_usize;
    let mut incomplete = false;
    for entry in &wanted {
        let new = scope.add(entry.clone()).map_err(|e| scope_error(&e))?;
        let status = match (new, args.dry_run) {
            (false, _) => "already-in-scope",
            (true, false) => "added",
            (true, true) => "would-add",
        };
        let flows = if new && args.dry_run {
            flows_covered(ctx, entry).map(|(n, complete)| {
                incomplete |= !complete;
                n
            })
        } else {
            None
        };
        added += usize::from(new);
        rows.push(change(entry, status, flows));
    }
    if added > 0 && !args.dry_run {
        save(&mut config, &scope)?;
        advice.extend(ctx.put_in_force(&scope));
    }
    if incomplete {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "count-incomplete",
            "a flow count is a lower bound: the scan limit was reached",
        ));
    }
    if added == 0 && !wanted.is_empty() {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "nothing-to-add",
            "everything named is in scope already; nothing was changed",
        ));
    }
    let reply = with_advice(Reply::new(rows), advice);
    Ok(if args.dry_run && added > 0 {
        let command = if args.from_pass {
            CommandLine::fixed("teapot scope add --from-pass")
        } else {
            add_line(&wanted[0])
        };
        reply
            .advise(Advice::new(
                AdviceLevel::Info,
                "dry-run",
                "nothing was added; run the command to add it",
            ))
            .next(command)
    } else {
        reply.next("teapot scope list")
    })
}

// ---- remove -------------------------------------------------------------------

fn remove<C: ScopeCtx>(
    ctx: &C,
    args: &ScopeRemoveArgs,
) -> Result<Reply<Vec<ScopeChange>>, CommandError> {
    let entry = parse_entry(&args.target, args.subdomains, args.path.as_deref())?;
    let _guard = changing();
    let mut config = load_for_edit(ctx)?;
    let mut scope = config
        .section::<ScopeSection>()
        .map_err(|e| config_error(&e))?
        .0;
    if !scope.remove(&entry) {
        let held = if scope.is_empty() {
            "the scope is empty".to_owned()
        } else {
            let listed: Vec<String> = scope
                .entries()
                .iter()
                .take(10)
                .map(|e| safe(&e.to_string()))
                .collect();
            let more = scope.entries().len().saturating_sub(10);
            format!(
                "the scope holds: {}{}",
                listed.join(", "),
                if more > 0 {
                    format!(" and {more} more")
                } else {
                    String::new()
                }
            )
        };
        return Err(CommandError::usage(
            "not-in-scope",
            format!(
                "{} is not in scope; {held} (an entry is the host with its --subdomains and --path as added)",
                safe(&entry.to_string())
            ),
        )
        .with_fix("teapot scope list"));
    }
    let advice = if args.dry_run {
        Vec::new()
    } else {
        save(&mut config, &scope)?;
        ctx.put_in_force(&scope)
    };
    let status = if args.dry_run {
        "would-remove"
    } else {
        "removed"
    };
    let mut reply = with_advice(Reply::new(vec![change(&entry, status, None)]), advice);
    if args.dry_run {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "dry-run",
            "nothing was removed",
        ));
    } else if scope.is_empty() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "scope-empty",
            "the scope is empty now, so teapot refuses all traffic it originates",
        ));
    }
    // bn-3o32: the command that does what the dry run showed, built from
    // the recorded form of the target (a redacted line is advice, not a
    // command).
    let removal = args
        .dry_run
        .then(|| {
            teapot_api::registry::call_command::<ScopeRemove>(&ScopeRemoveArgs {
                dry_run: false,
                ..args.clone()
            })
        })
        .flatten();
    Ok(match removal {
        Some(line) => reply.next(line),
        None => reply.next("teapot scope list"),
    })
}

/// The `scope add` that puts `entry` back, from its target text, its
/// subdomain flag and its path.
pub(crate) fn add_line(entry: &ScopeEntry) -> CommandLine {
    let (target, subdomains, path) = entry.add_parts();
    let mut line = CommandLine::with_classed("teapot scope add {}", &[(ArgClass::Filter, &target)]);
    if subdomains {
        line = line.with_tail("--subdomains");
    }
    if let Some(path) = path {
        line = line.with_tail_classed("--path {}", &[(ArgClass::Filter, &path)]);
    }
    line
}

// ---- list ---------------------------------------------------------------------

fn list(ctx: &impl ProjectCtx) -> Result<Reply<Vec<ScopeRow>>, CommandError> {
    let scope = read(ctx)?;
    let rows: Vec<ScopeRow> = scope.entries().iter().map(row).collect();
    Ok(if rows.is_empty() {
        Reply::new(rows)
            .advise(Advice::new(
                AdviceLevel::Info,
                "scope-empty",
                "the scope is empty, so teapot refuses all traffic it originates",
            ))
            .next("teapot scope add <host>")
    } else {
        Reply::new(rows).next("teapot flows list in:scope")
    })
}

// ---- clear --------------------------------------------------------------------

fn clear<C: ScopeCtx>(
    ctx: &C,
    args: &ScopeClearArgs,
) -> Result<Reply<Vec<ScopeChange>>, CommandError> {
    let _guard = changing();
    let mut config = load_for_edit(ctx)?;
    let mut scope = config
        .section::<ScopeSection>()
        .map_err(|e| config_error(&e))?
        .0;
    let removed: Vec<ScopeEntry> = scope.entries().to_vec();
    if removed.is_empty() {
        return Ok(Reply::new(Vec::new())
            .advise(Advice::new(
                AdviceLevel::Info,
                "scope-empty",
                "the scope is empty already; nothing was changed",
            ))
            .next("teapot scope add <host>"));
    }
    scope.clear();
    let advice = if args.dry_run {
        Vec::new()
    } else {
        save(&mut config, &scope)?;
        ctx.put_in_force(&scope)
    };
    let status = if args.dry_run {
        "would-remove"
    } else {
        "removed"
    };
    let rows = removed.iter().map(|e| change(e, status, None)).collect();
    let mut reply = with_advice(Reply::new(rows), advice);
    if args.dry_run {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "dry-run",
            "nothing was removed",
        ));
        return Ok(reply.next("teapot scope clear"));
    }
    // Reversible: the commands that put every entry back.
    for entry in removed.iter().take(RESTORE_LISTED) {
        reply = reply.advise(
            Advice::new(
                AdviceLevel::Info,
                "restore",
                format!("to put {} back", safe(&entry.to_string())),
            )
            .with_command(add_line(entry)),
        );
    }
    if removed.len() > RESTORE_LISTED {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "restore-more",
            format!(
                "and {} more entries were removed",
                removed.len() - RESTORE_LISTED
            ),
        ));
    }
    Ok(reply
        .advise(Advice::new(
            AdviceLevel::Warn,
            "scope-empty",
            "the scope is empty now, so teapot refuses all traffic it originates",
        ))
        .next("teapot scope add <host>"))
}

// ---- Handlers -----------------------------------------------------------------

macro_rules! scope_handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for ScopeAdd {
            fn run(
                ctx: &$ctx,
                args: ScopeAddArgs,
            ) -> impl Future<Output = Result<Reply<Vec<ScopeChange>>, CommandError>> + Send {
                ready(add(ctx, &args))
            }
        }
        impl Handler<$ctx> for ScopeRemove {
            fn run(
                ctx: &$ctx,
                args: ScopeRemoveArgs,
            ) -> impl Future<Output = Result<Reply<Vec<ScopeChange>>, CommandError>> + Send {
                ready(remove(ctx, &args))
            }
        }
        impl Handler<$ctx> for ScopeList {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<Vec<ScopeRow>>, CommandError>> + Send {
                ready(list(ctx))
            }
        }
        impl Handler<$ctx> for ScopeClear {
            fn run(
                ctx: &$ctx,
                args: ScopeClearArgs,
            ) -> impl Future<Output = Result<Reply<Vec<ScopeChange>>, CommandError>> + Send {
                ready(clear(ctx, &args))
            }
        }
    };
}

scope_handlers!(Offline);
scope_handlers!(EngineCtx);
