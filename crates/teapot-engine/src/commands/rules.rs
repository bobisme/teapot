//! `rules` handlers.
//!
//! Rewrite `[[rules]]` atomically and notify the engine; refuse a rule aimed at
//! an out-of-scope host; a map-local rule asks for approval (bn-1f9).
//!
//! Owner: bn-2us.
//!
//! # How a change is made
//!
//! As `scope` does (bn-3hf): load `config.toml`, change the `rules` section,
//! save with [`Config::save`] (temp file, `fsync`, rename), then compile the
//! new set ([`RuleSet::compile`]) and put it in force in the engine
//! ([`Rules::replace`](crate::rules::Rules::replace)) before the command
//! returns, so the next request meets it. Offline there is no engine to tell
//! and the file is all there is. One process-wide lock keeps two commands of
//! one engine from interleaving their read, change and write.
//!
//! # Naming a rule
//!
//! A rule is named by its place in the run order (`rules list`, from 1) or by
//! its name. Names made by `rules add` are `<kind>-<k>`; a name that is only
//! digits is refused so that a number is never also a name.
//!
//! # A `map-local` rule
//!
//! It reads a file, so it runs only once approved (plan 13, bn-1f9). `rules
//! add map-local` adds it switched on but unapproved ([`DisabledWhy::Unapproved`]:
//! never reads) and says which command approves it. `--approve` and `rules
//! approve` are level 3 (a typed confirmation at a terminal) and are in
//! `LOCKED`; the approval store refuses them while the policy is locked. A
//! confirmation cannot be asked from here (a handler has no terminal), so the
//! registry's level does that: the CLI asks before it calls the handler again.

use std::future::{Future, ready};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};
use teapot_api::registry::{ArgClass, CommandLine};

use crate::text::display_safe;
use teapot_api::commands::rules::{
    RuleChange, RuleDirection, RuleKind, RuleRow, RuleTarget, RuleTargetArgs, RulesAdd,
    RulesAddArgs, RulesApprove, RulesList, RulesRemove, RulesRevoke, RulesToggle,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, NoArgs, Reply};
use teapot_core::dirs::{self, Env};
use teapot_core::filter::Filter;
use teapot_core::filter::ast::{Expr, ExprKind, StrField, StrTerm, StrTest, Term};
use teapot_core::names::canonical::{WireHost, canonicalize_authority};
use teapot_core::scope::Scope;
use teapot_store::config::rules::{Direction, Kind, NAME_MAX, Rule, Rules as RulesSection, Target};
use teapot_store::config::{Config, ConfigError, SECTIONS};
use teapot_store::open;
use teapot_store::query::{FlowReader, ListOptions, Order, ScanLimits, SortKey};

use super::Offline;
use super::flows::open_reader;
use super::pass::PassCtx;
use super::projects::{ProjectCtx, existing};
use super::scope::scope_in_force;
use crate::approval::{self, ApprovalError, ApprovalStore};
use crate::engine::EngineCtx;
use crate::policy_lock::PolicyLock;
use crate::rules::{DisabledWhy, IMPLICIT_FILTER, LoadContext, RuleSet, map_local};

/// Serialises rule changes made inside one process.
static CHANGING: Mutex<()> = Mutex::new(());

/// Most flow IDs a `--dry-run` lists.
const DRY_RUN_FLOWS: usize = 20;

/// Longest summary text, in characters.
const SUMMARY_MAX: usize = 80;

/// What `rules` handlers need beyond [`PassCtx`].
trait RulesCtx: PassCtx {
    /// The approval store and the project ID it is keyed by.
    fn approvals(&self) -> Result<(ApprovalStore, String), CommandError>;

    /// The policy lock `approve` is judged by.
    fn policy(&self) -> PolicyLock;

    /// `set` was saved; make it the set in force. Offline enforces nothing.
    fn put_in_force(&self, _set: RuleSet) {}
}

impl RulesCtx for Offline {
    fn approvals(&self) -> Result<(ApprovalStore, String), CommandError> {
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
        Ok((ApprovalStore::new(state), id.to_string()))
    }

    fn policy(&self) -> PolicyLock {
        // The locked engine's marker is checked by `refuse_when_locked`.
        PolicyLock::unlocked()
    }
}

impl RulesCtx for EngineCtx {
    fn approvals(&self) -> Result<(ApprovalStore, String), CommandError> {
        Ok(((*self.approvals).clone(), self.project_id.to_string()))
    }

    fn policy(&self) -> PolicyLock {
        self.policy.clone()
    }

    fn put_in_force(&self, set: RuleSet) {
        self.rules.replace(set);
    }
}

fn safe(text: &str) -> String {
    display_safe(text).into_owned()
}

fn changing() -> MutexGuard<'static, ()> {
    CHANGING.lock().unwrap_or_else(PoisonError::into_inner)
}

fn config_error(error: &ConfigError) -> CommandError {
    match error {
        ConfigError::Io { .. } => CommandError::system("config-unreadable", error.to_string()),
        ConfigError::Section { name, .. } if name == "rules" => {
            CommandError::usage("invalid-rules", error.to_string()).with_fix("teapot rules list")
        }
        _ => {
            CommandError::usage("config-invalid", error.to_string()).with_fix("teapot config path")
        }
    }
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

/// Refuses while a locked engine runs for the project: approving widens what
/// runs (an engine's own lock is also checked by the approval store).
fn refuse_when_locked(ctx: &impl RulesCtx) -> Result<(), CommandError> {
    if ctx.lock_status().locked || ctx.policy().is_locked() {
        return Err(approval_error(&ApprovalError::PolicyLocked));
    }
    Ok(())
}

fn load(ctx: &impl ProjectCtx) -> Result<(Config, RulesSection), CommandError> {
    let path = existing(ctx)?.config_path();
    let config = Config::load_for_edit(&path, SECTIONS).map_err(|e| config_error(&e))?;
    let rules = config
        .section::<RulesSection>()
        .map_err(|e| config_error(&e))?;
    Ok((config, rules))
}

/// The set `section` compiles to now: approvals are looked up.
fn compile(ctx: &impl RulesCtx, section: &RulesSection) -> Result<RuleSet, CommandError> {
    let (approvals, project_id) = ctx.approvals()?;
    let dir = existing(ctx)?;
    Ok(RuleSet::compile(
        section,
        &LoadContext {
            project_id: &project_id,
            project_root: dir.root(),
            approvals: &approvals,
        },
    ))
}

/// Saves `section`, compiles it and puts it in force; returns the set.
fn commit(
    ctx: &impl RulesCtx,
    config: &mut Config,
    section: &RulesSection,
) -> Result<RuleSet, CommandError> {
    config.set_section(section).map_err(|e| config_error(&e))?;
    config.save().map_err(|e| config_error(&e))?;
    refresh(ctx, section)
}

/// Compiles `section` and puts it in force (after an approval changed).
fn refresh(ctx: &impl RulesCtx, section: &RulesSection) -> Result<RuleSet, CommandError> {
    let set = compile(ctx, section)?;
    ctx.put_in_force(set.clone());
    Ok(set)
}

// ---- Rows ---------------------------------------------------------------------

const fn kind_of(kind: Kind) -> RuleKind {
    match kind {
        Kind::Block => RuleKind::Block,
        Kind::MapRemote => RuleKind::MapRemote,
        Kind::MapLocal => RuleKind::MapLocal,
        Kind::SetHeader => RuleKind::SetHeader,
        Kind::Replace => RuleKind::Replace,
    }
}

const fn store_kind(kind: RuleKind) -> Kind {
    match kind {
        RuleKind::Block => Kind::Block,
        RuleKind::MapRemote => Kind::MapRemote,
        RuleKind::MapLocal => Kind::MapLocal,
        RuleKind::SetHeader => Kind::SetHeader,
        RuleKind::Replace => Kind::Replace,
    }
}

const fn direction_of(direction: Direction) -> RuleDirection {
    match direction {
        Direction::Request => RuleDirection::Request,
        Direction::Response => RuleDirection::Response,
        Direction::Both => RuleDirection::Both,
    }
}

const fn store_direction(direction: RuleDirection) -> Direction {
    match direction {
        RuleDirection::Request => Direction::Request,
        RuleDirection::Response => Direction::Response,
        RuleDirection::Both => Direction::Both,
    }
}

const fn store_target(target: RuleTarget) -> Target {
    match target {
        RuleTarget::Body => Target::Body,
        RuleTarget::Headers => Target::Headers,
    }
}

fn clip(text: &str) -> String {
    let text = safe(text);
    if text.chars().count() <= SUMMARY_MAX {
        text
    } else {
        let cut: String = text.chars().take(SUMMARY_MAX).collect();
        format!("{cut}...")
    }
}

/// What the rule does, from its arguments.
fn summary(rule: &Rule) -> String {
    let get = |v: &Option<String>| v.as_deref().unwrap_or_default().to_owned();
    match rule.kind {
        Kind::Block => "answers 403; nothing is sent".to_owned(),
        Kind::MapRemote => format!("send to {}", clip(&get(&rule.to))),
        Kind::MapLocal => format!(
            "answer {} from {}",
            rule.status.unwrap_or(200),
            clip(&get(&rule.path))
        ),
        Kind::SetHeader => rule.value.as_ref().map_or_else(
            || format!("remove {}", clip(&get(&rule.header))),
            |value| format!("set {}: {}", clip(&get(&rule.header)), clip(value)),
        ),
        Kind::Replace => format!(
            "replace {}{} with {} in the {}",
            if rule.regex { "regex " } else { "" },
            clip(&get(&rule.pattern)),
            clip(&get(&rule.replacement)),
            match rule.target.unwrap_or_default() {
                Target::Body => "body",
                Target::Headers => "headers",
            }
        ),
    }
}

fn status_of(set: &RuleSet, name: &str) -> &'static str {
    set.disabled()
        .iter()
        .find(|d| d.name == name)
        .map_or("running", |d| match d.why {
            DisabledWhy::Off => "off",
            DisabledWhy::Unapproved => "unapproved",
            DisabledWhy::Invalid(_) => "invalid",
        })
}

fn matched(reader: Option<&FlowReader>, name: &str) -> Option<u64> {
    let filter = Filter::parse(&format!("tag:rule:{name}")).ok()?;
    let count = reader?.count(&filter, ScanLimits::default()).ok()?;
    Some(count.matched)
}

fn row(n: usize, rule: &Rule, set: &RuleSet, reader: Option<&FlowReader>) -> RuleRow {
    RuleRow {
        n: u32::try_from(n).unwrap_or(u32::MAX),
        name: rule.name.clone(),
        kind: kind_of(rule.kind),
        filter: rule
            .filter
            .as_deref()
            .map_or_else(|| IMPLICIT_FILTER.to_owned(), safe),
        direction: direction_of(rule.direction),
        enabled: rule.enabled,
        status: status_of(set, &rule.name).to_owned(),
        summary: summary(rule),
        matched: matched(reader, &rule.name),
    }
}

fn change(rule: RuleRow, what: &str) -> RuleChange {
    RuleChange {
        rule,
        change: what.to_owned(),
        flows: None,
        flow_ids: Vec::new(),
    }
}

/// The rules in run order, numbered from 1.
fn numbered(section: &RulesSection) -> Vec<(usize, &Rule)> {
    section
        .in_order()
        .into_iter()
        .enumerate()
        .map(|(i, r)| (i + 1, r))
        .collect()
}

/// The rule `target` names: a number from `rules list`, else a name.
fn find<'a>(section: &'a RulesSection, target: &str) -> Result<(usize, &'a Rule), CommandError> {
    let list = numbered(section);
    let target = target.trim();
    let found = if !target.is_empty() && target.bytes().all(|b| b.is_ascii_digit()) {
        target
            .parse::<usize>()
            .ok()
            .and_then(|n| list.iter().find(|(i, _)| *i == n))
    } else {
        list.iter().find(|(_, r)| r.name == target)
    };
    found.map(|&(n, r)| (n, r)).ok_or_else(|| {
        let held = if list.is_empty() {
            "there are no rules".to_owned()
        } else {
            format!(
                "there are {} rules, numbered 1 to {}",
                list.len(),
                list.len()
            )
        };
        CommandError::usage(
            "no-such-rule",
            format!("`{}` is not a rule number or name; {held}", safe(target)),
        )
        .with_fix("teapot rules list")
    })
}

// ---- Scope check --------------------------------------------------------------

/// The `host:` terms of `filter` that aim at a host no scope entry covers.
/// A term under `not` aims away from a host, and a pattern that is not a
/// name or `*.name` (a regex, `a*b`) is not an explicit aim: both are left
/// alone. Returns the text to put in `teapot scope add`.
fn uncovered_hosts(filter: &Filter, scope: &Scope) -> Vec<String> {
    fn walk(expr: &Expr, scope: &Scope, out: &mut Vec<String>) {
        match &expr.kind {
            ExprKind::And(parts) | ExprKind::Or(parts) => {
                for part in parts {
                    walk(part, scope, out);
                }
            }
            ExprKind::Term(Term::Str(StrTerm {
                field: StrField::Host,
                test: StrTest::Glob(pattern),
            })) => {
                let text = pattern.text.as_str();
                let (name, wildcard) = text
                    .strip_prefix("*.")
                    .map_or((text, false), |rest| (rest, true));
                if name.is_empty() || name.contains('*') {
                    return;
                }
                let Ok(host) = canonicalize_authority(name.as_bytes()) else {
                    return;
                };
                if scope.covers_host(&host) {
                    return;
                }
                let spelled = match host {
                    WireHost::Name(n) => n.as_str().to_owned(),
                    other => match other {
                        WireHost::Address(ip) => ip.to_string(),
                        _ => return,
                    },
                };
                let target = if wildcard {
                    format!("*.{spelled}")
                } else {
                    spelled
                };
                if !out.contains(&target) {
                    out.push(target);
                }
            }
            // A term under `not` aims away from a host; other terms name none.
            ExprKind::Not(_) | ExprKind::Term(_) => {}
        }
    }
    let mut out = Vec::new();
    if let Some(root) = &filter.root {
        walk(root, scope, &mut out);
    }
    out
}

fn scope_refusal(hosts: &[String]) -> CommandError {
    let fix = CommandLine::with_classed("teapot scope add {}", &[(ArgClass::Filter, &hosts[0])]);
    let named: Vec<String> = hosts.iter().map(|h| format!("`{}`", safe(h))).collect();
    CommandError::refused(
        "out-of-scope-host",
        format!(
            "the filter aims the rule at {}, which no scope entry covers, and a rule applies only to in-scope traffic; nothing was added",
            named.join(", ")
        ),
    )
    .with_fix(fix.clone())
    .with_advice(
        Advice::new(
            AdviceLevel::Info,
            "scope-add",
            "to put the host in scope, then add the rule again",
        )
        .with_command(fix),
    )
}

// ---- add ----------------------------------------------------------------------

fn usage(
    reason: &'static str,
    message: impl Into<String>,
    fix: impl Into<CommandLine>,
) -> CommandError {
    CommandError::usage(reason, message).with_fix(fix)
}

/// The rule `args` describe, without its name.
fn build(args: &RulesAddArgs, name: &str) -> Result<Rule, CommandError> {
    let kind = store_kind(args.kind);
    let mut rule = Rule::new(name, kind);
    let filter = args.filter.trim();
    rule.filter = (!(filter.is_empty() || filter == "-" || filter == IMPLICIT_FILTER))
        .then(|| filter.to_owned());
    if let Some(direction) = args.direction {
        rule.direction = store_direction(direction);
    }
    rule.order = args.order.unwrap_or(0);
    rule.target = args.target.map(store_target);
    rule.status = args.status;
    rule.content_type.clone_from(&args.content_type);
    rule.regex = args.regex;

    let words = kind.as_str();
    let wrong = |wanted: &str, example: &'static str| {
        usage(
            "wrong-arguments",
            format!("a {words} rule takes {wanted}"),
            CommandLine::fixed(example),
        )
    };
    let given = args.args.as_slice();
    if args.remove && kind != Kind::SetHeader {
        return Err(usage(
            "wrong-arguments",
            format!("--remove is for set-header rules, not {words}"),
            "teapot rules add set-header host:app.example.com 'X-Debug' --remove",
        ));
    }
    match (kind, given) {
        (Kind::Block, []) => {}
        (Kind::Block, _) => {
            return Err(wrong(
                "no arguments",
                "teapot rules add block host:ads.example.com",
            ));
        }
        (Kind::MapRemote, [to]) => rule.to = Some(to.trim().to_owned()),
        (Kind::MapRemote, _) => {
            return Err(wrong(
                "one argument, the destination",
                "teapot rules add map-remote host:app.example.com http://staging.example.com:8080",
            ));
        }
        (Kind::MapLocal, [path]) => rule.path = Some(path.clone()),
        (Kind::MapLocal, _) => {
            return Err(wrong(
                "one argument, the file",
                "teapot rules add map-local path:/config.json fixtures/config.json",
            ));
        }
        (Kind::SetHeader, [header]) => {
            let example = "teapot rules add set-header host:app.example.com 'X-Test: 1'";
            match (header.split_once(':'), args.remove) {
                (Some((name, value)), false) => {
                    rule.header = Some(name.trim().to_owned());
                    rule.value = Some(value.trim().to_owned());
                }
                (None, true) => rule.header = Some(header.trim().to_owned()),
                (Some(_), true) => {
                    return Err(usage(
                        "wrong-arguments",
                        "--remove takes a header name with no value",
                        "teapot rules add set-header host:app.example.com X-Debug --remove",
                    ));
                }
                (None, false) => {
                    return Err(usage(
                        "wrong-arguments",
                        "a set-header rule takes 'Name: value', or a name with --remove",
                        example,
                    ));
                }
            }
        }
        (Kind::SetHeader, _) => {
            return Err(wrong(
                "one argument, 'Name: value'",
                "teapot rules add set-header host:app.example.com 'X-Test: 1'",
            ));
        }
        (Kind::Replace, [pattern]) => rule.pattern = Some(pattern.clone()),
        (Kind::Replace, [pattern, replacement]) => {
            rule.pattern = Some(pattern.clone());
            rule.replacement = Some(replacement.clone());
        }
        (Kind::Replace, _) => {
            return Err(wrong(
                "a pattern and, if not empty, a replacement",
                "teapot rules add replace host:app.example.com '\"beta\":false' '\"beta\":true'",
            ));
        }
    }
    Ok(rule)
}

/// A free name `<kind>-<k>`.
fn fresh_name(section: &RulesSection, kind: Kind) -> String {
    let taken = |n: &str| section.0.iter().any(|r| r.name == n);
    let mut k = 1_u32;
    loop {
        let name = format!("{}-{k}", kind.as_str());
        if !taken(&name) {
            return name;
        }
        k += 1;
    }
}

/// A rule's recorded flows, for `--dry-run`: how many match its filter, and
/// the newest few.
fn dry_run_flows(reader: &FlowReader, rule: &Rule) -> Option<(u64, Vec<u64>)> {
    let filter = Filter::parse(rule.filter.as_deref().unwrap_or(IMPLICIT_FILTER)).ok()?;
    let count = reader.count(&filter, ScanLimits::default()).ok()?.matched;
    let options = ListOptions {
        sort: SortKey::Id,
        order: Order::NewestFirst,
        limit: DRY_RUN_FLOWS,
        ..ListOptions::default()
    };
    let page = reader.list(&filter, &options).ok()?;
    Some((count, page.flows.iter().map(|f| f.id.0).collect()))
}

/// The name asked for, checked, or a fresh `<kind>-<k>`.
fn choose_name(section: &RulesSection, args: &RulesAddArgs) -> Result<String, CommandError> {
    let Some(name) = &args.name else {
        return Ok(fresh_name(section, store_kind(args.kind)));
    };
    let example = "teapot rules add block host:ads.example.com --name no-ads";
    if name.is_empty() || name.bytes().all(|b| b.is_ascii_digit()) {
        return Err(usage(
            "invalid-rule-name",
            "a rule name must not be empty or only digits, so that a number always means a place in `rules list`",
            example,
        ));
    }
    if name.len() > NAME_MAX {
        return Err(usage(
            "invalid-rule-name",
            format!("a rule name is at most {NAME_MAX} bytes"),
            example,
        ));
    }
    if section.0.iter().any(|r| &r.name == name) {
        return Err(usage(
            "rule-name-taken",
            format!("a rule named `{}` exists already", safe(name)),
            "teapot rules list",
        ));
    }
    Ok(name.clone())
}

fn add<C: RulesCtx>(ctx: &C, args: &RulesAddArgs) -> Result<Reply<Vec<RuleChange>>, CommandError> {
    let _guard = changing();
    let (mut config, mut section) = load(ctx)?;
    let name = choose_name(&section, args)?;
    let rule = build(args, &name)?;
    rule.check().map_err(|e| {
        usage(
            "invalid-rule",
            format!("not a usable rule: {}", safe(&e)),
            "teapot rules add --help",
        )
    })?;
    if let Some(text) = &rule.filter
        && let Ok(filter) = Filter::parse(text)
    {
        let hosts = uncovered_hosts(&filter, &scope_in_force(ctx));
        if !hosts.is_empty() {
            return Err(scope_refusal(&hosts));
        }
    }
    if args.approve && args.kind != RuleKind::MapLocal {
        return Err(usage(
            "wrong-arguments",
            "--approve is for map-local rules",
            "teapot rules add map-local path:/config.json fixtures/config.json --approve",
        ));
    }
    if args.approve && !args.dry_run {
        refuse_when_locked(ctx)?;
    }

    section.0.push(rule.clone());
    let n = numbered(&section)
        .iter()
        .find(|(_, r)| r.name == name)
        .map_or(section.0.len(), |(n, _)| *n);

    if args.dry_run {
        let reader = open_reader(ctx).ok();
        let set = compile(ctx, &section)?;
        let mut shown = change(row(n, &rule, &set, None), "would-add");
        if let Some((count, ids)) = reader.as_ref().and_then(|r| dry_run_flows(r, &rule)) {
            shown.flows = Some(count);
            shown.flow_ids = ids;
        }
        return Ok(Reply::new(vec![shown])
            .advise(Advice::new(
                AdviceLevel::Info,
                "dry-run",
                "nothing was added; run the command without --dry-run to add it",
            ))
            .next(restore_command(&rule)));
    }

    config.set_section(&section).map_err(|e| config_error(&e))?;
    config.save().map_err(|e| config_error(&e))?;
    if args.approve {
        approve_rule(ctx, &rule)?;
    }
    let approved = args.approve;
    let set = refresh(ctx, &section)?;
    let reader = open_reader(ctx).ok();
    let mut reply = Reply::new(vec![change(row(n, &rule, &set, reader.as_ref()), "added")]);
    if rule.kind == Kind::MapLocal && !approved {
        reply = reply.advise(
            Advice::new(
                AdviceLevel::Warn,
                "approval-needed",
                format!(
                    "rule `{name}` reads a file on this machine, so it does nothing until you approve it; approve it at a terminal"
                ),
            )
            .with_command(CommandLine::with_classed("teapot rules approve {}", &[(ArgClass::Filter, &name)])),
        );
    }
    if rule.filter.is_none() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "in-scope-only",
            "the rule has no filter, so it applies to in-scope traffic only",
        ));
    }
    Ok(reply.next("teapot rules list"))
}

/// Records the approval of the `map-local` `rule`.
fn approve_rule(ctx: &impl RulesCtx, rule: &Rule) -> Result<(), CommandError> {
    let (store, id) = ctx.approvals()?;
    let digest = map_local::digest(rule, existing(ctx)?.root()).unwrap_or_default();
    store
        .approve(&ctx.policy(), &id, approval::Kind::MapLocal, &digest)
        .map_err(|e| approval_error(&e))
}

/// The `rules add` command that makes `rule` again.
///
/// bn-3o32: each word is recorded by the class `rules add` declares for it
/// (the audit log's classes): a header's value and a replace rule's pattern
/// and replacement are references, so a line that holds one is marked
/// redacted and never offered as a command.
fn restore_command(rule: &Rule) -> CommandLine {
    let mut line = CommandLine::with_classed(
        "teapot rules add {} {}",
        &[
            (ArgClass::Kept, &rule.kind.as_str()),
            (ArgClass::Filter, &rule.filter.as_deref().unwrap_or("-")),
        ],
    );
    let mut flags: Vec<CommandLine> = Vec::new();
    let word = |line: CommandLine, class: ArgClass, v: &dyn std::fmt::Display| {
        line.with_tail_classed("{}", &[(class, v)])
    };
    match rule.kind {
        Kind::Block => {}
        Kind::MapRemote => {
            if let Some(v) = &rule.to {
                line = word(line, ArgClass::Url, v);
            }
        }
        Kind::MapLocal => {
            if let Some(v) = &rule.path {
                line = word(line, ArgClass::Kept, v);
            }
            if let Some(status) = rule.status {
                flags.push(CommandLine::with_ids("--status {}", &[&status]));
            }
            if let Some(ct) = &rule.content_type {
                flags.push(CommandLine::with_classed(
                    "--content-type {}",
                    &[(ArgClass::Filter, ct)],
                ));
            }
        }
        Kind::SetHeader => {
            let header = rule.header.as_deref().unwrap_or_default();
            if let Some(value) = &rule.value {
                line = word(line, ArgClass::Header, &format!("{header}: {value}"));
            } else {
                line = word(line, ArgClass::Filter, &header);
                flags.push(CommandLine::fixed("--remove"));
            }
        }
        Kind::Replace => {
            if let Some(v) = &rule.pattern {
                line = word(line, ArgClass::Words, v);
            }
            if let Some(replacement) = rule.replacement.as_ref().filter(|r| !r.is_empty()) {
                line = word(line, ArgClass::Words, replacement);
            }
            if rule.regex {
                flags.push(CommandLine::fixed("--regex"));
            }
            if rule.target == Some(Target::Headers) {
                flags.push(CommandLine::fixed("--target headers"));
            }
        }
    }
    flags.push(CommandLine::with_classed(
        "--name {}",
        &[(ArgClass::Filter, &rule.name)],
    ));
    match rule.direction {
        Direction::Request => {}
        Direction::Response => flags.push(CommandLine::fixed("--direction response")),
        Direction::Both => flags.push(CommandLine::fixed("--direction both")),
    }
    if rule.order != 0 {
        flags.push(CommandLine::with_ids("--order={}", &[&rule.order]));
    }
    for flag in flags {
        line = line.then(&flag);
    }
    line
}

// ---- list ---------------------------------------------------------------------

fn list(ctx: &impl RulesCtx) -> Result<Reply<Vec<RuleRow>>, CommandError> {
    let path = existing(ctx)?.config_path();
    let section = Config::read_rules_for_inspection(&path).map_err(|e| config_error(&e))?;
    let set = compile(ctx, &section)?;
    let reader = open_reader(ctx).ok();
    let rows: Vec<RuleRow> = numbered(&section)
        .into_iter()
        .map(|(n, rule)| row(n, rule, &set, reader.as_ref()))
        .collect();
    let mut reply = Reply::new(rows.clone());
    if rows.is_empty() {
        return Ok(reply
            .advise(Advice::new(
                AdviceLevel::Info,
                "no-rules",
                "there are no rules; traffic passes as it is",
            ))
            .next("teapot rules add set-header host:app.example.com 'X-Test: 1' --dry-run"));
    }
    for r in rows.iter().filter(|r| r.status == "unapproved") {
        reply = reply.advise(
            Advice::new(
                AdviceLevel::Warn,
                "unapproved",
                format!(
                    "rule `{}` reads a file and is not approved, so it does nothing",
                    r.name
                ),
            )
            .with_command(CommandLine::with_classed(
                "teapot rules approve {}",
                &[(ArgClass::Filter, &r.name)],
            )),
        );
    }
    for r in rows.iter().filter(|r| r.status == "invalid") {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "invalid",
            format!(
                "rule `{}` does not compile, so it does nothing; config.toml changed under the engine",
                r.name
            ),
        ));
    }
    Ok(reply.next("teapot flows list tag:rule:*"))
}

// ---- remove, toggle -----------------------------------------------------------

fn remove<C: RulesCtx>(
    ctx: &C,
    args: &RuleTargetArgs,
) -> Result<Reply<Vec<RuleChange>>, CommandError> {
    let _guard = changing();
    let (mut config, mut section) = load(ctx)?;
    let (n, rule) = find(&section, &args.rule)?;
    let rule = rule.clone();
    let before = compile(ctx, &section)?;
    let gone = change(row(n, &rule, &before, None), "removed");
    section.0.retain(|r| r.name != rule.name);
    commit(ctx, &mut config, &section)?;
    Ok(Reply::new(vec![gone])
        .advise(
            Advice::new(AdviceLevel::Info, "restore", "to put the rule back")
                .with_command(restore_command(&rule)),
        )
        .next("teapot rules list"))
}

fn toggle<C: RulesCtx>(
    ctx: &C,
    args: &RuleTargetArgs,
) -> Result<Reply<Vec<RuleChange>>, CommandError> {
    let _guard = changing();
    let (mut config, mut section) = load(ctx)?;
    let name = find(&section, &args.rule)?.1.name.clone();
    let mut enabled = false;
    for rule in &mut section.0 {
        if rule.name == name {
            rule.enabled = !rule.enabled;
            enabled = rule.enabled;
        }
    }
    let set = commit(ctx, &mut config, &section)?;
    let (n, rule) = find(&section, &name)?;
    let reader = open_reader(ctx).ok();
    let mut reply = Reply::new(vec![change(
        row(n, rule, &set, reader.as_ref()),
        if enabled { "enabled" } else { "disabled" },
    )]);
    if enabled && rule.kind == Kind::MapLocal && status_of(&set, &name) == "unapproved" {
        reply = reply.advise(
            Advice::new(
                AdviceLevel::Warn,
                "approval-needed",
                format!("rule `{name}` is on but not approved, so it still does nothing"),
            )
            .with_command(CommandLine::with_classed(
                "teapot rules approve {}",
                &[(ArgClass::Filter, &name)],
            )),
        );
    }
    Ok(reply.next("teapot rules list"))
}

// ---- approve, revoke ----------------------------------------------------------

/// The `map-local` rule `target` names, with its approval digest.
fn approval_target(
    ctx: &impl RulesCtx,
    section: &RulesSection,
    target: &str,
) -> Result<(usize, Rule, String), CommandError> {
    let (n, rule) = find(section, target)?;
    if rule.kind != Kind::MapLocal {
        return Err(usage(
            "not-map-local",
            format!(
                "rule `{}` is a {} rule; only a map-local rule reads a file and needs an approval",
                safe(&rule.name),
                rule.kind.as_str()
            ),
            "teapot rules list",
        ));
    }
    let root: PathBuf = existing(ctx)?.root().to_path_buf();
    let digest = map_local::digest(rule, &root).unwrap_or_default();
    Ok((n, rule.clone(), digest))
}

fn approve<C: RulesCtx>(
    ctx: &C,
    args: &RuleTargetArgs,
) -> Result<Reply<Vec<RuleChange>>, CommandError> {
    let _guard = changing();
    refuse_when_locked(ctx)?;
    let (_, section) = load(ctx)?;
    let (n, rule, digest) = approval_target(ctx, &section, &args.rule)?;
    let (store, id) = ctx.approvals()?;
    store
        .approve(&ctx.policy(), &id, approval::Kind::MapLocal, &digest)
        .map_err(|e| approval_error(&e))?;
    let set = refresh(ctx, &section)?;
    let reader = open_reader(ctx).ok();
    let mut reply = Reply::new(vec![change(
        row(n, &rule, &set, reader.as_ref()),
        "approved",
    )]);
    if !rule.enabled {
        reply = reply.advise(
            Advice::new(
                AdviceLevel::Info,
                "still-off",
                format!("rule `{}` is approved but switched off", safe(&rule.name)),
            )
            .with_command(CommandLine::with_classed(
                "teapot rules toggle {}",
                &[(ArgClass::Filter, &rule.name)],
            )),
        );
    }
    Ok(reply.next("teapot rules list"))
}

fn revoke<C: RulesCtx>(
    ctx: &C,
    args: &RuleTargetArgs,
) -> Result<Reply<Vec<RuleChange>>, CommandError> {
    let _guard = changing();
    let (_, section) = load(ctx)?;
    let (n, rule, digest) = approval_target(ctx, &section, &args.rule)?;
    let (store, id) = ctx.approvals()?;
    store
        .revoke(&id, approval::Kind::MapLocal, &digest)
        .map_err(|e| approval_error(&e))?;
    let set = refresh(ctx, &section)?;
    let reader = open_reader(ctx).ok();
    Ok(Reply::new(vec![change(
        row(n, &rule, &set, reader.as_ref()),
        "revoked",
    )])
    .advise(
        Advice::new(
            AdviceLevel::Info,
            "restore",
            "to approve it again, at a terminal",
        )
        .with_command(CommandLine::with_classed(
            "teapot rules approve {}",
            &[(ArgClass::Filter, &rule.name)],
        )),
    )
    .next("teapot rules list"))
}

// ---- Handlers -----------------------------------------------------------------

macro_rules! rules_handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for RulesAdd {
            fn run(
                ctx: &$ctx,
                args: RulesAddArgs,
            ) -> impl Future<Output = Result<Reply<Vec<RuleChange>>, CommandError>> + Send {
                ready(add(ctx, &args))
            }
        }
        impl Handler<$ctx> for RulesList {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<Vec<RuleRow>>, CommandError>> + Send {
                ready(list(ctx))
            }
        }
        impl Handler<$ctx> for RulesRemove {
            fn run(
                ctx: &$ctx,
                args: RuleTargetArgs,
            ) -> impl Future<Output = Result<Reply<Vec<RuleChange>>, CommandError>> + Send {
                ready(remove(ctx, &args))
            }
        }
        impl Handler<$ctx> for RulesToggle {
            fn run(
                ctx: &$ctx,
                args: RuleTargetArgs,
            ) -> impl Future<Output = Result<Reply<Vec<RuleChange>>, CommandError>> + Send {
                ready(toggle(ctx, &args))
            }
        }
        impl Handler<$ctx> for RulesApprove {
            fn run(
                ctx: &$ctx,
                args: RuleTargetArgs,
            ) -> impl Future<Output = Result<Reply<Vec<RuleChange>>, CommandError>> + Send {
                ready(approve(ctx, &args))
            }
        }
        impl Handler<$ctx> for RulesRevoke {
            fn run(
                ctx: &$ctx,
                args: RuleTargetArgs,
            ) -> impl Future<Output = Result<Reply<Vec<RuleChange>>, CommandError>> + Send {
                ready(revoke(ctx, &args))
            }
        }
    };
}

rules_handlers!(Offline);
rules_handlers!(EngineCtx);

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::json;
    use teapot_api::registry::Exit;
    use teapot_store::config::pass::Pass as PassConfig;

    use super::super::projects::tests::call;
    use super::*;
    use crate::clock::{SharedClock, SystemClock};
    use crate::gate::Gate;
    use crate::gate::load::PassSource;
    use crate::policy_lock::{LockStatus, StartPolicy};

    /// A context over a temporary project and state directory, with a slot
    /// that stands for the engine's rule set in force.
    struct Ctx {
        project: PathBuf,
        state: PathBuf,
        policy: PolicyLock,
        in_force: Mutex<Option<RuleSet>>,
    }

    impl ProjectCtx for Ctx {
        fn explicit(&self) -> Option<&Path> {
            Some(&self.project)
        }
    }

    impl PassCtx for Ctx {
        fn clock(&self) -> SharedClock {
            SystemClock::shared()
        }

        fn current_gate(&self) -> Result<(Gate, Option<PassSource>), CommandError> {
            Err(CommandError::system(
                "no-gate",
                "a test context has no gate",
            ))
        }

        fn lock_status(&self) -> LockStatus {
            self.policy.status(None)
        }
    }

    impl RulesCtx for Ctx {
        fn approvals(&self) -> Result<(ApprovalStore, String), CommandError> {
            Ok((ApprovalStore::new(&self.state), "test-project".to_owned()))
        }

        fn policy(&self) -> PolicyLock {
            self.policy.clone()
        }

        fn put_in_force(&self, set: RuleSet) {
            *self.in_force.lock().expect("lock") = Some(set);
        }
    }

    fn ctx(locked: bool) -> (tempfile::TempDir, Ctx) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let project = tmp.path().join("p");
        call(&project, "projects.init", json!({})).expect("init");
        let policy = if locked {
            PolicyLock::at_start(
                &StartPolicy {
                    lock_policy: true,
                    ..StartPolicy::default()
                },
                None,
                &PassConfig::default(),
            )
        } else {
            PolicyLock::unlocked()
        };
        let ctx = Ctx {
            project,
            state: tmp.path().join("state"),
            policy,
            in_force: Mutex::new(None),
        };
        (tmp, ctx)
    }

    impl Ctx {
        /// How many rules the "engine" runs, and how many it lists as not
        /// running.
        fn engine(&self) -> (usize, usize) {
            self.in_force
                .lock()
                .expect("lock")
                .as_ref()
                .map(|set| (set.len(), set.disabled().len()))
                .expect("a change put a set in force")
        }
    }

    fn map_local(ctx: &Ctx, file: &str) -> Reply<Vec<RuleChange>> {
        let args = RulesAddArgs::new(RuleKind::MapLocal, "-", vec![file.to_owned()]);
        add(ctx, &args).expect("add")
    }

    fn target(rule: &str) -> RuleTargetArgs {
        RuleTargetArgs {
            rule: rule.to_owned(),
        }
    }

    fn status(reply: &Reply<Vec<RuleChange>>) -> &str {
        &reply.value[0].rule.status
    }

    #[test]
    fn every_change_puts_the_new_set_in_force_and_approval_follows_the_rule() {
        let (_tmp, ctx) = ctx(false);

        // A header rule runs at once.
        let header = RulesAddArgs::new(RuleKind::SetHeader, "-", vec!["X-Test: 1".to_owned()]);
        assert_eq!(status(&add(&ctx, &header).expect("add")), "running");
        assert_eq!(ctx.engine(), (1, 0));

        // A map-local rule is held back until approved.
        let added = map_local(&ctx, "fixture.json");
        assert_eq!(status(&added), "unapproved");
        assert_eq!(ctx.engine(), (1, 1));
        let approved = approve(&ctx, &target("map-local-1")).expect("approve");
        assert_eq!(status(&approved), "running");
        assert_eq!(ctx.engine(), (2, 0));

        // Switching it off and on keeps the approval; the engine follows.
        assert_eq!(
            status(&toggle(&ctx, &target("map-local-1")).expect("off")),
            "off"
        );
        assert_eq!(ctx.engine(), (1, 1));
        assert_eq!(
            status(&toggle(&ctx, &target("map-local-1")).expect("on")),
            "running"
        );
        assert_eq!(ctx.engine(), (2, 0));

        // Withdrawn, it stops, and approving again restores it.
        let revoked = revoke(&ctx, &target("2")).expect("revoke");
        assert_eq!(status(&revoked), "unapproved");
        assert_eq!(ctx.engine(), (1, 1));
        approve(&ctx, &target("2")).expect("approve again");
        assert_eq!(ctx.engine(), (2, 0));

        // The same rule over another file is another approval.
        remove(&ctx, &target("map-local-1")).expect("remove");
        assert_eq!(ctx.engine(), (1, 0));
        assert_eq!(status(&map_local(&ctx, "other.json")), "unapproved");
        assert_eq!(ctx.engine(), (1, 1));

        // Only a map-local rule is approved.
        let err = approve(&ctx, &target("set-header-1")).expect_err("not map-local");
        assert_eq!(err.reason(), "not-map-local");
    }

    #[test]
    fn approving_is_refused_while_the_policy_is_locked_and_revoking_is_not() {
        let (_tmp, ctx) = ctx(false);
        map_local(&ctx, "fixture.json");
        approve(&ctx, &target("1")).expect("approve while unlocked");

        let locked = Ctx {
            policy: PolicyLock::at_start(
                &StartPolicy {
                    lock_policy: true,
                    ..StartPolicy::default()
                },
                None,
                &PassConfig::default(),
            ),
            project: ctx.project.clone(),
            state: ctx.state,
            in_force: Mutex::new(None),
        };
        let err = approve(&locked, &target("1")).expect_err("locked");
        assert_eq!((err.exit(), err.reason()), (Exit::Refused, "policy-locked"));

        let mut args = RulesAddArgs::new(RuleKind::MapLocal, "-", vec!["b.json".to_owned()]);
        args.approve = true;
        let err = add(&locked, &args).expect_err("locked add --approve");
        assert_eq!(err.reason(), "policy-locked");
        assert_eq!(
            load(&locked).expect("load").1.0.len(),
            1,
            "the refused add added nothing"
        );

        // Narrowing is allowed.
        assert_eq!(
            status(&revoke(&locked, &target("1")).expect("revoke")),
            "unapproved"
        );
    }

    #[test]
    fn an_approval_is_for_this_project_only() {
        let (_tmp, ctx) = ctx(false);
        map_local(&ctx, "fixture.json");
        approve(&ctx, &target("1")).expect("approve");
        // The same state directory, another project ID: not approved.
        let (store, _) = ctx.approvals().expect("store");
        let (_, section) = load(&ctx).expect("load");
        let rule = &section.0[0];
        let digest = map_local::digest(rule, Path::new(&ctx.project)).expect("digest");
        assert!(store.is_approved("test-project", approval::Kind::MapLocal, &digest));
        assert!(!store.is_approved("another", approval::Kind::MapLocal, &digest));
    }
}
