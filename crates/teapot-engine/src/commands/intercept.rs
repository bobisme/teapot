//! `intercept` handlers: rules and on/off in `config.toml`, the queue through
//! `crate::intercept` (bn-1he).
//!
//! Owner: bn-2bn.
//!
//! # How a rule change is made
//!
//! As `scope` and `rules` do: load `config.toml`, change the `intercept`
//! section, save with [`Config::save`] (temp file, `fsync`, rename), then, in
//! an engine, put it in force with [`Intercept::replace`] before the command
//! returns, so the next body phase reads it. Offline the file is all there
//! is. One process-wide lock keeps two commands of one engine from
//! interleaving their read, change and write. The registry's audit
//! middleware records every change.
//!
//! # The queue
//!
//! `queue list`, `show`, `resume` and `drop` read and decide through
//! [`Intercept::queue`]. A resume with an edit builds the change with
//! [`RequestChange::from_edits`] and asks [`Intercept::check_edit`] first: an
//! edit the scope refuses is an exit-4 error and the flow stays paused.
//! A refusal about the effective destination can suggest a scope entry
//! (the TUI reads that suggestion, bn-317). `--dry-run` stops there.
//!
//! `queue list --wait` polls the queue every [`WAIT_TICK`] until a flow is
//! paused, the timeout (read on the engine's monotonic clock) runs out, the
//! call is cancelled or the engine stops.

use std::future::{Future, ready};
use std::io::Read as _;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use teapot_api::registry::{ArgClass, CommandLine};

use crate::text::display_safe;
use asupersync::Cx;
use base64::Engine as _;
use teapot_api::commands::intercept::{
    InterceptDirection, InterceptOff, InterceptOn, InterceptRuleChange, InterceptRuleRow,
    InterceptRulesAdd, InterceptRulesAddArgs, InterceptRulesList, InterceptRulesRemove,
    InterceptRulesRemoveArgs, InterceptStatus, InterceptStatusCommand, PausedDetail, PausedRow,
    QueueDecision, QueueDrop, QueueList, QueueListArgs, QueueResume, QueueResumeArgs,
    QueueResumeReceipt, QueueShow, QueueTargetArgs, WAIT_DEFAULT_SECS, WAIT_MAX_SECS,
};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Handler, NoArgs, REQUESTS_SENT, Reply, reason,
};
use teapot_core::edit::json_path::LocateError;
use teapot_core::edit::parse::{parse_body, parse_header, parse_request_text, parse_response_text};
use teapot_core::edit::{
    ApplyError, ApplyErrorKind, ApplyOptions, Edit, EditArgs, EditList, FieldProblem,
    MAX_VALUE_BYTES, ParseError, ParseErrorKind, Source, parse_edits,
};
use teapot_core::flow::connection::HostEdit;
use teapot_core::flow::{Destination, Headers};
use teapot_store::config::intercept::{
    Direction, Intercept as Section, InterceptRule, MAX_RULES, NAME_MAX, OnTimeout,
};
use teapot_store::config::{Config, ConfigError, SECTIONS};

use super::Offline;
use super::projects::{ProjectCtx, existing, located};
use crate::engine::EngineCtx;
use crate::gate::refusal::Refusal;
use crate::intercept::queue::{
    Decision, Direction as Held, HeldFlow, HoldId, Paused, QueueError, RequestChange,
    ResponseChange,
};
use crate::intercept::{CheckError, IMPLICIT_FILTER, Intercept};

/// Serialises intercept changes made inside one process.
static CHANGING: Mutex<()> = Mutex::new(());

/// How often `queue list --wait` looks at the queue.
const WAIT_TICK: Duration = Duration::from_millis(25);

/// What `intercept` handlers need beyond [`ProjectCtx`]: the engine's
/// intercept handle, when one runs.
pub(super) trait InterceptCtx: ProjectCtx {
    /// The running engine's intercept handle; `None` offline.
    fn live(&self) -> Option<&Intercept> {
        None
    }

    /// Whether the engine is stopping (a `--wait` gives up).
    fn stopping(&self) -> bool {
        false
    }

    /// The engine's monotonic clock reading, for `--wait` deadlines.
    fn monotonic(&self) -> Duration {
        Duration::ZERO
    }

    /// The engine's wall-clock reading, for how long a flow has waited.
    fn now_utc(&self) -> Option<time::OffsetDateTime> {
        None
    }

    /// Counts an edit the scope refused at the gate (bn-3akz).
    fn refused(&self, refusal: Refusal) -> Refusal {
        refusal
    }
}

impl InterceptCtx for Offline {}

impl InterceptCtx for EngineCtx {
    fn live(&self) -> Option<&Intercept> {
        Some(&self.intercept)
    }

    fn stopping(&self) -> bool {
        self.shutdown.is_requested()
    }

    fn monotonic(&self) -> Duration {
        self.clock.monotonic()
    }

    fn now_utc(&self) -> Option<time::OffsetDateTime> {
        Some(self.clock.now_utc())
    }

    fn refused(&self, refusal: Refusal) -> Refusal {
        self.gate.count_refusal(refusal)
    }
}

fn safe(text: &str) -> String {
    display_safe(text).into_owned()
}

pub(super) fn changing() -> MutexGuard<'static, ()> {
    CHANGING.lock().unwrap_or_else(PoisonError::into_inner)
}

fn usage(
    reason: &'static str,
    message: impl Into<String>,
    fix: impl Into<CommandLine>,
) -> CommandError {
    CommandError::usage(reason, message).with_fix(fix)
}

fn config_error(error: &ConfigError) -> CommandError {
    match error {
        ConfigError::Io { .. } => CommandError::system("config-unreadable", error.to_string()),
        ConfigError::Section { name, .. } if name == "intercept" => usage(
            "invalid-intercept",
            error.to_string(),
            "teapot intercept rules list",
        ),
        _ => usage("config-invalid", error.to_string(), "teapot config path"),
    }
}

fn engine_not_running(what: &str) -> CommandError {
    CommandError::system(
        "engine-not-running",
        format!("teapot intercept queue {what} needs a running engine; none runs for this project, so nothing is paused"),
    )
    .with_fix("teapot proxy start")
}

// ---- Rules and the switch --------------------------------------------------------

/// The section for editing: the project must exist.
pub(super) fn load(ctx: &impl ProjectCtx) -> Result<(Config, Section), CommandError> {
    let path = existing(ctx)?.config_path();
    let config = Config::load_for_edit(&path, SECTIONS).map_err(|e| config_error(&e))?;
    let section = config.section::<Section>().map_err(|e| config_error(&e))?;
    Ok((config, section))
}

/// The section for a read: a project with no file has the default.
pub(super) fn read(ctx: &impl ProjectCtx) -> Result<Section, CommandError> {
    let path = located(ctx)?.dir.config_path();
    let config = Config::load_with(&path, SECTIONS).map_err(|e| config_error(&e))?;
    config.section::<Section>().map_err(|e| config_error(&e))
}

/// Saves `section` and puts it in force in a running engine.
pub(super) fn commit(
    ctx: &impl InterceptCtx,
    config: &mut Config,
    section: &Section,
) -> Result<(), CommandError> {
    config.set_section(section).map_err(|e| config_error(&e))?;
    config.save().map_err(|e| config_error(&e))?;
    if let Some(live) = ctx.live() {
        live.replace(section).map_err(|e| {
            CommandError::system(
                "intercept-not-applied",
                format!("config.toml was saved but the engine could not use it: {e}"),
            )
            .with_fix("teapot intercept rules list")
        })?;
    }
    Ok(())
}

const fn direction_of(direction: Direction) -> InterceptDirection {
    match direction {
        Direction::Request => InterceptDirection::Request,
        Direction::Response => InterceptDirection::Response,
        Direction::Both => InterceptDirection::Both,
    }
}

const fn store_direction(direction: InterceptDirection) -> Direction {
    match direction {
        InterceptDirection::Request => Direction::Request,
        InterceptDirection::Response => Direction::Response,
        InterceptDirection::Both => Direction::Both,
    }
}

fn row(n: usize, rule: &InterceptRule) -> InterceptRuleRow {
    InterceptRuleRow {
        n: u32::try_from(n).unwrap_or(u32::MAX),
        name: rule.name.clone(),
        filter: rule
            .filter
            .as_deref()
            .map_or_else(|| IMPLICIT_FILTER.to_owned(), safe),
        direction: direction_of(rule.direction),
        enabled: rule.enabled,
    }
}

fn change(what: &str, rule: InterceptRuleRow) -> InterceptRuleChange {
    InterceptRuleChange {
        change: what.to_owned(),
        rule,
    }
}

/// A filter as stored: `None` for none (`-`, empty, `in:scope`).
pub(super) fn stored_filter(given: &str) -> Option<String> {
    let given = given.trim();
    (!(given.is_empty() || given == "-" || given == IMPLICIT_FILTER)).then(|| given.to_owned())
}

/// A free name `intercept-<k>`.
fn fresh_name(section: &Section) -> String {
    let mut k = 1_u32;
    loop {
        let name = format!("intercept-{k}");
        if !section.rules.iter().any(|r| r.name == name) {
            return name;
        }
        k += 1;
    }
}

/// The `intercept rules add` command that makes `rule` again.
fn restore_command(rule: &InterceptRule) -> CommandLine {
    let line = CommandLine::with_classed(
        "teapot intercept rules add {} --name {}",
        &[
            (ArgClass::Filter, &rule.filter.as_deref().unwrap_or("-")),
            (ArgClass::Filter, &rule.name),
        ],
    );
    match rule.direction {
        Direction::Request => line,
        Direction::Response => line.with_tail("--direction response"),
        Direction::Both => line.with_tail("--direction both"),
    }
}

fn add(
    ctx: &impl InterceptCtx,
    args: &InterceptRulesAddArgs,
) -> Result<Reply<Vec<InterceptRuleChange>>, CommandError> {
    let filter = stored_filter(&args.filter);
    let direction = args.direction.map_or(Direction::Request, store_direction);
    let _guard = changing();
    let (mut config, mut section) = load(ctx)?;
    let example = "teapot intercept rules add method:POST --name posts";

    // Idempotent: the same filter and direction is the same rule.
    if let Some((i, existing)) = section
        .rules
        .iter()
        .enumerate()
        .find(|(_, r)| r.filter == filter && r.direction == direction)
        && args.name.as_ref().is_none_or(|n| *n == existing.name)
    {
        let mut reply = Reply::new(vec![change("already-present", row(i + 1, existing))]);
        if !existing.enabled {
            reply = reply.advise(Advice::new(
                AdviceLevel::Warn,
                "rule-off",
                format!(
                    "rule `{}` is switched off in config.toml, so it pauses nothing",
                    safe(&existing.name)
                ),
            ));
        }
        return Ok(with_switch_advice(reply, &section).next("teapot intercept queue list --wait"));
    }

    let name = match &args.name {
        None => fresh_name(&section),
        Some(name) => {
            if name.is_empty() || name.bytes().all(|b| b.is_ascii_digit()) {
                return Err(usage(
                    "invalid-rule-name",
                    "a rule name must not be empty or only digits, so that a number always means a place in `intercept rules list`",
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
            if section.rules.iter().any(|r| r.name == *name) {
                return Err(usage(
                    "rule-name-taken",
                    format!(
                        "an intercept rule named `{}` exists already with another filter or direction",
                        safe(name)
                    ),
                    "teapot intercept rules list",
                ));
            }
            name.clone()
        }
    };
    if section.rules.len() >= MAX_RULES {
        return Err(usage(
            "too-many-rules",
            format!("at most {MAX_RULES} intercept rules are allowed"),
            "teapot intercept rules remove <n>",
        ));
    }
    let rule = InterceptRule::new(&name, filter.as_deref(), direction);
    rule.check().map_err(|e| {
        usage(
            "invalid-rule",
            format!("not a usable intercept rule: {}", safe(&e)),
            "teapot intercept rules add --help",
        )
    })?;
    section.rules.push(rule.clone());
    commit(ctx, &mut config, &section)?;
    let mut reply = Reply::new(vec![change("added", row(section.rules.len(), &rule))]);
    if rule.filter.is_none() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "in-scope-only",
            "the rule has no filter, so it pauses in-scope traffic only",
        ));
    }
    Ok(with_switch_advice(reply, &section).next("teapot intercept queue list --wait"))
}

fn with_switch_advice<T>(reply: Reply<T>, section: &Section) -> Reply<T> {
    if section.enabled {
        reply
    } else {
        reply.advise(
            Advice::new(
                AdviceLevel::Warn,
                "intercept-off",
                "intercept is off, so no rule pauses anything",
            )
            .with_command("teapot intercept on"),
        )
    }
}

fn list(ctx: &impl InterceptCtx) -> Result<Reply<Vec<InterceptRuleRow>>, CommandError> {
    let section = read(ctx)?;
    let rows: Vec<InterceptRuleRow> = section
        .rules
        .iter()
        .enumerate()
        .map(|(i, r)| row(i + 1, r))
        .collect();
    let empty = rows.is_empty();
    let reply = with_switch_advice(Reply::new(rows), &section);
    if empty {
        return Ok(reply
            .advise(Advice::new(
                AdviceLevel::Info,
                "no-rules",
                "there are no intercept rules; nothing is paused",
            ))
            .next("teapot intercept rules add 'host:app.example.com method:POST'"));
    }
    Ok(reply.next("teapot intercept queue list"))
}

/// The rule `target` names: a number, a name, or a filter as listed.
fn find(section: &Section, target: &str) -> Result<usize, CommandError> {
    let target = target.trim();
    let by_number = (!target.is_empty() && target.bytes().all(|b| b.is_ascii_digit()))
        .then(|| target.parse::<usize>().ok())
        .flatten()
        .filter(|n| (1..=section.rules.len()).contains(n))
        .map(|n| n - 1);
    if let Some(i) = by_number.or_else(|| section.rules.iter().position(|r| r.name == target)) {
        return Ok(i);
    }
    let filter = stored_filter(target);
    let same: Vec<usize> = section
        .rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.filter == filter)
        .map(|(i, _)| i)
        .collect();
    match same.as_slice() {
        [i] => Ok(*i),
        [] => {
            let held = match section.rules.len() {
                0 => "there are no intercept rules".to_owned(),
                n => format!("there are {n}, numbered 1 to {n}"),
            };
            Err(usage(
                "no-such-rule",
                format!(
                    "`{}` is not an intercept rule's number, name or filter; {held}",
                    safe(target)
                ),
                "teapot intercept rules list",
            ))
        }
        several => Err(usage(
            "ambiguous-rule",
            format!(
                "{} rules have the filter `{}`; name one by its number or name",
                several.len(),
                safe(target)
            ),
            "teapot intercept rules list",
        )),
    }
}

fn remove(
    ctx: &impl InterceptCtx,
    args: &InterceptRulesRemoveArgs,
) -> Result<Reply<Vec<InterceptRuleChange>>, CommandError> {
    let _guard = changing();
    let (mut config, mut section) = load(ctx)?;
    let i = find(&section, &args.rule)?;
    let rule = section.rules.remove(i);
    commit(ctx, &mut config, &section)?;
    Ok(Reply::new(vec![change("removed", row(i + 1, &rule))])
        .advise(
            Advice::new(AdviceLevel::Info, "restore", "to put the rule back")
                .with_command(restore_command(&rule)),
        )
        .next("teapot intercept rules list"))
}

fn status_of(ctx: &impl InterceptCtx, section: &Section, change: Option<&str>) -> InterceptStatus {
    InterceptStatus {
        enabled: section.enabled,
        change: change.map(str::to_owned),
        rules: u32::try_from(section.rules.len()).unwrap_or(u32::MAX),
        active_rules: u32::try_from(section.active_rules().count()).unwrap_or(u32::MAX),
        paused: ctx
            .live()
            .map(|live| u64::try_from(live.queue().len()).unwrap_or(u64::MAX)),
        timeout_secs: section.timeout_secs,
        on_timeout: match section.on_timeout {
            OnTimeout::Forward => "forward",
            OnTimeout::Drop => "drop",
        }
        .to_owned(),
    }
}

fn switch(ctx: &impl InterceptCtx, on: bool) -> Result<Reply<InterceptStatus>, CommandError> {
    let _guard = changing();
    let (mut config, mut section) = load(ctx)?;
    let what = if section.enabled == on {
        "unchanged"
    } else {
        section.enabled = on;
        commit(ctx, &mut config, &section)?;
        if on { "enabled" } else { "disabled" }
    };
    let status = status_of(ctx, &section, Some(what));
    let mut reply = Reply::new(status.clone());
    if on && status.rules == 0 {
        reply = reply.advise(
            Advice::new(
                AdviceLevel::Info,
                "no-rules",
                "intercept is on but there are no rules, so nothing is paused",
            )
            .with_command("teapot intercept rules add 'host:app.example.com method:POST'"),
        );
    }
    if !on && status.paused.is_some_and(|n| n > 0) {
        reply = reply.advise(
            Advice::new(
                AdviceLevel::Info,
                "still-paused",
                "flows already paused stay paused until resumed or dropped",
            )
            .with_command("teapot intercept queue list"),
        );
    }
    Ok(reply.next(if on {
        "teapot intercept queue list --wait"
    } else {
        "teapot intercept status"
    }))
}

fn status(ctx: &impl InterceptCtx) -> Result<Reply<InterceptStatus>, CommandError> {
    let section = read(ctx)?;
    let status = status_of(ctx, &section, None);
    let next = if status.enabled {
        "teapot intercept queue list"
    } else {
        "teapot intercept on"
    };
    Ok(with_switch_advice(Reply::new(status), &section).next(next))
}

// ---- The queue -------------------------------------------------------------------

fn show_destination(destination: &Destination) -> String {
    let host = if destination.host.contains(':') {
        format!("[{}]", destination.host)
    } else {
        destination.host.clone()
    };
    format!(
        "{}://{host}:{}",
        destination.scheme.as_str(),
        destination.port
    )
}

fn paused_row(paused: &Paused, now: Option<time::OffsetDateTime>) -> PausedRow {
    let waited = now.map_or(0, |now| {
        u64::try_from((now - paused.held_at).whole_seconds()).unwrap_or(0)
    });
    PausedRow {
        id: paused.id.0,
        flow: paused.flow.map(|f| f.0),
        direction: paused.direction.as_str().to_owned(),
        rule: paused.rule.clone(),
        held_at: paused
            .held_at
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default(),
        waited_secs: waited,
        method: paused.method.clone(),
        destination: show_destination(&paused.destination),
        target: paused.target.clone(),
        status: paused.status,
    }
}

fn rows(live: &Intercept, now: Option<time::OffsetDateTime>) -> Vec<PausedRow> {
    live.queue()
        .list()
        .iter()
        .map(|p| paused_row(p, now))
        .collect()
}

fn queue_reply(rows: Vec<PausedRow>) -> Reply<Vec<PausedRow>> {
    match rows.first().map(|r| r.id) {
        Some(id) => Reply::new(rows).next(CommandLine::with_ids(
            "teapot intercept queue show {}",
            &[&id],
        )),
        None => Reply::new(rows),
    }
}

fn wait_timeout(args: &QueueListArgs) -> Result<Duration, CommandError> {
    let secs = args.timeout.unwrap_or(WAIT_DEFAULT_SECS);
    if args.timeout.is_some() && !args.wait {
        return Err(usage(
            reason::INVALID_ARGUMENTS,
            "--timeout is for --wait",
            "teapot intercept queue list --wait --timeout 120",
        ));
    }
    if !(1..=WAIT_MAX_SECS).contains(&secs) {
        return Err(usage(
            reason::INVALID_ARGUMENTS,
            format!("--timeout must be from 1 to {WAIT_MAX_SECS} seconds"),
            "teapot intercept queue list --wait --timeout 120",
        ));
    }
    Ok(Duration::from_secs(secs))
}

fn list_offline(args: &QueueListArgs) -> Result<Reply<Vec<PausedRow>>, CommandError> {
    wait_timeout(args)?;
    if args.wait {
        return Err(engine_not_running("list --wait"));
    }
    Ok(Reply::new(Vec::new())
        .advise(Advice::new(
            AdviceLevel::Info,
            "no-engine",
            "no engine runs for this project, so nothing is paused",
        ))
        .next("teapot proxy start"))
}

async fn list_engine(
    ctx: &EngineCtx,
    args: QueueListArgs,
) -> Result<Reply<Vec<PausedRow>>, CommandError> {
    let timeout = wait_timeout(&args)?;
    let live = &ctx.intercept;
    if !args.wait || !live.queue().is_empty() {
        return Ok(queue_reply(rows(live, InterceptCtx::now_utc(ctx))));
    }
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "queue list --wait has no runtime context")
    })?;
    let deadline = InterceptCtx::monotonic(ctx).saturating_add(timeout);
    while live.queue().is_empty() {
        if ctx.stopping() || cx.is_cancel_requested() {
            return Ok(Reply::new(Vec::new()).advise(Advice::new(
                AdviceLevel::Warn,
                "engine-stopping",
                "the engine is stopping; nothing was paused",
            )));
        }
        if InterceptCtx::monotonic(ctx) >= deadline {
            return Ok(Reply::new(Vec::new())
                .advise(Advice::new(
                    AdviceLevel::Info,
                    "wait-timed-out",
                    format!("no flow was paused within {} seconds", timeout.as_secs()),
                ))
                .next("teapot intercept rules list"));
        }
        asupersync::time::sleep(cx.now(), WAIT_TICK).await;
    }
    Ok(queue_reply(rows(live, InterceptCtx::now_utc(ctx))))
}

fn not_held(error: &QueueError) -> CommandError {
    match error {
        QueueError::NotHeld(_) => usage(
            "not-held",
            format!("{error}; it was never paused, or it was already resumed, dropped or let go"),
            "teapot intercept queue list",
        ),
        QueueError::WrongDirection { held, .. } => usage(
            "wrong-direction",
            match held {
                Held::Request => format!(
                    "{error}; a paused request is edited with --set, --header, --body or --request (--response is for a paused response)"
                ),
                Held::Response => format!(
                    "{error}; a paused response is edited with --response, --header or --body (--set and --request are for a paused request)"
                ),
            },
            match held {
                Held::Request => "teapot intercept queue resume <id> --request FILE",
                Held::Response => "teapot intercept queue resume <id> --response FILE",
            },
        ),
    }
}

fn held(live: &Intercept, id: u64) -> Result<HeldFlow, CommandError> {
    live.queue()
        .get(HoldId(id))
        .ok_or_else(|| not_held(&QueueError::NotHeld(HoldId(id))))
}

fn head_text(start: &[u8], headers: &Headers) -> String {
    let mut out = start.to_vec();
    out.extend_from_slice(b"\r\n");
    for h in headers {
        out.extend_from_slice(h.name());
        out.extend_from_slice(b": ");
        out.extend_from_slice(h.value());
        out.extend_from_slice(b"\r\n");
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The body as text when UTF-8, else as base64.
fn body_fields(body: Option<&[u8]>) -> (Option<String>, Option<String>) {
    match body.map(std::str::from_utf8) {
        None => (None, None),
        Some(Ok(text)) => (Some(text.to_owned()), None),
        Some(Err(_)) => (
            None,
            body.map(|b| base64::engine::general_purpose::STANDARD.encode(b)),
        ),
    }
}

fn detail(held: &HeldFlow, now: Option<time::OffsetDateTime>) -> PausedDetail {
    let s = &held.snapshot;
    let request_head = s.request.line.as_ref().map_or_else(
        || String::from_utf8_lossy(s.request.raw_head.as_bytes()).into_owned(),
        |line| {
            let mut start = line.method.as_bytes().to_vec();
            start.push(b' ');
            start.extend_from_slice(line.target.as_bytes());
            start.push(b' ');
            start.extend_from_slice(line.version.as_bytes());
            head_text(&start, &s.request.headers)
        },
    );
    let (request_body, request_body_base64) = body_fields(s.request_body.as_deref());
    let response_head = s.response.as_ref().map(|r| {
        r.line.as_ref().map_or_else(
            || String::from_utf8_lossy(r.raw_head.as_bytes()).into_owned(),
            |line| {
                let mut start = line.version.as_bytes().to_vec();
                start.extend_from_slice(format!(" {} ", line.status).as_bytes());
                start.extend_from_slice(line.reason.as_bytes());
                head_text(&start, &r.headers)
            },
        )
    });
    let (response_body, response_body_base64) = body_fields(s.response_body.as_deref());
    PausedDetail {
        row: paused_row(&held.summary(), now),
        request_head,
        request_body,
        request_body_base64,
        response_head,
        response_body,
        response_body_base64,
    }
}

fn show(
    ctx: &impl InterceptCtx,
    args: &QueueTargetArgs,
) -> Result<Reply<PausedDetail>, CommandError> {
    let live = ctx.live().ok_or_else(|| engine_not_running("show"))?;
    let held = held(live, args.id)?;
    let reply = Reply::new(detail(&held, ctx.now_utc()));
    Ok(if held.snapshot.direction == Held::Request {
        // bn-3akz: a command that runs as printed, built from this body.
        let resume = CommandLine::with_classed(
            "teapot intercept queue resume {}",
            &[(ArgClass::Filter, &args.id)],
        );
        let resume = match held
            .snapshot
            .request_body
            .as_deref()
            .and_then(json_edit_example)
        {
            // bn-3o32: the value is a scalar of the paused body, recorded as
            // `--set` records it: a reference, so the line is not runnable.
            Some(set) => resume.with_tail_classed("--set {}", &[(ArgClass::Set, &set)]),
            None => resume.with_tail("--header 'X-Teapot-Edit: 1'"),
        };
        reply.next(resume.with_tail("--dry-run"))
    } else {
        reply.next(CommandLine::with_classed(
            "teapot intercept queue resume {}",
            &[(ArgClass::Filter, &args.id)],
        ))
    })
}

/// A `--set` edit that runs as printed against a JSON `body`: its first
/// scalar value, set to itself (`json:items[0].qty=1`), for the operator to
/// change. `None` when the body is not JSON or has no short scalar.
fn json_edit_example(body: &[u8]) -> Option<String> {
    use serde_json::Value;
    fn leaf(value: &Value, path: &mut String, depth: usize) -> Option<String> {
        if depth > 8 {
            return None;
        }
        match value {
            Value::Object(map) => map.iter().find_map(|(key, v)| {
                let simple = key.len() <= 64
                    && key
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                if !simple {
                    return None;
                }
                let mark = path.len();
                if !path.is_empty() {
                    path.push('.');
                }
                path.push_str(key);
                let found = leaf(v, path, depth + 1);
                path.truncate(mark);
                found
            }),
            Value::Array(items) => items.first().and_then(|v| {
                let mark = path.len();
                path.push_str("[0]");
                let found = (mark > 0).then(|| leaf(v, path, depth + 1)).flatten();
                path.truncate(mark);
                found
            }),
            scalar => {
                let text = scalar.to_string();
                (!path.is_empty() && text.len() <= 64).then(|| format!("json:{path}={text}"))
            }
        }
    }
    let value: Value = serde_json::from_slice(body).ok()?;
    leaf(&value, &mut String::new(), 0)
}

/// Reads an `@FILE` value of `--body` or `--set`: an absolute path (the
/// engine's working directory is not the caller's), at most
/// [`MAX_VALUE_BYTES`] + 1 bytes (the parser refuses more).
fn read_file(path: &str) -> Result<Vec<u8>, String> {
    if !Path::new(path).is_absolute() {
        return Err(format!(
            "`@{path}` is relative and the engine runs in another directory; give an absolute path"
        ));
    }
    let file = std::fs::File::open(path).map_err(|e| format!("cannot open {path}: {e}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_VALUE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {path}: {e}"))?;
    Ok(bytes)
}

fn parse_error(error: &ParseError) -> CommandError {
    // The ordinary editor diagnostics can echo entire flag values.
    let message = match &error.kind {
        ParseErrorKind::NoLocation
        | ParseErrorKind::MissingValue { .. }
        | ParseErrorKind::HeaderNoColon
        | ParseErrorKind::TooLarge { .. }
        | ParseErrorKind::TooMany { .. } => error.kind.to_string(),
        ParseErrorKind::Invalid(problem) => field_error(problem),
        ParseErrorKind::UnknownLocation { .. } => "unknown edit location; see --help".to_owned(),
        ParseErrorKind::BadPath(_) => "invalid JSON path; see --help for examples".to_owned(),
        ParseErrorKind::Source { .. } => "cannot read an edit input; check its source".to_owned(),
        ParseErrorKind::NotUtf8 { .. } => "the edit value is not UTF-8 text".to_owned(),
        ParseErrorKind::Request(_) => {
            "invalid HTTP message head in the whole-message edit".to_owned()
        }
        _ => "invalid edit argument".to_owned(),
    };
    usage(
        "invalid-edit",
        message,
        "teapot intercept queue resume --help",
    )
}

fn field_error(problem: &FieldProblem) -> String {
    match problem {
        FieldProblem::Empty { .. } | FieldProblem::PathForm => problem.to_string(),
        FieldProblem::Byte { what, offset, .. } => {
            format!("the {what} has an invalid byte at offset {offset}")
        }
        _ => "invalid edit field".to_owned(),
    }
}

fn apply_error(id: HoldId, error: &ApplyError) -> CommandError {
    // An apply error can echo the edit or parts of the paused message, such
    // as nearby JSON keys, cookie names, or a request target containing a token.
    let detail = match &error.kind {
        ApplyErrorKind::NoRequestLine
        | ApplyErrorKind::EmptyBody
        | ApplyErrorKind::BodyMissing
        | ApplyErrorKind::TooLarge { .. } => error.kind.to_string(),
        ApplyErrorKind::Invalid(problem) => field_error(problem),
        ApplyErrorKind::Incomplete(_) => "the captured body is incomplete".to_owned(),
        ApplyErrorKind::Decode(_) | ApplyErrorKind::DecodeIncomplete(_) => {
            "the captured body could not be decoded completely".to_owned()
        }
        ApplyErrorKind::Json(error) => match error.as_ref() {
            LocateError::NotJson(_) => "the body is not valid JSON".to_owned(),
            LocateError::MissingKey { .. } => "the JSON key is absent".to_owned(),
            LocateError::IndexOutOfRange { .. } => {
                "the JSON array index is out of range".to_owned()
            }
            _ => "the JSON path could not be edited".to_owned(),
        },
        ApplyErrorKind::NotAForm { .. } => {
            "a form edit needs an application/x-www-form-urlencoded body".to_owned()
        }
        ApplyErrorKind::NoSuchField { what, .. } => format!("the {what} to remove is absent"),
        ApplyErrorKind::TargetForm { part, .. } => {
            format!("the request target has no {part} to edit")
        }
        _ => "the edit could not be applied".to_owned(),
    };
    usage(
        "edit-failed",
        format!("edit {}: {detail}", error.index),
        CommandLine::with_ids("teapot intercept queue show {}", &[&id.0]),
    )
}

/// The edits of `args`, in order: `--request`, `--body`, each `--set`, each
/// `--header`.
fn edits(args: &QueueResumeArgs) -> Result<EditList, CommandError> {
    let mut list = EditList::new();
    if let Some(text) = &args.request {
        list.push(parse_request_text(text.as_bytes()).map_err(|e| parse_error(&e))?)
            .map_err(|e| parse_error(&e))?;
    }
    let rest = parse_edits(
        &EditArgs {
            sets: &args.set,
            headers: &args.header,
            body: args.body.as_deref(),
        },
        &mut |source: &Source| match source {
            Source::File(path) => read_file(path),
            Source::Stdin => {
                Err("standard input is read by the CLI; use `--body -` or `--request -`".to_owned())
            }
        },
    )
    .map_err(|e| parse_error(&e))?;
    for edit in &rest {
        list.push(edit.clone()).map_err(|e| parse_error(&e))?;
    }
    Ok(list)
}

/// Where the change sends the request: an edited absolute-form target
/// names a new destination (`Destination::edited`, as
/// [`Intercept::check_edit`] and the pipeline read it).
fn destination_of(held: &HeldFlow, change: &RequestChange) -> Destination {
    change.destination.clone().unwrap_or_else(|| {
        Destination::edited(
            &held.snapshot.destination,
            &held.snapshot.request,
            &change.request,
            HostEdit::HeaderOnly,
        )
    })
}

fn resume_receipt(held: &HeldFlow, what: &str, destination: &Destination) -> QueueResumeReceipt {
    QueueResumeReceipt {
        id: held.id.0,
        flow: held.flow.map(|f| f.0),
        direction: held.snapshot.direction.as_str().to_owned(),
        decision: what.to_owned(),
        destination: show_destination(destination),
        status: None,
        body_bytes: None,
    }
}

fn after<T>(reply: Reply<T>, held: &HeldFlow) -> Reply<T> {
    match held.flow {
        Some(flow) => reply.next(CommandLine::with_ids("teapot flows show {}", &[&flow.0])),
        None => reply.next("teapot intercept queue list"),
    }
}

/// The response `args` make of paused response `held`: `--response` replaces
/// it whole, then `--body` and each `--header` apply (bn-1vwv).
fn response_change(
    held: &HeldFlow,
    args: &QueueResumeArgs,
) -> Result<(ResponseChange, Vec<Advice>), CommandError> {
    let mut advice = Vec::new();
    let Some(paused) = held.response_with_body() else {
        return Err(not_held(&QueueError::NotHeld(held.id)));
    };
    let mut response = paused;
    let mut body = if let Some(text) = &args.response {
        let whole = parse_response_text(text.as_bytes()).map_err(|e| parse_error(&e))?;
        response.line = Some(whole.line);
        response.headers = whole.headers;
        response.trailers = None;
        Some(whole.body)
    } else {
        held.snapshot.response_body.clone()
    };
    let mut reader = |source: &Source| match source {
        Source::File(path) => read_file(path),
        Source::Stdin => {
            Err("standard input is read by the CLI; use `--body -` or `--response -`".to_owned())
        }
    };
    if let Some(arg) = &args.body {
        if let Edit::Body { content } = parse_body(arg, &mut reader).map_err(|e| parse_error(&e))? {
            body = Some(content.0);
        }
        if response.headers.remove_all(b"content-encoding") > 0 {
            advice.push(Advice::new(
                AdviceLevel::Info,
                "content-encoding-removed",
                "the new body is plain, so the response's Content-Encoding header was removed",
            ));
        }
    }
    for arg in &args.header {
        match parse_header(arg).map_err(|e| parse_error(&e))? {
            Edit::Header {
                name,
                value: Some(value),
            } => response.headers.set(name.as_bytes(), value.into_bytes()),
            Edit::Header { name, value: None } => {
                response.headers.remove_all(name.as_bytes());
            }
            _ => {}
        }
    }
    response.body = None;
    Ok((ResponseChange { response, body }, advice))
}

/// Resumes a paused response with an edit: no scope check and no pass unit,
/// as nothing is sent to the target.
fn resume_response(
    live: &Intercept,
    held: &HeldFlow,
    args: &QueueResumeArgs,
) -> Result<Reply<QueueResumeReceipt>, CommandError> {
    let (change, advice) = response_change(held, args)?;
    let what = if args.dry_run {
        "would-send-edited"
    } else {
        "edited"
    };
    let mut receipt = resume_receipt(held, what, &held.snapshot.destination);
    receipt.status = change.response.line.as_ref().map(|line| line.status);
    receipt.body_bytes = Some(change.body.as_ref().map_or(0, Vec::len) as u64);
    let mut reply = Reply::new(receipt);
    if args.dry_run {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "dry-run",
            "nothing was written to the client and the flow is still paused: run the same command without --dry-run to send it",
        ));
    } else {
        live.queue()
            .resume(HoldId(args.id), Decision::Response(Box::new(change)))
            .map_err(|e| not_held(&e))?;
    }
    for a in advice {
        reply = reply.advise(a);
    }
    Ok(if args.dry_run {
        reply
    } else {
        after(reply, held)
    })
}

#[allow(clippy::too_many_lines)]
fn resume(
    ctx: &impl InterceptCtx,
    args: &QueueResumeArgs,
) -> Result<Reply<QueueResumeReceipt>, CommandError> {
    let live = ctx.live().ok_or_else(|| engine_not_running("resume"))?;
    let held = held(live, args.id)?;
    let id = HoldId(args.id);
    if held.snapshot.direction == Held::Response {
        let asked = args.response.is_some() || args.body.is_some() || !args.header.is_empty();
        if args.request.is_some() || !args.set.is_empty() {
            return Err(not_held(&QueueError::WrongDirection {
                id,
                held: Held::Response,
                given: Held::Request,
            }));
        }
        if asked {
            return resume_response(live, &held, args);
        }
    } else if args.response.is_some() {
        return Err(not_held(&QueueError::WrongDirection {
            id,
            held: Held::Request,
            given: Held::Response,
        }));
    }
    let list = edits(args)?;
    if list.is_empty() {
        let what = if args.dry_run {
            "would-forward"
        } else {
            "forwarded"
        };
        let reply = Reply::new(resume_receipt(&held, what, &held.snapshot.destination));
        if args.dry_run {
            return Ok(reply
                .advise(Advice::new(
                    AdviceLevel::Info,
                    "dry-run",
                    "nothing was decided; the flow is still paused",
                ))
                .next(CommandLine::with_classed(
                    "teapot intercept queue resume {}",
                    &[(ArgClass::Filter, &args.id)],
                )));
        }
        live.queue()
            .resume(id, Decision::Forward)
            .map_err(|e| not_held(&e))?;
        return Ok(after(reply, &held));
    }
    if held.snapshot.direction != Held::Request {
        return Err(not_held(&QueueError::WrongDirection {
            id,
            held: held.snapshot.direction,
            given: Held::Request,
        }));
    }
    let change = RequestChange::from_edits(&held, &list, &ApplyOptions::default())
        .map_err(|e| apply_error(id, &e))?;
    let destination = destination_of(&held, &change);
    live.check_edit(id, &change).map_err(|e| match e {
        CheckError::Queue(q) => not_held(&q),
        CheckError::Refused(refusal) => CommandError::from(&if args.dry_run {
            *refusal
        } else {
            ctx.refused(*refusal)
        })
        .with_advice(Advice::new(AdviceLevel::Info, REQUESTS_SENT, "0"))
        .with_advice(Advice::new(
            AdviceLevel::Info,
            "still-paused",
            format!(
                "nothing was sent; flow {} is still paused (resume it unchanged, edit it again, or drop it)",
                args.id
            ),
        )),
    })?;
    let what = if args.dry_run {
        "would-send-edited"
    } else {
        "edited"
    };
    let mut receipt = resume_receipt(&held, what, &destination);
    receipt.body_bytes = Some(change.body.as_ref().map_or(0, Vec::len) as u64);
    let mut reply = Reply::new(receipt);
    if args.dry_run {
        return Ok(reply.advise(Advice::new(
            AdviceLevel::Info,
            "dry-run",
            "the scope allows the edit; nothing was sent and the flow is still paused: run the same command without --dry-run to send it",
        )));
    }
    let moved = destination != held.snapshot.destination;
    live.queue()
        .resume(id, Decision::Request(Box::new(change)))
        .map_err(|e| not_held(&e))?;
    if moved {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "new-destination",
            "the edit changed the destination, so it is a new request and spends one unit when the pass has a `requests` ceiling",
        ));
    }
    Ok(after(reply, &held))
}

fn drop_held(
    ctx: &impl InterceptCtx,
    args: &QueueTargetArgs,
) -> Result<Reply<QueueDecision>, CommandError> {
    let live = ctx.live().ok_or_else(|| engine_not_running("drop"))?;
    let held = held(live, args.id)?;
    live.queue()
        .drop_held(HoldId(args.id))
        .map_err(|e| not_held(&e))?;
    Ok(after(
        Reply::new(QueueDecision {
            id: held.id.0,
            flow: held.flow.map(|flow| flow.0),
            direction: held.snapshot.direction.as_str().to_owned(),
            decision: "dropped".to_owned(),
            destination: show_destination(&held.snapshot.destination),
            request: None,
            response: None,
        }),
        &held,
    ))
}

// ---- Handlers --------------------------------------------------------------------

macro_rules! intercept_handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for InterceptRulesAdd {
            fn run(
                ctx: &$ctx,
                args: InterceptRulesAddArgs,
            ) -> impl Future<Output = Result<Reply<Vec<InterceptRuleChange>>, CommandError>> + Send
            {
                ready(add(ctx, &args))
            }
        }
        impl Handler<$ctx> for InterceptRulesList {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<Vec<InterceptRuleRow>>, CommandError>> + Send
            {
                ready(list(ctx))
            }
        }
        impl Handler<$ctx> for InterceptRulesRemove {
            fn run(
                ctx: &$ctx,
                args: InterceptRulesRemoveArgs,
            ) -> impl Future<Output = Result<Reply<Vec<InterceptRuleChange>>, CommandError>> + Send
            {
                ready(remove(ctx, &args))
            }
        }
        impl Handler<$ctx> for InterceptOn {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<InterceptStatus>, CommandError>> + Send {
                ready(switch(ctx, true))
            }
        }
        impl Handler<$ctx> for InterceptOff {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<InterceptStatus>, CommandError>> + Send {
                ready(switch(ctx, false))
            }
        }
        impl Handler<$ctx> for InterceptStatusCommand {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<InterceptStatus>, CommandError>> + Send {
                ready(status(ctx))
            }
        }
        impl Handler<$ctx> for QueueResume {
            fn run(
                ctx: &$ctx,
                args: QueueResumeArgs,
            ) -> impl Future<Output = Result<Reply<QueueResumeReceipt>, CommandError>> + Send {
                ready(resume(ctx, &args))
            }
        }
        impl Handler<$ctx> for QueueDrop {
            fn run(
                ctx: &$ctx,
                args: QueueTargetArgs,
            ) -> impl Future<Output = Result<Reply<QueueDecision>, CommandError>> + Send {
                ready(drop_held(ctx, &args))
            }
        }
    };
}

intercept_handlers!(Offline);
intercept_handlers!(EngineCtx);

// bn-gg3q: engine only (`QueueShow::SPEC.needs_engine`); an offline
// registry refuses it without a handler.
impl Handler<EngineCtx> for QueueShow {
    fn run(
        ctx: &EngineCtx,
        args: QueueTargetArgs,
    ) -> impl Future<Output = Result<Reply<PausedDetail>, CommandError>> + Send {
        ready(show(ctx, &args))
    }
}

impl Handler<Offline> for QueueList {
    fn run(
        _ctx: &Offline,
        args: QueueListArgs,
    ) -> impl Future<Output = Result<Reply<Vec<PausedRow>>, CommandError>> + Send {
        ready(list_offline(&args))
    }
}

impl Handler<EngineCtx> for QueueList {
    fn run(
        ctx: &EngineCtx,
        args: QueueListArgs,
    ) -> impl Future<Output = Result<Reply<Vec<PausedRow>>, CommandError>> + Send {
        list_engine(ctx, args)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::projects::tests::call;
    use super::*;

    fn project() -> (tempfile::TempDir, Offline) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("p");
        call(&root, "projects.init", json!({})).expect("init");
        (tmp, Offline::new(Some(root)))
    }

    fn args(filter: &str) -> InterceptRulesAddArgs {
        InterceptRulesAddArgs {
            filter: filter.to_owned(),
            direction: None,
            name: None,
        }
    }

    fn remove_args(rule: &str) -> InterceptRulesRemoveArgs {
        InterceptRulesRemoveArgs {
            rule: rule.to_owned(),
        }
    }

    #[test]
    fn add_is_idempotent_and_remove_takes_number_name_or_filter() {
        let (_tmp, ctx) = project();
        let first = add(&ctx, &args("method:POST")).expect("add");
        assert_eq!(first.value[0].change, "added");
        assert_eq!(first.value[0].rule.name, "intercept-1");
        let again = add(&ctx, &args(" method:POST ")).expect("again");
        assert_eq!(again.value[0].change, "already-present");
        assert_eq!(read(&ctx).expect("read").rules.len(), 1);

        // Another direction is another rule; `-` and `in:scope` are one.
        let mut both = args("method:POST");
        both.direction = Some(InterceptDirection::Both);
        assert_eq!(add(&ctx, &both).expect("both").value[0].change, "added");
        assert_eq!(
            add(&ctx, &args("-")).expect("none").value[0].rule.filter,
            "in:scope"
        );
        assert_eq!(
            add(&ctx, &args("in:scope")).expect("same").value[0].change,
            "already-present"
        );
        assert_eq!(read(&ctx).expect("read").rules.len(), 3);

        // `method:POST` is two rules' filter: ambiguous, so not a name for one.
        let err = remove(&ctx, &remove_args("method:POST")).expect_err("ambiguous");
        assert_eq!(err.reason(), "ambiguous-rule");
        let gone = remove(&ctx, &remove_args("2")).expect("by number");
        assert_eq!(gone.value[0].rule.direction, InterceptDirection::Both);
        assert!(
            gone.advice.iter().any(|a| a.command.as_deref()
                == Some(
                    "teapot intercept rules add method:POST --name intercept-2 --direction both"
                )),
            "{:?}",
            gone.advice
        );
        remove(&ctx, &remove_args("method:POST")).expect("now by filter");
        remove(&ctx, &remove_args("intercept-3")).expect("by name");
        assert_eq!(read(&ctx).expect("read").rules.len(), 0);
        let err = remove(&ctx, &remove_args("1")).expect_err("none left");
        assert_eq!(err.reason(), "no-such-rule");
    }

    #[test]
    fn names_and_filters_are_checked_before_anything_is_written() {
        let (_tmp, ctx) = project();
        for (filter, name, reason) in [
            ("host:", None, "invalid-rule"),
            ("method:GET", Some("42"), "invalid-rule-name"),
            ("method:GET", Some("Bad Name"), "invalid-rule"),
        ] {
            let mut a = args(filter);
            a.name = name.map(str::to_owned);
            let err = add(&ctx, &a).expect_err(filter);
            assert_eq!(err.reason(), reason, "{filter} {name:?}");
        }
        let mut named = args("method:GET");
        named.name = Some("gets".to_owned());
        add(&ctx, &named).expect("named");
        let mut clash = args("method:PUT");
        clash.name = Some("gets".to_owned());
        assert_eq!(
            add(&ctx, &clash).expect_err("taken").reason(),
            "rule-name-taken"
        );
        assert_eq!(read(&ctx).expect("read").rules.len(), 1);
    }

    #[test]
    fn the_switch_is_saved_and_reported() {
        let (_tmp, ctx) = project();
        let off = switch(&ctx, false).expect("off");
        assert_eq!(
            (off.value.enabled, off.value.change.as_deref()),
            (false, Some("disabled"))
        );
        assert_eq!(off.value.paused, None, "no engine");
        add(&ctx, &args("method:POST")).expect("add");
        let now = status(&ctx).expect("status").value;
        assert_eq!((now.rules, now.active_rules), (1, 0), "off pauses nothing");
        assert_eq!(
            switch(&ctx, false).expect("again").value.change.as_deref(),
            Some("unchanged")
        );
        let on = switch(&ctx, true).expect("on").value;
        assert_eq!((on.enabled, on.active_rules), (true, 1));
        assert!(read(&ctx).expect("read").enabled);
    }

    #[test]
    fn the_queue_needs_an_engine() {
        let (_tmp, ctx) = project();
        let listed = list_offline(&QueueListArgs::default()).expect("list");
        assert_eq!(listed.value.len(), 0);
        let wait = QueueListArgs {
            wait: true,
            timeout: None,
        };
        assert_eq!(
            list_offline(&wait).expect_err("wait").reason(),
            "engine-not-running"
        );
        let bad = QueueListArgs {
            wait: true,
            timeout: Some(0),
        };
        assert_eq!(
            list_offline(&bad).expect_err("0").reason(),
            reason::INVALID_ARGUMENTS
        );
        let err = resume(&ctx, &QueueResumeArgs::forward(1)).expect_err("resume");
        assert_eq!(err.reason(), "engine-not-running");
    }
}
