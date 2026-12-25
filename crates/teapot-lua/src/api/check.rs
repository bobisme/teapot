//! `t.check.passive{...}` and `t.check.active{...}` (plan 8.2, 8.3).
//!
//! Registration only, collected while a script's top level runs as a
//! [`CheckReg`] (id, kind, title, severity, confidence default,
//! description, remediation, profile, methods, point classes, `timing`, the
//! line). An invalid field fails the load with the script and line. The
//! functions run later: a passive `run(flow)` in the check state from the
//! passive follower (bn-hga0), an active `run(ctx)` once per endpoint and
//! point from the scan job (bn-8gw9) with the ctx of `super::check_ctx`
//! (bn-2hj1). Both states run the top level and check the call the same
//! way, so a bad registration fails the load in both; only the check state
//! keeps the function ([`Collected::function`],
//! `crate::loader::check_handler`).
//!
//! ```lua
//! local t = require("teapot")
//! t.check.passive{
//!   id = "headers.csp", title = "Content-Security-Policy is missing",
//!   severity = "low",                         -- info low medium high critical
//!   confidence = "certain",                   -- tentative firm certain (default firm)
//!   description = "...", remediation = "...", -- optional, one paragraph each
//!   profile = "quick",                        -- quick standard thorough (default standard)
//!   methods = { "GET" },                      -- default: every method
//!   run = function(flow) ... end,
//! }
//! t.check.active{
//!   id = "xss.reflected", title = "Reflected cross-site scripting", severity = "high",
//!   points = { "query", "body" },             -- point classes (default: every class)
//!   timing = false,                           -- true: the check uses ctx:timing
//!   run = function(ctx) ... end,
//! }
//! ```
//!
//! # Rules checked at the call (a broken one fails the script's load, at
//! the line of the call; the previous revision keeps running)
//!
//! - Only at a script's top level: from a hook or a command it raises and
//!   registers nothing.
//! - The id is `<family>.<name>` ([`bad_id`]): two words of ASCII lower
//!   case, digits and `-`, each starting with a letter or digit, at most
//!   [`MAX_ID`] (64) bytes in all. [`BUILT_IN`] ids (`authz.idor`, the one
//!   check written in Rust) cannot be registered by a script.
//! - Unknown keys fail with the nearest key; `points` and `timing` are for
//!   active checks only.
//! - `title` is one line of 1 to [`MAX_TITLE`] bytes; `description` and
//!   `remediation` at most [`MAX_TEXT`] bytes; at most [`MAX_METHODS`]
//!   methods (HTTP tokens, upper-cased) and one entry per point class.
//! - At most [`MAX_PER_SCRIPT`] checks in one script; an id used twice in
//!   one script fails with both lines.
//!
//! # Ids across scripts ([`RuleIds`], called by the loader's `prepare`)
//!
//! Check ids and lead rule ids (`t.lead`, bn-3jf5) share one namespace:
//!
//! - Two scripts of the same place (bundled, user or project) registering
//!   one id: the later script in load order fails its load, and the message
//!   names both scripts and lines.
//! - A script of a later place registering the id of an earlier place's
//!   check replaces that check alone (plan 8.3, m5-plan-fixes fix 5): both
//!   load, and the engine's registry (`teapot_engine::checks`) runs the
//!   later one and lists the earlier one as `overridden` with the reason.
//! - A check and a lead rule never share an id, whatever their places.
//!
//! A file with a bundled script's name replaces that whole file (the
//! loader's rule, `crate::loader::discover`); `checks list` names the
//! bundled checks that left with it ([`catalogue`] gives the bundled
//! scripts' checks without an engine).
//!
//! Contract (bn-2324 and bn-3jf5): a check id and a lead rule id are
//! `<family>.<name>`, ASCII lower case, digits and `-`, at most 64 bytes,
//! unique across checks and lead rules after overrides (`authz.idor` is
//! built in). bn-3jf5 adds its lead rules to [`rules_of`] (one line under
//! its slot) and calls [`bad_id`] from `t.lead`.
//!
//! Owner: bn-2324 (M5, notes/m5-layout.md).

use std::collections::HashMap;
use std::fmt;

use mlua::{Function, Lua, MultiValue, Table, Value};
use teapot_core::filter::error::nearest;

use crate::api::Role;
use crate::api::on::OnError;
use crate::api::reference::{ApiEntry, Availability};
use crate::error::{ErrorKind, Reason, ScriptError, raised};
use crate::loader::bundled::Bundled;
use crate::registrations::Registrations;
use crate::script::{Generation, ScriptId, Source};

/// The longest check id, in bytes.
pub const MAX_ID: usize = 64;

/// The longest title, in bytes.
pub const MAX_TITLE: usize = 120;

/// The longest description or remediation, in bytes.
pub const MAX_TEXT: usize = 4096;

/// The most methods a check names.
pub const MAX_METHODS: usize = 16;

/// The most checks one script registers.
pub const MAX_PER_SCRIPT: usize = 256;

/// The most keys read from an options table (there are 11).
const MAX_KEYS: usize = 64;

/// The ids of the checks written in Rust (`teapot_engine::checks`); a
/// script cannot register them.
pub const BUILT_IN: &[&str] = &["authz.idor"];

/// A finding's severity and default confidence are `teapot_core::findings`'
/// (bn-2xvu); a check's point classes are `teapot_core::points`' (bn-2ovj).
pub use teapot_core::findings::{Confidence, Severity};
pub use teapot_core::points::PointClass;

/// The keys of `t.check.passive{...}`.
pub const PASSIVE_KEYS: &[&str] = &[
    "id",
    "title",
    "severity",
    "confidence",
    "description",
    "remediation",
    "profile",
    "methods",
    "run",
];

/// The keys of `t.check.active{...}`.
///
/// The passive keys, `points` and `timing`, and (bn-2hj1) what the scan
/// planner needs to bound its estimate: `payloads`, `baselines`,
/// `needs_reaction`, `foreign_host`, and (bn-36jp) `last_segment`.
pub const ACTIVE_KEYS: &[&str] = &[
    "id",
    "title",
    "severity",
    "confidence",
    "description",
    "remediation",
    "profile",
    "methods",
    "points",
    "timing",
    "payloads",
    "baselines",
    "needs_reaction",
    "foreign_host",
    "last_segment",
    "per_directory",
    "stored",
    "oob",
    "run",
];

/// The keys only an active check has (a passive check that names one is
/// told so).
const ACTIVE_ONLY: &[&str] = &[
    "points",
    "timing",
    "payloads",
    "baselines",
    "needs_reaction",
    "foreign_host",
    "last_segment",
    "per_directory",
    "stored",
    "oob",
];

/// bn-2hj1: an active check's payload sends per run, when undeclared.
///
/// One run is one endpoint and point; the count is the ceiling `ctx:send`
/// enforces and the planner's estimate (`CheckSpec::payloads`).
pub const DEFAULT_PAYLOADS: Payloads = Payloads {
    quick: 8,
    standard: 16,
    thorough: 32,
};

/// bn-2hj1: the most payload sends one run may declare, per profile.
pub const MAX_PAYLOADS: u32 = 1_000;

/// bn-2hj1: the most baseline requests (`ctx:baseline` sending the
/// unmodified request) one run may declare: a baseline's own limit.
#[allow(
    clippy::cast_possible_truncation,
    reason = "MAX_SAMPLES is 8; a test keeps them equal"
)]
pub const MAX_BASELINES: u32 = teapot_core::baseline::MAX_SAMPLES as u32;

pub use teapot_core::scan::{CheckSpec, Payloads};

/// The reference rows of `t.check.passive` and `t.check.active`
/// (`api/reference.rs`, slot bn-2324).
pub const REFERENCE: [ApiEntry; 2] = [
    ApiEntry {
        name: "t.check.passive",
        availability: Availability::Both,
        signature: "t.check.passive{ id = \"headers.csp\", title = \"...\", severity = \"low\", confidence = \"firm\", description = \"...\", remediation = \"...\", profile = \"standard\", methods = {\"GET\"}, run = function(flow) ... end }",
        summary: "Register a passive check at a script's top level (from a hook or a command it raises). run(flow) is called in the check state for in-scope flows and never sends. On a flow still in progress run is stopped at the first read of what may still change (a body, timing, flow.tags, flow.state), its result is dropped, and it is called again when the flow has ended: count in t.store by flow.id. id is <family>.<name>: lower-case ASCII, digits and -, at most 64 bytes, unique across checks and lead rules; authz.idor is built in. severity is info, low, medium, high or critical; confidence tentative, firm (default) or certain; profile quick, standard (default) or thorough; methods limits the flows by method (default every method). An id used twice in one script, or by two scripts of one place, fails the load naming both lines; a user or project check with a bundled check's id replaces that check alone, and `teapot checks list` shows which one runs and why. An untrusted project script is not loaded, so its checks are not registered.",
    },
    ApiEntry {
        name: "t.check.active",
        availability: Availability::Both,
        signature: "t.check.active{ id = \"xss.reflected\", title = \"...\", severity = \"high\", points = {\"query\", \"body\"}, timing = false, payloads = {quick = 4, standard = 12, thorough = 40}, baselines = 0, needs_reaction = false, foreign_host = false, last_segment = false, per_directory = false, stored = false, oob = false, run = function(ctx) ... end }",
        summary: "Register an active check at a script's top level: the passive keys plus points (the point classes it tests: query, body, path, cookie, header, ambient; default every class) and timing (true when run uses ctx:timing). payloads is the most ctx:send calls one run makes, one number or {quick, standard, thorough} (default 8, 16, 32; at most 1000): the scan's estimate counts it and ctx:send refuses past it (refused = \"payload-ceiling\"). baselines is how many times ctx:baseline may send the unmodified request when the scan gave the run no baseline (default 0, at most 8). needs_reaction = true: in the quick and standard profiles the scan runs it only where its probe saw the point reflect, error or change the answer (the probe's marker must be able to show what the check looks for). foreign_host = true: it writes a Host that is not the destination's, so the scan skips it where the pass names the host. last_segment = true: a path check that acts only at the last path segment; the scan plans it there alone. per_directory = true (with last_segment): its run depends only on the directory it writes in, so the scan plans it once per origin, session, kept request bytes (the query, version, headers and body) and plain directory (a path with a ; or a directory that is not valid UTF-8 has none) and skips the other endpoints there as directory-covered; leave it false when run reads the endpoint's own name, query or headers. stored = true: a second-order check that saves a marker on the target with ctx:send and looks for it on other pages with ctx:readback; it leaves data on the target, so a scan runs it only with --stored. oob = true: a blind check that asks for an out-of-band label with ctx:oob() and sends payloads that make a vulnerable target call it; a scan plans it only when the project names an [oob] server, and an interaction that came from elsewhere than teapot's own address, after the payload went, becomes a finding when the scan or a later teapot oob poll collects it. run(ctx) is called by a scan once per selected endpoint and insertion point; it sends only through ctx:send, within the scan's budget, scope and pass. When ctx.point.probe.interrupted is set, the probe stopped early and shows less than usual: a run that leaves payloads out for that returns {left_out = true}, and the scan names the check among those that did not run in full. The same id rules as t.check.passive.",
    },
];

// ---- Types ------------------------------------------------------------------------

/// Passive or active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CheckKind {
    /// `t.check.passive`: runs on flows, sends nothing.
    Passive,
    /// `t.check.active`: runs in a scan, sends through `ctx:send`.
    Active,
}

impl CheckKind {
    /// The stable spelling (`passive`, `active`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passive => "passive",
            Self::Active => "active",
        }
    }

    /// The kind called `name`.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Passive, Self::Active]
            .into_iter()
            .find(|k| k.as_str() == name)
    }

    const fn api(self) -> &'static str {
        match self {
            Self::Passive => "t.check.passive",
            Self::Active => "t.check.active",
        }
    }
}

impl fmt::Display for CheckKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The lowest scan profile that runs a check (plan 9.2; `scan start
/// --profile`, bn-z0m3): a `standard` scan runs `quick` and `standard`
/// checks, a `thorough` one all three.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum Profile {
    /// `quick`.
    Quick,
    /// `standard` (the default).
    #[default]
    Standard,
    /// `thorough`.
    Thorough,
}

impl Profile {
    /// Every profile, smallest first.
    pub const ALL: [Self; 3] = [Self::Quick, Self::Standard, Self::Thorough];

    /// The stable spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quick => "quick",
            Self::Standard => "standard",
            Self::Thorough => "thorough",
        }
    }

    /// The profile called `name`.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == name)
    }

    /// Whether a scan of profile `scan` runs a check of this profile.
    #[must_use]
    pub fn runs_in(self, scan: Self) -> bool {
        self <= scan
    }
}

/// One `t.check.passive{...}` or `t.check.active{...}`, checked at the call.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "plain data: one flag per boolean key of the registration"
)]
pub struct CheckReg {
    /// `<family>.<name>` ([`bad_id`]).
    pub id: String,
    /// Passive or active.
    pub kind: CheckKind,
    /// One line, what the finding is called.
    pub title: String,
    /// The finding's severity.
    pub severity: Severity,
    /// The default confidence of its findings.
    pub confidence: Confidence,
    /// What the issue is (one paragraph), if given.
    pub description: Option<String>,
    /// How to fix it, if given.
    pub remediation: Option<String>,
    /// The lowest profile that runs it.
    pub profile: Profile,
    /// The request methods it applies to, upper case, in the order given;
    /// empty: every method.
    pub methods: Vec<String>,
    /// The point classes an active check tests, each once, in the order
    /// given; empty: every class. Always empty for a passive check.
    pub points: Vec<PointClass>,
    /// An active check that uses `ctx:timing` (the scan runs it on the
    /// timing lane, bn-bgg0). Always false for a passive check.
    pub timing: bool,
    /// bn-2hj1: the most `ctx:send` calls one run makes, per profile
    /// ([`DEFAULT_PAYLOADS`] when not declared): enforced by the check
    /// context, counted by the planner. Zero for a passive check.
    pub payloads: Payloads,
    /// bn-2hj1: how many times `ctx:baseline` may send the unmodified
    /// request when the scan gave the run no baseline (default 0).
    pub baselines: u32,
    /// bn-2hj1: in `quick` and `standard`, the scan runs it only where the
    /// probe stage saw a reaction.
    pub needs_reaction: bool,
    /// bn-2hj1: it writes a `Host` that is not the destination's.
    pub foreign_host: bool,
    /// bn-36jp: it acts only at the endpoint's last path segment, so the
    /// scan plans it there alone.
    pub last_segment: bool,
    /// bn-8ejx: with `last_segment`, planned once per directory (see
    /// `CheckSpec::per_directory`).
    pub per_directory: bool,
    /// bn-3bhm: a second-order check: it stores a marker on the target
    /// with `ctx:send` and reads it back from other pages with
    /// `ctx:readback`. A scan runs it only when asked (`scan start
    /// --stored`), because it leaves data on the target.
    pub stored: bool,
    /// bn-283t: a blind check: it asks for an out-of-band label with
    /// `ctx:oob()` and sends payloads that make a vulnerable target call it.
    /// A scan plans it only when the project names an `[oob]` server, and a
    /// match becomes a finding when the scan or a later poll collects it.
    pub oob: bool,
    /// The line of the call.
    pub line: Option<u32>,
}

impl CheckReg {
    /// bn-2hj1: what the scan planner (`teapot_core::scan`) knows of this
    /// check; `None` for a passive check. `CheckSpec::timing` is one
    /// `ctx:timing` measurement (`check_ctx::TIMING_PROBES`) when the check
    /// declares `timing = true` (bn-bgg0), else 0.
    #[must_use]
    pub fn spec(&self) -> Option<CheckSpec> {
        (self.kind == CheckKind::Active).then(|| CheckSpec {
            id: self.id.clone(),
            target: teapot_core::scan::Target::Point,
            classes: self.points.clone(),
            payloads: self.payloads,
            baselines: self.baselines,
            needs_reaction: self.needs_reaction,
            // bn-bgg0: the requests of one ctx:timing confirmation when
            // `self.timing`.
            timing: if self.timing {
                crate::api::check_ctx::TIMING_PROBES
            } else {
                0
            },
            foreign_host: self.foreign_host,
            last_segment: self.last_segment,
            per_directory: self.per_directory,
            // bn-3bhm: the read-back pages one run may fetch.
            readback: if self.stored {
                teapot_core::scan::READBACK_PER_RUN
            } else {
                0
            },
            // bn-76hd: a blind run's path-fetch control.
            controls: u32::from(self.oob),
        })
    }
}

/// One check a script's top level registered, as the state keeps it.
pub struct Collected {
    /// What was registered.
    pub reg: CheckReg,
    /// The `run` function; `None` outside the check state.
    pub function: Option<Function>,
}

impl fmt::Debug for Collected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Collected")
            .field("reg", &self.reg)
            .field("callable", &self.function.is_some())
            .finish()
    }
}

/// Why `id` is not a valid check or lead rule id, if it is not: the message
/// names `api` (`t.check.passive`, `t.lead`).
#[must_use]
pub fn bad_id(api: &str, id: &str) -> Option<String> {
    let word = |w: &str| {
        !w.is_empty()
            && !w.ends_with('-')
            && w.bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && w.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let ok = id.len() <= MAX_ID
        && id
            .split_once('.')
            .is_some_and(|(family, name)| word(family) && word(name));
    (!ok).then(|| {
        format!(
            "{api}: bad id `{}`: an id is <family>.<name>, such as `headers.csp` (lower-case letters, digits and `-`, each word starting with a letter or digit, at most {MAX_ID} bytes)",
            bounded(id).escape_default()
        )
    })
}

/// The first 80 bytes of `text` (on a character boundary), for a message.
/// `text` for a message: whole, cut, or withheld when it is long and could
/// hide a credential (bn-13yf: never cut before the record).
fn bounded(text: &str) -> String {
    teapot_core::redact::cut_for_message(text, 80)
}

// ---- Install and collect ----------------------------------------------------------

/// The per-state collector (Lua app data).
struct Collector {
    role: Role,
    loading: Option<(String, Vec<Collected>)>,
}

/// Installs `t.check` (`passive`, `active`) into `t` for a state of `role`.
///
/// # Errors
///
/// A Lua error while making the tables (out of memory).
pub fn install(lua: &Lua, t: &Table, role: Role) -> mlua::Result<()> {
    if lua.app_data_ref::<Collector>().is_none() {
        lua.set_app_data(Collector {
            role,
            loading: None,
        });
    }
    let check = lua.create_table()?;
    check.set(
        "passive",
        lua.create_function(|lua, args: MultiValue| register(lua, CheckKind::Passive, args))?,
    )?;
    check.set(
        "active",
        lua.create_function(|lua, args: MultiValue| register(lua, CheckKind::Active, args))?,
    )?;
    t.set("check", check)
}

/// Starts collecting the checks of `script`, whose top level runs next.
pub fn begin(lua: &Lua, script: &str) {
    match lua.app_data_mut::<Collector>() {
        Some(mut c) => c.loading = Some((script.to_owned(), Vec::new())),
        None => {
            lua.set_app_data(Collector {
                role: Role::Lint,
                loading: Some((script.to_owned(), Vec::new())),
            });
        }
    }
}

/// Ends the collection [`begin`] started: the checks, in call order.
#[must_use]
pub fn finish(lua: &Lua) -> Vec<Collected> {
    lua.app_data_mut::<Collector>()
        .and_then(|mut c| c.loading.take())
        .map_or_else(Vec::new, |(_, checks)| checks)
}

/// `t.check.passive{...}` or `t.check.active{...}`.
fn register(lua: &Lua, kind: CheckKind, args: MultiValue) -> mlua::Result<()> {
    // The closure must be generic over the `Debug` lifetime; a method path is not.
    #[allow(
        clippy::redundant_closure_for_method_calls,
        reason = "higher-ranked lifetime"
    )]
    let line = lua
        .inspect_stack(1, |d| d.current_line())
        .flatten()
        .and_then(|l| u32::try_from(l).ok());
    let refuse = |message: String| mlua::Error::external(OnError { message, line });
    let api = kind.api();
    let role = lua.app_data_ref::<Collector>().map(|c| c.role);
    let loading = lua
        .app_data_ref::<Collector>()
        .is_some_and(|c| c.loading.is_some());
    if !loading {
        let at = line.map_or_else(String::new, |l| format!(" (the call is at line {l})"));
        let error = if role == Some(Role::Hook) {
            Reason::NotInHook.error(
                format!(
                    "{api} is not available in hooks: a check is registered while a script loads (at its top level), never from a hook{at}"
                ),
                None,
            )
        } else {
            Reason::LoadOnly.error(
                format!(
                    "{api} can only be called while a script loads (at its top level), not from a command or a job{at}"
                ),
                None,
            )
        };
        return Err(raised(error));
    }
    let mut args = args.into_iter();
    let (Some(Value::Table(options)), None) = (args.next(), args.next()) else {
        return Err(refuse(format!(
            "{api} needs one table: {api}{{ id = \"family.name\", title = \"...\", severity = \"low\", run = function({}) ... end }}",
            if kind == CheckKind::Active {
                "ctx"
            } else {
                "flow"
            }
        )));
    };
    let (reg, function) = read(kind, &options, line).map_err(&refuse)?;
    let Some(mut collector) = lua.app_data_mut::<Collector>() else {
        return Err(refuse(format!("{api}: the state lost its collector")));
    };
    let keep = collector.role == Role::Check;
    let Some((_, loading)) = collector.loading.as_mut() else {
        drop(collector);
        return Err(refuse(format!(
            "{api} can only be called while a script loads (at its top level)"
        )));
    };
    if let Some(earlier) = loading.iter().find(|c| c.reg.id == reg.id) {
        let first = earlier
            .reg
            .line
            .map_or_else(String::new, |l| format!(" (first at line {l})"));
        drop(collector);
        return Err(refuse(format!(
            "{api}: id `{}` is registered twice in this script{first}; each check needs its own id",
            reg.id
        )));
    }
    if loading.len() >= MAX_PER_SCRIPT {
        drop(collector);
        return Err(refuse(format!(
            "{api}: a script may register at most {MAX_PER_SCRIPT} checks"
        )));
    }
    loading.push(Collected {
        reg,
        function: keep.then_some(function),
    });
    drop(collector);
    Ok(())
}

fn unknown_key(kind: CheckKind, key: &str) -> String {
    let api = kind.api();
    if kind == CheckKind::Passive && ACTIVE_ONLY.contains(&key) {
        return format!(
            "{api}: `{key}` is for active checks (t.check.active); a passive check reads the flow it is given"
        );
    }
    let keys = match kind {
        CheckKind::Passive => PASSIVE_KEYS,
        CheckKind::Active => ACTIVE_KEYS,
    };
    let hint = nearest(key, keys.iter().copied())
        .map_or_else(String::new, |n| format!(" Did you mean `{n}`?"));
    format!(
        "{api}: unknown key `{}`.{hint} Keys are: {}",
        bounded(key).escape_default(),
        keys.join(", ")
    )
}

fn text(api: &str, key: &str, value: &Value, max: usize) -> Result<String, String> {
    let Value::String(s) = value else {
        return Err(format!(
            "{api}: `{key}` must be a string, not {}",
            value.type_name()
        ));
    };
    let s = s
        .to_str()
        .map_err(|_| format!("{api}: `{key}` must be valid UTF-8 text"))?
        .to_string();
    if s.len() > max {
        return Err(format!(
            "{api}: `{key}` is {} bytes; at most {max}",
            s.len()
        ));
    }
    Ok(s)
}

/// One of `names`, by its spelling.
fn word<T: Copy>(
    api: &str,
    key: &str,
    value: &Value,
    all: &[T],
    name: fn(T) -> &'static str,
) -> Result<T, String> {
    let given = text(api, key, value, 32)?;
    all.iter()
        .copied()
        .find(|v| name(*v) == given)
        .ok_or_else(|| {
            let names: Vec<&str> = all.iter().map(|v| name(*v)).collect();
            format!(
                "{api}: `{key}` is one of {}, not `{}`",
                names.join(", "),
                given.escape_default()
            )
        })
}

/// A list of short strings, at most `max` of them.
fn list(api: &str, key: &str, value: &Value, max: usize) -> Result<Vec<String>, String> {
    let Value::Table(table) = value else {
        return Err(format!(
            "{api}: `{key}` must be a list of strings such as {{\"GET\"}}, not {}",
            value.type_name()
        ));
    };
    let mut out = Vec::new();
    for item in table.sequence_values::<Value>() {
        if out.len() >= max {
            return Err(format!("{api}: `{key}` has more than {max} entries"));
        }
        let item = item.map_err(|e| e.to_string())?;
        out.push(text(api, key, &item, 32)?);
    }
    Ok(out)
}

fn methods(api: &str, value: &Value) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for m in list(api, "methods", value, MAX_METHODS)? {
        let token = !m.is_empty()
            && m.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
        if !token {
            return Err(format!(
                "{api}: `methods` holds HTTP methods such as \"GET\", not `{}`",
                m.escape_default()
            ));
        }
        let m = m.to_ascii_uppercase();
        if !out.contains(&m) {
            out.push(m);
        }
    }
    Ok(out)
}

fn points(api: &str, value: &Value) -> Result<Vec<PointClass>, String> {
    let names = || PointClass::ALL.iter().map(|c| c.as_str());
    let mut out: Vec<PointClass> = Vec::new();
    for p in list(api, "points", value, PointClass::ALL.len() + 1)? {
        let Some(class) = PointClass::ALL.iter().copied().find(|c| c.as_str() == p) else {
            let hint =
                nearest(&p, names()).map_or_else(String::new, |n| format!(" Did you mean `{n}`?"));
            return Err(format!(
                "{api}: `points` holds point classes ({}), not `{}`.{hint}",
                names().collect::<Vec<_>>().join(", "),
                p.escape_default()
            ));
        };
        if out.contains(&class) {
            return Err(format!("{api}: `points` names `{p}` twice"));
        }
        out.push(class);
    }
    Ok(out)
}

/// bn-2hj1: a whole number from 0 to `max`.
fn count(api: &str, key: &str, value: &Value, max: u32) -> Result<u32, String> {
    let n = match value {
        Value::Integer(n) => Some(*n),
        #[allow(
            clippy::cast_possible_truncation,
            reason = "only a float with no fraction inside the i64 range is taken"
        )]
        Value::Number(f) if f.fract() == 0.0 && f.abs() < 9.0e15 => Some(*f as i64),
        _ => None,
    };
    n.and_then(|n| u32::try_from(n).ok())
        .filter(|n| *n <= max)
        .ok_or_else(|| {
            format!(
                "{api}: `{key}` is a whole number from 0 to {max}, not {}",
                match value {
                    Value::Integer(_) | Value::Number(_) => "that number".to_owned(),
                    other => other.type_name().to_owned(),
                }
            )
        })
}

/// bn-2hj1: true or false.
fn flag(api: &str, key: &str, value: &Value) -> Result<bool, String> {
    match value {
        Value::Boolean(b) => Ok(*b),
        other => Err(format!(
            "{api}: `{key}` is true or false, not {}",
            other.type_name()
        )),
    }
}

/// bn-2hj1: `payloads = 12` (every profile) or `payloads = {quick = 4,
/// standard = 12, thorough = 40}` (a profile not named keeps its
/// [`DEFAULT_PAYLOADS`] count).
fn payloads(api: &str, value: &Value) -> Result<Payloads, String> {
    let Value::Table(table) = value else {
        return count(api, "payloads", value, MAX_PAYLOADS).map(Payloads::flat);
    };
    let mut out = DEFAULT_PAYLOADS;
    for (n, pair) in table.pairs::<Value, Value>().enumerate() {
        if n >= Profile::ALL.len() {
            return Err(format!(
                "{api}: `payloads` names at most quick, standard and thorough"
            ));
        }
        let (key, v) = pair.map_err(|e| e.to_string())?;
        let name = match &key {
            Value::String(s) => s.to_string_lossy(),
            other => {
                return Err(format!(
                    "{api}: `payloads` is a number or a table keyed quick, standard, thorough, not one keyed by {}",
                    other.type_name()
                ));
            }
        };
        let n = count(api, "payloads", &v, MAX_PAYLOADS)?;
        match Profile::parse(&name) {
            Some(Profile::Quick) => out.quick = n,
            Some(Profile::Standard) => out.standard = n,
            Some(Profile::Thorough) => out.thorough = n,
            None => {
                return Err(format!(
                    "{api}: `payloads` is keyed quick, standard and thorough, not `{}`",
                    bounded(&name).escape_default()
                ));
            }
        }
    }
    Ok(out)
}

/// The keys without a default, as read.
#[derive(Default)]
struct Required {
    id: Option<String>,
    title: Option<String>,
    severity: Option<Severity>,
    run: Option<Function>,
}

/// Reads one key of the options table into `reg` or `required`.
fn read_key(
    reg: &mut CheckReg,
    required: &mut Required,
    key: &str,
    value: Value,
) -> Result<(), String> {
    let kind = reg.kind;
    let api = kind.api();
    match key {
        // Read up to 1 KiB so a long id gets the id rule's message.
        "id" => required.id = Some(text(api, "id", &value, 1024)?),
        "title" => required.title = Some(text(api, "title", &value, MAX_TITLE)?),
        "severity" => {
            required.severity = Some(word(
                api,
                "severity",
                &value,
                Severity::ALL,
                Severity::as_str,
            )?);
        }
        "confidence" => {
            reg.confidence = word(
                api,
                "confidence",
                &value,
                Confidence::ALL,
                Confidence::as_str,
            )?;
        }
        "description" => reg.description = Some(text(api, "description", &value, MAX_TEXT)?),
        "remediation" => reg.remediation = Some(text(api, "remediation", &value, MAX_TEXT)?),
        "profile" => reg.profile = word(api, "profile", &value, &Profile::ALL, Profile::as_str)?,
        "methods" => reg.methods = methods(api, &value)?,
        "points" if kind == CheckKind::Active => reg.points = points(api, &value)?,
        "timing" if kind == CheckKind::Active => {
            let Value::Boolean(b) = value else {
                return Err(format!(
                    "{api}: `timing` is true or false, not {}",
                    value.type_name()
                ));
            };
            reg.timing = b;
        }
        // bn-2hj1: the declared sends of one run.
        "payloads" if kind == CheckKind::Active => reg.payloads = payloads(api, &value)?,
        "baselines" if kind == CheckKind::Active => {
            reg.baselines = count(api, "baselines", &value, MAX_BASELINES)?;
        }
        "needs_reaction" if kind == CheckKind::Active => {
            reg.needs_reaction = flag(api, "needs_reaction", &value)?;
        }
        "foreign_host" if kind == CheckKind::Active => {
            reg.foreign_host = flag(api, "foreign_host", &value)?;
        }
        "last_segment" if kind == CheckKind::Active => {
            reg.last_segment = flag(api, "last_segment", &value)?;
        }
        "per_directory" if kind == CheckKind::Active => {
            reg.per_directory = flag(api, "per_directory", &value)?;
        }
        // bn-3bhm: a second-order check, run only with `scan start --stored`.
        "stored" if kind == CheckKind::Active => {
            reg.stored = flag(api, "stored", &value)?;
        }
        // bn-283t: a blind check, which calls ctx:oob().
        "oob" if kind == CheckKind::Active => {
            reg.oob = flag(api, "oob", &value)?;
        }
        "run" => {
            let Value::Function(f) = value else {
                return Err(format!(
                    "{api}: `run` must be a function, not {}",
                    value.type_name()
                ));
            };
            required.run = Some(f);
        }
        other => return Err(unknown_key(kind, other)),
    }
    Ok(())
}

/// The registration `options` describes, and its `run` function; the error
/// is the message the load fails with.
fn read(
    kind: CheckKind,
    options: &Table,
    line: Option<u32>,
) -> Result<(CheckReg, Function), String> {
    let api = kind.api();
    let mut reg = CheckReg {
        id: String::new(),
        kind,
        title: String::new(),
        severity: Severity::Info,
        confidence: Confidence::Firm,
        description: None,
        remediation: None,
        profile: Profile::default(),
        methods: Vec::new(),
        points: Vec::new(),
        timing: false,
        payloads: if kind == CheckKind::Active {
            DEFAULT_PAYLOADS
        } else {
            Payloads::flat(0)
        },
        baselines: 0,
        needs_reaction: false,
        foreign_host: false,
        last_segment: false,
        per_directory: false,
        stored: false,
        oob: false,
        line,
    };
    let mut required = Required::default();
    for (n, pair) in options.pairs::<Value, Value>().enumerate() {
        if n >= MAX_KEYS {
            return Err(format!("{api}: the table has more than {MAX_KEYS} keys"));
        }
        let (key, value) = pair.map_err(|e| e.to_string())?;
        let Value::String(key) = key else {
            return Err(format!(
                "{api}: keys are names (id, title, severity, run, ...), not {}",
                key.type_name()
            ));
        };
        read_key(&mut reg, &mut required, &key.to_string_lossy(), value)?;
    }
    let Required {
        id,
        title,
        severity,
        run,
    } = required;
    let Some(id) = id else {
        return Err(format!("{api} needs an `id`, such as `headers.csp`"));
    };
    if let Some(why) = bad_id(api, &id) {
        return Err(why);
    }
    if BUILT_IN.contains(&id.as_str()) {
        return Err(format!(
            "{api}: id `{id}` is a check built into teapot (written in Rust); a script cannot replace it, choose another id"
        ));
    }
    reg.id = id;
    match title {
        Some(t) if !t.trim().is_empty() && !t.contains(['\n', '\r']) => reg.title = t,
        Some(_) => return Err(format!("{api}: `title` is one non-empty line")),
        None => return Err(format!("{api} needs a `title` (one line)")),
    }
    let Some(severity) = severity else {
        return Err(format!(
            "{api} needs a `severity`: info, low, medium, high or critical"
        ));
    };
    reg.severity = severity;
    let Some(run) = run else {
        return Err(format!(
            "{api} needs `run = function({}) ... end`",
            if kind == CheckKind::Active {
                "ctx"
            } else {
                "flow"
            }
        ));
    };
    Ok((reg, run))
}

// ---- Ids across the scripts of one load ------------------------------------------------

/// What kind of rule holds an id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleKind {
    /// A passive or active check.
    Check,
    /// A lead rule (`t.lead`, bn-3jf5).
    Lead,
}

impl RuleKind {
    const fn noun(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Lead => "lead rule",
        }
    }
}

/// One rule of a script's registrations, as [`RuleIds`] sees it.
#[derive(Debug, Clone, Copy)]
pub struct Rule<'a> {
    /// Check or lead rule.
    pub kind: RuleKind,
    /// Its id.
    pub id: &'a str,
    /// The line of its call.
    pub line: Option<u32>,
}

/// The rules of `registrations` whose ids share one namespace: its checks,
/// then (bn-3jf5) its lead rules.
pub fn rules_of(registrations: &Registrations) -> impl Iterator<Item = Rule<'_>> {
    let checks = registrations.checks.iter().map(|c| Rule {
        kind: RuleKind::Check,
        id: &c.id,
        line: c.line,
    });
    let leads = registrations.leads.iter().map(|l| Rule {
        kind: RuleKind::Lead,
        id: &l.id,
        line: l.line,
    });
    checks.chain(leads)
}

/// Who holds an id.
#[derive(Debug, Clone)]
struct Claim {
    kind: RuleKind,
    source: Source,
    script: String,
    line: Option<u32>,
}

/// The id table of one load (module doc, "Ids across scripts"): the
/// loader's `prepare` makes one per load and claims each script's ids, in
/// load order, after its top level ran.
#[derive(Debug, Default)]
pub struct RuleIds {
    taken: HashMap<String, Claim>,
}

impl RuleIds {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Claims every rule id of `script`, or fails its load with the first
    /// clash (at the line of the later registration, naming the earlier
    /// one) and claims none of them.
    ///
    /// # Errors
    ///
    /// A [`ScriptError`] of kind [`ErrorKind::Load`]: an id another script
    /// of the same place holds, or a check and a lead rule with one id.
    pub fn claim(
        &mut self,
        script: &ScriptId,
        registrations: &Registrations,
    ) -> Result<(), ScriptError> {
        // bn-3jf5: a check and a lead rule of this one script with one id
        // (each kind already refuses its own repeats at the call).
        let own: Vec<Rule<'_>> = rules_of(registrations).collect();
        for (n, rule) in own.iter().enumerate() {
            if let Some(first) = own[..n]
                .iter()
                .find(|r| r.id == rule.id && r.kind != rule.kind)
            {
                let at =
                    |line: Option<u32>| line.map_or_else(String::new, |l| format!(" line {l}"));
                let e = ScriptError::new(
                    script.name.clone(),
                    ErrorKind::Load,
                    format!(
                        "{}: id `{}` is already the id of a {} of this script ({}{}); check and lead rule ids are unique, choose another id",
                        if rule.kind == RuleKind::Lead {
                            "t.lead"
                        } else {
                            "t.check"
                        },
                        rule.id,
                        first.kind.noun(),
                        script.source,
                        at(first.line)
                    ),
                );
                return Err(match rule.line {
                    Some(line) => e.at_line(line),
                    None => e,
                });
            }
        }
        for rule in rules_of(registrations) {
            if let Some(why) = self.clash(script, rule) {
                let e = ScriptError::new(script.name.clone(), ErrorKind::Load, why);
                return Err(match rule.line {
                    Some(line) => e.at_line(line),
                    None => e,
                });
            }
        }
        for rule in rules_of(registrations) {
            self.taken.insert(
                rule.id.to_owned(),
                Claim {
                    kind: rule.kind,
                    source: script.source,
                    script: script.name.clone(),
                    line: rule.line,
                },
            );
        }
        Ok(())
    }

    fn clash(&self, script: &ScriptId, rule: Rule<'_>) -> Option<String> {
        let held = self.taken.get(rule.id)?;
        let api = match rule.kind {
            RuleKind::Check => "t.check",
            RuleKind::Lead => "t.lead",
        };
        let at = |line: Option<u32>| line.map_or_else(String::new, |l| format!(" line {l}"));
        if held.kind != rule.kind {
            return Some(format!(
                "{api}: id `{}` is already the id of a {} of script `{}` ({}{}); check and lead rule ids are unique, choose another id",
                rule.id,
                held.kind.noun(),
                held.script,
                held.source,
                at(held.line)
            ));
        }
        if held.source == script.source {
            return Some(format!(
                "{api}: id `{}` is registered by two {} scripts: `{}`{} and `{}`{}; ids are unique among the scripts of one place (a {} with the id of a script of an earlier place replaces it), choose another id",
                rule.id,
                script.source,
                held.script,
                at(held.line),
                script.name,
                at(rule.line),
                rule.kind.noun()
            ));
        }
        // A later place replaces the earlier place's rule (plan 8.3).
        None
    }
}

// ---- The bundled catalogue ----------------------------------------------------------

/// What one bundled script registers, from [`catalogue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundledChecks {
    /// The script's name.
    pub script: String,
    /// Its checks, or why its top level failed.
    pub checks: Result<Vec<CheckReg>, ScriptError>,
}

/// The checks the bundled `scripts` register, without an engine: each top
/// level runs once in a throwaway check-role state (with `library` for its
/// `require`), and nothing of it is kept.
///
/// Bundled scripts are teapot's own code, compiled into the binary, so this
/// runs no code a person or a project wrote. `checks list` uses it with no
/// engine, and to name the bundled checks that left when a user or project
/// file of the same name replaced their whole file.
#[must_use]
pub fn catalogue(scripts: &[Bundled], library: &'static [Bundled]) -> Vec<BundledChecks> {
    let found = crate::loader::discover(&crate::loader::Places {
        bundled: scripts,
        user: None,
        project: None,
    });
    let failed = |why: &str| {
        found
            .scripts
            .iter()
            .map(|f| BundledChecks {
                script: f.id.name.clone(),
                checks: Err(ScriptError::new(f.id.name.clone(), ErrorKind::Load, why)),
            })
            .collect()
    };
    let lua = Lua::new();
    if let Err(e) = (crate::loader::check_setup(library))(&lua) {
        return failed(&e.to_string());
    }
    let prepared = crate::loader::prepare(&lua, Generation(1), &found.scripts, &|| {});
    found
        .scripts
        .iter()
        .zip(prepared)
        .map(|(f, r)| BundledChecks {
            script: f.id.name.clone(),
            checks: r.map(|r| r.checks),
        })
        .collect()
}

#[cfg(test)]
mod tests;
