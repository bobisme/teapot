//! `t.lead{...}`: lead rules (plan 8.2, 9.6).
//!
//! Registration like a passive check, collected while a script's top level
//! runs as a [`LeadReg`]; the function runs later, once per in-scope flow of
//! the passive follower (the same host and the same origins as passive
//! checks), in the check state. Both states run the top level and check the
//! call the same way, so a bad registration fails the load in both; only the
//! check state keeps the function (`crate::loader::lead_handler`).
//!
//! ```lua
//! local t = require("teapot")
//! t.lead{
//!   id = "lead.reflection",                  -- <family>.<name>, as a check id
//!   title = "A parameter is reflected",      -- one line, at most 120 bytes
//!   weight = 5,                              -- 1 to 10: how much it is worth a look
//!   follow_up = "teapot fuzz start {flow} --at {point} --payloads xss", -- optional template
//!   run = function(flow)
//!     -- return nothing, one lead, or a list of leads:
//!     return { detail = "the value of q is echoed", point = "query:q" }
//!   end,
//! }
//! ```
//!
//! # Registration rules (a broken call fails the load at its line)
//!
//! - Only at a script's top level (from a hook or a command it raises and
//!   registers nothing: `not-in-hook` / `load-only`).
//! - Keys: `id`, `title`, `weight` and `run` are required; `follow_up` is
//!   optional. An unknown key fails with the nearest key.
//! - `id` follows the check id rule (`crate::api::check::bad_id`) and the
//!   ids of checks and lead rules share one namespace
//!   (`crate::api::check::RuleIds`): a check and a lead rule never share an
//!   id; the same id twice in one script, or in two scripts of one place,
//!   fails the load naming both lines; a later place's rule replaces an
//!   earlier place's rule.
//! - At most [`MAX_PER_SCRIPT`] lead rules in one script.
//!
//! # The follow-up template
//!
//! A one-line `teapot ...` command (at most [`MAX_FOLLOW_UP`] bytes). Three
//! placeholders are filled when a lead is raised: `{flow}` (the flow number
//! the rule ran on), `{host}` (its host) and `{point}` (the lead's point as
//! `<class>:<name>`, for `--at`). A value with anything beyond letters,
//! digits and `_ . : / @ % + = , -` is single-quoted for a POSIX shell, so a
//! parameter name that came from a hostile page cannot add words to the
//! command; a value with a control character refuses the lead. A template
//! that uses `{point}` for a lead with no point refuses the lead. Any other
//! `{` or `}` is refused at registration. A lead's own `follow_up` replaces
//! the rule's, as a template under the same rules.
//!
//! # What `run(flow)` returns ([`collect`])
//!
//! Nothing (`nil`), one lead table, or a list of lead tables (at most
//! [`MAX_LEADS_PER_CALL`]): `{ title?, detail, point?, follow_up? }`. `detail`
//! is a string of at most [`MAX_DETAIL`] bytes; `title` defaults to the
//! rule's. The caller (the leads engine, bn-2l53) redacts, merges leads of
//! one rule, endpoint and point into one row (`teapot_core::findings::lead_key`)
//! and stores them. A lead is never a finding.
//!
//! Owner: bn-3jf5 (M5, notes/m5-layout.md).

use std::fmt;

use mlua::{Function, Lua, MultiValue, Table, Value};
use teapot_core::filter::error::nearest;
use teapot_core::flow::FlowId;
use teapot_core::points::PointClass;

use crate::api::Role;
use crate::api::check::bad_id;
use crate::api::on::OnError;
use crate::api::reference::{ApiEntry, Availability};
use crate::error::{Reason, raised};

/// The longest lead title, in bytes.
pub const MAX_TITLE: usize = 120;

/// The longest lead detail, in bytes.
pub const MAX_DETAIL: usize = 2048;

/// The longest follow-up template, and the longest expanded follow-up.
pub const MAX_FOLLOW_UP: usize = 512;

/// The longest point name, in bytes.
pub const MAX_POINT_NAME: usize = 128;

/// The most lead rules one script registers.
pub const MAX_PER_SCRIPT: usize = 64;

/// The most leads one call of a rule returns.
pub const MAX_LEADS_PER_CALL: usize = 16;

/// The most keys read from an options table.
const MAX_KEYS: usize = 32;

/// The keys of `t.lead{...}`.
pub const KEYS: &[&str] = &["id", "title", "weight", "follow_up", "run"];

/// The keys of one returned lead.
pub const LEAD_KEYS: &[&str] = &["title", "detail", "point", "follow_up"];

/// The placeholders of a follow-up template.
pub const PLACEHOLDERS: &[&str] = &["flow", "host", "point"];

/// The reference row of `t.lead` (`api/reference.rs`, slot bn-3jf5).
pub const REFERENCE: [ApiEntry; 1] = [ApiEntry {
    name: "t.lead",
    availability: Availability::Both,
    signature: "t.lead{ id = \"lead.reflection\", title = \"...\", weight = 5, follow_up = \"teapot fuzz start {flow} --at {point} --payloads xss\", run = function(flow) ... end }",
    summary: "Register a lead rule at a script's top level (from a hook or a command it raises). run(flow) is called in the check state for in-scope flows, beside the passive checks, and never sends; return nothing, one lead {title?, detail, point?, follow_up?} or a list of them (at most 16): detail is a string (at most 2,048 bytes), point is \"<class>:<name>\" such as \"query:q\", title defaults to the rule's. id is <family>.<name> as for checks and unique across checks and lead rules; weight is 1 to 10. follow_up is a one-line `teapot ...` template with {flow}, {host} and {point}, filled (and shell-quoted) when the lead is raised. The same rule on the same endpoint and point raises one lead, seen more than once, not two. A lead is never a finding: `teapot leads list` ranks them and `leads promote` makes a finding of one. An untrusted project script is not loaded, so its rules are not registered.",
}];

// ---- Types ------------------------------------------------------------------------

/// One `t.lead{...}`, checked at the call.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LeadReg {
    /// `<family>.<name>` ([`bad_id`]).
    pub id: String,
    /// One line: what a lead of this rule is called unless it says otherwise.
    pub title: String,
    /// 1 to 10.
    pub weight: u8,
    /// The follow-up command template, if the rule has one ([`expand`]).
    pub follow_up: Option<String>,
    /// The line of the call.
    pub line: Option<u32>,
}

/// One lead as `run` returned it, checked and with its follow-up filled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeadOut {
    /// The lead's own title, or the rule's.
    pub title: String,
    /// What was seen (text; the engine redacts it before it is stored).
    pub detail: String,
    /// The point the lead is about, if any.
    pub point: Option<LeadPoint>,
    /// The `teapot ...` command that follows it up, if there is one.
    pub follow_up: Option<String>,
}

impl LeadOut {
    /// The stored detail: a JSON object (`{"text": "..."}`), as the leads
    /// table holds it.
    #[must_use]
    pub fn detail_json(&self) -> serde_json::Value {
        serde_json::json!({ "text": self.detail })
    }

    /// This lead as the check state hands it across (bn-1fcx): `title`,
    /// `detail`, and `point` (`<class>:<name>`) and `follow_up` when there
    /// are some. [`Self::from_json`] reads it back.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        let mut out = serde_json::json!({ "title": self.title, "detail": self.detail });
        if let Some(point) = &self.point {
            out["point"] = serde_json::Value::String(point.to_string());
        }
        if let Some(follow_up) = &self.follow_up {
            out["follow_up"] = serde_json::Value::String(follow_up.clone());
        }
        out
    }

    /// A lead from what [`Self::to_json`] wrote; `None` for anything else.
    #[must_use]
    pub fn from_json(value: &serde_json::Value) -> Option<Self> {
        let text = |key: &str| value.get(key).and_then(serde_json::Value::as_str);
        let point = match text("point") {
            None => None,
            Some(given) => {
                let (class, name) = given.split_once(':')?;
                let class = PointClass::ALL
                    .iter()
                    .copied()
                    .find(|c| c.as_str() == class)?;
                Some(LeadPoint {
                    class,
                    name: name.to_owned(),
                })
            }
        };
        Some(Self {
            title: text("title")?.to_owned(),
            detail: text("detail")?.to_owned(),
            point,
            follow_up: text("follow_up").map(str::to_owned),
        })
    }
}

/// The point a lead is about, as `<class>:<name>` (`query:q`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeadPoint {
    /// The point's class.
    pub class: PointClass,
    /// The point's name (a parameter, header or cookie name).
    pub name: String,
}

impl fmt::Display for LeadPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.class.as_str(), self.name)
    }
}

/// What a template needs to be filled in: the flow a rule ran on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeadContext {
    /// The flow the rule was called with.
    pub flow: FlowId,
    /// Its host (the destination's, as the flow holds it).
    pub host: String,
}

/// One lead rule a script's top level registered, as the state keeps it.
pub struct Collected {
    /// What was registered.
    pub reg: LeadReg,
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

// ---- Install and collect ----------------------------------------------------------

/// The per-state collector (Lua app data).
struct Collector {
    role: Role,
    loading: Option<Vec<Collected>>,
}

/// Installs `t.lead` into `t` for a state of `role`: a callable table (so
/// `t.lead{...}` registers).
///
/// # Errors
///
/// A Lua error while making the table (out of memory).
pub fn install(lua: &Lua, t: &Table, role: Role) -> mlua::Result<()> {
    if lua.app_data_ref::<Collector>().is_none() {
        lua.set_app_data(Collector {
            role,
            loading: None,
        });
    }
    let lead = lua.create_table()?;
    let meta = lua.create_table()?;
    meta.set(
        "__call",
        lua.create_function(|lua, (_this, args): (Value, MultiValue)| register(lua, args))?,
    )?;
    lead.set_metatable(Some(meta))?;
    t.set("lead", lead)
}

/// Starts collecting the lead rules of `script`, whose top level runs next.
pub fn begin(lua: &Lua, _script: &str) {
    match lua.app_data_mut::<Collector>() {
        Some(mut c) => c.loading = Some(Vec::new()),
        None => {
            lua.set_app_data(Collector {
                role: Role::Lint,
                loading: Some(Vec::new()),
            });
        }
    }
}

/// Ends the collection [`begin`] started: the lead rules, in call order.
#[must_use]
pub fn finish(lua: &Lua) -> Vec<Collected> {
    lua.app_data_mut::<Collector>()
        .and_then(|mut c| c.loading.take())
        .unwrap_or_default()
}

/// `t.lead{...}`.
fn register(lua: &Lua, args: MultiValue) -> mlua::Result<()> {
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
    let role = lua.app_data_ref::<Collector>().map(|c| c.role);
    let loading = lua
        .app_data_ref::<Collector>()
        .is_some_and(|c| c.loading.is_some());
    if !loading {
        let at = line.map_or_else(String::new, |l| format!(" (the call is at line {l})"));
        let error = if role == Some(Role::Hook) {
            Reason::NotInHook.error(
                format!(
                    "t.lead is not available in hooks: a lead rule is registered while a script loads (at its top level), never from a hook{at}"
                ),
                None,
            )
        } else {
            Reason::LoadOnly.error(
                format!(
                    "t.lead can only be called while a script loads (at its top level), not from a command or a job{at}"
                ),
                None,
            )
        };
        return Err(raised(error));
    }
    let mut args = args.into_iter();
    let (Some(Value::Table(options)), None) = (args.next(), args.next()) else {
        return Err(refuse(
            "t.lead needs one table: t.lead{ id = \"family.name\", title = \"...\", weight = 5, run = function(flow) ... end }"
                .to_owned(),
        ));
    };
    let (reg, function) = read(&options, line).map_err(&refuse)?;
    let Some(mut collector) = lua.app_data_mut::<Collector>() else {
        return Err(refuse("t.lead: the state lost its collector".to_owned()));
    };
    let keep = collector.role == Role::Check;
    let Some(loading) = collector.loading.as_mut() else {
        drop(collector);
        return Err(refuse(
            "t.lead can only be called while a script loads (at its top level)".to_owned(),
        ));
    };
    if let Some(earlier) = loading.iter().find(|c| c.reg.id == reg.id) {
        let first = earlier
            .reg
            .line
            .map_or_else(String::new, |l| format!(" (first at line {l})"));
        drop(collector);
        return Err(refuse(format!(
            "t.lead: id `{}` is registered twice in this script{first}; each lead rule needs its own id",
            reg.id
        )));
    }
    if loading.len() >= MAX_PER_SCRIPT {
        drop(collector);
        return Err(refuse(format!(
            "t.lead: a script may register at most {MAX_PER_SCRIPT} lead rules"
        )));
    }
    loading.push(Collected {
        reg,
        function: keep.then_some(function),
    });
    drop(collector);
    Ok(())
}

/// The first 80 bytes of `text` (on a character boundary), for a message.
/// `text` for a message: whole, cut, or withheld when it is long and could
/// hide a credential (bn-13yf: never cut before the record).
fn bounded(text: &str) -> String {
    teapot_core::redact::cut_for_message(text, 80)
}

fn text(what: &str, key: &str, value: &Value, max: usize) -> Result<String, String> {
    let Value::String(s) = value else {
        return Err(format!(
            "{what}: `{key}` must be a string, not {}",
            value.type_name()
        ));
    };
    let s = s
        .to_str()
        .map_err(|_| format!("{what}: `{key}` must be valid UTF-8 text"))?
        .to_string();
    if s.len() > max {
        return Err(format!(
            "{what}: `{key}` is {} bytes; at most {max}",
            s.len()
        ));
    }
    Ok(s)
}

fn one_line_title(what: &str, title: &str) -> Result<(), String> {
    if title.trim().is_empty()
        || title.contains(['\n', '\r'])
        || title.chars().any(char::is_control)
    {
        return Err(format!("{what}: `title` is one non-empty line"));
    }
    Ok(())
}

fn unknown_key(what: &str, key: &str, keys: &[&str]) -> String {
    let hint = nearest(key, keys.iter().copied())
        .map_or_else(String::new, |n| format!(" Did you mean `{n}`?"));
    format!(
        "{what}: unknown key `{}`.{hint} Keys are: {}",
        bounded(key).escape_default(),
        keys.join(", ")
    )
}

/// The registration `options` describes, and its `run` function; the error
/// is the message the load fails with.
fn read(options: &Table, line: Option<u32>) -> Result<(LeadReg, Function), String> {
    const API: &str = "t.lead";
    let (mut id, mut title, mut weight, mut follow_up, mut run) = (None, None, None, None, None);
    for (n, pair) in options.pairs::<Value, Value>().enumerate() {
        if n >= MAX_KEYS {
            return Err(format!("{API}: the table has more than {MAX_KEYS} keys"));
        }
        let (key, value) = pair.map_err(|e| e.to_string())?;
        let Value::String(key) = key else {
            return Err(format!(
                "{API}: keys are names (id, title, weight, run, ...), not {}",
                key.type_name()
            ));
        };
        match key.to_string_lossy().as_str() {
            // Read up to 1 KiB so a long id gets the id rule's message.
            "id" => id = Some(text(API, "id", &value, 1024)?),
            "title" => title = Some(text(API, "title", &value, MAX_TITLE)?),
            "weight" => {
                let ok = match value {
                    Value::Integer(n) => u8::try_from(n).ok().filter(|w| (1..=10).contains(w)),
                    Value::Number(f) if f.fract() == 0.0 && (1.0..=10.0).contains(&f) => {
                        // Checked: a whole number from 1 to 10.
                        #[allow(
                            clippy::cast_possible_truncation,
                            clippy::cast_sign_loss,
                            reason = "checked above"
                        )]
                        Some(f as u8)
                    }
                    _ => None,
                };
                weight = Some(ok.ok_or_else(|| {
                    format!("{API}: `weight` is a whole number from 1 to 10 (how much a lead is worth a look)")
                })?);
            }
            "follow_up" => {
                let template = text(API, "follow_up", &value, MAX_FOLLOW_UP)?;
                check_template(API, &template)?;
                follow_up = Some(template);
            }
            "run" => {
                let Value::Function(f) = value else {
                    return Err(format!(
                        "{API}: `run` must be a function, not {}",
                        value.type_name()
                    ));
                };
                run = Some(f);
            }
            other => return Err(unknown_key(API, other, KEYS)),
        }
    }
    let Some(id) = id else {
        return Err(format!("{API} needs an `id`, such as `lead.reflection`"));
    };
    if let Some(why) = bad_id(API, &id) {
        return Err(why);
    }
    if crate::api::check::BUILT_IN.contains(&id.as_str()) {
        return Err(format!(
            "{API}: id `{id}` is a check built into teapot; choose another id"
        ));
    }
    let Some(title) = title else {
        return Err(format!("{API} needs a `title` (one line)"));
    };
    one_line_title(API, &title)?;
    let Some(weight) = weight else {
        return Err(format!(
            "{API} needs a `weight`, a whole number from 1 to 10"
        ));
    };
    let Some(run) = run else {
        return Err(format!("{API} needs `run = function(flow) ... end`"));
    };
    Ok((
        LeadReg {
            id,
            title,
            weight,
            follow_up,
            line,
        },
        run,
    ))
}

// ---- The follow-up template -----------------------------------------------------

/// The text of a template as a list of pieces: literal text and the
/// placeholders between.
fn pieces(template: &str) -> Result<Vec<(bool, &str)>, String> {
    let mut out = Vec::new();
    let mut rest = template;
    while let Some(open) = rest.find(['{', '}']) {
        if rest.as_bytes()[open] == b'}' {
            return Err("a `}` without a `{`".to_owned());
        }
        if open > 0 {
            out.push((false, &rest[..open]));
        }
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            return Err("a `{` without a `}`".to_owned());
        };
        let name = &after[..close];
        if !PLACEHOLDERS.contains(&name) {
            return Err(format!(
                "`{{{}}}` is not a placeholder (they are {})",
                bounded(name).escape_default(),
                PLACEHOLDERS
                    .iter()
                    .map(|p| format!("{{{p}}}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        out.push((true, name));
        rest = &after[close + 1..];
    }
    if !rest.is_empty() {
        out.push((false, rest));
    }
    Ok(out)
}

/// Checks a template at registration (or when a lead returns its own).
fn check_template(api: &str, template: &str) -> Result<(), String> {
    let at = |why: String| {
        format!(
            "{api}: `follow_up` {why}: it is one `teapot ...` line with {{flow}}, {{host}} and {{point}}"
        )
    };
    if !template.starts_with("teapot ") {
        return Err(at("must start with `teapot `".to_owned()));
    }
    if template.chars().any(char::is_control) {
        return Err(at("must be one line with no control characters".to_owned()));
    }
    pieces(template).map(|_| ()).map_err(at)
}

/// Single-quotes `word` for a POSIX shell unless it needs no quotes. A
/// control character is refused.
fn shell_word(word: &str) -> Result<String, String> {
    if word.chars().any(char::is_control) {
        return Err("a value with a control character".to_owned());
    }
    let plain = !word.is_empty()
        && word.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'-' | b'_' | b'.' | b'/' | b':' | b'@' | b',' | b'=' | b'+' | b'%'
                )
        });
    Ok(if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    })
}

/// Fills `template` for a lead raised on `ctx` at `point`.
///
/// # Errors
///
/// A message when the template is not valid, uses `{point}` with no point, a
/// value has a control character, or the result is over [`MAX_FOLLOW_UP`]
/// bytes.
pub fn expand(
    template: &str,
    ctx: &LeadContext,
    point: Option<&LeadPoint>,
) -> Result<String, String> {
    let mut out = String::with_capacity(template.len() + 32);
    for (is_name, piece) in pieces(template)? {
        if !is_name {
            out.push_str(piece);
            continue;
        }
        match piece {
            "flow" => out.push_str(&ctx.flow.0.to_string()),
            "host" => out.push_str(&shell_word(&ctx.host)?),
            _ => {
                let point = point.ok_or_else(|| {
                    "the follow-up uses {point} but the lead names no point".to_owned()
                })?;
                out.push_str(&shell_word(&point.to_string())?);
            }
        }
    }
    if out.len() > MAX_FOLLOW_UP {
        return Err(format!(
            "the follow-up is {} bytes once filled in; at most {MAX_FOLLOW_UP}",
            out.len()
        ));
    }
    Ok(out)
}

// ---- What run returns ------------------------------------------------------------

/// Calls lead rule `reg`'s `handler` (from `crate::loader::lead_handler`)
/// with a read-only flow object of `snapshot`, and checks what it returns
/// ([`collect`]), the follow-up filled in for that flow.
///
/// This is the one call the passive follower (bn-1fcx) makes per rule and
/// flow, in the check state. It does not set an instruction budget or a
/// deadline: the caller's resume does (`[checks] passive-instructions`),
/// and counts an `Err` as a failure of the rule (health, bn-gmw9).
///
/// # Errors
///
/// A message naming the rule: the rule raised, or returned what is not a
/// lead ([`collect`]).
pub fn run_rule(
    lua: &Lua,
    handler: &Function,
    snapshot: crate::handoff::FlowSnapshot,
    reg: &LeadReg,
) -> Result<Vec<LeadOut>, String> {
    let ctx = LeadContext {
        flow: snapshot.flow.id,
        host: snapshot
            .flow
            .destination
            .as_ref()
            .map_or_else(String::new, |d| d.host.clone()),
    };
    let flow = crate::flow::read::flow_object(lua, snapshot)
        .map_err(|e| format!("lead rule {}: {e}", reg.id))?;
    let returned = handler
        .call::<Value>(flow)
        .map_err(|e| format!("lead rule {}: {e}", reg.id))?;
    collect(reg, &ctx, &returned)
}

/// The leads `returned` (the value `run(flow)` gave back) holds, checked and
/// with their follow-ups filled in for `ctx`.
///
/// # Errors
///
/// A message (naming the rule) when the value is not nothing, a lead or a
/// list of leads, a lead is not valid, or a rule returns more than
/// [`MAX_LEADS_PER_CALL`]. The caller counts it as a failure of that rule
/// (health, bn-gmw9) and raises none of that call's leads.
pub fn collect(reg: &LeadReg, ctx: &LeadContext, returned: &Value) -> Result<Vec<LeadOut>, String> {
    let what = format!("lead rule {}", reg.id);
    let table = match returned {
        Value::Nil => return Ok(Vec::new()),
        Value::Table(t) => t,
        other => {
            return Err(format!(
                "{what}: run must return nothing, a lead table or a list of lead tables, not {}",
                other.type_name()
            ));
        }
    };
    let mut leads = Vec::new();
    // A table with named keys and no list part is one lead (a bad key or a
    // missing `detail` is then said so); an empty one is none.
    let single = table.raw_len() == 0 && table.pairs::<Value, Value>().next().is_some();
    if single {
        leads.push(one(reg, ctx, &what, table)?);
        return Ok(leads);
    }
    for (n, item) in table.sequence_values::<Value>().enumerate() {
        if n >= MAX_LEADS_PER_CALL {
            return Err(format!(
                "{what}: run returned more than {MAX_LEADS_PER_CALL} leads for one flow; raise fewer, more specific leads"
            ));
        }
        match item.map_err(|e| format!("{what}: {e}"))? {
            Value::Table(t) => leads.push(one(reg, ctx, &what, &t)?),
            other => {
                return Err(format!(
                    "{what}: a list of leads holds tables like {{ detail = \"...\" }}, not {}",
                    other.type_name()
                ));
            }
        }
    }
    Ok(leads)
}

fn one(reg: &LeadReg, ctx: &LeadContext, what: &str, table: &Table) -> Result<LeadOut, String> {
    let (mut title, mut detail, mut point, mut follow_up) = (None, None, None, None);
    for (n, pair) in table.pairs::<Value, Value>().enumerate() {
        if n >= MAX_KEYS {
            return Err(format!("{what}: a lead has more than {MAX_KEYS} keys"));
        }
        let (key, value) = pair.map_err(|e| format!("{what}: {e}"))?;
        let Value::String(key) = key else {
            return Err(format!(
                "{what}: a lead's keys are names (title, detail, point, follow_up), not {}",
                key.type_name()
            ));
        };
        match key.to_string_lossy().as_str() {
            "title" => title = Some(text(what, "title", &value, MAX_TITLE)?),
            "detail" => detail = Some(text(what, "detail", &value, MAX_DETAIL)?),
            "point" => point = Some(parse_point(what, &value)?),
            "follow_up" => {
                let template = text(what, "follow_up", &value, MAX_FOLLOW_UP)?;
                check_template(what, &template)?;
                follow_up = Some(template);
            }
            other => return Err(unknown_key(what, other, LEAD_KEYS)),
        }
    }
    let Some(detail) = detail else {
        return Err(format!(
            "{what}: a lead needs a `detail` (what was seen, as text)"
        ));
    };
    let title = title.unwrap_or_else(|| reg.title.clone());
    one_line_title(what, &title)?;
    let follow_up = follow_up
        .as_deref()
        .or(reg.follow_up.as_deref())
        .map(|template| expand(template, ctx, point.as_ref()).map_err(|e| format!("{what}: {e}")))
        .transpose()?;
    Ok(LeadOut {
        title,
        detail,
        point,
        follow_up,
    })
}

fn parse_point(what: &str, value: &Value) -> Result<LeadPoint, String> {
    let given = text(what, "point", value, MAX_POINT_NAME + 16)?;
    let bad = || {
        format!(
            "{what}: `point` is `<class>:<name>` such as `query:q` (classes: {}), not `{}`",
            PointClass::ALL
                .iter()
                .map(|c| c.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            bounded(&given).escape_default()
        )
    };
    let (class, name) = given.split_once(':').ok_or_else(bad)?;
    let class = PointClass::ALL
        .iter()
        .copied()
        .find(|c| c.as_str() == class)
        .ok_or_else(bad)?;
    if name.is_empty() || name.len() > MAX_POINT_NAME || name.chars().any(char::is_control) {
        return Err(bad());
    }
    Ok(LeadPoint {
        class,
        name: name.to_owned(),
    })
}

#[cfg(test)]
mod tests;
