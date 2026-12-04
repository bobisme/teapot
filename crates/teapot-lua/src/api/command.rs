//! `t.command(name, {summary, args, mutates, level}, fn)`: Lua-defined commands
//! (plan 2, 8.2; bn-6keo).
//!
//! Records a [`CommandReg`] for the loader while a script's top level runs;
//! in the check state it also keeps the function, which runs as a
//! [`crate::ops::JobKind::Command`] job ([`job`]). Everything a client
//! needs to show help, publish a schema and refuse a bad command line is in
//! the registration, so none of that runs Lua.
//!
//! # Rules checked at load (a broken one fails the script's load, at the
//! line of the call)
//!
//! - The name is dotted lowercase segments (`orders.dump`; letters, digits
//!   and `-`; at most [`MAX_SEGMENTS`] segments and [`MAX_NAME`] bytes).
//! - It does not collide with a built-in: its first segment is not a
//!   built-in noun and the name is not a built-in command ([`set_reserved`];
//!   the engine fills the list from its registry). Two scripts registering
//!   one name: the later one fails (the loader checks, bn-6keo).
//! - `summary` is one line (default: "A command of script <name>"). It was
//!   `help` until bn-2kig; `help` is still accepted, one word per command
//!   (both together fail the load). Arguments keep `help`.
//! - Each argument is `{name = "snake_case", type = "string" | "integer" |
//!   "number" | "boolean" | "flow", required = false, help = "...",
//!   positional = false}`; a boolean is a switch, so it can be neither
//!   required nor positional; no name twice, none that is a global flag.
//! - How an argument is recorded in the audit log (bn-f11l): `secret = true`
//!   records a reference with the name and no value; `redact = "header" |
//!   "body" | "set" | "url" | "cookie" | "filter" | "kept"` records the value as that
//!   class does for the built-in commands (`kept`: it is not a value, recorded
//!   as given). A declaration wins over the name rule, except that a
//!   credential-like name (`token`, `password`, `api_key`, ...) stays a secret
//!   unless the script writes `secret = false`. `secret = true` together with
//!   `redact` is a load error, as is a `redact` word outside the seven, a
//!   `secret` that is not true or false, a `redact` on a non-string argument
//!   and `secret = true` on a boolean. The classes of `rules add`, `run --`
//!   and `scripts run --` are not offered to scripts.
//! - `mutates` (default `true`) and `level` (`1` or `2`, default `2`): an
//!   undeclared command needs `--yes` off a terminal, so no client without a
//!   person runs it silently (lead decision). Level 3 cannot be declared.
//!
//! # Running
//!
//! The handler is called with one table of the arguments (absent optional
//! ones are nil). The value it returns is the result (`{"result": ...}`). A
//! refusal raised by an operation inside it (`t.http.send` out of scope,
//! say) and not caught keeps its own code, reason and fix
//! ([`crate::ops::JobError::Refused`]); any other error is a
//! [`crate::ops::JobError::Script`] with the script and line.
//!
//! Owner: bn-6keo. Installed from `api/mod.rs` under its slot. The engine
//! side (registry, socket, CLI) is `engine/lua/commands.rs`.

use std::collections::HashSet;
use std::fmt;

use mlua::{Function, Lua, LuaSerdeExt, MultiValue, Table, Value};
use teapot_core::filter::error::nearest;

use crate::api::Role;
use crate::api::on::OnError;
use crate::api::reference::{ApiEntry, Availability};
use crate::ops::OpError;
use crate::registrations::{ArgKind, ArgSpec, CommandLevel, CommandReg, Redact};

/// The keys of the options table. `summary` is the one-line text of a
/// command; `help` is its older name, still accepted (bn-2kig).
pub const OPTIONS: &[&str] = &["summary", "help", "args", "mutates", "level"];

/// The keys of one argument's table.
pub const ARG_KEYS: &[&str] = &[
    "name",
    "type",
    "required",
    "help",
    "positional",
    "secret",
    "redact",
];

/// The most segments a command name has.
pub const MAX_SEGMENTS: usize = 4;

/// The longest command name, in bytes.
pub const MAX_NAME: usize = 64;

/// The longest help line, in bytes.
pub const MAX_HELP: usize = 300;

/// The most arguments a command declares.
pub const MAX_ARGS: usize = 32;

/// The longest argument name, in bytes.
pub const MAX_ARG_NAME: usize = 32;

/// The reference row of `t.command` (`api/reference.rs`, slot bn-6keo).
pub const REFERENCE: ApiEntry = ApiEntry {
    name: "t.command",
    availability: Availability::Both,
    signature: "t.command(name, {summary = \"...\", args = {{name = \"id\", type = \"flow\", required = true, help = \"...\", positional = false}, {name = \"note\", type = \"string\", redact = \"body\"}}, mutates = true, level = 2}, function(args) ... return value end)",
    summary: "Register a command at a script's top level: it is then `teapot <name words>` in the CLI, in the socket's `commands list` and in the palette, while an engine that loaded the script runs. Argument types: string, integer, number, boolean (a switch), flow (a flow ID). `mutates` (default true) and `level` (1 or 2, default 2: needs --yes off a terminal) are declared here. The handler runs as a job in the check state with the arguments table; its return value is the JSON result. A name that collides with a built-in fails the load. The audit log and the job table record a command's arguments by name and never hold a typed credential, so say how each string argument is recorded: `secret = true` records only that it was given, `redact = \"header\"` | \"body\" | \"set\" | \"url\" | \"cookie\" | \"filter\" records its value as the built-in commands record that kind of value (a reference for a header, body, set or cookie value; a URL or a flow filter without user information and with secret values masked), and `redact = \"kept\"` says it is not a value (an id, a count) and records it as given. A filter is never `kept`: it can hold a URL or a credential term, so an argument named `filter`, `query`, `match` or `where` is recorded as a filter unless you declare another class. Both are optional. A declaration wins over the name rule (a name like `header`, `body`, `url` or `target` is recorded as that kind, and a credential-like name such as `token`, `password` or `api_key` as a secret) with one limit: a credential-like name stays a secret unless you write `secret = false`. `secret = true` with `redact`, an unknown redact word and a `redact` on an argument that is not a string fail the load; there are no other classes (the richer ones of `rules add` and `run --` are not offered to scripts). An argument with none of these is recorded as typed, so declare any string that can hold a credential under a name the rules do not know (`--key`, `--auth`).",
};

/// Names a script command may not use.
///
/// The built-in nouns and commands, and the global flags an argument may
/// not shadow. Lua app data; the engine sets it before the first load
/// ([`set_reserved`]). Empty when unset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reserved {
    /// Built-in command names (`flows.list`) and their first segments
    /// (`flows`).
    pub commands: HashSet<String>,
    /// Argument names taken by global flags (`project`, `json`, ...),
    /// `snake_case`.
    pub args: HashSet<String>,
}

impl Reserved {
    /// The reserved set for these built-in command names and global flag
    /// names (either spelling: `dry-run` or `dry_run`).
    #[must_use]
    pub fn new<'a>(
        commands: impl IntoIterator<Item = &'a str>,
        args: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        let mut reserved = Self::default();
        for name in commands {
            reserved.commands.insert(name.to_owned());
            if let Some(noun) = name.split('.').next() {
                reserved.commands.insert(noun.to_owned());
            }
        }
        for arg in args {
            reserved.args.insert(arg.replace('-', "_"));
        }
        reserved
    }

    /// The built-in a script command `name` collides with, if any: the
    /// name itself, or its first segment as a noun.
    #[must_use]
    pub fn clash(&self, name: &str) -> Option<String> {
        if self.commands.contains(name) {
            return Some(name.to_owned());
        }
        let noun = name.split('.').next()?;
        self.commands.contains(noun).then(|| noun.to_owned())
    }
}

/// Sets the names script commands may not take in this state.
pub fn set_reserved(lua: &Lua, reserved: Reserved) {
    lua.set_app_data(reserved);
}

/// One command a script's top level registered.
pub struct Collected {
    /// What was registered.
    pub reg: CommandReg,
    /// The handler; `None` outside the check state.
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

/// The per-state collector (Lua app data).
struct Collector {
    role: Role,
    loading: Option<(String, Vec<Collected>)>,
}

/// Installs `t.command` into `t` for a state of `role`.
///
/// # Errors
///
/// A Lua error while making the function (out of memory).
pub fn install(lua: &Lua, t: &Table, role: Role) -> mlua::Result<()> {
    if lua.app_data_ref::<Collector>().is_none() {
        lua.set_app_data(Collector {
            role,
            loading: None,
        });
    }
    t.set(
        "command",
        lua.create_function(|lua, args: MultiValue| command(lua, args))?,
    )
}

/// Starts collecting the commands of `script`, whose top level runs next.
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

/// Ends the collection [`begin`] started: the commands, in call order.
#[must_use]
pub fn finish(lua: &Lua) -> Vec<Collected> {
    lua.app_data_mut::<Collector>()
        .and_then(|mut c| c.loading.take())
        .map_or_else(Vec::new, |(_, commands)| commands)
}

/// What `t.command` raises outside a script's top level.
const NOT_LOADING: &str = "t.command can only be called while a script loads (at its top level)";

/// Why `name` is not a valid command name, if it is not.
#[must_use]
pub fn bad_name(name: &str) -> Option<String> {
    let segments: Vec<&str> = name.split('.').collect();
    let kebab = |s: &str| {
        !s.is_empty()
            && !s.starts_with('-')
            && !s.ends_with('-')
            && !s.contains("--")
            && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if name.len() > MAX_NAME || segments.len() > MAX_SEGMENTS || !segments.iter().all(|s| kebab(s))
    {
        return Some(format!(
            "t.command: bad name `{}`: use dotted lowercase words such as `orders.dump` (letters, digits and `-`, each word starting with a letter; at most {MAX_SEGMENTS} words and {MAX_NAME} characters)",
            name.escape_default()
        ));
    }
    None
}

/// `t.command(name, [options,] fn)`.
fn command(lua: &Lua, args: MultiValue) -> mlua::Result<()> {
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
    let mut args = args.into_iter();
    let (name, second, third) = (args.next(), args.next(), args.next());
    let Some(Value::String(name)) = name else {
        return Err(refuse(
            "t.command needs a name first: t.command(\"orders.dump\", {summary = \"...\"}, function(args) ... end)".to_owned(),
        ));
    };
    let name = name.to_string_lossy();
    if let Some(why) = bad_name(&name) {
        return Err(refuse(why));
    }
    if let Some(clash) = lua.app_data_ref::<Reserved>().and_then(|r| r.clash(&name)) {
        let rest = name.split_once('.').map_or(name.as_str(), |(_, r)| r);
        return Err(refuse(format!(
            "t.command: `{name}` collides with the built-in `{clash}` of teapot; built-in nouns and commands cannot be redefined. Choose another first word, such as `my.{rest}`"
        )));
    }
    let (options, function) = match (second, third) {
        (Some(Value::Function(f)), None | Some(Value::Nil)) => (None, f),
        (Some(Value::Table(o)), Some(Value::Function(f))) => (Some(o), f),
        _ => {
            return Err(refuse(format!(
                "t.command(\"{name}\") needs a function, after an optional options table: t.command(\"{name}\", {{summary = \"...\"}}, function(args) ... end)"
            )));
        }
    };
    let reserved_args = lua
        .app_data_ref::<Reserved>()
        .map_or_else(HashSet::new, |r| r.args.clone());
    let mut reg = CommandReg {
        name: name.clone(),
        help: String::new(),
        args: Vec::new(),
        mutates: true,
        level: CommandLevel::default(),
        level_declared: false,
        line,
    };
    if let Some(options) = options {
        read_options(&name, &options, &reserved_args, &mut reg).map_err(refuse)?;
    }
    let Some(mut collector) = lua.app_data_mut::<Collector>() else {
        return Err(mlua::Error::runtime(NOT_LOADING));
    };
    let keep = collector.role == Role::Check;
    let Some((_, loading)) = collector.loading.as_mut() else {
        drop(collector);
        return Err(mlua::Error::runtime(NOT_LOADING));
    };
    if let Some(earlier) = loading.iter().find(|c| c.reg.name == name) {
        let at = earlier
            .reg
            .line
            .map_or_else(String::new, |l| format!(" at line {l}"));
        drop(collector);
        return Err(refuse(format!(
            "t.command: `{name}` is registered twice in this script (first{at})"
        )));
    }
    loading.push(Collected {
        reg,
        function: keep.then_some(function),
    });
    drop(collector);
    Ok(())
}

fn key_name(context: &str, key: Value, keys: &[&str]) -> Result<String, String> {
    match key {
        Value::String(s) => Ok(s.to_string_lossy()),
        other => Err(format!(
            "{context}: keys are names ({}), not {}",
            keys.join(", "),
            other.type_name()
        )),
    }
}

fn unknown_key(context: &str, key: &str, keys: &[&str]) -> String {
    let hint = nearest(key, keys.iter().copied())
        .map_or_else(String::new, |n| format!(" Did you mean `{n}`?"));
    format!(
        "{context}: unknown key `{}`.{hint} Keys are: {}",
        key.escape_default(),
        keys.join(", ")
    )
}

fn read_options(
    name: &str,
    options: &Table,
    reserved_args: &HashSet<String>,
    reg: &mut CommandReg,
) -> Result<(), String> {
    let context = format!("t.command(\"{name}\")");
    // bn-2kig: `summary`, or its older name `help`, never both.
    let mut summary_key: Option<String> = None;
    for pair in options.pairs::<Value, Value>() {
        let (key, value) = pair.map_err(|e| e.to_string())?;
        let key = key_name(&context, key, OPTIONS)?;
        if matches!(key.as_str(), "summary" | "help") {
            if summary_key.as_ref().is_some_and(|first| *first != key) {
                return Err(format!("{context}: give `summary` or `help`, not both"));
            }
            summary_key = Some(key.clone());
        }
        match (key.as_str(), value) {
            ("summary" | "help", Value::String(s)) => {
                reg.help = help_line(&context, &key, &s.to_string_lossy())?;
            }
            ("args", Value::Table(t)) => reg.args = read_args(&context, &t, reserved_args)?,
            ("mutates", Value::Boolean(b)) => reg.mutates = b,
            ("level", Value::Integer(1)) => {
                reg.level = CommandLevel::One;
                reg.level_declared = true;
            }
            ("level", Value::Integer(2)) => {
                reg.level = CommandLevel::Two;
                reg.level_declared = true;
            }
            ("level", Value::Integer(3)) => {
                return Err(format!(
                    "{context}: level 3 (a person must type a confirmation) cannot be declared by a script command; use level 2, which needs --yes off a terminal"
                ));
            }
            ("level", other) => {
                return Err(format!(
                    "{context}: `level` is 1 (no confirmation) or 2 (needs --yes off a terminal), not {}",
                    describe(&other)
                ));
            }
            ("summary" | "help", other) => {
                return Err(format!(
                    "{context}: `{key}` must be a string, not {}",
                    other.type_name()
                ));
            }
            ("args", other) => {
                return Err(format!(
                    "{context}: `args` must be a list of tables, not {}",
                    other.type_name()
                ));
            }
            ("mutates", other) => {
                return Err(format!(
                    "{context}: `mutates` must be true or false, not {}",
                    other.type_name()
                ));
            }
            (other, _) => return Err(unknown_key(&context, other, OPTIONS)),
        }
    }
    Ok(())
}

fn describe(value: &Value) -> String {
    match value {
        Value::Integer(n) => n.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.type_name().to_owned(),
    }
}

/// The one-line text of a command or an argument; `key` names it in errors
/// (`summary` or `help` for a command, `help` for an argument).
fn help_line(context: &str, key: &str, text: &str) -> Result<String, String> {
    let text = text.trim();
    if text.contains(['\n', '\r']) {
        return Err(format!(
            "{context}: `{key}` must be one line; it is the summary in command lists"
        ));
    }
    if text.len() > MAX_HELP {
        return Err(format!(
            "{context}: `{key}` is longer than {MAX_HELP} characters"
        ));
    }
    if text.chars().any(char::is_control) {
        return Err(format!(
            "{context}: `{key}` may not hold control characters"
        ));
    }
    Ok(text.to_owned())
}

fn read_args(
    context: &str,
    list: &Table,
    reserved: &HashSet<String>,
) -> Result<Vec<ArgSpec>, String> {
    let mut out: Vec<ArgSpec> = Vec::new();
    let len = list.raw_len();
    if len > MAX_ARGS {
        return Err(format!("{context}: at most {MAX_ARGS} arguments"));
    }
    if list.pairs::<Value, Value>().count() != len {
        return Err(format!(
            "{context}: `args` must be a list: args = {{ {{name = \"id\", type = \"flow\"}}, ... }}"
        ));
    }
    for at in 1..=len {
        let Ok(Value::Table(arg)) = list.raw_get::<Value>(at) else {
            return Err(format!(
                "{context}: argument {at} must be a table such as {{name = \"id\", type = \"flow\"}}"
            ));
        };
        let spec = read_arg(context, at, &arg)?;
        if out.iter().any(|a| a.name == spec.name) {
            return Err(format!(
                "{context}: argument `{}` is declared twice",
                spec.name
            ));
        }
        if reserved.contains(&spec.name) {
            return Err(format!(
                "{context}: argument `{}` is a global flag of teapot (--{}); choose another name",
                spec.name,
                spec.name.replace('_', "-")
            ));
        }
        out.push(spec);
    }
    // Positional words in order: an optional one only after the required ones.
    let mut optional_seen = false;
    for a in out.iter().filter(|a| a.positional) {
        if a.required && optional_seen {
            return Err(format!(
                "{context}: positional argument `{}` is required but follows an optional one",
                a.name
            ));
        }
        optional_seen |= !a.required;
    }
    Ok(out)
}

fn read_arg(context: &str, at: usize, arg: &Table) -> Result<ArgSpec, String> {
    let here = format!("{context}, argument {at}");
    let mut name = None;
    let mut redact_word: Option<String> = None;
    let mut spec = ArgSpec {
        name: String::new(),
        kind: ArgKind::default(),
        required: false,
        help: String::new(),
        positional: false,
        secret: None,
        redact: None,
    };
    for pair in arg.pairs::<Value, Value>() {
        let (key, value) = pair.map_err(|e| e.to_string())?;
        let key = key_name(&here, key, ARG_KEYS)?;
        match (key.as_str(), value) {
            ("name", Value::String(s)) => name = Some(s.to_string_lossy()),
            ("type", Value::String(s)) => {
                let text = s.to_string_lossy();
                spec.kind = ArgKind::parse(&text).ok_or_else(|| {
                    let all = ArgKind::ALL.map(ArgKind::as_str);
                    let hint = nearest(&text, all.iter().copied())
                        .map_or_else(String::new, |n| format!(" Did you mean `{n}`?"));
                    format!(
                        "{here}: unknown type `{}`.{hint} Types are: {}",
                        text.escape_default(),
                        all.join(", ")
                    )
                })?;
            }
            ("required", Value::Boolean(b)) => spec.required = b,
            ("positional", Value::Boolean(b)) => spec.positional = b,
            ("help", Value::String(s)) => {
                spec.help = help_line(&here, "help", &s.to_string_lossy())?;
            }
            ("secret", Value::Boolean(b)) => spec.secret = Some(b),
            ("redact", Value::String(s)) => {
                redact_word = Some(s.to_string_lossy());
            }
            (key @ ("name" | "type" | "help"), other) => {
                return Err(format!(
                    "{here}: `{key}` must be a string, not {}",
                    other.type_name()
                ));
            }
            ("redact", other) => {
                return Err(format!(
                    "{here}: `redact` must be a string, not {}. Fix: write redact = \"header\", \"body\", \"set\", \"url\", \"cookie\" or \"kept\"",
                    other.type_name()
                ));
            }
            ("secret", other) => {
                return Err(format!(
                    "{here}: `secret` must be true or false, not {}. Fix: write secret = true to record the argument as a secret, or leave `secret` out",
                    other.type_name()
                ));
            }
            (key @ ("required" | "positional"), other) => {
                return Err(format!(
                    "{here}: `{key}` must be true or false, not {}",
                    other.type_name()
                ));
            }
            (other, _) => return Err(unknown_key(&here, other, ARG_KEYS)),
        }
    }
    let Some(name) = name else {
        return Err(format!("{here}: needs a `name`"));
    };
    let snake = !name.is_empty()
        && name.len() <= MAX_ARG_NAME
        && name.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && !name.ends_with('_')
        && !name.contains("__")
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !snake {
        return Err(format!(
            "{here}: bad name `{}`: use snake_case such as `max_count` (the flag is --max-count; at most {MAX_ARG_NAME} characters)",
            name.escape_default()
        ));
    }
    if spec.kind == ArgKind::Boolean && (spec.required || spec.positional) {
        return Err(format!(
            "{here}: boolean `{name}` is a switch (--{}), so it cannot be required or positional",
            name.replace('_', "-")
        ));
    }
    check_recording(&here, &name, &mut spec, redact_word.as_deref())?;
    spec.name = name;
    Ok(spec)
}

/// The `secret` and `redact` declarations of one argument, read together
/// (bn-f11l): the word is a class, and the pair and the type agree.
fn check_recording(
    here: &str,
    name: &str,
    spec: &mut ArgSpec,
    redact_word: Option<&str>,
) -> Result<(), String> {
    if let Some(word) = redact_word {
        spec.redact = Some(Redact::parse(word).ok_or_else(|| bad_redact(here, name, word))?);
    }
    if spec.secret == Some(true) && spec.redact.is_some() {
        return Err(format!(
            "{here}: `{name}` declares both `secret = true` and `redact`; a secret is recorded as a name with no value, so a class has nothing to do. Fix: keep `secret = true`, or keep `redact = \"{}\"` (and drop `secret`, or write `secret = false`)",
            spec.redact.map_or("body", Redact::as_str)
        ));
    }
    if spec.redact.is_some() && spec.kind != ArgKind::String {
        return Err(format!(
            "{here}: `redact` applies to a string argument, and `{name}` is {}. Fix: drop `redact`, or make the argument type = \"string\"",
            spec.kind.as_str()
        ));
    }
    if spec.secret == Some(true) && spec.kind == ArgKind::Boolean {
        return Err(format!(
            "{here}: boolean `{name}` is a switch and carries no value, so it cannot be `secret = true`. Fix: drop `secret`"
        ));
    }
    Ok(())
}

/// The load error of a `redact` word outside the seven.
fn bad_redact(here: &str, name: &str, word: &str) -> String {
    let all = Redact::ALL.map(Redact::as_str);
    let hint = nearest(word, all.iter().copied())
        .map_or_else(String::new, |n| format!(" Did you mean `{n}`?"));
    format!(
        "{here} (`{name}`); unknown redact `{}`.{hint} Fix: write redact = one of {}",
        word.escape_default(),
        all.map(|w| format!("\"{w}\"")).join(", ")
    )
}

/// A refusal an operation raised inside a command, uncaught: it ends the job
/// with the operation's own code, reason and fix.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Refusal(pub OpError);

/// Wraps a command's handler for its job: calls it with `args` (a JSON
/// object, as a Lua table) and turns an uncaught operation refusal (the
/// table `{code, reason, message, fix}` of [`crate::check::error_table`])
/// into a [`Refusal`].
const RUN: &str = r#"
local handler, args, refuse, array = ...
local pcall, error, type, getmetatable, rawget, setmetatable =
  pcall, error, type, getmetatable, rawget, setmetatable
return function()
  local ok, value = pcall(handler, args)
  if ok then
    -- A `t.flows.list` list (or its map or filter) is its rows: a JSON array.
    local meta = type(value) == "table" and getmetatable(value)
    if type(meta) == "table" and rawget(meta, "__name") == "teapot.flows.list" then
      local rows = {}
      for i = 1, #value do rows[i] = value[i] end
      value = setmetatable(rows, array)
    end
    return value
  end
  if type(value) == "table" and type(value.code) == "number"
      and type(value.reason) == "string" and type(value.message) == "string" then
    refuse(value.code, value.reason, value.message, value.fix)
  end
  error(value, 0)
end
"#;

/// The function a [`crate::ops::JobKind::Command`] job's coroutine runs:
/// `handler(args)`, with refusals kept (see [`RUN`]).
///
/// # Errors
///
/// A Lua error while making the function or the arguments table.
pub fn job(
    lua: &Lua,
    name: &str,
    handler: Function,
    args: &serde_json::Value,
) -> mlua::Result<Function> {
    let args = match args {
        serde_json::Value::Null => Value::Table(lua.create_table()?),
        other => lua.to_value(other)?,
    };
    let refuse = lua.create_function(
        |_,
         (code, reason, message, fix): (i64, String, String, Option<String>)|
         -> mlua::Result<()> {
            let code = i32::try_from(code)
                .ok()
                .filter(|c| (1..=4).contains(c))
                .unwrap_or(2);
            Err(mlua::Error::external(Refusal(OpError {
                code,
                reason,
                message,
                fix,
            })))
        },
    )?;
    lua.load(RUN)
        .set_name(format!("={name}"))
        .call((handler, args, refuse, lua.array_metatable()))
}

/// The [`Refusal`] in a job's error, if that is what ended it.
#[must_use]
pub fn refusal(error: &mlua::Error) -> Option<OpError> {
    match error {
        mlua::Error::CallbackError { cause, .. } => refusal(cause),
        other => other.downcast_ref::<Refusal>().map(|r| r.0.clone()),
    }
}

#[cfg(test)]
mod tests;
