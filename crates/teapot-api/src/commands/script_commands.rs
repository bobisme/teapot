//! Script commands: how a client learns which Lua-defined commands a running
//! engine has, and how it describes them (plan 2, 8.2; bn-6keo).
//!
//! A script's `t.command` exists only in an engine that loaded the script
//! (bn-152 default 3), so script commands are not in [`super::ALL`]. The
//! engine lists them with `commands list` ([`CommandsList`]); each row is a
//! [`ScriptCommand`], which carries everything a client needs to describe
//! the command without running Lua: [`ScriptCommand::info`] turns it into
//! the same [`CommandInfo`] a built-in has, so `--help`, `schema`, the
//! argument grammar and usage errors are the built-ins' own. The CLI asks
//! for the list when it meets a name it does not know (or prints the root
//! help), the TUI palette asks the same (bn-1904), and the engine's registry
//! finds them through its dynamic layer (`registry::Dynamic`).
//!
//! # Static strings
//!
//! A [`CommandSpec`] holds `&'static str`s (built-ins are `const`). A script
//! command's strings are made static once per distinct description and kept
//! for the life of the process ([`ScriptCommand::info`] caches the
//! description), so reloading an unchanged script allocates nothing new;
//! each changed description costs its text once. The number of cached
//! descriptions is bounded ([`MAX_CACHED`]); past it a description is
//! refused rather than kept.
//!
//! Owner: bn-6keo.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::{Mutex, OnceLock, PoisonError};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::registry::{
    ArgKind, ArgSpec, Command, CommandInfo, CommandSpec, Destructive, Example, NoArgs, Redaction,
    RegistryError, ValueHint, ValueType,
};

/// The collection key of a script command's result (`{"result": ...}`).
pub const RESULT_KEY: &str = "result";

/// The name of the listing command.
pub const LIST: &str = "commands.list";

/// The most distinct script command descriptions one process keeps.
pub const MAX_CACHED: usize = 4096;

/// Whether `name` can be a script command's name: dotted kebab-case words
/// (each starting with a letter), at most four words and 64 bytes, as
/// `t.command` checks at load.
#[must_use]
pub fn is_name(name: &str) -> bool {
    let words: Vec<&str> = name.split('.').collect();
    name.len() <= 64
        && words.len() <= 4
        && words.iter().all(|w| {
            crate::registry::error::is_kebab(w)
                && w.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        })
}

/// One argument of a script command, as `t.command` declared it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct ScriptArg {
    /// The name in the arguments object (`snake_case`); the flag is its
    /// kebab case.
    pub name: String,
    /// `string`, `integer`, `number`, `boolean` (a switch) or `flow` (a flow
    /// ID).
    #[serde(rename = "type")]
    pub kind: String,
    /// Must be given.
    pub required: bool,
    /// A positional word rather than a flag.
    pub positional: bool,
    /// One line of help (may be empty).
    pub help: String,
    /// `secret = true` or `secret = false` as the script wrote it; absent
    /// when it wrote neither. A credential-like name is a secret unless this
    /// is `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<bool>,
    /// The script's `redact` word (`header`, `body`, `set`, `url`, `cookie`
    /// or `kept`) that says how the audit log records the value; absent when
    /// it wrote none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redact: Option<String>,
}

/// One command a script registered with `t.command`, in a running engine.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct ScriptCommand {
    /// The dotted name (`orders.dump`); on the command line its words
    /// (`teapot orders dump`), or the dotted name as one word.
    pub name: String,
    /// The one-line help the script gave (may be empty).
    pub summary: String,
    /// The script that registered it.
    pub script: String,
    /// The line of the `t.command` call.
    pub line: Option<u32>,
    /// Whether it changes state (audited; needs a running engine).
    pub mutates: bool,
    /// 1 (no confirmation) or 2 (`--yes` off a terminal).
    pub level: u8,
    /// Whether the script wrote `level` itself (bn-2e30). False means 2 is
    /// only the default of an undeclared `t.command`, which a dialog says so
    /// instead of calling the command destructive.
    #[serde(default)]
    pub level_declared: bool,
    /// Its arguments, in declaration order.
    pub args: Vec<ScriptArg>,
}

/// Why a [`ScriptCommand`] cannot be described.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DescribeError {
    /// The description breaks a registry rule.
    #[error(transparent)]
    Registry(#[from] RegistryError),
    /// An argument type that is not one of the five.
    #[error("argument {arg} of script command {command} has unknown type {kind:?}")]
    BadType {
        /// The command.
        command: String,
        /// The argument.
        arg: String,
        /// The type given.
        kind: String,
    },
    /// A `redact` word that is not one of the seven.
    #[error("argument {arg} of script command {command} has unknown redact {word:?}")]
    BadRedact {
        /// The command.
        command: String,
        /// The argument.
        arg: String,
        /// The word given.
        word: String,
    },
    /// A level other than 1 or 2.
    #[error("script command {0}: level must be 1 or 2")]
    BadLevel(String),
    /// [`MAX_CACHED`] descriptions are kept already.
    #[error("too many distinct script command descriptions in this process ({MAX_CACHED})")]
    Full,
}

impl ScriptCommand {
    /// The words on the command line: `orders dump`.
    #[must_use]
    pub fn words(&self) -> String {
        self.name.replace('.', " ")
    }

    /// The summary help shows: the script's help without a trailing period,
    /// or a line naming the script.
    #[must_use]
    pub fn summary_line(&self) -> String {
        let text = self.summary.trim().trim_end_matches('.').trim_end();
        if text.is_empty() {
            format!("A command of script {}", self.script)
        } else {
            text.to_owned()
        }
    }

    /// The command as the registry and the CLI describe every command: the
    /// same [`CommandInfo`] a built-in has (marked
    /// [`CommandInfo::is_dynamic`]), so help, schema and the argument
    /// grammar treat it alike. Cached per description (module doc).
    ///
    /// # Errors
    ///
    /// [`DescribeError`] when the description breaks a rule (a bad name,
    /// type or level), or the cache is full.
    pub fn info(&self) -> Result<CommandInfo, DescribeError> {
        static CACHE: OnceLock<Mutex<HashMap<ScriptCommand, CommandInfo>>> = OnceLock::new();
        let cache = CACHE.get_or_init(Mutex::default);
        let cached = cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(self)
            .cloned();
        if let Some(info) = cached {
            return Ok(info);
        }
        let info = self.build()?;
        let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= MAX_CACHED {
            return Err(DescribeError::Full);
        }
        cache.insert(self.clone(), info.clone());
        drop(cache);
        Ok(info)
    }

    fn build(&self) -> Result<CommandInfo, DescribeError> {
        let destructive = match self.level {
            1 => Destructive::Reversible,
            2 => Destructive::Confirm,
            _ => return Err(DescribeError::BadLevel(self.name.clone())),
        };
        let name = intern(&self.name);
        let words = self.words();
        // The example line: the command with its required arguments.
        let mut line = format!("teapot {words}");
        for a in self.args.iter().filter(|a| a.required) {
            let placeholder = a.name.to_ascii_uppercase();
            if a.positional {
                let _ = write!(line, " <{placeholder}>");
            } else {
                let _ = write!(line, " --{} <{placeholder}>", a.name.replace('_', "-"));
            }
        }
        let confirm = if destructive == Destructive::Confirm {
            " --yes"
        } else {
            ""
        };
        let examples: &'static [Example] = Box::leak(Box::new([Example::new(
            intern(&format!("Run {}", self.name)),
            intern(&line),
        )]));
        let workflow: &'static [Example] = Box::leak(Box::new([
            Example::new(
                "See the commands the engine's scripts define",
                "teapot commands list --json",
            ),
            Example::new(
                "Run it and read its result",
                intern(&format!("{line}{confirm} --json")),
            )
            .output(r#"{"result":...,"advice":[]}"#),
        ]));
        let at = self
            .line
            .map_or_else(String::new, |l| format!(" (line {l})"));
        let about = intern(&format!(
            "Defined by the script `{}`{at} with t.command. It exists only while an engine that loaded the script runs (`teapot commands list` lists them); the result is the value the handler returned, under `result`.",
            self.script
        ));
        let mut spec = CommandSpec::new(name, intern(&self.summary_line()), RESULT_KEY)
            .about(about)
            .destructive(destructive)
            .examples(examples)
            .workflow(workflow);
        if self.mutates {
            spec = spec.mutating();
        }
        let (args, arguments) = self.arguments()?;
        Ok(CommandInfo::dynamic(spec, args, arguments)?)
    }

    /// How argument `a` is recorded: whether it is a secret, and the class of
    /// its value (bn-37b2, bn-f11l).
    ///
    /// The script's declaration wins over the name rules: `redact` gives the
    /// class (`kept` included, which says the argument is no value), and
    /// `secret = true` makes it a secret. The one limit is a credential-like
    /// name (`token`, `password`, `api_key`, ...): it stays a secret unless
    /// the script wrote `secret = false`, whatever `redact` says. Without a
    /// declaration a carrying name (`header`, `url`, `body`, ...) gets its
    /// class and a credential-like name is a secret. A secret has no class
    /// (the record holds the name only); a switch has neither.
    fn record_as(
        &self,
        a: &ScriptArg,
        switch: bool,
        text: bool,
    ) -> Result<(bool, Option<Redaction>), DescribeError> {
        let declared = match a.redact.as_deref() {
            None => None,
            Some("header") => Some(Redaction::Header),
            Some("body") => Some(Redaction::Body),
            Some("set") => Some(Redaction::Set),
            Some("url") => Some(Redaction::Url),
            Some("cookie") => Some(Redaction::Cookie),
            Some("filter") => Some(Redaction::Filter),
            Some("kept") => Some(Redaction::Kept),
            Some(other) => {
                return Err(DescribeError::BadRedact {
                    command: self.name.clone(),
                    arg: a.name.clone(),
                    word: other.to_owned(),
                });
            }
        };
        if switch {
            return Ok((false, None));
        }
        let secret = a.secret == Some(true)
            || (a.secret != Some(false) && crate::registry::schema::looks_secret(&a.name));
        if secret {
            return Ok((true, None));
        }
        let redaction = if text {
            // bn-3o32: a filter can hold a URL or a credential term, so an
            // argument named like one is never `kept`.
            let by_name = crate::registry::class_by_name(&a.name);
            match (declared, by_name) {
                (Some(Redaction::Kept), Some(Redaction::Filter)) => by_name,
                (declared, by_name) => declared.or(by_name),
            }
        } else {
            None
        };
        Ok((false, redaction))
    }

    /// The argument list and the arguments' JSON schema.
    fn arguments(&self) -> Result<(Vec<ArgSpec>, Value), DescribeError> {
        let mut args = Vec::with_capacity(self.args.len());
        let mut properties = Map::new();
        let mut required = Vec::new();
        let mut position = 0;
        for a in &self.args {
            let (value, schema) = match a.kind.as_str() {
                "string" => (ValueType::String, json!({"type": "string"})),
                "integer" => (ValueType::Integer, json!({"type": "integer"})),
                "number" => (ValueType::Number, json!({"type": "number"})),
                "boolean" => (ValueType::Boolean, json!({"type": "boolean"})),
                "flow" => (ValueType::Integer, json!({"type": "integer", "minimum": 1})),
                other => {
                    return Err(DescribeError::BadType {
                        command: self.name.clone(),
                        arg: a.name.clone(),
                        kind: other.to_owned(),
                    });
                }
            };
            let mut schema = schema;
            let switch = value == ValueType::Boolean;
            let text = value == ValueType::String;
            let (secret, redaction) = self.record_as(a, switch, text)?;
            // As the schema of a built-in's secret argument says it (bn-f11l).
            if secret && let Value::Object(m) = &mut schema {
                m.insert("writeOnly".into(), Value::Bool(true));
                m.insert("x-teapot-secret".into(), Value::Bool(true));
            }
            if !a.help.is_empty()
                && let Value::Object(m) = &mut schema
            {
                m.insert("description".into(), Value::String(a.help.clone()));
            }
            properties.insert(a.name.clone(), schema);
            if a.required {
                required.push(Value::String(a.name.clone()));
            }
            args.push(ArgSpec {
                name: a.name.clone(),
                long: a.name.replace('_', "-"),
                help: (!a.help.is_empty()).then(|| a.help.clone()),
                socket_only: false,
                kind: if switch {
                    ArgKind::Switch
                } else {
                    ArgKind::Single
                },
                value,
                required: a.required,
                default: switch.then_some(Value::Bool(false)),
                secret,
                digest: false,
                position: (a.positional && !switch).then(|| {
                    position += 1;
                    position - 1
                }),
                trailing: false,
                also_flag: false,
                short: None,
                value_name: a.name.to_ascii_uppercase(),
                words: &[],
                hint: ValueHint::Unknown,
                redaction,
                // bn-1fva: as for built-ins, from the name alone.
                kept: crate::registry::kept_by_name(&a.name),
            });
        }
        // As for built-ins: positional ones first in order, then flags by name.
        args.sort_by(|a, b| match (a.position, b.position) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.name.cmp(&b.name),
        });
        let arguments = json!({
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false,
        });
        Ok((args, arguments))
    }
}

/// `s` as a `&'static str`, made once per distinct text in this process.
fn intern(s: &str) -> &'static str {
    static STRINGS: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut strings = STRINGS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(found) = strings.get(s) {
        return found;
    }
    let leaked: &'static str = Box::leak(s.to_owned().into_boxed_str());
    strings.insert(leaked);
    leaked
}

/// The descriptions of `commands` that a client can use, in name order:
/// one that cannot be described, or that has the name of a command in
/// `taken` (a built-in), is left out.
#[must_use]
pub fn infos<'a>(
    commands: impl IntoIterator<Item = &'a ScriptCommand>,
    taken: &dyn Fn(&str) -> bool,
) -> Vec<CommandInfo> {
    let mut out: Vec<CommandInfo> = commands
        .into_iter()
        .filter(|c| !taken(&c.name))
        .filter_map(|c| c.info().ok())
        .collect();
    out.sort_by_key(CommandInfo::name);
    out.dedup_by_key(|i| i.name());
    out
}

/// `teapot commands list`.
#[derive(Debug)]
pub struct CommandsList;

impl Command for CommandsList {
    type Args = NoArgs;
    type Output = Vec<ScriptCommand>;
    const SPEC: CommandSpec = CommandSpec::new(
        LIST,
        "List the commands the running engine's scripts define (t.command)",
        "commands",
    )
    .about(
        "Each command a loaded script registered with t.command: its name, \
         help, script and line, whether it changes state, its confirmation \
         level and its arguments. Run one as `teapot <its words>` (or its \
         dotted name as one word); `teapot <its words> --help` shows its \
         arguments. Script commands exist only while an engine that loaded \
         the script runs: with no engine this lists nothing. The built-in \
         commands are in `teapot --help` and `teapot schema`; the script commands are \
         not in `teapot schema`, so `--json` here (each with its `args`, level and \
         `mutates`) is where an agent reads their shape. Read-only.",
    )
    .columns(&["name", "script", "level", "mutates", "summary"])
    .ascii_text()
    .examples(&[
        Example::new("The script commands", "teapot commands list"),
        Example::new("As JSON, with their arguments", "teapot commands list --json"),
    ])
    .workflow(&[
        Example::new("See what the scripts define", "teapot commands list --json").output(
            r#"{"commands":[{"name":"orders.dump","summary":"List order IDs seen","script":"orders","line":12,"mutates":false,"level":1,"args":[]}],"advice":[]}"#,
        ),
        Example::new("See which script defines them and whether it runs", "teapot scripts list"),
    ]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dump() -> ScriptCommand {
        ScriptCommand {
            name: "orders.dump".into(),
            summary: "List order IDs seen.".into(),
            script: "orders".into(),
            line: Some(12),
            mutates: true,
            level: 2,
            level_declared: false,
            args: vec![
                ScriptArg {
                    name: "limit".into(),
                    kind: "integer".into(),
                    required: false,
                    positional: false,
                    help: "At most this many".into(),
                    secret: None,
                    redact: None,
                },
                ScriptArg {
                    name: "id".into(),
                    kind: "flow".into(),
                    required: true,
                    positional: true,
                    help: String::new(),
                    secret: None,
                    redact: None,
                },
                ScriptArg {
                    name: "raw".into(),
                    kind: "boolean".into(),
                    required: false,
                    positional: false,
                    help: String::new(),
                    secret: None,
                    redact: None,
                },
            ],
        }
    }

    #[test]
    fn a_script_command_is_described_like_a_built_in() {
        let info = dump().info().expect("valid");
        assert!(info.is_dynamic());
        assert_eq!(info.name(), "orders.dump");
        let spec = info.spec();
        assert_eq!(spec.summary, "List order IDs seen");
        assert_eq!(spec.collection, RESULT_KEY);
        assert_eq!(spec.destructive, Destructive::Confirm);
        assert_eq!(spec.effect, crate::registry::Effect::Mutating);
        assert_eq!(spec.examples[0].command, "teapot orders dump <ID>");
        let names: Vec<&str> = info.args().iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["id", "limit", "raw"]);
        assert_eq!(info.args()[0].position, Some(0));
        assert_eq!(info.args()[2].kind, ArgKind::Switch);
        let schema = &info.schema().arguments;
        assert_eq!(schema["properties"]["id"]["minimum"], 1);
        assert_eq!(schema["required"], json!(["id"]));
        // The same description gives the same strings, not new ones.
        let again = dump().info().expect("valid");
        assert!(std::ptr::eq(info.name(), again.name()));
    }

    /// bn-37b2: a script declares no secret and no class; the audit row of
    /// its command still holds no typed credential under a carrying or a
    /// credential-like name, and every other argument as given.
    #[test]
    fn a_script_commands_audit_row_follows_the_built_in_name_rules() {
        let text = |name: &str| ScriptArg {
            name: name.into(),
            kind: "string".into(),
            required: false,
            positional: false,
            help: String::new(),
            secret: None,
            redact: None,
        };
        let mut c = dump();
        c.args
            .extend([text("header"), text("url"), text("api_token"), text("note")]);
        let info = c.info().expect("valid");
        let row = info.for_record(&json!({
            "limit": 5,
            "header": "X-Api-Key: S1",
            "url": "http://u:S2@h/p?api_key=S3",
            "api_token": "S4",
            "note": "plain"
        }));
        let printed = row.to_string();
        for marker in ["S1", "S2", "S3", "S4"] {
            assert!(!printed.contains(marker), "{marker} in {printed}");
        }
        assert_eq!(row["limit"], 5);
        assert_eq!(row["header"]["name"], "X-Api-Key");
        assert_eq!(row["url"], "http://h/p?api_key=[REDACTED]");
        assert_eq!(row["api_token"], json!({"secret": "api_token"}));
        // bn-13yf round 10: text of no class is recorded as its size.
        assert_eq!(row["note"], "[REDACTED 5 bytes]");
    }

    /// bn-f11l: a script's own declaration decides how an argument is
    /// recorded, over the name rules; a credential-like name stays a secret
    /// unless the script says `secret = false`.
    #[test]
    fn a_declared_secret_or_class_wins_over_the_name_rules() {
        let arg = |name: &str, secret: Option<bool>, redact: Option<&str>| ScriptArg {
            name: name.into(),
            kind: "string".into(),
            required: false,
            positional: false,
            help: String::new(),
            secret,
            redact: redact.map(str::to_owned),
        };
        let mut c = dump();
        c.args = vec![
            // Not credential-like by name, declared.
            arg("key", Some(true), None),
            arg("note", None, Some("body")),
            arg("auth", None, Some("header")),
            // A carrying name the author says holds no value.
            arg("url", None, Some("kept")),
            arg("header", Some(true), None),
            // A credential-like name stays a secret under a class or `kept`.
            arg("token", None, Some("kept")),
            arg("api_key", None, Some("body")),
            // ... unless the author says so.
            arg("password", Some(false), None),
            arg("secret_name", Some(false), Some("kept")),
            // Not declared: the name rules, as before.
            arg("origin", None, None),
            arg("plain", None, None),
        ];
        let info = c.info().expect("valid");
        let row = info.for_record(&json!({
            "key": "S1", "note": "S2", "auth": "X-Auth: S3", "url": "http://h/p?api_key=S4",
            "header": "X-A: S5", "token": "S6", "api_key": "S7", "password": "plain-pw",
            "secret_name": "kept-value", "origin": "http://u:S8@h/", "plain": "as given"
        }));
        let printed = row.to_string();
        for marker in ["S1", "S2", "S3", "S5", "S6", "S7", "S8"] {
            assert!(!printed.contains(marker), "{marker} in {printed}");
        }
        assert_eq!(row["key"], json!({"secret": "key"}));
        assert_eq!(row["note"]["length"], 2, "a body is a reference: {row}");
        assert_eq!(row["auth"]["name"], "X-Auth");
        assert_eq!(row["url"], "http://h/p?api_key=S4", "kept: as given");
        assert_eq!(
            row["header"],
            json!({"secret": "header"}),
            "secret wins over the carrying name"
        );
        assert_eq!(row["token"], json!({"secret": "token"}));
        assert_eq!(row["api_key"], json!({"secret": "api_key"}));
        // An explicit `secret = false` with no class: text of no class, its
        // size (bn-13yf round 10).
        assert_eq!(
            row["password"], "[REDACTED 8 bytes]",
            "an explicit `secret = false`"
        );
        assert_eq!(row["secret_name"], "kept-value");
        assert_eq!(row["origin"], "http://h/");
        assert_eq!(row["plain"], "[REDACTED 8 bytes]");
        // The schema marks a secret as a built-in's schema does; a class stays out.
        let props = &info.schema().arguments["properties"];
        assert_eq!(props["key"]["x-teapot-secret"], true, "{props}");
        assert_eq!(props["key"]["writeOnly"], true, "{props}");
        assert_eq!(props["token"]["x-teapot-secret"], true, "{props}");
        assert!(props["note"].get("x-teapot-secret").is_none(), "{props}");
        assert!(
            props["password"].get("x-teapot-secret").is_none(),
            "{props}"
        );
    }

    /// A script command's filter argument (the template's
    /// `filter`) is recorded as a filter, declared or by its name, and never
    /// holds user information, a secret query value or a spaced credential.
    #[test]
    fn a_script_commands_filter_argument_is_recorded_as_a_filter() {
        let arg = |name: &str, redact: Option<&str>| ScriptArg {
            name: name.into(),
            kind: "string".into(),
            required: false,
            positional: true,
            help: String::new(),
            secret: None,
            redact: redact.map(str::to_owned),
        };
        let mut c = dump();
        c.args = vec![
            arg("filter", None),
            arg("query", None),
            arg("scope_terms", Some("filter")),
            arg("match", Some("kept")),
        ];
        let info = c.info().expect("valid");
        let row = info.for_record(&json!({
            "filter": "host:h.test url:http://bob:F1@h.test/?token=F2&ref=AKIAF3MARKQ7Z3X9W2V4",
            "query": "bearer F4token-123456",
            "scope_terms": "res.header:x=http://u:F5@h/",
            "match": "res.body:\"ok\" path:/a?api_key=F6",
        }));
        let printed = row.to_string();
        for marker in ["F1", "F2", "AKIAF3MARKQ7Z3X9W2V4", "F4token", "F5", "F6"] {
            assert!(!printed.contains(marker), "{marker} in {printed}");
        }
        assert!(printed.contains("host:h.test"), "{printed}");
    }

    #[test]
    fn an_unknown_redact_word_is_not_described() {
        let mut c = dump();
        c.args[0].kind = "string".into();
        c.args[0].redact = Some("bdy".into());
        assert!(matches!(c.info(), Err(DescribeError::BadRedact { .. })));
    }

    #[test]
    fn a_bad_description_is_refused() {
        let mut c = dump();
        c.level = 3;
        assert!(matches!(c.info(), Err(DescribeError::BadLevel(_))));
        let mut c = dump();
        c.args[0].kind = "table".into();
        assert!(matches!(c.info(), Err(DescribeError::BadType { .. })));
        let mut c = dump();
        c.name = "Orders".into();
        assert!(matches!(c.info(), Err(DescribeError::Registry(_))));
    }

    #[test]
    fn infos_leave_out_built_in_names_and_duplicates() {
        let mut clash = dump();
        clash.name = "flows.list".into();
        let list = [dump(), dump(), clash];
        let got = infos(&list, &|n| n == "flows.list");
        let names: Vec<&str> = got.iter().map(CommandInfo::name).collect();
        assert_eq!(names, ["orders.dump"]);
    }

    /// The registry's dynamic layer with one script command.
    mod layer {
        use std::borrow::Cow;
        use std::future::Future;
        use std::pin::pin;
        use std::sync::{Arc, Mutex};
        use std::task::{Context, Poll, Waker};

        use serde_json::{Value, json};
        use time::OffsetDateTime;

        use super::dump;
        use crate::registry::{
            Client, ClientKind, CommandError, CommandInfo, Confirmation, Dynamic, DynamicFuture,
            Envelope, Exit, Invocation, Middleware, NoItems, Outcome, Registry, Request, reason,
        };

        fn block_on<F: Future>(future: F) -> F::Output {
            let mut future = pin!(future);
            match future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
            {
                Poll::Ready(out) => out,
                Poll::Pending => panic!("the layer waited"),
            }
        }

        struct Layer;

        impl Dynamic<()> for Layer {
            fn get(&self, (): &(), name: &str) -> Option<CommandInfo> {
                (name == "orders.dump").then(|| dump().info().expect("valid"))
            }
            fn names(&self, (): &()) -> Vec<String> {
                vec!["orders.dump".into()]
            }
            fn run<'a>(
                &'a self,
                (): &'a (),
                _: &'a CommandInfo,
                _: &'a Request,
                args: Value,
            ) -> DynamicFuture<'a> {
                Box::pin(async move {
                    Ok(Envelope {
                        key: Cow::Borrowed("result"),
                        value: args,
                        advice: Vec::new(),
                        exit: Exit::Success,
                    })
                })
            }
        }

        #[derive(Clone, Default)]
        struct Seen(Arc<Mutex<Vec<(String, bool)>>>);

        impl Middleware for Seen {
            fn after(&self, invocation: &Invocation<'_>, _: Outcome<'_>) {
                self.0
                    .lock()
                    .expect("lock")
                    .push((invocation.name().to_owned(), invocation.is_audited()));
            }
        }

        fn call(
            r: &Registry<()>,
            name: &str,
            args: Value,
            yes: bool,
        ) -> Result<Envelope, CommandError> {
            let mut request = Request::new(
                name,
                args,
                Client::new(ClientKind::Socket),
                OffsetDateTime::UNIX_EPOCH,
            );
            if yes {
                request = request.confirmed(Confirmation::Yes);
            }
            block_on(r.invoke(&(), &request, &mut NoItems))
        }

        #[test]
        fn a_script_command_runs_through_checks_middleware_and_confirmation() {
            let seen = Seen::default();
            let mut r: Registry<()> = Registry::new();
            r.set_dynamic(Layer);
            r.add_middleware(seen.clone());
            // Level 2: --yes off a terminal.
            let err = call(&r, "orders.dump", json!({"id": 3}), false).expect_err("needs --yes");
            assert_eq!(err.reason(), reason::CONFIRMATION_REQUIRED);
            let ok = call(&r, "orders.dump", json!({"id": 3, "limit": null}), true).expect("runs");
            assert_eq!(ok.value, json!({"id": 3}));
            // Arguments are checked against the declaration.
            let err = call(&r, "orders.dump", json!({}), true).expect_err("required");
            assert!(err.message().contains("needs --id"), "{}", err.message());
            let err = call(&r, "orders.dump", json!({"id": "x"}), true).expect_err("type");
            assert!(
                err.message().contains("a whole number"),
                "{}",
                err.message()
            );
            let err =
                call(&r, "orders.dump", json!({"id": 1, "nope": 1}), true).expect_err("unknown");
            assert_eq!(err.reason(), reason::UNKNOWN_ARGUMENT);
            // Middleware saw both attempts that got past the argument checks,
            // under the registered name, audited (it mutates).
            assert_eq!(
                *seen.0.lock().expect("lock"),
                [
                    ("orders.dump".to_owned(), true),
                    ("orders.dump".to_owned(), true)
                ]
            );
        }

        #[test]
        fn an_unknown_name_suggests_the_nearest_script_command() {
            let mut r: Registry<()> = Registry::new();
            r.set_dynamic(Layer);
            let err = call(&r, "orders.dumb", json!({}), true).expect_err("unknown");
            assert_eq!(err.reason(), reason::UNKNOWN_COMMAND);
            assert!(
                err.message().contains("did you mean orders.dump"),
                "{}",
                err.message()
            );
            assert_eq!(err.fix(), Some("teapot orders dump --help"));
        }
    }
}
