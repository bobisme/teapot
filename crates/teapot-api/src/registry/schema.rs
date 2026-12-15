//! JSON schemas for argument and result types (`schemars`), and the argument
//! list derived from them.
//!
//! Owner: bn-3je. Printed by bn-2nv (`teapot schema`). bn-1qi builds the clap
//! commands from [`CommandInfo::args`]: every fact clap needs (long flag,
//! short flag, positional order, required, default, repeated, choices, value
//! name and hint, help) is in [`ArgSpec`], so this crate does not depend on
//! clap.

use std::sync::OnceLock;

use schemars::generate::SchemaSettings;
use schemars::{JsonSchema, Schema};
use serde::Serialize;
use serde_json::{Map, Value, json};

use super::command::{
    ArgHint, Command, CommandSpec, DIGEST_MARK, Kept, Redaction, SECRET_MARK, Streaming, ValueHint,
};
use super::envelope::Advice;
use super::error::{ErrorBody, RegistryError, is_kebab};
use super::redaction::{self, Known};

/// A schema property available to socket clients but omitted from the command-line grammar.
const SOCKET_ONLY_MARK: &str = "x-teapot-socket-only";
/// bn-bxb9: a property for teapot's own front ends only (the TUI).
///
/// Like [`SOCKET_ONLY_MARK`] (the TUI's attach protocol), and also left out
/// of the arguments schema `teapot schema` publishes. A socket call that
/// gives it still works.
pub const INTERNAL_MARK: &str = "x-teapot-internal";

/// How an argument appears on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArgKind {
    /// A boolean switch with no value: `--raw`.
    Switch,
    /// One value: `--limit 5`, or one positional word.
    Single,
    /// Zero or more values: `--header a --header b`, or the remaining words.
    Repeated,
}

/// The type of an argument's value (of each value, for a repeated argument).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "type", content = "choices")]
pub enum ValueType {
    /// `true` or `false`.
    Boolean,
    /// Text.
    String,
    /// A whole number.
    Integer,
    /// A number.
    Number,
    /// One of a fixed set of strings.
    Choice(Vec<String>),
}

/// One argument, derived from the argument struct and the command's
/// [`ArgHint`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
// The flags describe independent attributes of one argument.
#[allow(clippy::struct_excessive_bools)]
#[non_exhaustive]
pub struct ArgSpec {
    /// The field name, as it appears in the JSON arguments.
    pub name: String,
    /// The long flag without dashes: the name in kebab case.
    pub long: String,
    /// Help, from the field's doc comment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
    /// Available in socket requests, outside the command-line grammar.
    #[serde(skip)]
    pub socket_only: bool,
    /// Switch, single or repeated.
    pub kind: ArgKind,
    /// The value type.
    pub value: ValueType,
    /// Must be given.
    pub required: bool,
    /// The default, when the field has `#[serde(default)]`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<Value>,
    /// Declared [`Secret`](super::Secret): never logged, recorded in the audit
    /// log as a reference.
    pub secret: bool,
    /// Declared [`Digested`](super::Digested): the audit reference also holds
    /// the SHA-256 and length of the text.
    #[serde(skip)]
    pub digest: bool,
    /// Position among the positional arguments (0 first), `None` for flags.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position: Option<usize>,
    /// Takes every remaining word after `--`.
    pub trailing: bool,
    /// bn-2nvu: a positional argument also taken as the flag `--<long>`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub also_flag: bool,
    /// Short flag.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub short: Option<char>,
    /// Placeholder in usage.
    pub value_name: String,
    /// Completion hint.
    pub hint: ValueHint,
    /// bn-37b2: how the value is recorded ([`Redaction`]); `None` records it
    /// as given. Not part of `teapot schema`.
    #[serde(skip)]
    pub redaction: Option<Redaction>,
    /// bn-13yf round 10: words of teapot's own vocabulary the record keeps
    /// for an argument of no class ([`ArgHint::words`]). Not part of
    /// `teapot schema`.
    #[serde(skip)]
    pub words: &'static [&'static str],
    /// bn-1fva: how the record checks a value of no class before it keeps
    /// it ([`Kept`]). Every argument named `session` or `sessions` has its
    /// class from its name ([`kept_by_name`]); others from their hint. Not
    /// part of `teapot schema`.
    #[serde(skip)]
    pub kept: Option<Kept>,
}

/// bn-1fva: the [`Kept`] class an argument has from its name alone, so
/// every command's `--session` is recorded by one rule.
#[must_use]
pub fn kept_by_name(name: &str) -> Option<Kept> {
    match name {
        "session" => Some(Kept::Session),
        "sessions" => Some(Kept::SessionList),
        _ => None,
    }
}

/// What `teapot schema <command>` prints for one command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommandSchema {
    /// Dotted name.
    pub command: &'static str,
    /// One-line summary.
    pub summary: &'static str,
    /// `read-only` or `mutating`.
    pub effect: super::Effect,
    /// Highest destructive level, 1 to 3.
    pub destructive: super::Destructive,
    /// JSON schema of the arguments object.
    pub arguments: Value,
    /// JSON schema of the result envelope.
    pub result: Value,
    /// JSON schema of each streamed item, for streaming commands.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item: Option<Value>,
}

/// Everything known about a registered command, without its handler.
///
/// Built by [`CommandInfo::of`] (or [`CommandInfo::of_streaming`]), which also
/// checks the declaration; the CLI can build these for every command without an
/// engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandInfo {
    spec: CommandSpec,
    args: Vec<ArgSpec>,
    schema: LazySchema,
    streaming: bool,
    // bn-6keo: a command a script registered (not in `commands::ALL`).
    dynamic: bool,
}

/// bn-1ud0: a command's [`CommandSchema`], generated the first time it is
/// read. Every `teapot` run describes every command (the CLI parses with
/// the argument list, and the offline registry describes its commands
/// again), but only `teapot schema` and the tests read these schemas;
/// generating the argument, result and item schemas of every command was
/// most of the CPU of a short `teapot` run (a debug `teapot version`: 20 ms
/// before, 7 ms after, on the workstation; CI runs thousands). The
/// declaration is still checked, and the argument list derived, when the
/// info is built. Equality and `Debug` see the generated schema, as before.
#[derive(Clone)]
struct LazySchema {
    made: OnceLock<CommandSchema>,
    /// Generates the schema from the declaration; `None` when `made` was
    /// set at construction (a script command's given schema).
    make: Option<fn(&CommandSpec) -> CommandSchema>,
    spec: CommandSpec,
}

impl LazySchema {
    fn get(&self) -> &CommandSchema {
        self.made.get_or_init(|| {
            let make = self.make.expect("a schema given at construction is set");
            make(&self.spec)
        })
    }
}

impl PartialEq for LazySchema {
    fn eq(&self, other: &Self) -> bool {
        self.get() == other.get()
    }
}

impl Eq for LazySchema {}

impl std::fmt::Debug for LazySchema {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.get().fmt(f)
    }
}

/// The schema of `teapot schema` for a declared command; `item` for a
/// streaming one.
fn command_schema<K: Command>(spec: &CommandSpec, item: Option<Value>) -> CommandSchema {
    CommandSchema {
        command: spec.name,
        summary: spec.summary,
        effect: spec.effect,
        destructive: spec.destructive,
        arguments: public_arguments(generate(
            schemars::SchemaGenerator::subschema_for::<K::Args>,
        )),
        result: result_schema::<K::Output>(spec.collection),
        item,
    }
}

/// `arguments` without the properties marked [`INTERNAL_MARK`]: from the
/// root object, or the definition the root refers to (`#/$defs/<Args>`).
fn public_arguments(mut arguments: Value) -> Value {
    let def = arguments
        .get("$ref")
        .and_then(Value::as_str)
        .and_then(|r| r.strip_prefix("#/$defs/"))
        .map(str::to_owned);
    match def {
        Some(name) => {
            if let Some(object) = arguments
                .get_mut("$defs")
                .and_then(|defs| defs.get_mut(&name))
            {
                strip_internal(object);
            }
        }
        None => strip_internal(&mut arguments),
    }
    arguments
}

/// Removes the properties marked [`INTERNAL_MARK`] from one object schema.
fn strip_internal(object: &mut Value) {
    let Some(map) = object.as_object_mut() else {
        return;
    };
    let internal: Vec<String> = map
        .get("properties")
        .and_then(Value::as_object)
        .map_or_else(Vec::new, |properties| {
            properties
                .iter()
                .filter(|(_, schema)| has_mark(schema, INTERNAL_MARK))
                .map(|(name, _)| name.clone())
                .collect()
        });
    if let Some(Value::Object(properties)) = map.get_mut("properties") {
        for name in &internal {
            properties.remove(name);
        }
    }
    if let Some(Value::Array(required)) = map.get_mut("required") {
        required.retain(|r| r.as_str().is_none_or(|r| !internal.iter().any(|n| n == r)));
    }
}

fn plain_schema<K: Command>(spec: &CommandSpec) -> CommandSchema {
    command_schema::<K>(spec, None)
}

fn streaming_schema<K: Streaming>(spec: &CommandSpec) -> CommandSchema {
    let item = generate(schemars::SchemaGenerator::subschema_for::<K::Item>);
    command_schema::<K>(spec, Some(item))
}

impl CommandInfo {
    /// Checks and describes a non-streaming command.
    ///
    /// # Errors
    ///
    /// [`RegistryError`] when the declaration breaks a rule: name, summary,
    /// collection key, examples, workflow, argument types, hints, secrets.
    pub fn of<K: Command>() -> Result<Self, RegistryError> {
        Self::build::<K>(plain_schema::<K>, false)
    }

    /// Checks and describes a streaming command.
    ///
    /// # Errors
    ///
    /// As [`CommandInfo::of`].
    pub fn of_streaming<K: Streaming>() -> Result<Self, RegistryError> {
        Self::build::<K>(streaming_schema::<K>, true)
    }

    fn build<K: Command>(
        make: fn(&CommandSpec) -> CommandSchema,
        streaming: bool,
    ) -> Result<Self, RegistryError> {
        let spec = K::SPEC;
        check_spec(&spec)?;
        let inline = SchemaSettings::draft2020_12()
            .with(|s| s.inline_subschemas = true)
            .into_generator()
            .into_root_schema_for::<K::Args>();
        let args = derive_args(&spec, &inline)?;
        Ok(Self {
            schema: LazySchema {
                made: OnceLock::new(),
                make: Some(make),
                spec,
            },
            spec,
            args,
            streaming,
            dynamic: false,
        })
    }

    /// bn-6keo: describes a command declared at run time (a script's
    /// `t.command`), whose argument list and argument schema are given
    /// rather than derived from a Rust type. The result is any JSON value
    /// under the spec's collection key. The spec is checked as for
    /// [`CommandInfo::of`].
    ///
    /// # Errors
    ///
    /// [`RegistryError`] when the spec breaks a rule.
    pub fn dynamic(
        spec: CommandSpec,
        args: Vec<ArgSpec>,
        arguments: Value,
    ) -> Result<Self, RegistryError> {
        check_spec(&spec)?;
        let schema = CommandSchema {
            command: spec.name,
            summary: spec.summary,
            effect: spec.effect,
            destructive: spec.destructive,
            arguments,
            result: result_schema::<Value>(spec.collection),
            item: None,
        };
        Ok(Self {
            schema: LazySchema {
                made: OnceLock::from(schema),
                make: None,
                spec,
            },
            spec,
            args,
            streaming: false,
            dynamic: true,
        })
    }

    /// bn-6keo: whether the command was declared at run time
    /// ([`CommandInfo::dynamic`]): a script command.
    #[must_use]
    pub const fn is_dynamic(&self) -> bool {
        self.dynamic
    }

    /// The declaration.
    #[must_use]
    pub const fn spec(&self) -> &CommandSpec {
        &self.spec
    }

    /// Dotted name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.spec.name
    }

    /// The arguments: positional ones first in order, then flags by name.
    #[must_use]
    pub fn args(&self) -> &[ArgSpec] {
        &self.args
    }

    /// The arguments accepted by the CLI and the TUI command line.
    pub fn cli_args(&self) -> impl Iterator<Item = &ArgSpec> {
        self.args.iter().filter(|arg| !arg.socket_only)
    }

    /// One argument by field name.
    #[must_use]
    pub fn arg(&self, name: &str) -> Option<&ArgSpec> {
        self.args.iter().find(|a| a.name == name)
    }

    /// The schemas for `teapot schema`.
    #[must_use]
    pub fn schema(&self) -> &CommandSchema {
        self.schema.get()
    }

    /// Whether the command streams items.
    #[must_use]
    pub const fn is_streaming(&self) -> bool {
        self.streaming
    }

    /// `arguments` as they are stored or sent off the box: the audit row,
    /// a job row, a log line, an event. Every secret argument is a
    /// reference, `{"secret": "<name>"}`; every argument with a [`Redaction`]
    /// class is in its recorded form (bn-37b2: header and cookie names, URL
    /// hosts, paths and parameter names kept, values references); every
    /// key the command does not declare is dropped.
    ///
    /// bn-13yf round 10: an argument of no class is recorded as its size
    /// alone (`[REDACTED N bytes]`), each element of a list and each value
    /// of an object one by one; a word of its fixed choice set is kept. No
    /// rule has to see a credential in text nobody classed.
    #[must_use]
    pub fn for_record(&self, arguments: &Value) -> Value {
        self.recorded(arguments, Some(&Known::EMPTY))
    }

    /// bn-1fva: [`for_record`](Self::for_record), except that an argument of
    /// a [`Kept`] class keeps each element that names something in `known`
    /// (a session the project has, a registered check id) or a word of its
    /// fixed list, as the store or the list writes it. Any other element is
    /// its size, as in [`for_record`](Self::for_record).
    #[must_use]
    pub fn for_record_known(&self, arguments: &Value, known: &Known) -> Value {
        self.recorded(arguments, Some(known))
    }

    /// `arguments` for the command line printed back to the person or agent
    /// who made the call (a `Next:` line, a `--yes` fix), so the line runs
    /// as printed: [`for_record`](Self::for_record), except that an argument
    /// of no class goes through the message rule (with the adjacent pair
    /// and list checks) instead of being cut to its size.
    ///
    /// Hard rule: this form is never stored, logged or sent anywhere but to
    /// that caller. A [`CommandLine`](super::CommandLine) built from it is
    /// marked held and serializes as null outside
    /// [`for_person`](super::envelope::for_person).
    #[must_use]
    pub fn for_line(&self, arguments: &Value) -> Value {
        self.recorded(arguments, None)
    }

    /// The record (`known` given) or the printed line's form (`None`).
    fn recorded(&self, arguments: &Value, known: Option<&Known>) -> Value {
        let record = known.is_some();
        let mut out = Map::new();
        if let Value::Object(map) = arguments {
            for (key, value) in map {
                match self.arg(key) {
                    Some(arg) if arg.secret => {
                        match value {
                            Value::Null => {}
                            // bn-hnd4: which text, never the text.
                            Value::String(text) if arg.digest => {
                                let sum = redaction::sha256_hex(text.as_bytes());
                                out.insert(
                                    key.clone(),
                                    json!({ "secret": key, "sha256": sum, "length": text.len() }),
                                );
                            }
                            _ => {
                                out.insert(key.clone(), json!({ "secret": key }));
                            }
                        }
                    }
                    Some(arg) => {
                        let recorded = arg.redaction.map_or_else(
                            || {
                                known.map_or_else(
                                    || redaction::unclassed(value),
                                    |known| unclassed_for_record(arg, value, known),
                                )
                            },
                            |class| redaction::apply_in(class, value, map),
                        );
                        out.insert(key.clone(), recorded);
                    }
                    None => {}
                }
            }
            if record {
                return Value::Object(out);
            }
            // bn-13yf: a credential can span two adjacent positional
            // arguments (`Bearer` in one, the token in the next): each pair
            // with at least one argument of no class is recorded as one text
            // too, and when that changes anything, the ones of no class are
            // withheld (a classed one keeps its class's record).
            let mut positional: Vec<&ArgSpec> = self
                .args
                .iter()
                .filter(|a| a.position.is_some() && !a.secret)
                .collect();
            positional.sort_by_key(|a| a.position);
            for pair in positional.windows(2) {
                let (a, b) = (pair[0], pair[1]);
                if b.position != a.position.map(|p| p + 1)
                    || (a.redaction.is_some() && b.redaction.is_some())
                {
                    continue;
                }
                let (Some(left), Some(right)) = (
                    map.get(&a.name).and_then(redaction::joined_text),
                    map.get(&b.name).and_then(redaction::joined_text),
                ) else {
                    continue;
                };
                // Held when the two record differently together than one by
                // one: a scheme and its token, a name and its value.
                let joined = format!("{left} {right}");
                let apart = format!(
                    "{} {}",
                    super::message_for_record(&left),
                    super::message_for_record(&right)
                );
                if super::message_for_record(&joined) != apart {
                    for arg in [a, b].into_iter().filter(|arg| arg.redaction.is_none()) {
                        if let Some(value) = map.get(&arg.name) {
                            out.insert(arg.name.clone(), redaction::withheld_text(value));
                        }
                    }
                }
            }
        }
        Value::Object(out)
    }
}

/// An argument of no class as it is recorded: a word of its fixed choice set
/// or of the vocabulary it declares ([`ArgHint::words`]) as it is; with a
/// [`Kept`] class, each element that class keeps (bn-1fva); any other text
/// as its size alone.
fn unclassed_for_record(arg: &ArgSpec, value: &Value, known: &Known) -> Value {
    let choices: &[String] = match &arg.value {
        ValueType::Choice(set) => set,
        _ => &[],
    };
    let chosen = |word: &Value| {
        word.as_str()
            .is_some_and(|w| choices.iter().any(|s| s == w) || arg.words.contains(&w))
    };
    match value {
        Value::String(_) if chosen(value) => value.clone(),
        Value::Array(words) if !words.is_empty() && words.iter().all(chosen) => value.clone(),
        Value::String(text) if let Some(kept) = arg.kept => Value::String(known.record(kept, text)),
        Value::Array(items) if let Some(kept) = arg.kept => Value::Array(
            items
                .iter()
                .map(|item| match item {
                    Value::String(text) => Value::String(known.record(kept, text)),
                    other => redaction::unclassed_size(other),
                })
                .collect(),
        ),
        _ => redaction::unclassed_size(value),
    }
}

/// The JSON schema of the error envelope (`{"error": {...}, "advice": []}`).
#[must_use]
pub fn error_schema() -> Value {
    result_schema::<ErrorBody>("error")
}

/// Runs `f` with a draft 2020-12 generator and returns its schema with the
/// generated `$defs` attached.
fn generate(f: impl FnOnce(&mut schemars::SchemaGenerator) -> Schema) -> Value {
    let mut generator = SchemaSettings::draft2020_12().into_generator();
    let schema = f(&mut generator);
    let defs = generator.take_definitions(true);
    let mut value = schema.to_value();
    if !defs.is_empty() {
        if let Value::Object(map) = &mut value {
            map.insert("$defs".to_owned(), Value::Object(defs));
        } else {
            value = json!({ "allOf": [value], "$defs": defs });
        }
    }
    value
}

fn result_schema<T: JsonSchema>(collection: &str) -> Value {
    generate(|g| {
        let value = g.subschema_for::<T>();
        let advice = g.subschema_for::<Vec<Advice>>();
        let mut properties = Map::new();
        properties.insert(collection.to_owned(), value.to_value());
        properties.insert("advice".to_owned(), advice.to_value());
        let mut schema = Schema::default();
        schema.insert("type".to_owned(), json!("object"));
        schema.insert("properties".to_owned(), Value::Object(properties));
        schema.insert("required".to_owned(), json!([collection, "advice"]));
        schema.insert("additionalProperties".to_owned(), json!(false));
        schema
    })
}

fn check_spec(spec: &CommandSpec) -> Result<(), RegistryError> {
    let name = spec.name;
    if name.is_empty() || !name.split('.').all(is_kebab) {
        return Err(RegistryError::BadName(name));
    }
    let summary = spec.summary;
    if summary.trim().is_empty() || summary.contains('\n') || summary.ends_with('.') {
        return Err(RegistryError::BadSummary(name));
    }
    let key = spec.collection;
    let snake = !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !key.starts_with('_');
    if !snake || matches!(key, "advice" | "error" | "data") {
        return Err(RegistryError::BadCollection(name, key));
    }
    let prefix = format!("teapot {}", spec.words());
    let runs_this = |command: &str| {
        command == prefix
            || command
                .strip_prefix(prefix.as_str())
                .is_some_and(|rest| rest.starts_with(' '))
    };
    if spec.examples.is_empty() || !spec.examples.iter().all(|e| runs_this(e.command)) {
        return Err(RegistryError::BadExamples(name, prefix));
    }
    if !spec.workflow.iter().any(|e| runs_this(e.command)) {
        return Err(RegistryError::BadWorkflow(name, prefix));
    }
    if let Some(why) = spec.engine_only
        && (matches!(spec.effect, super::Effect::Mutating) || spec.offline || why.trim().is_empty())
    {
        return Err(RegistryError::BadEngineOnly(name));
    }
    Ok(())
}

/// Words in argument names that mean the value is a credential.
const SECRET_WORDS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "cookie",
    "cookies",
    "authorization",
    "credential",
    "credentials",
    "apikey",
];

pub(crate) fn looks_secret(name: &str) -> bool {
    let words: Vec<&str> = name.split('_').collect();
    words.iter().any(|w| SECRET_WORDS.contains(w))
        || words
            .windows(2)
            .any(|p| matches!(p, ["api" | "private" | "secret", "key"]))
}

fn derive_args(spec: &CommandSpec, root: &Schema) -> Result<Vec<ArgSpec>, RegistryError> {
    let name = spec.name;
    let obj = root.as_object().ok_or(RegistryError::ArgsNotObject(name))?;
    if obj.get("type").and_then(Value::as_str) != Some("object") {
        return Err(RegistryError::ArgsNotObject(name));
    }
    let empty = Map::new();
    let properties = match obj.get("properties") {
        Some(Value::Object(p)) => p,
        None => &empty,
        Some(_) => return Err(RegistryError::ArgsNotObject(name)),
    };
    let required: Vec<&str> = obj
        .get("required")
        .and_then(Value::as_array)
        .map_or_else(Vec::new, |r| r.iter().filter_map(Value::as_str).collect());

    let mut flags = Vec::new();
    for (field, schema) in properties {
        flags.push(derive_one(
            name,
            field,
            schema,
            required.contains(&field.as_str()),
        )?);
    }

    // Apply hints, ordering positional arguments by hint order.
    let mut positional = Vec::new();
    for (i, hint) in spec.args.iter().enumerate() {
        if spec.args[..i].iter().any(|h| h.name == hint.name) {
            return Err(RegistryError::DuplicateHint(name, hint.name));
        }
        let idx = flags
            .iter()
            .position(|a: &ArgSpec| a.name == hint.name)
            .ok_or(RegistryError::UnknownHint(name, hint.name))?;
        apply_hint(&mut flags[idx], hint);
        if hint.positional || hint.trailing {
            positional.push(flags.remove(idx));
        }
    }
    check_positionals(name, &mut positional)?;

    let mut shorts = Vec::new();
    for arg in positional.iter().chain(&flags) {
        if let Some(c) = arg.short {
            if shorts.contains(&c) {
                return Err(RegistryError::DuplicateShort(name, c));
            }
            shorts.push(c);
        }
    }
    positional.extend(flags);
    Ok(positional)
}

fn apply_hint(arg: &mut ArgSpec, hint: &ArgHint) {
    arg.trailing = hint.trailing;
    arg.also_flag = hint.also_flag;
    arg.short = hint.short;
    arg.hint = hint.hint;
    arg.redaction = hint.redact;
    arg.words = hint.words.unwrap_or(&[]);
    if hint.kept.is_some() {
        arg.kept = hint.kept;
    }
    if let Some(v) = hint.value_name {
        v.clone_into(&mut arg.value_name);
    }
}

fn check_positionals(name: &'static str, positional: &mut [ArgSpec]) -> Result<(), RegistryError> {
    let count = positional.len();
    let mut seen_optional = false;
    for (i, arg) in positional.iter_mut().enumerate() {
        let hint_name = || arg.name.clone();
        let last = i + 1 == count;
        if arg.kind == ArgKind::Switch {
            return Err(RegistryError::BadPositional(
                name,
                hint_name(),
                "a switch cannot be positional",
            ));
        }
        if arg.short.is_some() {
            return Err(RegistryError::BadPositional(
                name,
                hint_name(),
                "a positional argument has no short flag",
            ));
        }
        if arg.kind == ArgKind::Repeated && !last {
            return Err(RegistryError::BadPositional(
                name,
                hint_name(),
                "a repeated positional argument must be last",
            ));
        }
        if arg.trailing && !(last && arg.kind == ArgKind::Repeated) {
            return Err(RegistryError::BadPositional(
                name,
                hint_name(),
                "a trailing argument must be last and repeated",
            ));
        }
        if arg.also_flag && (arg.required || arg.kind != ArgKind::Repeated || arg.trailing) {
            return Err(RegistryError::BadPositional(
                name,
                hint_name(),
                "only an optional, repeated, non-trailing positional argument is also a flag",
            ));
        }
        if arg.required && seen_optional {
            return Err(RegistryError::BadPositional(
                name,
                hint_name(),
                "a required positional argument cannot follow an optional one",
            ));
        }
        seen_optional |= !arg.required;
        arg.position = Some(i);
    }
    Ok(())
}

fn derive_one(
    command: &'static str,
    field: &str,
    schema: &Value,
    in_required: bool,
) -> Result<ArgSpec, RegistryError> {
    let unsupported = || RegistryError::UnsupportedArgument(command, field.to_owned());
    let secret = has_mark(schema, SECRET_MARK);
    let digest = has_mark(schema, DIGEST_MARK);
    let help = schema
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let default = schema.get("default").filter(|d| !d.is_null()).cloned();
    let (core, nullable) = strip_null(schema);

    let (kind, value) = if type_of(core) == Some("array") {
        let items = core.get("items").ok_or_else(unsupported)?;
        let (items, _) = strip_null(items);
        (ArgKind::Repeated, scalar(items).ok_or_else(unsupported)?)
    } else {
        let value = scalar(core).ok_or_else(unsupported)?;
        let kind = if value == ValueType::Boolean {
            ArgKind::Switch
        } else {
            ArgKind::Single
        };
        (kind, value)
    };

    let required = in_required && !nullable && default.is_none();
    if kind == ArgKind::Switch && required {
        return Err(RegistryError::RequiredFlag(command, field.to_owned()));
    }
    if kind != ArgKind::Switch && !secret && looks_secret(field) {
        return Err(RegistryError::UnmarkedSecret(command, field.to_owned()));
    }
    let long = field.replace('_', "-");
    Ok(ArgSpec {
        name: field.to_owned(),
        value_name: field.to_ascii_uppercase(),
        long,
        help,
        socket_only: has_mark(schema, SOCKET_ONLY_MARK) || has_mark(schema, INTERNAL_MARK),
        kind,
        value,
        required,
        default,
        secret,
        digest,
        position: None,
        trailing: false,
        also_flag: false,
        short: None,
        hint: ValueHint::Unknown,
        redaction: None,
        words: &[],
        kept: kept_by_name(field),
    })
}

fn has_mark(schema: &Value, mark: &str) -> bool {
    match schema {
        Value::Object(map) => {
            map.get(mark) == Some(&Value::Bool(true))
                || ["anyOf", "oneOf", "allOf"].iter().any(|k| {
                    map.get(*k)
                        .and_then(Value::as_array)
                        .is_some_and(|v| v.iter().any(|s| has_mark(s, mark)))
                })
                || map.get("items").is_some_and(|s| has_mark(s, mark))
        }
        _ => false,
    }
}

fn type_of(schema: &Value) -> Option<&str> {
    match schema.get("type")? {
        Value::String(s) => Some(s),
        Value::Array(types) => {
            let mut non_null = types
                .iter()
                .filter_map(Value::as_str)
                .filter(|t| *t != "null");
            let first = non_null.next()?;
            non_null.next().is_none().then_some(first)
        }
        _ => None,
    }
}

/// Removes a `null` alternative (from `Option<T>`): returns the remaining
/// schema and whether null was allowed.
fn strip_null(schema: &Value) -> (&Value, bool) {
    for key in ["anyOf", "oneOf"] {
        if let Some(alts) = schema.get(key).and_then(Value::as_array) {
            let non_null: Vec<&Value> = alts
                .iter()
                .filter(|a| a.get("type").and_then(Value::as_str) != Some("null"))
                .collect();
            if non_null.len() == 1 && alts.len() == 2 {
                return (non_null[0], true);
            }
        }
    }
    let nullable = match schema.get("type") {
        Some(Value::Array(types)) => types.iter().any(|t| t == "null"),
        _ => false,
    };
    (schema, nullable)
}

fn scalar(schema: &Value) -> Option<ValueType> {
    if let Some(choices) = choices(schema) {
        return Some(ValueType::Choice(choices));
    }
    match type_of(schema)? {
        "boolean" => Some(ValueType::Boolean),
        "string" => Some(ValueType::String),
        "integer" => Some(ValueType::Integer),
        "number" => Some(ValueType::Number),
        _ => None,
    }
}

/// The values of a unit-variant enum: `{"enum": [...]}`, or `oneOf` of
/// `const` (when variants have doc comments).
fn choices(schema: &Value) -> Option<Vec<String>> {
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        return values
            .iter()
            .filter(|v| !v.is_null())
            .map(|v| v.as_str().map(str::to_owned))
            .collect();
    }
    let alts = schema
        .get("oneOf")
        .or_else(|| schema.get("anyOf"))
        .and_then(Value::as_array)?;
    let mut out = Vec::new();
    for alt in alts {
        if let Some(c) = alt.get("const").and_then(Value::as_str) {
            out.push(c.to_owned());
        } else {
            out.extend(choices(alt)?);
        }
    }
    (!out.is_empty()).then_some(out)
}
