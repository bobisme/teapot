//! `schema [command]`: the JSON schemas of every command's arguments and result.
//!
//! Owner: bn-2nv.
//!
//! The schemas are the ones the registry derives from each command's argument
//! and result types ([`CommandInfo::schema`]), so they cannot drift from the
//! code. The tests in `crates/teapot/tests/cli/snapshots.rs` snapshot every one
//! and check real output against it, so a change to a shape is deliberate.
//!
//! The command runs the same in the CLI's own process and in an engine (it
//! reads no project), so the handler is written once for every context.

use std::future::{Future, ready};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::all;
use crate::registry::{
    ArgHint, Command, CommandError, CommandInfo, CommandSpec, Example, Handler, Redaction, Reply,
    error_schema, reason,
};

/// The command's dotted name.
pub const NAME: &str = "schema";

/// Arguments of `teapot schema`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct SchemaArgs {
    /// The command, as words (`flows list`) or dotted (`flows.list`). A noun
    /// alone (`flows`) lists its commands. Without it, every command is
    /// listed.
    #[serde(default)]
    pub command: Vec<String>,
}

/// One command in the list `teapot schema` prints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct CommandBrief {
    /// The command, as typed: `flows list`.
    pub command: String,
    /// The dotted name the socket protocol and `--json` errors use.
    pub name: String,
    /// `read-only` or `mutating`.
    pub effect: String,
    /// The highest destructive level, 1 to 3.
    pub destructive: u8,
    /// Whether the command streams items before its result.
    pub streaming: bool,
    /// One-line summary.
    pub summary: String,
}

/// The schemas of one command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct CommandDetail {
    /// The command, as typed: `flows list`.
    pub command: String,
    /// The dotted name the socket protocol and `--json` errors use.
    pub name: String,
    /// One-line summary.
    pub summary: String,
    /// `read-only` or `mutating`.
    pub effect: String,
    /// The highest destructive level, 1 to 3.
    pub destructive: u8,
    /// Whether the command streams items before its result.
    pub streaming: bool,
    /// JSON schema of the arguments, as the JSON object the socket takes. On
    /// the command line they are flags and positional words; `teapot <command>
    /// --help` lists them.
    pub arguments: Value,
    /// JSON schema of the result envelope that `--json` prints on success.
    pub result: Value,
    /// JSON schema of each streamed item (one JSON object per line), for
    /// streaming commands.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item: Option<Value>,
    /// JSON schema of the error envelope `--json` prints on standard error
    /// when the command fails.
    pub error: Value,
}

/// What `teapot schema` prints: a list of commands, or one command's schemas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum SchemaOutput {
    /// Without a command, or with a noun: the commands.
    Commands(Vec<CommandBrief>),
    /// With a command: its schemas.
    One(Box<CommandDetail>),
}

/// `teapot schema [command]`.
#[derive(Debug)]
pub struct Schema;

impl Command for Schema {
    type Args = SchemaArgs;
    type Output = SchemaOutput;
    const SPEC: CommandSpec = CommandSpec::new(
        "schema",
        "Print the JSON schema of a command's arguments and result",
        "schema",
    )
    .about(
        "Without a command, lists every command with its effect and destructive level. \
         With one (`teapot schema flows list`), prints three JSON Schemas (draft 2020-12): \
         `arguments` (the object the control socket takes), `result` (the envelope --json \
         prints, `{\"<key>\": ..., \"advice\": [...]}`) and `error` (the envelope on standard \
         error), and for a streaming command `item`. Use --json to get the schemas as data. \
         This covers the commands built into teapot. The commands that scripts define \
         (`t.command`) are dynamic and are not here: while an engine that loaded the script runs, \
         `teapot commands list --json` gives each one's name, level, effect and arguments, and \
         `teapot <its words> --help` its help. \
         Read-only; reads no project and works with no engine running.",
    )
    .args(&[ArgHint::positional("command")
        .redact(Redaction::Kept)
        .value_name("COMMAND")])
    .columns(&["command", "effect", "destructive", "summary"])
    .examples(&[
        Example::new("Every command", "teapot schema"),
        Example::new("The commands of one noun", "teapot schema flows"),
        Example::new("One command's schemas", "teapot schema flows list --json"),
    ])
    .workflow(&[
        Example::new("Find the command", "teapot schema"),
        Example::new(
            "Read the shape of what it returns",
            "teapot schema flows list --json",
        )
        .output(r#"{"schema":{"command":"flows list","arguments":{...},"result":{...},"error":{...}},"advice":[...]}"#),
        Example::new("Run it", "teapot flows list --json"),
    ]);
}

/// The word form of a dotted name: `flows.list` is `flows list`.
fn typed(name: &str) -> String {
    name.replace('.', " ")
}

fn brief(info: &CommandInfo) -> CommandBrief {
    let schema = info.schema();
    CommandBrief {
        command: typed(info.name()),
        name: info.name().to_owned(),
        effect: effect(schema.effect),
        destructive: schema.destructive.level(),
        streaming: info.is_streaming(),
        summary: info.spec().summary.to_owned(),
    }
}

fn effect(effect: crate::registry::Effect) -> String {
    match effect {
        crate::registry::Effect::ReadOnly => "read-only",
        crate::registry::Effect::Mutating => "mutating",
    }
    .to_owned()
}

fn detail(info: &CommandInfo) -> CommandDetail {
    let schema = info.schema();
    CommandDetail {
        command: typed(info.name()),
        name: info.name().to_owned(),
        summary: info.spec().summary.to_owned(),
        effect: effect(schema.effect),
        destructive: schema.destructive.level(),
        streaming: info.is_streaming(),
        arguments: schema.arguments.clone(),
        result: schema.result.clone(),
        item: schema.item.clone(),
        error: error_schema(),
    }
}

/// The words as a dotted name prefix: `["flows", "list"]` and
/// `["flows.list"]` are `flows.list`.
fn dotted(words: &[String]) -> String {
    words
        .iter()
        .flat_map(|w| w.split(['.', ' ']))
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(".")
}

/// Answers `teapot schema` for `infos`, the public commands.
///
/// # Errors
///
/// Exit 1 `unknown-command` when the words name no command or noun; the error
/// names the nearest commands.
pub fn answer(infos: &[CommandInfo], words: &[String]) -> Result<SchemaOutput, CommandError> {
    let name = dotted(words);
    if name.is_empty() {
        return Ok(SchemaOutput::Commands(infos.iter().map(brief).collect()));
    }
    if let Some(info) = infos.iter().find(|i| i.name() == name) {
        return Ok(SchemaOutput::One(Box::new(detail(info))));
    }
    let under: Vec<CommandBrief> = infos
        .iter()
        .filter(|i| i.name().starts_with(&format!("{name}.")))
        .map(brief)
        .collect();
    if !under.is_empty() {
        return Ok(SchemaOutput::Commands(under));
    }
    let nearest = infos
        .iter()
        .map(|i| (i.name(), edit_distance(&name, i.name())))
        .min_by_key(|(_, d)| *d)
        .filter(|(n, d)| *d <= 2.max(n.len() / 3))
        .map(|(n, _)| typed(n));
    let mut error = CommandError::usage(
        reason::UNKNOWN_COMMAND,
        format!("no command named {}", typed(&name)),
    );
    error = match nearest {
        Some(n) => error.with_fix(crate::registry::CommandLine::from_call_clean(format!(
            "teapot schema {n}"
        ))),
        None => error.with_fix("teapot schema"),
    };
    Err(error)
}

/// Levenshtein distance between two short names.
fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != *cb);
            cur.push((prev[j] + cost).min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

impl<C: Sync> Handler<C> for Schema {
    fn run(
        _ctx: &C,
        args: SchemaArgs,
    ) -> impl Future<Output = Result<Reply<SchemaOutput>, CommandError>> + Send {
        ready(
            all()
                .map_err(|e| CommandError::system(reason::INTERNAL, e.to_string()))
                .and_then(|infos| answer(&infos, &args.command))
                .map(|out| {
                    let next = match &out {
                        SchemaOutput::One(d) => Some(format!("teapot {} --help", d.command)),
                        SchemaOutput::Commands(_) => None,
                    };
                    let reply = Reply::new(out);
                    match next {
                        Some(command) => {
                            reply.next(crate::registry::CommandLine::from_call_clean(command))
                        }
                        None => reply,
                    }
                }),
        )
    }
}
