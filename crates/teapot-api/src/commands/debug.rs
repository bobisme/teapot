//! The hidden `debug` noun: sample commands for testing the CLI end to end.
//!
//! They exercise the whole path (clap tree, routing, output formats, errors,
//! exit codes, confirmation, streaming and the sibling-tool exit translation)
//! without an engine.
//!
//! Owner: bn-1qi. They are not part of [`super::all`] and the CLI hides them
//! from help. The `teapot` binary adds them in debug builds only
//! (`cfg(debug_assertions)`): `debug sibling` runs any program, so a release
//! binary must not have them. Their handlers are generic over the context, so any registry can
//! run them; they touch no project state.

use std::future::{Future, ready};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::registry::{
    ArgHint, Command, CommandError, CommandInfo, CommandSpec, Destructive, Example, Exit, Handler,
    Items, Redaction, Registry, RegistryError, Reply, StreamHandler, Streaming,
};

/// The descriptions of the debug commands.
///
/// # Errors
///
/// [`RegistryError`] if a declaration breaks a rule (a bug; tested).
pub fn all() -> Result<Vec<CommandInfo>, RegistryError> {
    Ok(vec![
        CommandInfo::of::<Echo>()?,
        CommandInfo::of_streaming::<Tail>()?,
        CommandInfo::of::<Sibling>()?,
    ])
}

/// Registers the debug commands' handlers in `registry`.
///
/// # Errors
///
/// [`RegistryError`] if a declaration breaks a rule or a name is taken.
pub fn register<C: Sync + 'static>(registry: &mut Registry<C>) -> Result<(), RegistryError> {
    registry.register::<Echo>()?;
    registry.register_streaming::<Tail>()?;
    registry.register::<Sibling>()
}

/// The error class `debug echo --fail` produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum FailAs {
    /// Exit 1.
    Usage,
    /// Exit 2.
    System,
    /// Exit 3: the result is still returned.
    Gate,
    /// Exit 4.
    Refused,
}

/// Arguments of `teapot debug echo`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct EchoArgs {
    /// Words to echo back, one record each.
    #[serde(default)]
    pub text: Vec<String>,
    /// Fail with this class of error instead of succeeding.
    #[serde(default)]
    pub fail: Option<FailAs>,
    /// Destructive level this call claims, 1 to 3.
    #[serde(default = "level_one")]
    pub level: u8,
    /// Show what would happen; claims level 1.
    #[serde(default)]
    pub dry_run: bool,
    /// Return the first word as one object instead of a list.
    #[serde(default)]
    pub one: bool,
}

const fn level_one() -> u8 {
    1
}

/// One echoed word.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Echoed {
    /// Position, from 1.
    pub id: u64,
    /// The word as given.
    pub text: String,
    /// Its length in bytes.
    pub bytes: usize,
}

fn echoed(text: &[String]) -> Vec<Echoed> {
    text.iter()
        .zip(1..)
        .map(|(t, id)| Echoed {
            id,
            text: t.clone(),
            bytes: t.len(),
        })
        .collect()
}

/// `teapot debug echo`: echoes its words as records.
#[derive(Debug)]
pub struct Echo;

impl Command for Echo {
    type Args = EchoArgs;
    type Output = Value;
    const SPEC: CommandSpec = CommandSpec::new("debug.echo", "Echo words back as records", "echoes")
        .about("Test scaffolding for the CLI front end. Changes nothing.")
        .destructive(Destructive::HumanOnly)
        .args(&[ArgHint::positional("text").value_name("WORD")])
        .examples(&[Example::new("Echo two words", "teapot debug echo hello world")])
        .workflow(&[
            Example::new("Echo as JSON", "teapot debug echo hello --json").output(
                r#"{"echoes":[{"bytes":5,"id":1,"text":"hello"}],"advice":[{"level":"info","type":"next","message":"teapot debug echo again","command":"teapot debug echo again"}]}"#,
            ),
            Example::new("Echo the suggested words", "teapot debug echo again"),
        ]);

    fn destructive(args: &EchoArgs) -> Destructive {
        if args.dry_run {
            Destructive::Reversible
        } else {
            Destructive::from_level(args.level).unwrap_or(Destructive::HumanOnly)
        }
    }
}

impl<C: Sync> Handler<C> for Echo {
    fn run(
        _ctx: &C,
        args: EchoArgs,
    ) -> impl Future<Output = Result<Reply<Value>, CommandError>> + Send {
        ready(echo(&args))
    }
}

fn echo(args: &EchoArgs) -> Result<Reply<Value>, CommandError> {
    let words = args.text.join(" ");
    let fix = "teapot debug echo hello";
    match args.fail {
        Some(FailAs::Usage) => {
            return Err(
                CommandError::usage("debug-usage", format!("bad words: {words}")).with_fix(fix),
            );
        }
        Some(FailAs::System) => {
            return Err(CommandError::system(
                "debug-system",
                format!("failed on: {words}"),
            ));
        }
        Some(FailAs::Refused) => {
            return Err(
                CommandError::refused("debug-refused", format!("refused: {words}")).with_fix(fix),
            );
        }
        Some(FailAs::Gate) | None => {}
    }
    let records = echoed(&args.text);
    let value = if args.one {
        records.first().map_or(
            Value::Null,
            |r| json!({"id": r.id, "text": r.text, "bytes": r.bytes}),
        )
    } else {
        serde_json::to_value(&records)
            .map_err(|e| CommandError::system(crate::registry::reason::INTERNAL, e.to_string()))?
    };
    let reply = Reply::new(value).next("teapot debug echo again");
    Ok(if args.fail == Some(FailAs::Gate) {
        reply.fail_gate("debug-gate", "the debug gate failed")
    } else {
        reply
    })
}

/// Arguments of `teapot debug tail`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct TailArgs {
    /// Words to stream, one item each.
    #[serde(default)]
    pub text: Vec<String>,
}

/// The summary after the stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TailSummary {
    /// How many items were sent.
    pub sent: usize,
}

/// `teapot debug tail`: streams its words as items.
#[derive(Debug)]
pub struct Tail;

impl Command for Tail {
    type Args = TailArgs;
    type Output = TailSummary;
    const SPEC: CommandSpec = CommandSpec::new("debug.tail", "Stream words back as items", "tail")
        .args(&[ArgHint::positional("text").value_name("WORD")])
        .examples(&[Example::new("Stream two items", "teapot debug tail a b")])
        .workflow(&[Example::new(
            "Stream as JSON Lines",
            "teapot debug tail a b --json",
        )]);
}

impl Streaming for Tail {
    type Item = Echoed;
}

impl<C: Sync> StreamHandler<C> for Tail {
    fn run(
        _ctx: &C,
        args: TailArgs,
        mut items: Items<'_, Echoed>,
    ) -> impl Future<Output = Result<Reply<TailSummary>, CommandError>> + Send {
        let mut sent = 0;
        for item in echoed(&args.text) {
            if items.send(&item).is_err() {
                break;
            }
            sent += 1;
        }
        ready(Ok(Reply::new(TailSummary { sent })))
    }
}

/// Arguments of `teapot debug sibling`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct SiblingArgs {
    /// The program standing in for hallpass or playpen, and its arguments.
    pub command: Vec<String>,
}

/// The sibling's verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SiblingResult {
    /// The program's own exit status.
    pub status: i32,
}

/// `teapot debug sibling -- <cmd…>`: runs a stand-in for hallpass or playpen
/// and reports its verdict in teapot's exit codes
/// ([`Exit::from_sibling_tool`]): its 2 ("refused") is teapot's 4.
///
/// Read-only in the registry's sense: it changes no teapot state. It runs what
/// the caller names, which the caller could run directly.
///
/// bn-rjsa0: like `teapot run --`, the program gets every descriptor teapot
/// was given; other programs teapot starts get only standard input, output
/// and error (`teapot_core::child::no_inherited_fds`).
#[derive(Debug)]
pub struct Sibling;

impl Command for Sibling {
    type Args = SiblingArgs;
    type Output = SiblingResult;
    const SPEC: CommandSpec = CommandSpec::new(
        "debug.sibling",
        "Run a stand-in for hallpass or playpen and translate its exit",
        "sibling",
    )
    .args(&[ArgHint::trailing("command")
        .redact(Redaction::Program)
        .value_name("CMD")])
    .examples(&[Example::new(
        "A refusing stand-in exits 4",
        "teapot debug sibling -- sh -c 'exit 2'",
    )])
    .workflow(&[Example::new(
        "Check the translation",
        "teapot debug sibling --json -- true",
    )]);
}

impl<C: Sync> Handler<C> for Sibling {
    fn run(
        _ctx: &C,
        args: SiblingArgs,
    ) -> impl Future<Output = Result<Reply<SiblingResult>, CommandError>> + Send {
        ready(sibling(&args))
    }
}

fn sibling(args: &SiblingArgs) -> Result<Reply<SiblingResult>, CommandError> {
    let Some((program, rest)) = args.command.split_first() else {
        return Err(
            CommandError::usage("missing-command", "name the program to run after --")
                .with_fix("teapot debug sibling -- true"),
        );
    };
    // bn-3mc2: a stand-in may be a teapot; it is no engine's child.
    // inherited-fds: the user's own program, which may need a descriptor
    // the user gave teapot; bn-rjsa0.
    let status = teapot_core::child::plain_child(std::process::Command::new(program).args(rest))
        .status()
        .map_err(|e| {
            CommandError::system(
                "sibling-not-started",
                format!("could not run {program}: {e}"),
            )
        })?;
    match Exit::from_sibling_tool(status.code()) {
        Exit::Success => Ok(Reply::new(SiblingResult { status: 0 })),
        Exit::Refused => Err(CommandError::refused(
            "sibling-refused",
            format!("{program} refused (its exit 2)"),
        )),
        _ => Err(CommandError::system(
            "sibling-failed",
            format!("{program} failed ({status})"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declarations_are_valid() {
        let infos = all().expect("valid");
        assert_eq!(infos.len(), 3);
        assert!(infos[1].is_streaming());
        let mut registry: Registry<()> = Registry::new();
        register(&mut registry).expect("registers");
    }

    #[test]
    fn level_follows_arguments() {
        let mut args = EchoArgs {
            level: 2,
            ..EchoArgs::default()
        };
        assert_eq!(Echo::destructive(&args), Destructive::Confirm);
        args.dry_run = true;
        assert_eq!(Echo::destructive(&args), Destructive::Reversible);
        args.dry_run = false;
        args.level = 9;
        assert_eq!(Echo::destructive(&args), Destructive::HumanOnly);
    }
}
