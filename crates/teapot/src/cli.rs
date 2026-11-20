//! clap commands generated from the registry (noun then verb); unknown commands
//! and flags suggest the nearest.
//!
//! Owner: bn-1qi.
//!
//! Nothing here knows any command. The tree is built from a list of
//! [`CommandInfo`]: each dotted name is a path of subcommands (`flows.list` is
//! `teapot flows list`), each [`ArgSpec`] one clap argument, and the summary,
//! examples and agent workflow are the help. Parsing gives back the command
//! and its arguments as the JSON object the registry takes.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;

use clap::builder::{PossibleValuesParser, TypedValueParser as _};
use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Map, Number, Value};
use teapot_api::registry::{
    ArgKind, ArgSpec, CommandError, CommandInfo, Destructive, Effect, Example, ValueHint,
    ValueType, reason,
};
use thiserror::Error;

use crate::globals::{self, Globals};

/// The one-line exit code summary used in help.
pub const EXIT_CODES: &str =
    "Exit codes: 0 ok, 1 usage error, 2 system error, 3 gate failed, 4 refused.";

/// A command list the CLI cannot turn into a clap tree. A programming error in
/// a declaration, caught by the tests.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BuildError {
    /// An argument with the name of a global flag.
    #[error("command {0}: argument {1} has the name of a global flag")]
    GlobalName(&'static str, String),
    /// A short flag clap keeps for itself.
    #[error("command {0}: short flag -{1} is reserved")]
    ReservedShort(&'static str, char),
    /// A command name that is also the path to other commands is fine; one
    /// listed twice is not.
    #[error("command {0} is listed twice")]
    Duplicate(&'static str),
}

/// Every command the CLI knows, and which ones are hidden from help.
#[derive(Debug, Clone)]
pub struct Catalog {
    commands: Vec<(CommandInfo, bool)>,
}

#[derive(Debug, Default)]
struct Node<'a> {
    info: Option<&'a CommandInfo>,
    hidden: bool,
    children: BTreeMap<&'static str, Self>,
}

impl Node<'_> {
    /// Hidden when every command under it is hidden.
    fn all_hidden(&self) -> bool {
        self.info.is_none_or(|_| self.hidden) && self.children.values().all(Node::all_hidden)
    }
}

impl Catalog {
    /// A catalog of public commands and hidden ones.
    ///
    /// # Errors
    ///
    /// [`BuildError`] if a name is listed twice or an argument collides with a
    /// global flag.
    pub fn new(public: Vec<CommandInfo>, hidden: Vec<CommandInfo>) -> Result<Self, BuildError> {
        let mut commands: Vec<(CommandInfo, bool)> = public
            .into_iter()
            .map(|i| (i, false))
            .chain(hidden.into_iter().map(|i| (i, true)))
            .collect();
        commands.sort_by_key(|(i, _)| i.name());
        for pair in commands.windows(2) {
            if pair[0].0.name() == pair[1].0.name() {
                return Err(BuildError::Duplicate(pair[0].0.name()));
            }
        }
        for (info, _) in &commands {
            for arg in info.args() {
                let taken = globals::IDS.contains(&arg.name.as_str())
                    || globals::IDS.iter().any(|g| g.replace('_', "-") == arg.long);
                if taken && !globals::SHARED.contains(&arg.name.as_str()) {
                    return Err(BuildError::GlobalName(info.name(), arg.name.clone()));
                }
                if let Some(c @ ('h' | 'V')) = arg.short {
                    return Err(BuildError::ReservedShort(info.name(), c));
                }
            }
        }
        Ok(Self { commands })
    }

    /// The public commands, by name.
    pub fn public(&self) -> impl Iterator<Item = &CommandInfo> {
        self.commands.iter().filter(|(_, h)| !h).map(|(i, _)| i)
    }

    /// One command by dotted name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&CommandInfo> {
        self.commands
            .iter()
            .map(|(i, _)| i)
            .find(|i| i.name() == name)
    }

    fn tree(&self) -> Node<'_> {
        let mut root = Node::default();
        for (info, hidden) in &self.commands {
            let mut node = &mut root;
            for segment in info.name().split('.') {
                node = node.children.entry(segment).or_default();
            }
            node.info = Some(info);
            node.hidden = *hidden;
        }
        root
    }

    /// The clap command tree, with the global flags.
    #[must_use]
    pub fn command(&self) -> Command {
        let root = Command::new("teapot")
            .version(env!("CARGO_PKG_VERSION"))
            .about("Intercepting proxy and web security testing from the terminal")
            .after_help(root_help())
            .subcommand_required(true)
            .arg_required_else_help(true);
        let root = globals::add(root);
        let tree = self.tree();
        root.subcommands(
            tree.children
                .iter()
                .map(|(segment, node)| build(segment, node)),
        )
    }

    /// Parses a command line.
    ///
    /// # Errors
    ///
    /// clap's error for anything it rejects (help and version included).
    pub fn parse(&self, args: &[OsString]) -> Result<Parsed<'_>, Box<clap::Error>> {
        let matches = self
            .command()
            .try_get_matches_from(args)
            .map_err(Box::new)?;
        let globals = Globals::from_matches(&matches);
        let mut path = Vec::new();
        let mut m = &matches;
        while let Some((name, sub)) = m.subcommand() {
            path.push(name.to_owned());
            m = sub;
        }
        let name = path.join(".");
        // clap only accepts paths that exist and requires a verb under a noun,
        // so the last node always has a command.
        let info = self.get(&name).ok_or_else(|| {
            Box::new(
                self.command()
                    .error(ErrorKind::InvalidSubcommand, format!("no command {name}")),
            )
        })?;
        Ok(Parsed {
            info,
            args: arguments(info, m),
            globals,
        })
    }

    /// Commands the user may have meant by `words` (the words of a command
    /// line), nearest first: a verb typed without its noun or before it, a
    /// verb under the wrong noun, and near spellings.
    #[must_use]
    pub fn suggest(&self, words: &[String]) -> Vec<String> {
        let tree = self.tree();
        let mut node = &tree;
        let mut path: Vec<&str> = Vec::new();
        let mut rest = words.iter().map(String::as_str);
        let unknown = loop {
            match rest.next() {
                None => return Vec::new(),
                Some(w) => match node.children.get_key_value(w) {
                    Some((segment, child)) => {
                        path.push(segment);
                        node = child;
                    }
                    None => break w,
                },
            }
        };
        let next = rest.next();
        let mut out: Vec<String> = Vec::new();
        let mut add = |s: String| {
            if !out.contains(&s) {
                out.push(s);
            }
        };
        // Verb and noun swapped: `teapot list flows`.
        if path.is_empty()
            && let Some((noun, n)) = next.and_then(|n| tree.children.get_key_value(n))
            && n.children.contains_key(unknown)
        {
            add(format!("teapot {noun} {unknown}"));
        }
        // The verb under another noun, or without its noun: `teapot hosts
        // tail`, `teapot tail`.
        for (noun_path, n) in nodes_at(&tree, path.len().max(1)) {
            if n.children.contains_key(unknown) {
                add(format!("teapot {} {unknown}", noun_path.join(" ")));
            }
        }
        // Near spellings among the siblings.
        let mut near: Vec<(usize, &str)> = node
            .children
            .keys()
            .map(|s| (distance(unknown, s), *s))
            .filter(|(d, s)| *d <= 2.max(s.len() / 3) && *d < s.len())
            .collect();
        near.sort_unstable();
        for (_, s) in near {
            let mut words: Vec<&str> = path.clone();
            words.push(s);
            add(format!("teapot {}", words.join(" ")));
        }
        out
    }

    /// The commands that declare argument `name`, for a fix pointing at them.
    pub fn taking(&self, name: &str) -> impl Iterator<Item = &CommandInfo> {
        self.public().filter(move |i| i.arg(name).is_some())
    }
}

/// Nodes at `depth`, with their paths (depth 0 is the root).
fn nodes_at<'t, 'a>(root: &'t Node<'a>, depth: usize) -> Vec<(Vec<&'static str>, &'t Node<'a>)> {
    let mut level = vec![(Vec::new(), root)];
    for _ in 0..depth {
        level = level
            .into_iter()
            .flat_map(|(path, node)| {
                node.children.iter().map(move |(s, n)| {
                    let mut p = path.clone();
                    p.push(*s);
                    (p, n)
                })
            })
            .collect();
    }
    level
}

/// Edit distance (Levenshtein) between two short words.
fn distance(a: &str, b: &str) -> usize {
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

/// A parsed command line.
#[derive(Debug)]
pub struct Parsed<'a> {
    /// The command.
    pub info: &'a CommandInfo,
    /// Its own arguments as the registry's JSON object (globals not yet
    /// applied; see [`Parsed::apply_globals`]).
    pub args: Value,
    /// The global flags.
    pub globals: Globals,
}

impl Parsed<'_> {
    /// Fills the command's arguments that share a global flag's name, and
    /// refuses globals the command cannot honour.
    ///
    /// # Errors
    ///
    /// Exit 1 for `--dry-run` on a mutating command without a dry run, and for
    /// an engine-start flag on a command that does not take it.
    pub fn apply_globals(&mut self, catalog: &Catalog) -> Result<(), CommandError> {
        let info = self.info;
        let words = info.spec().words();
        let g = &self.globals;
        let mut set: Vec<(&str, Value)> = Vec::new();
        if g.dry_run {
            set.push(("dry_run", Value::Bool(true)));
        }
        if !g.fields.is_empty() {
            set.push((
                "fields",
                Value::Array(g.fields.iter().cloned().map(Value::String).collect()),
            ));
        }
        if let Some(pass) = &g.pass {
            set.push(("pass", Value::String(pass.to_string_lossy().into_owned())));
        }
        if let Some(enforce) = g.enforce {
            set.push(("enforce", Value::Bool(enforce)));
        }
        if g.lock_policy {
            set.push(("lock_policy", Value::Bool(true)));
        }
        let Value::Object(args) = &mut self.args else {
            return Ok(());
        };
        for (name, value) in set {
            if info.arg(name).is_some() {
                args.insert(name.to_owned(), value);
                continue;
            }
            let flag = if name == "enforce" && value == Value::Bool(false) {
                "--no-enforce".to_owned()
            } else {
                format!("--{}", name.replace('_', "-"))
            };
            match name {
                "fields" => {}
                "dry_run" if info.spec().effect == Effect::ReadOnly => {}
                "dry_run" => {
                    return Err(CommandError::usage(
                        "dry-run-unsupported",
                        format!("teapot {words} has no dry run; run it without --dry-run"),
                    )
                    .with_fix(format!("teapot {words} --help")));
                }
                _ => {
                    // `proxy start` first: `browser` and `run` (bn-1a5)
                    // take these flags too but are not what to suggest.
                    let fix = catalog
                        .taking(name)
                        .min_by_key(|i| i.name() != teapot_api::commands::proxy::START)
                        .map_or_else(
                            || format!("teapot {words} --help"),
                            |i| format!("teapot {} {flag} ...", i.spec().words()),
                        );
                    return Err(CommandError::usage(
                        reason::UNKNOWN_ARGUMENT,
                        format!(
                            "{flag} applies when an engine starts; teapot {words} does not take it"
                        ),
                    )
                    .with_fix(fix));
                }
            }
        }
        Ok(())
    }
}

fn root_help() -> String {
    format!(
        "Run `teapot <command> --help` for arguments, examples and an agent workflow.\n\
         Output: pretty at a terminal, text otherwise; --json prints the JSON envelope\n\
         {{\"<key>\": ..., \"advice\": [...]}} on stdout, and errors as {{\"error\": ...}} on stderr.\n\
         {EXIT_CODES}"
    )
}

fn build(segment: &'static str, node: &Node<'_>) -> Command {
    let mut cmd = Command::new(segment).hide(node.all_hidden());
    if let Some(info) = node.info {
        let spec = info.spec();
        // No `long_about`: it would switch `--help` to clap's long layout.
        cmd = cmd.about(spec.summary).after_help(command_help(info));
        for arg in info.args() {
            if globals::SHARED.contains(&arg.name.as_str()) {
                continue;
            }
            if arg.trailing {
                cmd = cmd.trailing_var_arg(true);
            }
            cmd = cmd.arg(clap_arg(arg));
        }
    } else {
        let verbs: Vec<&str> = node
            .children
            .iter()
            .filter(|(_, n)| !n.all_hidden())
            .map(|(s, _)| *s)
            .collect();
        cmd = cmd
            .about(verbs.join(", "))
            .subcommand_required(true)
            .arg_required_else_help(true);
    }
    if !node.children.is_empty() {
        if node.info.is_some() {
            cmd = cmd.args_conflicts_with_subcommands(true);
        }
        cmd = cmd.subcommands(node.children.iter().map(|(s, n)| build(s, n)));
    }
    cmd
}

fn command_help(info: &CommandInfo) -> String {
    let spec = info.spec();
    let mut out = String::new();
    if !spec.about.is_empty() {
        out.push_str(spec.about);
        out.push_str("\n\n");
    }
    out.push_str("Examples:\n");
    push_examples(&mut out, spec.examples);
    out.push_str("\nAgent workflow:\n");
    push_examples(&mut out, spec.workflow);
    out.push('\n');
    out.push_str(match (spec.effect, spec.runs_offline()) {
        (Effect::ReadOnly, _) => "Read-only; runs without an engine when none is running.",
        (Effect::Mutating, true) => "Changes state; runs without an engine when none is running.",
        (Effect::Mutating, false) => "Changes state; needs a running engine.",
    });
    match spec.destructive {
        Destructive::Reversible => {}
        Destructive::Confirm => out.push_str(
            "\nDestructive (level 2): confirm with --yes when not at a terminal.",
        ),
        Destructive::HumanOnly => out.push_str(
            "\nUp to level 3 (human only): some uses need a typed confirmation at a terminal; no flag skips it.",
        ),
    }
    if info.is_streaming() {
        out.push_str("\nStreams one item per line (JSON Lines with --json), then the result.");
    }
    out.push('\n');
    out.push_str(EXIT_CODES);
    out
}

fn push_examples(out: &mut String, examples: &[Example]) {
    for (i, e) in examples.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let _ = writeln!(out, "  # {}", e.comment);
        let _ = writeln!(out, "  {}", e.command);
        if let Some(output) = e.output {
            for line in output.lines() {
                let _ = writeln!(out, "  {line}");
            }
        }
    }
}

fn clap_arg(spec: &ArgSpec) -> Arg {
    let mut help = spec.help.clone().unwrap_or_default();
    if let Some(default) = &spec.default {
        let shown = match default {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let empty = matches!(default, Value::Array(a) if a.is_empty())
            || matches!(default, Value::Bool(false));
        if !empty {
            let _ = write!(help, " [default: {shown}]");
        }
    }
    let mut arg = Arg::new(spec.name.clone())
        .help(help)
        .required(spec.required)
        .value_hint(value_hint(spec.hint));
    if spec.position.is_none() {
        arg = arg.long(spec.long.clone());
        if let Some(c) = spec.short {
            arg = arg.short(c);
        }
    }
    if spec.kind == ArgKind::Switch {
        return arg.action(ArgAction::SetTrue);
    }
    arg = arg.value_name(spec.value_name.clone());
    arg = match &spec.value {
        ValueType::Choice(choices) => {
            arg.value_parser(PossibleValuesParser::new(choices.clone()).map(Value::String))
        }
        ValueType::Integer => arg.value_parser(parse_integer),
        ValueType::Number => arg.value_parser(parse_number),
        ValueType::Boolean => arg.value_parser(parse_bool),
        ValueType::String => {
            arg.value_parser(clap::builder::StringValueParser::new().map(Value::String))
        }
    };
    match spec.kind {
        ArgKind::Repeated => {
            arg = arg.action(ArgAction::Append);
            if spec.position.is_some() {
                arg = arg.num_args(if spec.required { 1.. } else { 0.. });
            }
            if spec.trailing {
                arg = arg.allow_hyphen_values(true);
            }
            arg
        }
        ArgKind::Single | ArgKind::Switch => arg.action(ArgAction::Set),
    }
}

const fn value_hint(hint: ValueHint) -> clap::ValueHint {
    match hint {
        ValueHint::FilePath => clap::ValueHint::FilePath,
        ValueHint::DirPath => clap::ValueHint::DirPath,
        ValueHint::Url => clap::ValueHint::Url,
        ValueHint::Hostname => clap::ValueHint::Hostname,
        ValueHint::CommandName => clap::ValueHint::CommandWithArguments,
        ValueHint::Unknown => clap::ValueHint::Unknown,
    }
}

fn parse_integer(s: &str) -> Result<Value, String> {
    s.parse::<i64>()
        .map(Number::from)
        .or_else(|_| s.parse::<u64>().map(Number::from))
        .map(Value::Number)
        .map_err(|_| format!("{s:?} is not a whole number"))
}

fn parse_number(s: &str) -> Result<Value, String> {
    s.parse::<f64>()
        .ok()
        .and_then(Number::from_f64)
        .map(Value::Number)
        .ok_or_else(|| format!("{s:?} is not a number"))
}

fn parse_bool(s: &str) -> Result<Value, String> {
    match s {
        "true" => Ok(Value::Bool(true)),
        "false" => Ok(Value::Bool(false)),
        _ => Err(format!("{s:?} is not true or false")),
    }
}

/// The command's own arguments as a JSON object. Absent arguments are left
/// out, so the argument type's defaults apply.
fn arguments(info: &CommandInfo, m: &ArgMatches) -> Value {
    let mut map = Map::new();
    for spec in info.args() {
        if globals::SHARED.contains(&spec.name.as_str()) {
            continue;
        }
        let id = spec.name.as_str();
        let value = match spec.kind {
            ArgKind::Switch => m.get_flag(id).then_some(Value::Bool(true)),
            ArgKind::Single => m.get_one::<Value>(id).cloned(),
            ArgKind::Repeated => m
                .get_many::<Value>(id)
                .map(|v| Value::Array(v.cloned().collect())),
        };
        if let Some(value) = value {
            map.insert(spec.name.clone(), value);
        }
    }
    Value::Object(map)
}

/// A clap error as a teapot usage error: stable reason, one-line message,
/// and the fixing command.
#[must_use]
pub fn usage_error(err: &clap::Error, catalog: &Catalog, words: &[String]) -> CommandError {
    let kind = err.kind();
    let reason = match kind {
        ErrorKind::InvalidSubcommand => reason::UNKNOWN_COMMAND,
        ErrorKind::UnknownArgument => reason::UNKNOWN_ARGUMENT,
        ErrorKind::MissingSubcommand | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            "missing-command"
        }
        _ => reason::INVALID_ARGUMENTS,
    };
    let rendered = err.render().to_string();
    let first = rendered
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("invalid command line");
    let mut message = if kind == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
        "a command is needed here".to_owned()
    } else {
        first.strip_prefix("error: ").unwrap_or(first).to_owned()
    };
    let suggested = |ctx: ContextKind| match err.get(ctx) {
        Some(ContextValue::String(s)) => vec![s.clone()],
        Some(ContextValue::Strings(v)) => v.clone(),
        _ => Vec::new(),
    };
    let path = known_path(catalog, words);
    let mut args = suggested(ContextKind::SuggestedArg);
    if args.is_empty()
        && kind == ErrorKind::UnknownArgument
        && let Some(ContextValue::String(bad)) = err.get(ContextKind::InvalidArg)
    {
        args.extend(nearest_flag(catalog, &path, bad));
    }
    if !args.is_empty() {
        let _ = write!(message, "; did you mean {}?", args.join(" or "));
    }
    let mut fixes = Vec::new();
    if kind == ErrorKind::InvalidSubcommand {
        fixes = catalog.suggest(words);
        for s in suggested(ContextKind::SuggestedSubcommand) {
            let mut w = path.clone();
            w.push(s);
            fixes.push(format!("teapot {}", w.join(" ")));
        }
    }
    let fix = fixes.into_iter().next().map_or_else(
        || {
            let mut w = vec!["teapot".to_owned()];
            w.extend(path);
            w.push("--help".to_owned());
            w.join(" ")
        },
        |f| format!("{f} --help"),
    );
    CommandError::usage(reason, message).with_fix(fix)
}

/// The flag of the command at `path` (or a global flag) nearest to `bad`.
fn nearest_flag(catalog: &Catalog, path: &[String], bad: &str) -> Option<String> {
    let bad = bad.split('=').next().unwrap_or(bad).trim_start_matches('-');
    let command = catalog.get(&path.join("."));
    let longs = command
        .into_iter()
        .flat_map(|i| {
            i.args()
                .iter()
                .filter(|a| a.position.is_none())
                .map(|a| a.long.clone())
        })
        .chain(globals::IDS.iter().map(|g| g.replace('_', "-")));
    longs
        .map(|l| (distance(bad, &l), l))
        .filter(|(d, l)| *d <= 2.max(l.len() / 3) && *d < l.len())
        .min()
        .map(|(_, l)| format!("--{l}"))
}

/// A read-only command's help with the "Global options" block cut to one
/// line, for the commands the engine-start, `--yes` and `--dry-run` flags do
/// not touch (the `flows` readers). Other help is returned as it is.
#[must_use]
pub fn compact_globals(catalog: &Catalog, words: &[String], help: String) -> String {
    let path = known_path(catalog, words).join(".");
    let compact = catalog.get(&path).is_some_and(|info| {
        info.spec().effect == Effect::ReadOnly
            && info.name().starts_with("flows.")
            && info.arg("pass").is_none()
    });
    let marker = format!("{}:\n", globals::HEADING);
    let Some(start) = help.find(&marker) else {
        return help;
    };
    if !compact {
        return help;
    }
    let end = help[start..]
        .find("\n\n")
        .map_or(help.len(), |at| start + at);
    format!(
        "{}Global options: --project, --format/--json, --fields, --raw, --quiet and --no-color apply; the engine flags (--pass, --enforce, --lock-policy), --yes and --dry-run do not (see `teapot --help`).{}",
        &help[..start],
        &help[end..]
    )
}

/// The leading words that name commands in the catalog.
fn known_path(catalog: &Catalog, words: &[String]) -> Vec<String> {
    let tree = catalog.tree();
    let mut node = &tree;
    let mut path = Vec::new();
    for w in words {
        match node.children.get_key_value(w.as_str()) {
            Some((s, n)) => {
                path.push((*s).to_owned());
                node = n;
            }
            None => break,
        }
    }
    path
}

/// The words of a command line that may name commands: everything that is not
/// a flag or a global flag's value, up to `--`.
#[must_use]
pub fn words(args: &[OsString]) -> Vec<String> {
    let mut out = Vec::new();
    let mut iter = args
        .iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned());
    while let Some(w) = iter.next() {
        if w == "--" {
            break;
        }
        if matches!(w.as_str(), "--project" | "--pass" | "--format" | "--fields") {
            iter.next();
            continue;
        }
        if !w.starts_with('-') {
            out.push(w);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use teapot_api::commands::debug;

    use super::*;

    fn catalog() -> Catalog {
        Catalog::new(
            teapot_api::commands::all().expect("valid"),
            debug::all().expect("valid"),
        )
        .expect("builds")
    }

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn tree_passes_clap_debug_asserts() {
        catalog().command().debug_assert();
    }

    /// Holds for every command a bone adds to `teapot_api::commands::ALL`.
    #[test]
    fn every_command_help_has_an_example_a_workflow_and_json() {
        let c = catalog();
        let names: Vec<&str> = c.commands.iter().map(|(i, _)| i.name()).collect();
        assert_ne!(names.len(), 0);
        for name in names {
            let mut cmd = c.command();
            let mut node = &mut cmd;
            for segment in name.split('.') {
                node = node
                    .find_subcommand_mut(segment)
                    .expect("subcommand exists");
            }
            let help = node.render_help().to_string();
            assert!(help.contains("Examples:\n  # "), "{name}: {help}");
            assert!(help.contains("\nAgent workflow:\n"), "{name}");
            assert!(help.contains("--json"), "{name}");
            assert!(help.contains("Exit codes: 0 ok"), "{name}");
        }
    }

    #[test]
    fn arguments_become_the_registry_object() {
        let c = catalog();
        let p = c
            .parse(&os(&[
                "teapot", "debug", "echo", "a", "b", "--fail", "gate", "--level", "2", "--one",
            ]))
            .expect("parses");
        assert_eq!(p.info.name(), "debug.echo");
        assert_eq!(
            p.args,
            json!({"text": ["a", "b"], "fail": "gate", "level": 2, "one": true})
        );
    }

    #[test]
    fn absent_arguments_are_left_out() {
        let c = catalog();
        let p = c.parse(&os(&["teapot", "debug", "echo"])).expect("parses");
        assert_eq!(p.args, json!({}));
    }

    #[test]
    fn dry_run_maps_onto_the_argument() {
        let c = catalog();
        let mut p = c
            .parse(&os(&["teapot", "debug", "echo", "x", "--dry-run"]))
            .expect("parses");
        p.apply_globals(&c).expect("applies");
        assert_eq!(p.args["dry_run"], json!(true));
    }

    #[test]
    fn engine_start_flags_are_refused_where_not_taken() {
        let c = catalog();
        let mut p = c
            .parse(&os(&["teapot", "debug", "echo", "--pass", "p.toml"]))
            .expect("parses");
        let err = p.apply_globals(&c).expect_err("refused");
        assert_eq!(err.reason(), reason::UNKNOWN_ARGUMENT);
        // bn-6vy: the fix names the command that takes it.
        assert_eq!(err.fix(), Some("teapot proxy start --pass ..."));
    }

    #[test]
    fn trailing_takes_hyphen_words() {
        let c = catalog();
        let p = c
            .parse(&os(&[
                "teapot", "debug", "sibling", "--", "sh", "-c", "exit 2",
            ]))
            .expect("parses");
        assert_eq!(p.args, json!({"command": ["sh", "-c", "exit 2"]}));
    }

    #[test]
    fn invalid_values_are_clap_errors() {
        let c = catalog();
        let err = c
            .parse(&os(&["teapot", "debug", "echo", "--level", "two"]))
            .expect_err("rejected");
        assert_eq!(err.kind(), ErrorKind::ValueValidation);
        let err = c
            .parse(&os(&["teapot", "debug", "echo", "--fail", "nope"]))
            .expect_err("rejected");
        assert_eq!(err.kind(), ErrorKind::InvalidValue);
    }

    #[test]
    fn suggestions_for_nouns_and_verbs() {
        let c = catalog();
        let w = |s: &[&str]| s.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert_eq!(c.suggest(&w(&["echo", "debug"])), ["teapot debug echo"]);
        assert_eq!(c.suggest(&w(&["echo"])), ["teapot debug echo"]);
        assert_eq!(c.suggest(&w(&["debug", "ecko"])), ["teapot debug echo"]);
        assert_eq!(c.suggest(&w(&["debgu", "echo"])), ["teapot debug"]);
        assert_eq!(c.suggest(&w(&["debug", "echo", "x"])), Vec::<String>::new());
    }

    #[test]
    fn unknown_command_error_has_a_fix() {
        let c = catalog();
        let args = os(&["teapot", "debug", "ecko"]);
        let err = c.parse(&args).expect_err("unknown");
        let e = usage_error(&err, &c, &words(&args));
        assert_eq!(e.reason(), reason::UNKNOWN_COMMAND);
        assert_eq!(e.fix(), Some("teapot debug echo --help"));
        let args = os(&["teapot", "debug", "echo", "--levle", "2"]);
        let err = c.parse(&args).expect_err("unknown flag");
        let e = usage_error(&err, &c, &words(&args));
        assert_eq!(e.reason(), reason::UNKNOWN_ARGUMENT);
        assert!(
            e.message().contains("did you mean --level"),
            "{}",
            e.message()
        );
        assert_eq!(e.fix(), Some("teapot debug echo --help"));
    }

    #[test]
    fn global_name_collisions_are_refused() {
        use schemars::JsonSchema;
        use serde::{Deserialize, Serialize};
        use teapot_api::registry::{Command, CommandSpec, Example};

        #[derive(Serialize, Deserialize, JsonSchema)]
        struct A {
            #[serde(default)]
            quiet: bool,
        }
        struct K;
        impl Command for K {
            type Args = A;
            type Output = ();
            const SPEC: CommandSpec = CommandSpec::new("x.y", "X", "x")
                .examples(&[Example::new("x", "teapot x y")])
                .workflow(&[Example::new("x", "teapot x y")]);
        }
        let info = CommandInfo::of::<K>().expect("valid");
        assert_eq!(
            Catalog::new(vec![info], vec![]).expect_err("collides"),
            BuildError::GlobalName("x.y", "quiet".into())
        );
    }
}
