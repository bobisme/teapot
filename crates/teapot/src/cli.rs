//! clap commands generated from the registry (noun then verb); unknown commands
//! and flags suggest the nearest.
//!
//! Owner: bn-1qi.
//!
//! Nothing here knows any command. The tree is built from a list of
//! [`CommandInfo`]: each dotted name is a path of subcommands (`flows.list` is
//! `teapot flows list`), each [`ArgSpec`] one clap argument, and the summary,
//! examples and agent workflow are the help. clap answers `--help` and
//! `--version` and words the usage errors; a line it accepts is then parsed
//! by the grammar the TUI's `:` line uses too (`teapot_api::registry::argv`,
//! bn-2c0y), which gives the command, its arguments as the JSON object the
//! registry takes, and the global flags.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use teapot_api::registry::{ArgClass, CommandLine};

use clap::builder::{PossibleValuesParser, TypedValueParser as _};
use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{Arg, ArgAction, Command};
use serde_json::Value;
use teapot_api::registry::argv::{self, GlobalFlags, LineErrorKind, Word};
use teapot_api::registry::{
    ArgKind, ArgSpec, CommandError, CommandInfo, Destructive, Effect, Example, ValueHint,
    ValueType, reason,
};

use crate::globals::{self, Globals};
use teapot_tui::render_backend::cols::display_cols;

/// A command list the CLI cannot turn into a clap tree (the grammar's
/// [`argv::CatalogError`]).
pub use teapot_api::registry::argv::CatalogError as BuildError;

/// The one-line exit code summary used in help.
pub const EXIT_CODES: &str =
    "Exit codes: 0 ok, 1 usage error, 2 system error, 3 gate failed, 4 refused.";

/// Every command the CLI knows, and which ones are hidden from help.
#[derive(Debug, Clone)]
pub struct Catalog {
    grammar: argv::Catalog,
    /// bn-3383k: the clap tree, built by the first [`Catalog::parse`] and
    /// reused by every later one. Building it (every command's help text,
    /// then clap's own build and its debug asserts) cost ~170 ms in a debug
    /// build, and a test that parses a thousand lines paid it a thousand
    /// times. clap documents `try_get_matches_from_mut` for reuse.
    tree: Arc<OnceLock<Mutex<Command>>>,
    /// bn-237vt: the same tree without the per-command help prose. Writing
    /// every command's help (wrapping hundreds of paragraphs) was most of a
    /// process start, and only `--help` and errors print it. [`Catalog::parse`]
    /// parses on this one and falls back to `tree` for help and errors.
    lean: Arc<OnceLock<Mutex<Command>>>,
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
        Ok(Self {
            grammar: argv::Catalog::new(public, hidden)?,
            tree: Arc::default(),
            lean: Arc::default(),
        })
    }

    /// bn-6keo: this catalog with `extra` public commands added (the running
    /// engine's script commands).
    ///
    /// # Errors
    ///
    /// [`BuildError`] as for [`Catalog::new`] (a name listed twice).
    pub fn with(&self, extra: Vec<CommandInfo>) -> Result<Self, BuildError> {
        let mut public = Vec::new();
        let mut hidden = Vec::new();
        for (info, is_hidden) in self.grammar.entries() {
            if is_hidden {
                hidden.push(info.clone());
            } else {
                public.push(info.clone());
            }
        }
        public.extend(extra);
        Self::new(public, hidden)
    }

    /// bn-6keo: whether `word` is a command or the first word of one, hidden
    /// commands included.
    #[must_use]
    pub fn knows(&self, word: &str) -> bool {
        self.grammar.entries().any(|(info, _)| {
            info.name() == word
                || info
                    .name()
                    .strip_prefix(word)
                    .is_some_and(|rest| rest.starts_with('.'))
        })
    }

    /// The public commands, by name.
    pub fn public(&self) -> impl Iterator<Item = &CommandInfo> {
        self.grammar.public()
    }

    /// One command by dotted name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&CommandInfo> {
        self.grammar.get(name)
    }

    fn tree(&self) -> Node<'_> {
        let mut root = Node::default();
        for (info, hidden) in self.grammar.entries() {
            let mut node = &mut root;
            for segment in info.name().split('.') {
                node = node.children.entry(segment).or_default();
            }
            node.info = Some(info);
            node.hidden = hidden;
        }
        root
    }

    /// The clap command tree, with the global flags.
    #[must_use]
    pub fn command(&self) -> Command {
        self.command_with(true)
    }

    /// [`Catalog::command`], with each command's help prose only when `help`.
    fn command_with(&self, help: bool) -> Command {
        let root = Command::new("teapot")
            .version(env!("CARGO_PKG_VERSION"))
            .about("Intercepting proxy and web security testing from the terminal")
            .override_usage("teapot [OPTIONS] <COMMAND>\n       teapot [--project <DIR>]")
            .before_help(
                "In a terminal, open the UI with `teapot` or `teapot --project <DIR>`.\n\
                 Run `teapot demo` for a guided tour with a local practice app.",
            )
            .after_help(if help { root_help() } else { String::new() })
            .max_term_width(PROSE_WIDTH)
            .subcommand_required(true)
            .arg_required_else_help(true);
        let root = globals::add(root);
        let tree = self.tree();
        // bn-gwy8, bn-a4rr: `oob serve` and `oob client` are front-end
        // commands like `engine pipe` (`oob::wanted`); they join the
        // registry's `oob` noun for help.
        let mut commands: Vec<Command> = tree
            .children
            .iter()
            .map(|(segment, node)| build(segment, node, help))
            .map(|cmd| {
                if cmd.get_name() == crate::oob::NOUN {
                    crate::oob::merged(&cmd)
                } else {
                    cmd
                }
            })
            .collect();
        // bn-3czy: `engine pipe` is a front-end command, run before this
        // tree parses anything (`engine_pipe::wanted`); listed for help.
        commands.push(crate::engine_pipe::command());
        commands.sort_by(|a, b| a.get_name().cmp(b.get_name()));
        root.subcommands(commands)
    }

    /// Parses a command line (`args[0]` is the program): clap checks it,
    /// then the shared grammar reads it.
    ///
    /// # Errors
    ///
    /// clap's error for anything it rejects (help and version included).
    pub fn parse(&self, args: &[OsString]) -> Result<Parsed<'_>, Box<clap::Error>> {
        // A panic in an earlier parse already failed that caller.
        let lean = self
            .lean
            .get_or_init(|| Mutex::new(self.command_with(false)));
        let lean_result = {
            let mut command = lean.lock().unwrap_or_else(PoisonError::into_inner);
            self.parse_in(&mut command, args)
        };
        // The version text does not depend on the help prose.
        if lean_result
            .as_ref()
            .map_or_else(|e| e.kind() == ErrorKind::DisplayVersion, |_| true)
        {
            return lean_result;
        }
        // Help and every error print from the full tree (the lean one has no
        // help prose to show), so what they print is the same as before.
        let tree = self.tree.get_or_init(|| Mutex::new(self.command()));
        let mut command = tree.lock().unwrap_or_else(PoisonError::into_inner);
        self.parse_in(&mut command, args)
    }

    fn parse_in(
        &self,
        command: &mut Command,
        args: &[OsString],
    ) -> Result<Parsed<'_>, Box<clap::Error>> {
        let matches = command.try_get_matches_from_mut(args).map_err(Box::new)?;
        let words: Vec<String> = args
            .iter()
            .skip(1)
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let words = Word::from_args(&words);
        let line_len = words.last().map_or(0, |w| w.span.end);
        // clap and the grammar read the same declarations; a line one takes
        // and the other refuses is a bug the example tests look for.
        let parsed = self
            .grammar
            .parse(&words, line_len)
            .map_err(|e| Box::new(command.error(ErrorKind::ValueValidation, e.to_string())))?;
        // A path need not be UTF-8: `--project` is taken as clap read it.
        let project = matches.get_one::<PathBuf>("project").cloned();
        Ok(Parsed {
            info: parsed.info,
            args: parsed.args,
            globals: Globals::from_flags(&parsed.globals, project),
            flags: parsed.globals,
        })
    }

    /// Commands the user may have meant by `words` (the words of a command
    /// line), nearest first, as `teapot ...` lines: a verb typed without its
    /// noun or before it, a verb under the wrong noun, and near spellings.
    #[must_use]
    pub fn suggest(&self, words: &[String]) -> Vec<String> {
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        self.grammar
            .suggest(&words)
            .into_iter()
            .map(|s| format!("teapot {s}"))
            .collect()
    }

    /// The commands that declare argument `name`, for a fix pointing at them.
    pub fn taking(&self, name: &str) -> impl Iterator<Item = &CommandInfo> {
        self.grammar.taking(name)
    }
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
    /// The global flags as the grammar read them.
    flags: GlobalFlags,
}

impl Parsed<'_> {
    /// Fills the command's arguments that share a global flag's name, and
    /// refuses globals the command cannot honour
    /// ([`argv::apply_globals`]).
    ///
    /// # Errors
    ///
    /// Exit 1 for `--dry-run` on a mutating command without a dry run, and for
    /// an engine-start flag on a command that does not take it.
    pub fn apply_globals(&mut self, catalog: &Catalog) -> Result<(), CommandError> {
        let words = self.info.spec().words();
        let Err(e) = argv::apply_globals(self.info, &mut self.args, &self.flags) else {
            return Ok(());
        };
        Err(match e.kind {
            LineErrorKind::NoDryRun(_) => CommandError::usage(
                "dry-run-unsupported",
                format!("teapot {words} has no dry run; run it without --dry-run"),
            )
            .with_fix(CommandLine::for_command(&words).with_tail("--help")),
            LineErrorKind::EngineFlag { flag, arg, .. } => {
                // `proxy start` first: `browser` and `run` (bn-1a5) take
                // these flags too but are not what to suggest.
                let fix = catalog
                    .taking(arg)
                    .min_by_key(|i| i.name() != teapot_api::commands::proxy::START)
                    .map_or_else(
                        || CommandLine::for_command(&words).with_tail("--help"),
                        |i| {
                            CommandLine::for_command(&i.spec().words())
                                .with_tail_classed("{}", &[(ArgClass::Filter, &flag)])
                                .with_tail("...")
                        },
                    );
                CommandError::usage(
                    reason::UNKNOWN_ARGUMENT,
                    format!(
                        "{flag} applies when an engine starts; teapot {words} does not take it"
                    ),
                )
                .with_fix(fix)
            }
            _ => CommandError::usage(reason::INVALID_ARGUMENTS, e.to_string())
                .with_fix(CommandLine::for_command(&words).with_tail("--help")),
        })
    }
}

/// `text` with each line wrapped to [`PROSE_WIDTH`] (bn-jq0v).
fn wrapped(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        for piece in wrap_words(line, PROSE_WIDTH) {
            out.push_str(&piece);
            out.push('\n');
        }
    }
    out.trim_end_matches('\n').to_owned()
}

fn root_help() -> String {
    wrapped(&format!(
        "Run `teapot <command> --help` for arguments, examples and an agent workflow.\n\
         Output: pretty at a terminal, text otherwise; --json prints the JSON envelope\n\
         {{\"<key>\": ..., \"advice\": [...]}} on stdout, and errors as {{\"error\": ...}} on stderr.\n\
         {EXIT_CODES}"
    ))
}

fn build(segment: &'static str, node: &Node<'_>, help: bool) -> Command {
    let mut cmd = Command::new(segment).hide(node.all_hidden());
    if let Some(info) = node.info {
        let spec = info.spec();
        // No `long_about`: it would switch `--help` to clap's long layout.
        cmd = cmd.about(spec.summary);
        if help {
            cmd = cmd.after_help(command_help(info));
        }
        for arg in info.cli_args() {
            if argv::SHARED.contains(&arg.name.as_str()) {
                continue;
            }
            if arg.trailing {
                cmd = cmd.trailing_var_arg(true);
            }
            cmd = cmd.arg(clap_arg(arg));
            if arg.also_flag {
                cmd = cmd.arg(also_flag_arg(arg));
            }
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
        cmd = cmd.subcommands(node.children.iter().map(|(s, n)| build(s, n, help)));
    }
    cmd
}

fn command_help(info: &CommandInfo) -> String {
    let spec = info.spec();
    let mut out = String::new();
    if !spec.about.is_empty() {
        out.push_str(&prose(spec.about));
        out.push('\n');
    }
    out.push_str("Examples:\n");
    push_examples(&mut out, spec.examples);
    out.push_str("\nAgent workflow:\n");
    push_examples(&mut out, spec.workflow);
    out.push('\n');
    let mut tail = String::from(effect_line(info));
    match spec.destructive {
        Destructive::Reversible => {}
        Destructive::Confirm => tail.push_str(
            "\nDestructive (level 2): confirm with --yes when not at a terminal.",
        ),
        Destructive::HumanOnly => tail.push_str(
            "\nUp to level 3 (human only): some uses need a typed confirmation at a terminal; no flag skips it.",
        ),
    }
    if info.is_streaming() {
        if spec.json_only_items {
            tail.push_str("\nJSON output streams one item per line, then the result. Text and pretty show the final result.");
        } else {
            tail.push_str("\nStreams one item per line (JSON Lines with --json), then the result.");
        }
    }
    out.push_str(&wrapped(&tail));
    out.push('\n');
    out.push_str(EXIT_CODES);
    out
}

/// The column help prose is wrapped to.
const PROSE_WIDTH: usize = 80;
/// bn-2ru6: a paragraph of help prose longer than this is split at sentence
/// ends into paragraphs of about [`PARAGRAPH_TARGET`] characters (a size
/// budget counted in characters, not a column width).
const PARAGRAPH_MAX: usize = 400;
/// The length a split paragraph grows to before the next one starts.
const PARAGRAPH_TARGET: usize = 320;

/// bn-2ru6: a command's longer description laid out for `--help`: each
/// paragraph that is one long line is split into short paragraphs at
/// sentence ends and wrapped to [`PROSE_WIDTH`]; a paragraph already laid
/// out on several lines (a list) keeps its lines, each wrapped under its own
/// indent. Words are never cut, so a long command or URL stays whole. Every
/// line ends with a newline; paragraphs are separated by a blank line.
fn prose(about: &str) -> String {
    let mut paragraphs: Vec<String> = Vec::new();
    for paragraph in about.split("\n\n").map(str::trim_end) {
        if paragraph.trim().is_empty() {
            continue;
        }
        if paragraph.contains('\n') {
            let mut lines = String::new();
            for line in paragraph.lines() {
                let indent = line.len() - line.trim_start().len();
                let bullet = line.trim_start().starts_with("- ");
                let hang = if bullet { indent + 2 } else { indent };
                // A long line of prose (not a list item) is split like a
                // paragraph of its own.
                let pieces = if bullet || indent > 0 {
                    vec![line.trim_start().to_owned()]
                } else {
                    sentence_groups(line)
                };
                for (n, piece) in pieces.iter().enumerate() {
                    if n > 0 {
                        lines.push('\n');
                    }
                    for (i, wrapped) in wrap_words(piece, PROSE_WIDTH - indent).iter().enumerate() {
                        let pad = if i == 0 { indent } else { hang };
                        lines.push_str(&" ".repeat(pad));
                        lines.push_str(wrapped);
                        lines.push('\n');
                    }
                }
            }
            paragraphs.push(lines);
            continue;
        }
        for chunk in sentence_groups(paragraph) {
            let mut lines = String::new();
            for line in wrap_words(&chunk, PROSE_WIDTH) {
                lines.push_str(&line);
                lines.push('\n');
            }
            paragraphs.push(lines);
        }
    }
    paragraphs.join("\n")
}

/// `paragraph` as one piece when it is short, else its sentences grouped
/// into pieces of about [`PARAGRAPH_TARGET`] characters.
fn sentence_groups(paragraph: &str) -> Vec<String> {
    if paragraph.chars().count() <= PARAGRAPH_MAX {
        return vec![paragraph.to_owned()];
    }
    let mut groups: Vec<String> = Vec::new();
    let mut current = String::new();
    for sentence in sentences(paragraph) {
        if !current.is_empty()
            && current.chars().count() + 1 + sentence.chars().count() > PARAGRAPH_TARGET
        {
            groups.push(std::mem::take(&mut current));
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(sentence);
    }
    if !current.is_empty() {
        groups.push(current);
    }
    groups
}

/// The sentences of `text`: split after `.`, `?` or `!` followed by a space
/// and a capital letter, a digit, a backtick or `--`, outside parentheses and
/// code spans, and not after an abbreviation such as `e.g.`.
fn sentences(text: &str) -> Vec<&str> {
    const ABBREVIATIONS: &[&str] = &["e.g.", "i.e.", "etc.", "vs.", "cf."];
    let bytes = text.as_bytes();
    let (mut depth, mut code, mut start) = (0_usize, false, 0);
    let mut out = Vec::new();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'`' => code = !code,
            b'(' if !code => depth += 1,
            b')' if !code => depth = depth.saturating_sub(1),
            b'.' | b'?' | b'!' if !code && depth == 0 => {
                let rest = &text[i + 1..];
                let Some(next) = rest.strip_prefix(' ') else {
                    continue;
                };
                let starts = next
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '`')
                    || next.starts_with("--");
                let word = text[start..=i].rsplit(' ').next().unwrap_or_default();
                if starts && !ABBREVIATIONS.contains(&word) {
                    out.push(text[start..=i].trim());
                    start = i + 2;
                }
            }
            _ => {}
        }
    }
    if start < text.len() {
        out.push(text[start..].trim());
    }
    out.retain(|s| !s.is_empty());
    out
}

/// `text` broken at spaces into lines of at most `width` characters; a word
/// longer than that is a line of its own, whole. A code span (`` `a  b` ``)
/// is one word, so it is never broken.
fn wrap_words(text: &str, width: usize) -> Vec<String> {
    let mut words: Vec<&str> = Vec::new();
    let (mut start, mut code) = (0, false);
    for (i, c) in text.char_indices() {
        match c {
            '`' => code = !code,
            ' ' if !code => {
                if i > start {
                    words.push(&text[start..i]);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < text.len() {
        words.push(&text[start..]);
    }
    let mut lines = Vec::new();
    let mut line = String::new();
    // bn-237vt: the columns of `line`, kept as words join it. Measuring the
    // whole line for every word was quadratic, and in a debug build (the
    // width code inlines into this crate) it was most of a process start.
    let mut line_cols = 0;
    for word in words {
        let cols = display_cols(word);
        if !line.is_empty() && line_cols + 1 + cols > width {
            lines.push(std::mem::take(&mut line));
        }
        if line.is_empty() {
            line_cols = cols;
        } else {
            line.push(' ');
            line_cols += 1 + cols;
        }
        line.push_str(word);
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

/// The help's line on what the command changes and whether it needs an
/// engine, as `route::select` routes it: `proxy start` starts the engine,
/// and `browser` and `run` start one for themselves when none runs
/// (bn-3akz).
fn effect_line(info: &CommandInfo) -> &'static str {
    let spec = info.spec();
    if info.name() == teapot_api::commands::proxy::START {
        return "Changes state; starts the engine, so none needs to be running.";
    }
    if crate::route::starts_engine(info.name()) {
        return "Changes state; uses the running engine, or starts one for this command and stops it after.";
    }
    // bn-6keo: a script command exists only in the engine that loaded it.
    if info.is_dynamic() {
        return match spec.effect {
            Effect::ReadOnly => {
                "Script command, declared read-only; runs in the engine that loaded its script."
            }
            Effect::Mutating => {
                "Script command; changes state (audited); runs in the engine that loaded its script."
            }
        };
    }
    // bn-gg3q: from `runs_offline`, which `route::select` decides by, so
    // the help cannot say a command runs offline when it is refused there.
    match (spec.effect, spec.runs_offline()) {
        (Effect::ReadOnly, true) => "Read-only; runs without an engine when none is running.",
        (Effect::ReadOnly, false) => "Read-only; needs a running engine.",
        (Effect::Mutating, true) => "Changes state; runs without an engine when none is running.",
        (Effect::Mutating, false) => "Changes state; needs a running engine.",
    }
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
        // The grammar's own typing, so clap refuses what it would.
        ValueType::Integer | ValueType::Number | ValueType::Boolean => {
            let spec = spec.clone();
            arg.value_parser(move |s: &str| argv::typed(&spec, s))
        }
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

/// bn-2nvu: the flag form of a positional argument declared `also_flag`
/// (`--filter <FILTER>`). clap only checks the line; the shared grammar adds
/// both forms' values to the one argument.
fn also_flag_arg(spec: &ArgSpec) -> Arg {
    Arg::new(format!("{}--flag", spec.name))
        .long(spec.long.clone())
        .value_name(spec.value_name.clone())
        .help(format!(
            "The same as the {} words; may be given more than once.",
            spec.value_name
        ))
        .value_hint(value_hint(spec.hint))
        .action(ArgAction::Append)
        .num_args(1)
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
    let suggested = |ctx: ContextKind| match err.get(ctx) {
        Some(ContextValue::String(s)) => vec![s.clone()],
        Some(ContextValue::Strings(v)) => v.clone(),
        _ => Vec::new(),
    };
    let path = known_path(catalog, words);
    // bn-2vt5: the arguments left out, as clap shows them (`<KEY>`,
    // `--name <NAME>`) and by name.
    let left_out = if kind == ErrorKind::MissingRequiredArgument {
        suggested(ContextKind::InvalidArg)
    } else {
        Vec::new()
    };
    let missing: Vec<String> = left_out
        .iter()
        .map(|shown| missing_name(catalog.get(&path.join(".")), shown))
        .collect();
    let mut message = if kind == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
        "a command is needed here".to_owned()
    } else if !left_out.is_empty() {
        let noun = if left_out.len() == 1 {
            "argument"
        } else {
            "arguments"
        };
        format!("missing required {noun} {}", left_out.join(", "))
    } else {
        first.strip_prefix("error: ").unwrap_or(first).to_owned()
    };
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
    // The words of the command to look at: the nearest command's, or the
    // path as far as it is a command (names from the catalog, never values).
    let words = fixes.into_iter().next().map_or_else(
        || path.join(" "),
        |f| f.strip_prefix("teapot ").unwrap_or(&f).to_owned(),
    );
    CommandError::usage(reason, message)
        .with_missing(missing)
        .with_fix(CommandLine::for_command(&words).with_tail("--help"))
}

/// The name (as `teapot schema` gives it) of the argument clap shows as
/// `shown` in a missing-argument error: `<KEY>` or `<FLOW>...` for a
/// positional, `--name <NAME>` for a flag. `shown` without its marks when
/// no argument matches.
fn missing_name(info: Option<&CommandInfo>, shown: &str) -> String {
    let found = info.and_then(|info| {
        let flag = shown
            .strip_prefix("--")
            .map(|f| f.split([' ', '=']).next().unwrap_or(f));
        let value_name = shown
            .trim_end_matches("...")
            .trim_start_matches(['<', '['])
            .trim_end_matches(['>', ']']);
        info.cli_args().find(|a| {
            flag.map_or_else(
                || a.position.is_some() && a.value_name == value_name,
                |long| a.position.is_none() && a.long == long,
            )
        })
    });
    found.map_or_else(
        || {
            shown
                .trim_matches(|c: char| !c.is_alphanumeric())
                .to_owned()
        },
        |a| a.name.clone(),
    )
}

/// The flag of the command at `path` (or a global flag) nearest to `bad`.
fn nearest_flag(catalog: &Catalog, path: &[String], bad: &str) -> Option<String> {
    argv::nearest_flag(catalog.get(&path.join(".")), bad)
}

/// A read-only command's help with the "Global options" block cut to one
/// line, for the commands the engine-start, `--yes` and `--dry-run` flags do
/// not touch (the `flows` readers). Every help is wrapped to 80 columns ([`fit_columns`]).
#[must_use]
pub fn compact_globals(catalog: &Catalog, words: &[String], help: &str) -> String {
    let path = known_path(catalog, words).join(".");
    let compact = catalog.get(&path).is_some_and(|info| {
        info.spec().effect == Effect::ReadOnly
            && info.name().starts_with("flows.")
            && info.arg("pass").is_none()
    });
    let marker = format!("{}:\n", globals::HEADING);
    let Some(start) = help.find(&marker) else {
        return fit_columns(help);
    };
    if !compact {
        return fit_columns(help);
    }
    let end = help[start..]
        .find("\n\n")
        .map_or(help.len(), |at| start + at);
    let line = "Global options: --project, --format/--json, --fields, --no-header, --raw, \
                --quiet and --no-color apply; the engine flags (--pass, --enforce, \
                --lock-policy), --yes and --dry-run do not (see `teapot --help`).";
    fit_columns(&format!(
        "{}{}{}",
        &help[..start],
        wrap_words(line, PROSE_WIDTH).join("\n"),
        &help[end..]
    ))
}

/// bn-jq0v: `help` as clap rendered it, with every line wider than
/// [`PROSE_WIDTH`] wrapped (clap itself does not wrap without terminal
/// support). An option, argument or command line wraps under its help
/// column, together with the lines that already continue it; the verbatim
/// `Examples:` and `Agent workflow:` sections are left as they are.
fn fit_columns(help: &str) -> String {
    let lines: Vec<&str> = help.split('\n').collect();
    let width = display_cols;
    let mut out: Vec<String> = Vec::new();
    let mut verbatim = false;
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        i += 1;
        if matches!(line.trim_end(), "Examples:" | "Agent workflow:") {
            verbatim = true;
        } else if !line.starts_with(' ') && !line.is_empty() {
            verbatim = false;
        }
        if verbatim {
            out.push(line.to_owned());
            continue;
        }
        // The column the help text starts at: after the first gap of two
        // spaces that follows a word, for an indented item line.
        let lead = line.len() - line.trim_start().len();
        let body = line.trim_start();
        let hang = if lead == 0 {
            0
        } else {
            body.find("  ")
                .map(|gap| lead + gap + body[gap..].len() - body[gap..].trim_start().len())
                .filter(|&at| at < line.len())
                .unwrap_or(lead)
        };
        // The lines that continue the item: indented to the help column.
        let mut group = vec![line];
        if hang > 0 {
            while i < lines.len() {
                let next = lines[i];
                let next_lead = next.len() - next.trim_start().len();
                if next.trim().is_empty() || next_lead != hang {
                    break;
                }
                group.push(next);
                i += 1;
            }
        }
        if group.iter().all(|l| width(l) <= PROSE_WIDTH) {
            out.extend(group.iter().map(|l| (*l).to_owned()));
            continue;
        }
        let first = &group[0][hang.min(group[0].len())..];
        let mut text = first.trim_end().to_owned();
        for l in &group[1..] {
            text.push(' ');
            text.push_str(l.trim());
        }
        let room = PROSE_WIDTH.saturating_sub(hang).max(20);
        for (n, piece) in wrap_words(&text, room).iter().enumerate() {
            if n == 0 {
                out.push(format!("{}{piece}", &line[..hang.min(line.len())]));
            } else {
                out.push(format!("{}{piece}", " ".repeat(hang)));
            }
        }
    }
    out.join("\n")
}

/// The leading words that name commands in the catalog.
fn known_path(catalog: &Catalog, words: &[String]) -> Vec<String> {
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    catalog
        .grammar
        .path_of(&words)
        .into_iter()
        .map(str::to_owned)
        .collect()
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

    /// bn-2ru6: a long description is short paragraphs of wrapped lines;
    /// code spans, parentheses and abbreviations do not end a sentence, and
    /// a long word is never cut.
    #[test]
    fn help_prose_is_short_wrapped_paragraphs() {
        let long = "First sentence about `a. B` and (one. Two) things. ".repeat(12)
            + "Then e.g. This stays. A https://example.com/a/very/long/path/that/is/longer/than/the/width/of/a/line/of/help/prose word.";
        let out = prose(&long);
        assert!(
            out.lines()
                .all(|l| display_cols(l) <= PROSE_WIDTH || !l.contains(' ')),
            "{out}"
        );
        let paragraphs: Vec<&str> = out.split("\n\n").collect();
        assert!(paragraphs.len() > 1, "{out}");
        assert!(
            paragraphs
                .iter()
                .all(|p| p.chars().count() <= PARAGRAPH_MAX),
            "{out}"
        );
        assert!(
            out.contains("`a. B`") && out.contains("(one. Two)"),
            "{out}"
        );
        assert!(out.contains("e.g. This stays."), "{out}");
        assert!(out.contains("https://example.com/a/very/long/path/that/is/longer/than/the/width/of/a/line/of/help/prose"));
        // A short paragraph and a laid-out list keep their shape.
        assert_eq!(
            prose("Short.\n\nItems:\n- one\n- two"),
            "Short.\n\nItems:\n- one\n- two\n"
        );
    }

    /// bn-2ru6: no command's description is one long paragraph any more
    /// (a list aside), and no line of it is wider than [`PROSE_WIDTH`].
    #[test]
    fn every_command_help_prose_is_short_paragraphs() {
        let c = catalog();
        let mut long = Vec::new();
        for (info, _) in c.grammar.entries() {
            let help = prose(info.spec().about);
            for paragraph in help.split("\n\n") {
                // A list may run long; its items are short.
                let list = paragraph.lines().any(|l| l.starts_with("- "));
                if !list && paragraph.lines().count() > 12 {
                    long.push(format!("{}:\n{paragraph}", info.name()));
                }
            }
        }
        assert!(
            long.is_empty(),
            "paragraphs over 12 lines:\n{}",
            long.join("\n\n")
        );
    }

    /// bn-jq0v: no line of `--help` for the program, any group or any command
    /// is wider than 80 columns, outside the verbatim sections (`Examples:`
    /// and `Agent workflow:`).
    #[test]
    fn every_command_help_fits_80_columns() {
        fn walk(cmd: &mut Command, words: &mut Vec<String>, out: &mut Vec<(Vec<String>, String)>) {
            out.push((words.clone(), cmd.render_help().to_string()));
            let names: Vec<String> = cmd
                .get_subcommands()
                .map(|s| s.get_name().to_owned())
                .collect();
            for name in names {
                words.push(name.clone());
                walk(
                    cmd.find_subcommand_mut(&name).expect("subcommand"),
                    words,
                    out,
                );
                words.pop();
            }
        }
        let c = catalog();
        let mut all = Vec::new();
        walk(&mut c.command(), &mut Vec::new(), &mut all);
        assert!(all.len() > 50, "{}", all.len());
        let mut wide = Vec::new();
        for (words, help) in all {
            let help = compact_globals(&c, &words, &help);
            let mut verbatim = false;
            for line in help.lines() {
                if matches!(line.trim_end(), "Examples:" | "Agent workflow:") {
                    verbatim = true;
                } else if !line.starts_with(' ') && !line.is_empty() {
                    verbatim = false;
                }
                let width = display_cols(line);
                // A single word (a long URL or code span) cannot be wrapped.
                if !verbatim && width > 80 && line.trim().contains(' ') {
                    wide.push(format!("teapot {} ({width}): {line}", words.join(" ")));
                }
            }
        }
        assert!(
            wide.is_empty(),
            "help lines over 80 columns:\n{}",
            wide.join("\n")
        );
    }

    #[test]
    fn tree_passes_clap_debug_asserts() {
        catalog().command().debug_assert();
    }

    /// Holds for every command a bone adds to `teapot_api::commands::ALL`.
    #[test]
    fn every_command_help_has_an_example_a_workflow_and_json() {
        let c = catalog();
        let names: Vec<&str> = c.grammar.entries().map(|(i, _)| i.name()).collect();
        assert_ne!(names.len(), 0);
        // One tree for every name: building it is the cost (bn-3383k).
        let mut cmd = c.command();
        for name in names {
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

    /// bn-237vt: `parse` reads a line on a tree without help prose, and prints
    /// help and errors from the full one. What it prints is what the full
    /// tree prints, and a line that parses does so on both.
    #[test]
    fn the_lean_tree_prints_what_the_full_tree_prints() {
        let lines: [&[&str]; 6] = [
            &["teapot", "debug", "echo", "--help"],
            &["teapot", "debug", "echo"],
            &["teapot", "debug", "ecko"],
            &["teapot", "--help"],
            &["teapot", "debug", "echo", "x", "--level", "2"],
            &["teapot", "--version"],
        ];
        let c = catalog();
        let full = c.command();
        for line in lines {
            let args = os(line);
            let expected = full.clone().try_get_matches_from_mut(&args);
            match (c.parse(&args), expected) {
                (Err(got), Err(want)) => assert_eq!(got.to_string(), want.to_string(), "{line:?}"),
                (Ok(_), Ok(_)) => {}
                (got, want) => panic!("{line:?}: {got:?} against {want:?}"),
            }
        }
        // The help prose is there: the full tree's `--help` carries it.
        let help = c.parse(&os(&["teapot", "debug", "echo", "--help"]));
        assert!(
            help.is_err_and(|e| e.to_string().contains("Agent workflow")),
            "help prose missing"
        );
    }

    /// bn-3383k: `parse` reuses one clap tree. A line parses, and fails, the
    /// same way after other lines (a success, a refusal, `--help`) as in a
    /// catalog that never parsed anything, with the same error text.
    #[test]
    fn a_reused_clap_tree_parses_like_a_fresh_one() {
        let lines: [&[&str]; 7] = [
            &["teapot", "debug", "echo", "x", "--level", "2"],
            &["teapot", "debug", "echo", "--level", "two"],
            &["teapot", "debug", "echo", "--help"],
            &["teapot", "debug", "ecko"],
            &["teapot", "debug", "echo", "--levle", "2"],
            &["teapot", "debug", "echo", "x", "--level", "2"],
            &["teapot", "debug", "echo"],
        ];
        let reused = catalog();
        for line in lines {
            let args = os(line);
            let fresh = catalog();
            let show = |c: &Catalog| match c.parse(&args) {
                Ok(p) => Ok((p.info.name(), p.args)),
                Err(e) => Err((e.kind(), e.to_string())),
            };
            assert_eq!(show(&reused), show(&fresh), "{line:?}");
        }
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

    /// bn-2c0y: every example and workflow step in every command's help
    /// gives the same command and arguments run as `teapot ...` (clap, the
    /// grammar, the globals applied and `--client` bound, as `main::run`
    /// does) and typed on the TUI's `:` line.
    #[test]
    fn the_cli_and_the_command_line_agree_on_every_help_example() {
        use teapot_tui::overlays::command_line;

        let c = catalog();
        let tui = command_line::catalog();
        let mut compared = 0;
        let mut failures = Vec::new();
        for info in c.public() {
            let spec = info.spec();
            for e in spec.examples.iter().chain(spec.workflow) {
                let line = e.command;
                let rest = line.strip_prefix("teapot ").expect("a teapot line");
                let words = argv::split(line).expect("splits");
                let args: Vec<OsString> = words.iter().map(|w| OsString::from(&w.text)).collect();
                let cli = match c.parse(&args) {
                    Ok(mut p) => crate::tui::apply_globals(&mut p, &c)
                        .map(|()| (p.info.name(), p.args))
                        .map_err(|e| e.message().to_owned()),
                    Err(e) if matches!(e.kind(), ErrorKind::DisplayHelp) => continue,
                    Err(e) => Err(e.to_string()),
                };
                let colon = command_line::parse_line(tui, rest)
                    .map(|p| (p.info.name(), p.args))
                    .map_err(|e| e.to_string());
                match (&cli, &colon) {
                    (Ok(a), Ok(b)) if a == b => compared += 1,
                    // The TUI works on its own project and its own selection.
                    (Ok(_), Err(_)) if line.contains("--project") || line.contains("--client") => {}
                    _ => failures.push(format!("{line}\n  cli: {cli:?}\n  `:`: {colon:?}")),
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        assert!(compared >= 300, "only {compared} lines compared");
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
