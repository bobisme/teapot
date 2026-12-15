//! The command line's grammar, shared by the CLI and the TUI's `:` line: words
//! in, the command, its JSON arguments and the global flags out.
//!
//! Owner: bn-2c0y (moved here from the TUI's `command_line/parse.rs`, bn-fh0).
//!
//! Both front ends parse with [`Catalog::parse`] over the same [`ArgSpec`]s,
//! so a line that works in a shell works on the `:` line. The CLI still
//! builds a clap tree for help, `--version` and its usage errors, and lets
//! clap check a line first; the command and arguments it runs come from here.
//!
//! - **Words** ([`split`]) are split as a shell would: blanks separate,
//!   `'...'` is literal, `"..."` keeps blanks and takes `\"` and `\\`, a
//!   backslash outside quotes escapes the next character. The CLI gets its
//!   words from the shell ([`Word::from_args`]).
//! - **The command** is the longest run of leading words that names a path in
//!   the catalog (`flows list`, `stop`, `intercept queue list`); global flags
//!   may come among them (`teapot --json flows list`). A word that names
//!   nothing suggests the nearest command ([`Catalog::suggest`]: a verb
//!   without its noun, noun and verb swapped, a near spelling).
//! - **Arguments**, after the command: `--long value`, `--long=value`,
//!   `-s value`, `-svalue`, `-s=value`, short switches together (`-ab`); a
//!   switch takes no value; a repeated argument may be given again; other
//!   words fill the positional arguments in order, a repeated positional
//!   taking the rest; after `--` every word is positional, and a trailing
//!   argument takes every word once it starts. Values are checked by type
//!   (whole number, number, `true`/`false`, one of the choices) and put in the
//!   JSON object the registry takes; absent arguments are left out, so the
//!   argument type's defaults apply.
//! - **Global flags** ([`GLOBALS`]) are recognised anywhere before `--` and
//!   collected in [`GlobalFlags`]. Five of them also fill a command argument
//!   of the same name ([`SHARED`]); [`apply_globals`] does that, and refuses
//!   `--dry-run` on a mutating command without a dry run and an engine-start
//!   flag on a command that does not take it. What a front end does with the
//!   rest (`--json`, `--project`, ...) is its own business.
//!
//! [`Catalog::cursor`] reads the same grammar at a cursor, for completion.

use std::ops::Range;

use serde_json::{Map, Number, Value};
use thiserror::Error;

use super::{ArgKind, ArgSpec, CommandInfo, Effect, ValueType};

#[cfg(test)]
mod tests;

/// One word of a line, unquoted, and the bytes of the line it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    /// The word as the command sees it.
    pub text: String,
    /// Where it is in the line.
    pub span: Range<usize>,
}

impl Word {
    /// The words of an argument list a shell already split (the CLI's
    /// `argv` without the program name). Spans are as if the words were
    /// joined by one blank.
    #[must_use]
    pub fn from_args<S: AsRef<str>>(args: &[S]) -> Vec<Self> {
        let mut at = 0;
        args.iter()
            .map(|a| {
                let text = a.as_ref().to_owned();
                let span = at..at + text.len();
                at = span.end + 1;
                Self { text, span }
            })
            .collect()
    }
}

/// Why a line does not parse, and where.
///
/// bn-13yf: the kind's text is recorded ([`super::message_for_record`]) when
/// the error is made with [`LineError::new`], and again when it is shown, so
/// a typed value it repeats (a URL with user information, a secret-formatted
/// value) reaches no surface as typed: the CLI, the TUI's command line, a
/// script.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{}", super::message_for_record(&kind.to_string()))]
pub struct LineError {
    /// What is wrong.
    pub kind: LineErrorKind,
    /// The bytes of the line it is about.
    pub span: Range<usize>,
    /// What to do instead (`did you mean `flows list`?`).
    pub help: Option<String>,
}

impl LineError {
    /// An error of `kind` about the bytes `span`, with no help.
    #[must_use]
    pub fn new(kind: LineErrorKind, span: Range<usize>) -> Self {
        Self {
            kind: kind.recorded(),
            span,
            help: None,
        }
    }

    /// The same error with `help`.
    #[must_use]
    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }
}

/// The kinds of [`LineError`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LineErrorKind {
    /// Nothing was typed.
    #[error("type a command, such as `flows list status:5xx`")]
    Empty,
    /// A quote has no closing quote.
    #[error("the {0} quote is not closed")]
    Unclosed(char),
    /// The words name no command.
    #[error("no command `{0}`")]
    UnknownCommand(String),
    /// A noun was typed without its verb.
    #[error("`{noun}` needs one of: {verbs}")]
    MissingVerb {
        /// The noun (`flows`).
        noun: String,
        /// Its verbs, comma separated.
        verbs: String,
    },
    /// A flag the command does not take.
    #[error("{command} takes no {flag}")]
    UnknownFlag {
        /// The command's words.
        command: String,
        /// The flag as typed.
        flag: String,
    },
    /// A flag that needs a value has none.
    #[error("{0} needs a value")]
    MissingValue(String),
    /// A value of the wrong type.
    #[error("{name}: {why}")]
    BadValue {
        /// The flag or the positional's name.
        name: String,
        /// Why.
        why: String,
    },
    /// A flag that takes one value was given twice.
    #[error("{0} may be given once")]
    Repeated(String),
    /// Required arguments are missing.
    #[error("missing {0}")]
    Missing(String),
    /// A word no argument takes.
    #[error("unexpected word `{0}`")]
    Extra(String),
    /// `--dry-run` on a mutating command that has no dry run.
    #[error("{0} has no dry run; run it without --dry-run")]
    NoDryRun(String),
    /// An engine-start flag on a command that does not take it.
    #[error("{flag} applies when an engine starts; {command} does not take it")]
    EngineFlag {
        /// The flag as typed (`--no-enforce`).
        flag: String,
        /// The argument it would fill (`enforce`).
        arg: &'static str,
        /// The command's words.
        command: String,
    },
    /// Something a front end does not do (the TUI's own refusals).
    #[error("{0}")]
    NotHere(String),
}

impl LineErrorKind {
    /// The kind with every text it repeats recorded as an error message
    /// records it (bn-13yf): a word, a flag or a value as typed may carry a
    /// credential. Names the grammar owns pass through unchanged.
    #[must_use]
    pub fn recorded(self) -> Self {
        let r = |text: String| super::message_for_record(&text);
        match self {
            Self::UnknownCommand(text) => Self::UnknownCommand(r(text)),
            Self::MissingVerb { noun, verbs } => Self::MissingVerb {
                noun: r(noun),
                verbs,
            },
            Self::UnknownFlag { command, flag } => Self::UnknownFlag {
                command,
                flag: r(flag),
            },
            Self::MissingValue(name) => Self::MissingValue(r(name)),
            Self::BadValue { name, why } => Self::BadValue { name, why: r(why) },
            Self::Repeated(name) => Self::Repeated(r(name)),
            Self::Missing(names) => Self::Missing(r(names)),
            Self::Extra(word) => Self::Extra(r(word)),
            Self::NotHere(text) => Self::NotHere(r(text)),
            other @ (Self::Empty
            | Self::Unclosed(_)
            | Self::NoDryRun(_)
            | Self::EngineFlag { .. }) => other,
        }
    }
}

/// One global flag of plan 7.1, as the grammar sees it. Help text and
/// clap's definition are the CLI's (`teapot/src/globals.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalFlag {
    /// Its id, which is also the name of a command argument it fills
    /// ([`SHARED`]).
    pub id: &'static str,
    /// The long flag without dashes.
    pub long: &'static str,
    /// Takes a value (`--project DIR`).
    pub takes_value: bool,
}

const fn global(id: &'static str, long: &'static str, takes_value: bool) -> GlobalFlag {
    GlobalFlag {
        id,
        long,
        takes_value,
    }
}

/// Every global flag. A command argument with one of these names or longs
/// that is not in [`SHARED`] is a declaration [`Catalog::new`] refuses.
pub const GLOBALS: &[GlobalFlag] = &[
    global("project", "project", true),
    global("pass", "pass", true),
    global("enforce", "enforce", false),
    global("no_enforce", "no-enforce", false),
    global("lock_policy", "lock-policy", false),
    global("format", "format", true),
    global("json", "json", false),
    global("no_color", "no-color", false),
    global("quiet", "quiet", false),
    global("yes", "yes", false),
    global("dry_run", "dry-run", false),
    global("raw", "raw", false),
    // bn-20av: text and pretty tables without their header row.
    global("no_header", "no-header", false),
    global("fields", "fields", true),
    // bn-1nb: which attached TUI's selection `@sel` is.
    global("client", "client", true),
    // bn-1n7m: the engine on another host, over SSH.
    global("remote", "remote", true),
];

/// Global flag ids that may also be a command's argument of the same name:
/// the global fills it ([`apply_globals`]).
pub const SHARED: &[&str] = &["dry_run", "fields", "pass", "enforce", "lock_policy"];

/// The values `--format` takes.
pub const FORMATS: &[&str] = &["text", "pretty", "json"];

/// The global flag named by long `long`.
#[must_use]
pub fn global_flag(long: &str) -> Option<&'static GlobalFlag> {
    GLOBALS.iter().find(|g| g.long == long)
}

/// The global flags of a line.
///
/// They are read as clap reads them (clap
/// checks a CLI line first): a flag given twice is taken, a value given
/// twice is the last, `--json` wins over `--format` and `--enforce` over
/// `--no-enforce`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "one field per independent command-line switch"
)]
pub struct GlobalFlags {
    /// `--project`.
    pub project: Option<String>,
    /// `--pass`.
    pub pass: Option<String>,
    /// `Some(true)` for `--enforce`, `Some(false)` for `--no-enforce`.
    pub enforce: Option<bool>,
    /// `--lock-policy`.
    pub lock_policy: bool,
    /// `--format`'s value.
    pub format: Option<String>,
    /// `--json`.
    pub json: bool,
    /// `--no-color`.
    pub no_color: bool,
    /// `--quiet`.
    pub quiet: bool,
    /// `--yes`.
    pub yes: bool,
    /// `--dry-run`.
    pub dry_run: bool,
    /// `--raw`.
    pub raw: bool,
    /// `--no-header`.
    pub no_header: bool,
    /// `--fields`, split at commas, empty parts left out.
    pub fields: Vec<String>,
    /// `--client`.
    pub client: Option<String>,
    /// bn-1n7m: `--remote`.
    pub remote: Option<String>,
    /// Each flag given, by id, with the bytes of the line it came from.
    pub given: Vec<(&'static str, Range<usize>)>,
}

impl GlobalFlags {
    /// Where the flag with id `id` was given, if it was.
    #[must_use]
    pub fn span(&self, id: &str) -> Option<Range<usize>> {
        self.given
            .iter()
            .find(|(g, _)| *g == id)
            .map(|(_, s)| s.clone())
    }

    fn set(
        &mut self,
        flag: &'static GlobalFlag,
        value: Option<String>,
        span: Range<usize>,
    ) -> Result<(), LineError> {
        let long = format!("--{}", flag.long);
        let value = match (flag.takes_value, value) {
            (true, None) => {
                return Err(LineError::new(LineErrorKind::MissingValue(long), span));
            }
            (false, Some(_)) => {
                return Err(LineError::new(
                    LineErrorKind::BadValue {
                        name: long,
                        why: "takes no value".to_owned(),
                    },
                    span,
                ));
            }
            (_, value) => value.unwrap_or_default(),
        };
        match flag.id {
            "project" => self.project = Some(value),
            "pass" => self.pass = Some(value),
            "enforce" => self.enforce = Some(true),
            "no_enforce" => {
                // As clap reads them: `--enforce` wins over `--no-enforce`.
                if self.span("enforce").is_none() {
                    self.enforce = Some(false);
                }
            }
            "lock_policy" => self.lock_policy = true,
            "format" if !FORMATS.contains(&value.as_str()) => {
                return Err(LineError::new(
                    LineErrorKind::BadValue {
                        name: long,
                        why: format!("{value:?} is not one of {}", FORMATS.join(", ")),
                    },
                    span,
                ));
            }
            "format" => self.format = Some(value),
            "json" => self.json = true,
            "no_color" => self.no_color = true,
            "quiet" => self.quiet = true,
            "yes" => self.yes = true,
            "dry_run" => self.dry_run = true,
            "raw" => self.raw = true,
            "no_header" => self.no_header = true,
            "fields" => self.fields.extend(
                value
                    .split(',')
                    .filter(|f| !f.is_empty())
                    .map(str::to_owned),
            ),
            "client" => self.client = Some(value),
            "remote" => self.remote = Some(value),
            _ => {}
        }
        self.given.push((flag.id, span));
        Ok(())
    }
}

/// A parsed line: the command, its arguments as the registry takes them, and
/// the global flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed<'a> {
    /// The command.
    pub info: &'a CommandInfo,
    /// Its own arguments, a JSON object (the globals not yet applied; see
    /// [`Parsed::apply_globals`]).
    pub args: Value,
    /// The global flags.
    pub globals: GlobalFlags,
}

impl Parsed<'_> {
    /// [`apply_globals`] to this line.
    ///
    /// # Errors
    ///
    /// As [`apply_globals`].
    pub fn apply_globals(&mut self) -> Result<(), LineError> {
        apply_globals(self.info, &mut self.args, &self.globals)
    }
}

/// Fills `info`'s arguments that share a global flag's name ([`SHARED`]),
/// and refuses globals the command cannot honour.
///
/// `--fields` on a command
/// without the argument only picks columns, and `--dry-run` on a read-only
/// command changes nothing, so both pass.
///
/// # Errors
///
/// [`LineErrorKind::NoDryRun`] for `--dry-run` on a mutating command without
/// a dry run; [`LineErrorKind::EngineFlag`] for `--pass`, `--enforce`,
/// `--no-enforce` or `--lock-policy` on a command that does not take it.
pub fn apply_globals(
    info: &CommandInfo,
    args: &mut Value,
    globals: &GlobalFlags,
) -> Result<(), LineError> {
    let mut set: Vec<(&'static str, &'static str, Value)> = Vec::new();
    if globals.dry_run {
        set.push(("dry_run", "dry_run", Value::Bool(true)));
    }
    if !globals.fields.is_empty() {
        set.push((
            "fields",
            "fields",
            Value::Array(globals.fields.iter().cloned().map(Value::String).collect()),
        ));
    }
    if let Some(pass) = &globals.pass {
        set.push(("pass", "pass", Value::String(pass.clone())));
    }
    if let Some(enforce) = globals.enforce {
        let id = if enforce { "enforce" } else { "no_enforce" };
        set.push(("enforce", id, Value::Bool(enforce)));
    }
    if globals.lock_policy {
        set.push(("lock_policy", "lock_policy", Value::Bool(true)));
    }
    let Value::Object(map) = args else {
        return Ok(());
    };
    let words = info.spec().words();
    for (name, id, value) in set {
        if info.arg(name).is_some() {
            map.insert(name.to_owned(), value);
            continue;
        }
        let span = globals.span(id).unwrap_or(0..0);
        match name {
            "fields" => {}
            "dry_run" if info.spec().effect == Effect::ReadOnly => {}
            "dry_run" => {
                return Err(LineError::new(LineErrorKind::NoDryRun(words), span));
            }
            _ => {
                let flag = GLOBALS
                    .iter()
                    .find(|g| g.id == id)
                    .map_or_else(|| format!("--{name}"), |g| format!("--{}", g.long));
                return Err(LineError::new(
                    LineErrorKind::EngineFlag {
                        flag,
                        arg: name,
                        command: words,
                    },
                    span,
                ));
            }
        }
    }
    Ok(())
}

/// Splits `line` into words as a shell would. See the module docs.
///
/// # Errors
///
/// [`LineErrorKind::Unclosed`] for a quote that is not closed.
pub fn split(line: &str) -> Result<Vec<Word>, LineError> {
    let mut words = Vec::new();
    let mut chars = line.char_indices().peekable();
    loop {
        while chars.next_if(|(_, c)| c.is_whitespace()).is_some() {}
        let Some(&(start, _)) = chars.peek() else {
            break;
        };
        let mut text = String::new();
        while let Some((i, c)) = chars.next_if(|(_, c)| !c.is_whitespace()) {
            match c {
                '\'' => loop {
                    match chars.next() {
                        Some((_, '\'')) => break,
                        Some((_, d)) => text.push(d),
                        None => {
                            return Err(LineError::new(
                                LineErrorKind::Unclosed('\''),
                                i..line.len(),
                            ));
                        }
                    }
                },
                '"' => loop {
                    match chars.next() {
                        Some((_, '"')) => break,
                        Some((_, '\\')) if matches!(chars.peek(), Some((_, '"' | '\\'))) => {
                            if let Some((_, d)) = chars.next() {
                                text.push(d);
                            }
                        }
                        Some((_, d)) => text.push(d),
                        None => {
                            return Err(LineError::new(
                                LineErrorKind::Unclosed('"'),
                                i..line.len(),
                            ));
                        }
                    }
                },
                '\\' => {
                    if let Some((_, d)) = chars.next() {
                        text.push(d);
                    }
                }
                c => text.push(c),
            }
        }
        // The word ends where the next blank starts (or the line does).
        let end = chars.peek().map_or(line.len(), |(i, _)| *i);
        words.push(Word {
            text,
            span: start..end,
        });
    }
    Ok(words)
}

/// `word` as one shell word: single-quoted when it has a blank, a quote or a
/// backslash in it. [`split`] gives `word` back.
#[must_use]
pub fn shell_quote(word: &str) -> String {
    if word.is_empty() {
        return "''".to_owned();
    }
    if word
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '\\'))
    {
        format!("'{}'", word.replace('\'', r"'\''"))
    } else {
        word.to_owned()
    }
}

/// A command list the grammar cannot use. A programming error in a
/// declaration, caught by the tests.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CatalogError {
    /// An argument with the name of a global flag.
    #[error("command {0}: argument {1} has the name of a global flag")]
    GlobalName(&'static str, String),
    /// A short flag the CLI keeps for help (`-h`) and version (`-V`).
    #[error("command {0}: short flag -{1} is reserved")]
    ReservedShort(&'static str, char),
    /// A command name that is also the path to other commands is fine; one
    /// listed twice is not.
    #[error("command {0} is listed twice")]
    Duplicate(&'static str),
}

/// Every command a front end knows, and which ones are hidden from help and
/// lists. The default knows none.
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    /// Sorted by name.
    commands: Vec<(CommandInfo, bool)>,
}

/// The command words at the start of a line.
struct Walk {
    /// The path they name.
    path: Vec<&'static str>,
    /// Indexes of the words that are the path.
    named: Vec<usize>,
    /// Words used, global flags and their values included.
    used: usize,
    /// The global flags among them.
    globals: Vec<Given>,
}

/// A global flag as given.
struct Given {
    flag: &'static GlobalFlag,
    value: Option<String>,
    span: Range<usize>,
}

/// A word that names a global flag, with its value: `(given, words used)`.
fn take_global(words: &[Word], i: usize) -> Option<(Given, usize)> {
    let word = words.get(i)?;
    let rest = word.text.strip_prefix("--")?;
    let (long, inline) = rest
        .split_once('=')
        .map_or((rest, None), |(l, v)| (l, Some(v.to_owned())));
    let flag = global_flag(long)?;
    if inline.is_some() || !flag.takes_value {
        let given = Given {
            flag,
            value: inline,
            span: word.span.clone(),
        };
        return Some((given, 1));
    }
    match words.get(i + 1) {
        Some(next) if !next.text.starts_with('-') || next.text == "-" => Some((
            Given {
                flag,
                value: Some(next.text.clone()),
                span: word.span.start..next.span.end,
            },
            2,
        )),
        _ => Some((
            Given {
                flag,
                value: None,
                span: word.span.clone(),
            },
            1,
        )),
    }
}

impl Catalog {
    /// A catalog of public commands and hidden ones.
    ///
    /// # Errors
    ///
    /// [`CatalogError`] if a name is listed twice, an argument collides with
    /// a global flag, or a short flag is `-h` or `-V`.
    pub fn new(public: Vec<CommandInfo>, hidden: Vec<CommandInfo>) -> Result<Self, CatalogError> {
        let mut commands: Vec<(CommandInfo, bool)> = public
            .into_iter()
            .map(|i| (i, false))
            .chain(hidden.into_iter().map(|i| (i, true)))
            .collect();
        commands.sort_by_key(|(i, _)| i.name());
        for pair in commands.windows(2) {
            if pair[0].0.name() == pair[1].0.name() {
                return Err(CatalogError::Duplicate(pair[0].0.name()));
            }
        }
        for (info, _) in &commands {
            for arg in info.cli_args() {
                let by_name = GLOBALS.iter().any(|g| g.id == arg.name);
                let by_long = GLOBALS.iter().any(|g| g.long == arg.long);
                let taken = by_name || by_long;
                if taken && !SHARED.contains(&arg.name.as_str()) {
                    return Err(CatalogError::GlobalName(info.name(), arg.name.clone()));
                }
                if let Some(c @ ('h' | 'V')) = arg.short {
                    return Err(CatalogError::ReservedShort(info.name(), c));
                }
            }
        }
        Ok(Self { commands })
    }

    /// Every command with whether it is hidden, by name.
    pub fn entries(&self) -> impl Iterator<Item = (&CommandInfo, bool)> {
        self.commands.iter().map(|(i, h)| (i, *h))
    }

    /// The public commands, by name.
    pub fn public(&self) -> impl Iterator<Item = &CommandInfo> {
        self.commands.iter().filter(|(_, h)| !h).map(|(i, _)| i)
    }

    /// One command by dotted name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&CommandInfo> {
        self.commands
            .binary_search_by(|(c, _)| c.name().cmp(name))
            .ok()
            .map(|i| &self.commands[i].0)
    }

    /// The public commands that declare argument `name`.
    pub fn taking(&self, name: &str) -> impl Iterator<Item = &CommandInfo> {
        self.public().filter(move |i| i.arg(name).is_some())
    }

    /// The words that may follow `path` (the verbs of a noun), sorted.
    #[must_use]
    pub fn children(&self, path: &[&str]) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = self
            .commands
            .iter()
            .filter_map(|(c, _)| {
                let mut segments = c.name().split('.');
                for p in path {
                    if segments.next() != Some(*p) {
                        return None;
                    }
                }
                segments.next()
            })
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The longest run of leading `words` that names a path.
    #[must_use]
    pub fn path_of(&self, words: &[&str]) -> Vec<&'static str> {
        let mut path: Vec<&'static str> = Vec::new();
        for w in words {
            match self.children(&path).into_iter().find(|s| s == w) {
                Some(segment) => path.push(segment),
                None => break,
            }
        }
        path
    }

    /// The command words at the start of `words`, global flags among them.
    fn walk(&self, words: &[Word]) -> Walk {
        let mut walk = Walk {
            path: Vec::new(),
            named: Vec::new(),
            used: 0,
            globals: Vec::new(),
        };
        while let Some(word) = words.get(walk.used) {
            if let Some((given, n)) = take_global(words, walk.used) {
                walk.globals.push(given);
                walk.used += n;
                continue;
            }
            match self
                .children(&walk.path)
                .into_iter()
                .find(|s| *s == word.text)
            {
                Some(segment) => {
                    walk.path.push(segment);
                    walk.named.push(walk.used);
                    walk.used += 1;
                }
                None => break,
            }
        }
        // Global flags after the last command word are the arguments' (so
        // the cursor sees a flag still waiting for its value).
        if let Some(&last) = walk.named.last() {
            walk.used = last + 1;
            walk.globals
                .retain(|g| g.span.start < words[last].span.start);
        }
        walk
    }

    /// Splits `line` ([`split`]) and parses it ([`Catalog::parse`]).
    ///
    /// # Errors
    ///
    /// As [`split`] and [`Catalog::parse`].
    pub fn parse_line(&self, line: &str) -> Result<Parsed<'_>, LineError> {
        self.parse(&split(line)?, line.len())
    }

    /// Parses the words of a line `line_len` bytes long (spans point into
    /// it). See the module docs. The global flags are collected but not
    /// applied ([`Parsed::apply_globals`]).
    ///
    /// # Errors
    ///
    /// [`LineError`] for a line the grammar rejects, with the nearest command
    /// or flag as help.
    pub fn parse(&self, words: &[Word], line_len: usize) -> Result<Parsed<'_>, LineError> {
        if words.is_empty() {
            return Err(LineError::new(LineErrorKind::Empty, 0..line_len));
        }
        let walk = self.walk(words);
        let Some(info) = self.get(&walk.path.join(".")) else {
            let named = walk.named.iter().map(|&i| words[i].text.as_str());
            if let Some(bad) = words.get(walk.used) {
                let typed: Vec<&str> = named.clone().chain([bad.text.as_str()]).collect();
                let rest: Vec<&str> = named
                    .chain(words[walk.used..].iter().map(|w| w.text.as_str()))
                    .collect();
                let error = LineError::new(
                    LineErrorKind::UnknownCommand(typed.join(" ")),
                    bad.span.clone(),
                );
                return Err(match self.suggest(&rest).into_iter().next() {
                    Some(near) => error.with_help(format!("did you mean `{near}`?")),
                    None => error.with_help("Ctrl-P lists every command"),
                });
            }
            let span = words[0].span.start..line_len;
            return Err(LineError::new(
                LineErrorKind::MissingVerb {
                    noun: walk.path.join(" "),
                    verbs: self.children(&walk.path).join(", "),
                },
                span,
            ));
        };
        let mut given = walk.globals;
        let args = arguments(info, &words[walk.used..], &mut given)?;
        let mut globals = GlobalFlags::default();
        for g in given {
            globals.set(g.flag, g.value, g.span)?;
        }
        let missing: Vec<String> = info
            .cli_args()
            .filter(|a| a.required && !args.contains_key(&a.name))
            .map(|a| {
                if a.position.is_some() {
                    format!("<{}>", a.value_name)
                } else {
                    format!("--{} <{}>", a.long, a.value_name)
                }
            })
            .collect();
        if !missing.is_empty() {
            return Err(LineError::new(
                LineErrorKind::Missing(missing.join(", ")),
                line_len..line_len,
            )
            .with_help(usage(info)));
        }
        Ok(Parsed {
            info,
            args: Value::Object(args),
            globals,
        })
    }

    /// Commands the user may have meant by `words` (a command line's words,
    /// flags left out), nearest first, as words (`flows list`): a verb
    /// without its noun or before it, a verb under the wrong noun, near
    /// spellings. Empty when the words name a command.
    #[must_use]
    pub fn suggest(&self, words: &[&str]) -> Vec<String> {
        let mut path: Vec<&'static str> = Vec::new();
        let mut rest = words.iter().copied();
        let unknown = loop {
            match rest.next() {
                None => return Vec::new(),
                Some(w) => match self.children(&path).into_iter().find(|s| *s == w) {
                    Some(segment) => path.push(segment),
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
        // Verb and noun swapped: `list flows`.
        if path.is_empty()
            && let Some(noun) = next
            && self.children(&[noun]).contains(&unknown)
        {
            add(format!("{noun} {unknown}"));
        }
        // The verb under another noun, or without its noun: `hosts tail`,
        // `tail`.
        let depth = path.len().max(1);
        let mut under: Vec<Vec<&str>> = self
            .commands
            .iter()
            .map(|(c, _)| c.name().split('.').collect::<Vec<&str>>())
            .filter(|s| s.len() > depth && s[depth] == unknown)
            .map(|s| s[..=depth].to_vec())
            .collect();
        under.sort();
        for words in under {
            add(words.join(" "));
        }
        // Near spellings among the siblings.
        let mut near: Vec<(usize, &str)> = self
            .children(&path)
            .into_iter()
            .map(|s| (distance(unknown, s), s))
            .filter(|(d, s)| *d <= 2.max(s.len() / 3) && *d < s.len())
            .collect();
        near.sort_unstable();
        for (_, s) in near {
            let mut w = path.clone();
            w.push(s);
            add(w.join(" "));
        }
        out
    }

    /// The deepest command the leading words of `line` name, if any
    /// (`flows list host:a` names `flows.list`).
    #[must_use]
    pub fn command_in(&self, line: &str) -> Option<&CommandInfo> {
        let words = split(line).ok()?;
        let walk = self.walk(&words);
        (1..=walk.path.len())
            .rev()
            .find_map(|n| self.get(&walk.path[..n].join(".")))
    }

    /// What the grammar expects at byte `cursor` of `line`, for completion;
    /// `forced` (Tab) also counts an empty word. `None` inside a quote, or in
    /// a word with quotes in it.
    #[must_use]
    pub fn cursor(&self, line: &str, cursor: usize, forced: bool) -> Option<Cursor<'_>> {
        let mut cursor = cursor.min(line.len());
        while !line.is_char_boundary(cursor) {
            cursor -= 1;
        }
        let before = &line[..cursor];
        let words = split(before).ok()?;
        let fresh = before.is_empty() || before.ends_with(char::is_whitespace);
        let (done, word, start) = if fresh {
            (&words[..], String::new(), cursor)
        } else {
            let (last, rest) = words.split_last()?;
            // A word with quotes in it is not completed.
            if before[last.span.clone()] != last.text {
                return None;
            }
            (rest, last.text.clone(), last.span.start)
        };
        let walk = self.walk(done);
        let info = self.get(&walk.path.join("."));
        let slot = info.and_then(|info| slot(info, &done[walk.used..], &word, forced));
        Some(Cursor {
            at_command: walk.used == done.len(),
            path: walk.path,
            info,
            word,
            replace: start..cursor,
            slot,
        })
    }
}

/// What the grammar expects at a cursor ([`Catalog::cursor`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor<'a> {
    /// The command path the words before the cursor name.
    pub path: Vec<&'static str>,
    /// The command it is, if it is one.
    pub info: Option<&'a CommandInfo>,
    /// Every word before the cursor is a command word (or a global flag), so
    /// the word at the cursor may be the next one.
    pub at_command: bool,
    /// The word being typed (empty after a blank).
    pub word: String,
    /// The bytes a completion of the word replaces.
    pub replace: Range<usize>,
    /// The argument the word is, after the command.
    pub slot: Option<Slot<'a>>,
}

/// The argument a word after a command is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Slot<'a> {
    /// The value of the flag before it.
    Value(&'a ArgSpec),
    /// A flag; these flags were given already.
    Flag(Vec<&'a ArgSpec>),
    /// This positional argument.
    Positional(&'a ArgSpec),
}

/// A flag word, as the grammar reads it.
enum FlagRef<'a> {
    Command(&'a ArgSpec),
    Global(&'static GlobalFlag),
}

impl FlagRef<'_> {
    fn takes_value(&self) -> bool {
        match self {
            Self::Command(spec) => spec.kind != ArgKind::Switch,
            Self::Global(g) => g.takes_value,
        }
    }
}

/// The command's own flags: every flag argument but the ones a global fills.
fn own_flags(info: &CommandInfo) -> impl Iterator<Item = &ArgSpec> {
    info.cli_args()
        .filter(|a| (a.position.is_none() || a.also_flag) && !SHARED.contains(&a.name.as_str()))
}

/// The command's positional arguments, in order.
fn positionals(info: &CommandInfo) -> Vec<&ArgSpec> {
    info.cli_args().filter(|a| a.position.is_some()).collect()
}

/// The flag a word names (`--limit`, `--limit=5`, `--json`, `-n`).
fn flag_of<'a>(info: &'a CommandInfo, word: &str) -> Option<FlagRef<'a>> {
    if let Some(long) = word.strip_prefix("--") {
        let long = long.split_once('=').map_or(long, |(l, _)| l);
        return global_flag(long).map(FlagRef::Global).or_else(|| {
            own_flags(info)
                .find(|a| a.long == long)
                .map(FlagRef::Command)
        });
    }
    let short = word.strip_prefix('-')?.chars().next()?;
    own_flags(info)
        .find(|a| a.short == Some(short))
        .map(FlagRef::Command)
}

/// A flag argument `info` declares that a word names, globals' namesakes
/// included (for what completion leaves out).
fn declared_flag<'a>(info: &'a CommandInfo, word: &str) -> Option<&'a ArgSpec> {
    let flags = || {
        info.cli_args()
            .filter(|a| a.position.is_none() || a.also_flag)
    };
    if let Some(long) = word.strip_prefix("--") {
        let long = long.split_once('=').map_or(long, |(l, _)| l);
        return flags().find(|a| a.long == long);
    }
    let short = word.strip_prefix('-')?.chars().next()?;
    flags().find(|a| a.short == Some(short))
}

/// The slot of the word `current` after `words` (the words after the
/// command).
fn slot<'a>(
    info: &'a CommandInfo,
    words: &[Word],
    current: &str,
    forced: bool,
) -> Option<Slot<'a>> {
    let dashes = words.iter().any(|w| w.text == "--");
    // The value of the flag just before.
    if !dashes
        && let Some(prev) = words.last()
        && let Some(flag) = flag_of(info, &prev.text)
        && flag.takes_value()
        && !prev.text.contains('=')
    {
        return match flag {
            FlagRef::Command(spec) => Some(Slot::Value(spec)),
            FlagRef::Global(g) => info.arg(g.id).map(Slot::Value),
        };
    }
    if !dashes && (current.starts_with('-') || forced && current.is_empty()) {
        let given = words
            .iter()
            .filter_map(|w| declared_flag(info, &w.text))
            .collect();
        return Some(Slot::Flag(given));
    }
    // A positional: which one is next.
    let positionals = positionals(info);
    let mut index = 0;
    let mut skip = false;
    let mut after = false;
    for w in words {
        if skip {
            skip = false;
            continue;
        }
        if !after && w.text == "--" {
            after = true;
            continue;
        }
        if !after && w.text.starts_with('-') && w.text != "-" {
            skip = flag_of(info, &w.text).is_some_and(|f| f.takes_value() && !w.text.contains('='));
            continue;
        }
        if positionals
            .get(index)
            .is_some_and(|p| p.kind != ArgKind::Repeated)
        {
            index += 1;
        }
    }
    positionals.get(index).copied().map(Slot::Positional)
}

/// Usage of `info`: its words, positionals and the summary.
#[must_use]
pub fn usage(info: &CommandInfo) -> String {
    let mut out = info.spec().words();
    for arg in info.cli_args().filter(|a| a.position.is_some()) {
        let name = &arg.value_name;
        let shown = match (arg.required, arg.kind) {
            (true, ArgKind::Repeated) => format!(" <{name}>..."),
            (false, ArgKind::Repeated) => format!(" [{name}]..."),
            (true, _) => format!(" <{name}>"),
            (false, _) => format!(" [{name}]"),
        };
        out.push_str(&shown);
    }
    if info.cli_args().any(|a| a.position.is_none()) {
        out.push_str(" [flags]");
    }
    out.push_str("  ");
    out.push_str(info.spec().summary);
    out
}

/// Edit distance (Levenshtein) between two short words.
#[must_use]
pub fn distance(a: &str, b: &str) -> usize {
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

/// The flag of `info` (or a global flag) nearest to `bad` (`--levle`,
/// `--levle=2`), as `--level`.
#[must_use]
pub fn nearest_flag(info: Option<&CommandInfo>, bad: &str) -> Option<String> {
    let bad = bad.split('=').next().unwrap_or(bad).trim_start_matches('-');
    info.into_iter()
        .flat_map(|i| {
            i.cli_args()
                .filter(|a| a.position.is_none() || a.also_flag)
                .map(|a| a.long.as_str())
        })
        .chain(GLOBALS.iter().map(|g| g.long))
        .map(|l| (distance(bad, l), l))
        .filter(|(d, l)| *d <= 2.max(l.len() / 3) && *d < l.len())
        .min()
        .map(|(_, l)| format!("--{l}"))
}

/// How an argument is shown in messages.
fn flag_name(spec: &ArgSpec) -> String {
    if spec.position.is_some() {
        format!("<{}>", spec.value_name)
    } else {
        format!("--{}", spec.long)
    }
}

/// `text` as `spec`'s value type: a whole number, a number, `true` or
/// `false`, one of the choices, or the text.
///
/// # Errors
///
/// Why `text` is not a value of that type.
pub fn typed(spec: &ArgSpec, text: &str) -> Result<Value, String> {
    match &spec.value {
        ValueType::String => Ok(Value::String(text.to_owned())),
        ValueType::Integer => text
            .parse::<i64>()
            .map(Number::from)
            .or_else(|_| text.parse::<u64>().map(Number::from))
            .map(Value::Number)
            .map_err(|_| format!("{text:?} is not a whole number")),
        ValueType::Number => text
            .parse::<f64>()
            .ok()
            .and_then(Number::from_f64)
            .map(Value::Number)
            .ok_or_else(|| format!("{text:?} is not a number")),
        ValueType::Boolean => match text {
            "true" => Ok(Value::Bool(true)),
            "false" => Ok(Value::Bool(false)),
            _ => Err(format!("{text:?} is not true or false")),
        },
        ValueType::Choice(choices) => {
            if choices.iter().any(|c| c == text) {
                Ok(Value::String(text.to_owned()))
            } else {
                Err(format!("{text:?} is not one of {}", choices.join(", ")))
            }
        }
    }
}

/// Puts `text`, typed, for `spec` into `map`.
fn put(
    map: &mut Map<String, Value>,
    spec: &ArgSpec,
    text: &str,
    span: &Range<usize>,
) -> Result<(), LineError> {
    let value = match spec.kind {
        ArgKind::Switch => Value::Bool(true),
        _ => typed(spec, text).map_err(|why| {
            LineError::new(
                LineErrorKind::BadValue {
                    name: flag_name(spec),
                    why,
                },
                span.clone(),
            )
        })?,
    };
    if spec.kind == ArgKind::Repeated {
        let entry = map
            .entry(spec.name.clone())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Value::Array(list) = entry {
            list.push(value);
        }
    } else {
        if map.contains_key(&spec.name) {
            return Err(LineError::new(
                LineErrorKind::Repeated(flag_name(spec)),
                span.clone(),
            ));
        }
        map.insert(spec.name.clone(), value);
    }
    Ok(())
}

/// The error for a flag `info` does not take, `shown` as typed.
fn unknown_flag(info: &CommandInfo, shown: String, span: Range<usize>) -> LineError {
    let help = nearest_flag(Some(info), &shown).map_or_else(
        || format!("teapot {} --help lists its flags", info.spec().words()),
        |near| format!("did you mean {near}?"),
    );
    LineError::new(
        LineErrorKind::UnknownFlag {
            command: info.spec().words(),
            flag: shown,
        },
        span,
    )
    .with_help(help)
}

/// The value of a flag: `inline`, or the next word unless it is a flag.
fn flag_value(
    spec: &ArgSpec,
    inline: Option<String>,
    word: &Word,
    words: &[Word],
    i: &mut usize,
) -> Result<(String, Range<usize>), LineError> {
    if let Some(v) = inline {
        return Ok((v, word.span.clone()));
    }
    match words.get(*i) {
        Some(next) if !next.text.starts_with('-') || next.text == "-" => {
            *i += 1;
            Ok((next.text.clone(), next.span.clone()))
        }
        _ => Err(LineError::new(
            LineErrorKind::MissingValue(flag_name(spec)),
            word.span.clone(),
        )),
    }
}

/// A word of short flags (`-n5`, `-n=5`, `-ab`) into `map`.
fn shorts(
    info: &CommandInfo,
    map: &mut Map<String, Value>,
    word: &Word,
    words: &[Word],
    i: &mut usize,
) -> Result<(), LineError> {
    let chars: Vec<char> = word.text.chars().skip(1).collect();
    for (at, &c) in chars.iter().enumerate() {
        let Some(spec) = own_flags(info).find(|a| a.short == Some(c)) else {
            return Err(unknown_flag(info, format!("-{c}"), word.span.clone()));
        };
        let tail: String = chars[at + 1..].iter().collect();
        if spec.kind == ArgKind::Switch {
            if tail.starts_with('=') {
                return Err(LineError::new(
                    LineErrorKind::BadValue {
                        name: flag_name(spec),
                        why: "takes no value".to_owned(),
                    },
                    word.span.clone(),
                ));
            }
            // More switches may follow in the same word (`-ab`).
            put(map, spec, "", &word.span)?;
            continue;
        }
        let tail = tail.strip_prefix('=').unwrap_or(&tail).to_owned();
        let (text, span) = flag_value(spec, (!tail.is_empty()).then_some(tail), word, words, i)?;
        return put(map, spec, &text, &span);
    }
    Ok(())
}

/// The command's arguments from the words after its name; global flags among
/// them go to `globals`.
fn arguments(
    info: &CommandInfo,
    words: &[Word],
    globals: &mut Vec<Given>,
) -> Result<Map<String, Value>, LineError> {
    let mut map = Map::new();
    let positionals = positionals(info);
    let mut index = 0;
    let mut dashes = false;
    let mut trailing = false;
    let mut i = 0;
    while i < words.len() {
        let word = &words[i];
        if !dashes && !trailing && word.text == "--" {
            dashes = true;
            i += 1;
            continue;
        }
        let flagish = !dashes && !trailing && word.text.starts_with('-') && word.text != "-";
        if !flagish {
            i += 1;
            let Some(spec) = positionals.get(index) else {
                return Err(LineError::new(
                    LineErrorKind::Extra(word.text.clone()),
                    word.span.clone(),
                ));
            };
            put(&mut map, spec, &word.text, &word.span)?;
            if spec.trailing {
                trailing = true;
            }
            if spec.kind != ArgKind::Repeated {
                index += 1;
            }
            continue;
        }
        if let Some((given, n)) = take_global(words, i) {
            globals.push(given);
            i += n;
            continue;
        }
        i += 1;
        let Some(rest) = word.text.strip_prefix("--") else {
            shorts(info, &mut map, word, words, &mut i)?;
            continue;
        };
        let (long, inline) = rest
            .split_once('=')
            .map_or((rest, None), |(l, v)| (l, Some(v.to_owned())));
        let Some(spec) = own_flags(info).find(|a| a.long == long) else {
            return Err(unknown_flag(info, format!("--{long}"), word.span.clone()));
        };
        if spec.kind == ArgKind::Switch {
            if inline.is_some() {
                return Err(LineError::new(
                    LineErrorKind::BadValue {
                        name: flag_name(spec),
                        why: "takes no value".to_owned(),
                    },
                    word.span.clone(),
                ));
            }
            put(&mut map, spec, "", &word.span)?;
            continue;
        }
        let (text, span) = flag_value(spec, inline, word, words, &mut i)?;
        put(&mut map, spec, &text, &span)?;
    }
    Ok(map)
}
