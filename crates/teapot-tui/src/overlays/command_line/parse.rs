//! The `:` line's parser: shell words, then the CLI's noun-verb rules over the
//! registry's argument lists.
//!
//! The CLI (`teapot` binary, `cli.rs`) builds a clap tree from each command's
//! [`ArgSpec`]s; the TUI does not link clap, so this module applies the same
//! rules to the same [`ArgSpec`]s:
//!
//! - **Words** are split as a shell would: blanks separate, `'...'` is
//!   literal, `"..."` keeps blanks and takes `\"` and `\\`, a backslash
//!   outside quotes escapes the next character.
//! - **The command** is the longest run of leading words that names a path in
//!   the registry (`flows list`, `stop`, `intercept queue list`). A word that
//!   names nothing suggests the nearest command, as the CLI does (a verb
//!   without its noun, noun and verb swapped, a near spelling).
//! - **Arguments**, after the command: `--long value`, `--long=value`,
//!   `-s value`, `-svalue`; a switch takes no value; a repeated argument may
//!   be given again; other words fill the positional arguments in order, a
//!   repeated positional taking the rest; after `--` every word is
//!   positional, and a trailing argument takes every word once it starts.
//!   Values are checked by type (whole number, number, `true`/`false`, one of
//!   the choices) and put in the JSON object the registry takes; absent
//!   arguments are left out, so the argument type's defaults apply.
//! - **Global flags**: `--dry-run`, `--fields`, `--pass`, `--enforce`,
//!   `--no-enforce` and `--lock-policy` fill the command's argument of that
//!   name, as the CLI's `apply_globals` does; output flags (`--json`,
//!   `--format`, `--raw`, `--quiet`, `--no-color`) and `--yes` are accepted
//!   and do nothing here (the TUI asks before a destructive command);
//!   `--project` and an engine flag on a command without it are refused.
//!
//! `@sel` is passed through as text; the engine resolves it (bn-1nb).
//!
//! Owner: bn-fh0.

use std::ops::Range;
use std::sync::OnceLock;

use serde_json::{Map, Number, Value};
use teapot_api::registry::{ArgKind, ArgSpec, CommandInfo, Effect, ValueType};
use thiserror::Error;

use crate::overlays::completion::{self, Candidate, Completion, SeenValues};

/// The selection, as commands take it.
pub const SELECTION: &str = "@sel";

/// One word of a line, unquoted, and the bytes of the line it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    /// The word as the command sees it.
    pub text: String,
    /// Where it is in the line.
    pub span: Range<usize>,
}

/// Why a line does not parse, and where.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{kind}")]
pub struct LineError {
    /// What is wrong.
    pub kind: LineErrorKind,
    /// The bytes of the line it is about.
    pub span: Range<usize>,
    /// What to do instead (`did you mean `flows list`?`).
    pub help: Option<String>,
}

impl LineError {
    const fn new(kind: LineErrorKind, span: Range<usize>) -> Self {
        Self {
            kind,
            span,
            help: None,
        }
    }

    fn help(mut self, help: impl Into<String>) -> Self {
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
    /// A global flag that cannot apply here.
    #[error("{0}")]
    NotHere(String),
}

/// A parsed line: the command and its arguments as the registry takes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed<'a> {
    /// The command.
    pub info: &'a CommandInfo,
    /// Its arguments, a JSON object.
    pub args: Value,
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

/// Every command the `:` line and the palette know.
#[derive(Debug, Clone)]
pub struct Catalog {
    commands: Vec<CommandInfo>,
}

/// Global flags that only change how the CLI prints, and `--yes`: accepted,
/// and nothing to do in the TUI. `(long, takes a value)`.
const OUTPUT_FLAGS: &[(&str, bool)] = &[
    ("json", false),
    ("format", true),
    ("raw", false),
    ("quiet", false),
    ("no-color", false),
    ("yes", false),
];

/// Global flags that fill a command argument of the same name (the CLI's
/// `globals::SHARED`), by long flag.
const SHARED_FLAGS: &[&str] = &["dry-run", "fields", "pass", "enforce", "lock-policy"];

impl Catalog {
    /// A catalog of `commands`.
    #[must_use]
    pub fn new(mut commands: Vec<CommandInfo>) -> Self {
        commands.sort_by_key(CommandInfo::name);
        commands.dedup_by_key(|c| c.name());
        Self { commands }
    }

    /// The registry's public commands (`teapot_api::commands::ALL`, what the
    /// CLI lists), built once.
    ///
    /// bn-fh0 (M3 seam): commands registered at run time (Lua) are not in
    /// `ALL`; when they exist, this asks the engine for its list instead.
    pub fn registry() -> &'static Self {
        static CATALOG: OnceLock<Catalog> = OnceLock::new();
        CATALOG.get_or_init(|| {
            Self::new(teapot_api::commands::all().unwrap_or_else(|e| {
                tracing::error!("a command declaration is invalid: {e}");
                Vec::new()
            }))
        })
    }

    /// The commands, by name.
    #[must_use]
    pub fn commands(&self) -> &[CommandInfo] {
        &self.commands
    }

    /// One command by dotted name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&CommandInfo> {
        self.commands
            .binary_search_by(|c| c.name().cmp(name))
            .ok()
            .map(|i| &self.commands[i])
    }

    /// The words that may follow `path` (the verbs of a noun), sorted.
    #[must_use]
    pub fn children(&self, path: &[&str]) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = self
            .commands
            .iter()
            .filter_map(|c| {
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

    /// The longest run of `words` that names a path, and how many words it
    /// took.
    fn walk(&self, words: &[Word]) -> (Vec<&'static str>, usize) {
        let mut path: Vec<&'static str> = Vec::new();
        for w in words {
            match self.children(&path).into_iter().find(|s| *s == w.text) {
                Some(segment) => path.push(segment),
                None => break,
            }
        }
        let used = path.len();
        (path, used)
    }

    /// Parses a `:` line. See the module docs.
    ///
    /// # Errors
    ///
    /// [`LineError`] for what the CLI would reject, with the nearest command
    /// or flag as help.
    pub fn parse(&self, line: &str) -> Result<Parsed<'_>, LineError> {
        let words = split(line)?;
        if words.is_empty() {
            return Err(LineError::new(LineErrorKind::Empty, 0..line.len()));
        }
        let (path, used) = self.walk(&words);
        let Some(info) = self.get(&path.join(".")) else {
            if let Some(bad) = words.get(used) {
                let typed: Vec<&str> = words[..=used].iter().map(|w| w.text.as_str()).collect();
                let rest: Vec<&str> = words.iter().map(|w| w.text.as_str()).collect();
                let error = LineError::new(
                    LineErrorKind::UnknownCommand(typed.join(" ")),
                    bad.span.clone(),
                );
                return Err(match self.suggest(&rest).into_iter().next() {
                    Some(near) => error.help(format!("did you mean `{near}`?")),
                    None => error.help("Ctrl-P lists every command"),
                });
            }
            let span = words[0].span.start..line.len();
            return Err(LineError::new(
                LineErrorKind::MissingVerb {
                    noun: path.join(" "),
                    verbs: self.children(&path).join(", "),
                },
                span,
            ));
        };
        let args = arguments(info, &words[used..], line.len())?;
        Ok(Parsed { info, args })
    }

    /// Commands the user may have meant by `words`, nearest first, as words
    /// (`flows list`): a verb without its noun or before it, a verb under the
    /// wrong noun, near spellings. The CLI's rules (`Catalog::suggest`).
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
        // The verb under another noun, or without its noun.
        let depth = path.len().max(1);
        for c in &self.commands {
            let segments: Vec<&str> = c.name().split('.').collect();
            if segments.len() > depth && segments[depth] == unknown {
                add(segments[..=depth].join(" "));
            }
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

    /// What to offer at byte `cursor` of `line`: the next word of a command
    /// name, a flag, a flag's choices, `@sel` for a flow, filter fields and
    /// values (with `seen`) for a filter. `forced` (Tab) also offers at an
    /// empty word.
    #[must_use]
    pub fn complete(
        &self,
        line: &str,
        cursor: usize,
        seen: &SeenValues,
        forced: bool,
    ) -> Option<Completion> {
        let mut cursor = cursor.min(line.len());
        while !line.is_char_boundary(cursor) {
            cursor -= 1;
        }
        let before = &line[..cursor];
        let words = split(before).ok()?;
        let fresh = before.is_empty() || before.ends_with(char::is_whitespace);
        let (done, current, start) = if fresh {
            (&words[..], "", cursor)
        } else {
            let (last, rest) = words.split_last()?;
            // A word with quotes in it is not completed.
            if before[last.span.clone()] != last.text {
                return None;
            }
            (rest, last.text.as_str(), last.span.start)
        };
        let (path, used) = self.walk(done);
        let info = self.get(&path.join("."));
        if used == done.len()
            && !current.starts_with('-')
            && (!current.is_empty() || forced || info.is_none() && !path.is_empty())
        {
            let items: Vec<Candidate> = self
                .children(&path)
                .into_iter()
                .filter(|s| s.starts_with(current))
                .map(|s| {
                    let mut full = path.clone();
                    full.push(s);
                    Candidate::new(s, format!("{s} ")).detail(self.describe(&full))
                })
                .collect();
            if !items.is_empty() {
                return Some(Completion {
                    replace: start..cursor,
                    items,
                    field: None,
                });
            }
        }
        let info = info?;
        let items = arg_candidates(info, &done[used..], current, seen, forced, start)?;
        Some(Completion {
            replace: items.0,
            items: items.1,
            field: None,
        })
    }

    /// A command's summary, or a noun's verbs.
    fn describe(&self, path: &[&str]) -> String {
        self.get(&path.join(".")).map_or_else(
            || self.children(path).join(", "),
            |c| c.spec().summary.to_owned(),
        )
    }
}

/// Usage of `info`: its words, positionals and the summary.
#[must_use]
pub fn usage(info: &CommandInfo) -> String {
    let mut out = info.spec().words();
    for arg in info.args().iter().filter(|a| a.position.is_some()) {
        let name = &arg.value_name;
        let shown = match (arg.required, arg.kind) {
            (true, ArgKind::Repeated) => format!(" <{name}>..."),
            (false, ArgKind::Repeated) => format!(" [{name}]..."),
            (true, _) => format!(" <{name}>"),
            (false, _) => format!(" [{name}]"),
        };
        out.push_str(&shown);
    }
    if info.args().iter().any(|a| a.position.is_none()) {
        out.push_str(" [flags]");
    }
    out.push_str("  ");
    out.push_str(info.spec().summary);
    out
}

/// Candidates after the command's words: `(replaced bytes, items)`.
fn arg_candidates(
    info: &CommandInfo,
    words: &[Word],
    current: &str,
    seen: &SeenValues,
    forced: bool,
    start: usize,
) -> Option<(Range<usize>, Vec<Candidate>)> {
    let end = start + current.len();
    let dashes = words.iter().any(|w| w.text == "--");
    // The value of the flag just before.
    if !dashes
        && let Some(prev) = words.last()
        && let Some(spec) = flag_of(info, &prev.text)
        && spec.kind != ArgKind::Switch
        && !prev.text.contains('=')
    {
        return Some((start..end, values(spec, current, seen)?)).filter(|(_, i)| !i.is_empty());
    }
    if !dashes && current.starts_with('-') || forced && current.is_empty() && !dashes {
        let given: Vec<&ArgSpec> = words
            .iter()
            .filter_map(|w| flag_of(info, &w.text))
            .collect();
        let items: Vec<Candidate> = info
            .args()
            .iter()
            .filter(|a| a.position.is_none())
            .filter(|a| a.kind == ArgKind::Repeated || !given.iter().any(|g| g.name == a.name))
            .map(|a| (a, format!("--{}", a.long)))
            .filter(|(_, long)| long.starts_with(current))
            .map(|(a, long)| {
                let insert = format!("{long} ");
                Candidate::new(long, insert).detail(first_sentence(a.help.as_deref()))
            })
            .collect();
        return (!items.is_empty()).then_some((start..end, items));
    }
    // A positional: which one is next.
    let positionals: Vec<&ArgSpec> = info
        .args()
        .iter()
        .filter(|a| a.position.is_some())
        .collect();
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
            skip = flag_of(info, &w.text)
                .is_some_and(|s| s.kind != ArgKind::Switch && !w.text.contains('='));
            continue;
        }
        if positionals
            .get(index)
            .is_some_and(|p| p.kind != ArgKind::Repeated)
        {
            index += 1;
        }
    }
    let spec = positionals.get(index)?;
    let items = values(spec, current, seen)?;
    (!items.is_empty()).then_some((start..end, items))
}

/// The values to offer for `spec` at the word `current`. Filter completion
/// replaces part of the word; its items are turned into whole words.
fn values(spec: &ArgSpec, current: &str, seen: &SeenValues) -> Option<Vec<Candidate>> {
    let simple = |list: Vec<&str>| {
        list.into_iter()
            .filter(|v| v.starts_with(current) && *v != current)
            .map(|v| Candidate::new(v, format!("{} ", shell_quote(v))))
            .collect::<Vec<_>>()
    };
    match &spec.value {
        ValueType::Choice(choices) => {
            return Some(simple(choices.iter().map(String::as_str).collect()));
        }
        ValueType::Boolean => return Some(simple(vec!["true", "false"])),
        _ => {}
    }
    if spec.value_name.contains("FLOW") && SELECTION.starts_with(current) && current != SELECTION {
        return Some(vec![
            Candidate::new(SELECTION, format!("{SELECTION} ")).detail("the selected flow"),
        ]);
    }
    if spec.value_name.contains("FILTER") || spec.name == "filter" {
        let c = completion::complete(current, current.len(), seen, false)?;
        return Some(
            c.items
                .iter()
                .map(|cand| {
                    let (word, _) = c.apply(current, cand);
                    let word = word.trim_end();
                    let label = cand.label.clone();
                    let insert = if cand.insert.ends_with(' ') {
                        format!("{} ", shell_quote(word))
                    } else {
                        shell_quote(word)
                    };
                    Candidate::new(label, insert).detail(cand.detail.clone())
                })
                .collect(),
        );
    }
    None
}

/// `word` as one shell word: single-quoted when it has a blank, a quote or a
/// backslash in it.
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

fn first_sentence(text: Option<&str>) -> String {
    let text = text.unwrap_or("");
    let line = text.lines().next().unwrap_or("");
    line.split_once(". ").map_or(line, |(a, _)| a).to_owned()
}

/// The command's flag a word names (`--limit`, `--limit=5`, `-n`).
fn flag_of<'a>(info: &'a CommandInfo, word: &str) -> Option<&'a ArgSpec> {
    let flags = || info.args().iter().filter(|a| a.position.is_none());
    if let Some(long) = word.strip_prefix("--") {
        let long = long.split_once('=').map_or(long, |(l, _)| l);
        return flags().find(|a| a.long == long);
    }
    let short = word.strip_prefix('-')?.chars().next()?;
    flags().find(|a| a.short == Some(short))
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

/// How a flag is shown in messages.
fn flag_name(spec: &ArgSpec) -> String {
    if spec.position.is_some() {
        format!("<{}>", spec.value_name)
    } else {
        format!("--{}", spec.long)
    }
}

/// `text` as `spec`'s value type.
fn typed(spec: &ArgSpec, text: &str) -> Result<Value, String> {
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

/// Puts `value` for `spec` into `map`.
fn put(
    map: &mut Map<String, Value>,
    spec: &ArgSpec,
    value: Value,
    span: &Range<usize>,
) -> Result<(), LineError> {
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

/// A flag word as `(long name, inline value)`: `--limit=5` is
/// `("limit", Some("5"))`, `-n5` is `("limit", Some("5"))` when `-n` is
/// `--limit`'s short; an unknown short stays `-x`.
fn split_flag(info: &CommandInfo, word: &str) -> (String, Option<String>) {
    if let Some(rest) = word.strip_prefix("--") {
        return rest.split_once('=').map_or_else(
            || (rest.to_owned(), None),
            |(f, v)| (f.to_owned(), Some(v.to_owned())),
        );
    }
    let mut chars = word.chars().skip(1);
    let c = chars.next().unwrap_or('-');
    let tail: String = chars.collect();
    let long = info
        .args()
        .iter()
        .find(|a| a.position.is_none() && a.short == Some(c))
        .map_or_else(|| format!("-{c}"), |a| a.long.clone());
    let tail = tail.strip_prefix('=').unwrap_or(&tail).to_owned();
    (long, (!tail.is_empty()).then_some(tail))
}

/// The command's arguments from the words after its name.
#[allow(
    clippy::too_many_lines,
    reason = "one pass over the words, as clap's: splitting it hides the order of the rules"
)]
fn arguments(info: &CommandInfo, words: &[Word], line_len: usize) -> Result<Value, LineError> {
    let words_of = info.spec().words();
    let mut map = Map::new();
    let positionals: Vec<&ArgSpec> = info
        .args()
        .iter()
        .filter(|a| a.position.is_some())
        .collect();
    let mut index = 0;
    let mut dashes = false;
    let mut trailing = false;
    let mut i = 0;
    while i < words.len() {
        let word = &words[i];
        i += 1;
        if !dashes && !trailing && word.text == "--" {
            dashes = true;
            continue;
        }
        let flagish = !dashes && !trailing && word.text.starts_with('-') && word.text != "-";
        if !flagish {
            let Some(spec) = positionals.get(index) else {
                return Err(LineError::new(
                    LineErrorKind::Extra(word.text.clone()),
                    word.span.clone(),
                ));
            };
            let value = typed(spec, &word.text).map_err(|why| {
                LineError::new(
                    LineErrorKind::BadValue {
                        name: flag_name(spec),
                        why,
                    },
                    word.span.clone(),
                )
            })?;
            put(&mut map, spec, value, &word.span)?;
            if spec.trailing {
                trailing = true;
            }
            if spec.kind != ArgKind::Repeated {
                index += 1;
            }
            continue;
        }
        let (flag, inline) = split_flag(info, &word.text);
        let spec = info
            .args()
            .iter()
            .find(|a| a.position.is_none() && a.long == flag);
        let Some(spec) = spec else {
            // Global flags the command does not declare.
            if let Some((_, takes)) = OUTPUT_FLAGS.iter().find(|(f, _)| *f == flag) {
                if *takes && inline.is_none() {
                    i += 1;
                }
                continue;
            }
            if flag == "fields" {
                if inline.is_none() {
                    i += 1;
                }
                continue;
            }
            if flag == "dry-run" && info.spec().effect == Effect::ReadOnly {
                continue;
            }
            if flag == "dry-run" {
                return Err(LineError::new(
                    LineErrorKind::NotHere(format!(
                        "{words_of} has no dry run; run it without --dry-run"
                    )),
                    word.span.clone(),
                ));
            }
            if flag == "no-enforce"
                && let Some(enforce) = info.arg("enforce")
            {
                put(&mut map, enforce, Value::Bool(false), &word.span)?;
                continue;
            }
            if flag == "project" {
                return Err(LineError::new(
                    LineErrorKind::NotHere(
                        "--project: the TUI works on the project it opened".to_owned(),
                    ),
                    word.span.clone(),
                ));
            }
            if SHARED_FLAGS.contains(&flag.as_str()) || flag == "no-enforce" {
                return Err(LineError::new(
                    LineErrorKind::NotHere(format!(
                        "--{flag} applies when an engine starts; {words_of} does not take it"
                    )),
                    word.span.clone(),
                ));
            }
            let shown = if word.text.starts_with("--") {
                format!("--{flag}")
            } else {
                flag.clone()
            };
            let error = LineError::new(
                LineErrorKind::UnknownFlag {
                    command: words_of,
                    flag: shown,
                },
                word.span.clone(),
            );
            return Err(match nearest_flag(info, &flag) {
                Some(near) => error.help(format!("did you mean {near}?")),
                None => error.help(format!(
                    "teapot {} --help lists its flags",
                    info.spec().words()
                )),
            });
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
            put(&mut map, spec, Value::Bool(true), &word.span)?;
            continue;
        }
        let (text, span) = match inline {
            Some(v) => (v, word.span.clone()),
            None => match words.get(i) {
                Some(next) if !next.text.starts_with('-') || next.text == "-" => {
                    i += 1;
                    (next.text.clone(), next.span.clone())
                }
                _ => {
                    return Err(LineError::new(
                        LineErrorKind::MissingValue(flag_name(spec)),
                        word.span.clone(),
                    ));
                }
            },
        };
        // The global `--fields a,b` form.
        let parts: Vec<&str> = if spec.name == "fields" {
            text.split(',').filter(|p| !p.is_empty()).collect()
        } else {
            vec![text.as_str()]
        };
        for part in parts {
            let value = typed(spec, part).map_err(|why| {
                LineError::new(
                    LineErrorKind::BadValue {
                        name: flag_name(spec),
                        why,
                    },
                    span.clone(),
                )
            })?;
            put(&mut map, spec, value, &span)?;
        }
    }
    let missing: Vec<String> = info
        .args()
        .iter()
        .filter(|a| a.required && !map.contains_key(&a.name))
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
        .help(usage(info)));
    }
    Ok(Value::Object(map))
}

/// The flag of `info` (or a global flag) nearest to `bad`.
fn nearest_flag(info: &CommandInfo, bad: &str) -> Option<String> {
    let bad = bad.trim_start_matches('-');
    info.args()
        .iter()
        .filter(|a| a.position.is_none())
        .map(|a| a.long.as_str())
        .chain(OUTPUT_FLAGS.iter().map(|(f, _)| *f))
        .map(|l| (distance(bad, l), l))
        .filter(|(d, l)| *d <= 2.max(l.len() / 3) && *d < l.len())
        .min()
        .map(|(_, l)| format!("--{l}"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The public commands and the debug ones the CLI's own tests use.
    fn catalog() -> Catalog {
        let mut all = teapot_api::commands::all().expect("valid");
        all.extend(teapot_api::commands::debug::all().expect("valid"));
        Catalog::new(all)
    }

    fn texts(line: &str) -> Vec<String> {
        split(line)
            .expect("splits")
            .into_iter()
            .map(|w| w.text)
            .collect()
    }

    #[test]
    fn words_split_like_a_shell() {
        assert_eq!(texts("  a  b "), ["a", "b"]);
        assert_eq!(
            texts(r#"a 'b c' "d \"e\" \x" f\ g"#),
            ["a", "b c", r#"d "e" \x"#, "f g"]
        );
        assert_eq!(texts("x'y'z"), ["xyz"]);
        let error = split("a 'b").expect_err("open quote");
        assert_eq!(
            (error.kind, error.span),
            (LineErrorKind::Unclosed('\''), 2..4)
        );
        assert_eq!(split("").expect("empty").len(), 0);
    }

    // The CLI's own parser tests (`teapot/src/cli.rs`), on the same commands.

    #[test]
    fn arguments_become_the_registry_object() {
        let c = catalog();
        let p = c
            .parse("debug echo a b --fail gate --level 2 --one")
            .expect("parses");
        assert_eq!(p.info.name(), "debug.echo");
        assert_eq!(
            p.args,
            json!({"text": ["a", "b"], "fail": "gate", "level": 2, "one": true})
        );
        assert_eq!(c.parse("debug echo").expect("parses").args, json!({}));
    }

    #[test]
    fn dry_run_maps_onto_the_argument_and_engine_flags_are_refused() {
        let c = catalog();
        let p = c.parse("debug echo x --dry-run").expect("parses");
        assert_eq!(p.args["dry_run"], json!(true));
        let e = c.parse("debug echo --pass p.toml").expect_err("refused");
        assert!(matches!(e.kind, LineErrorKind::NotHere(_)), "{e}");
    }

    #[test]
    fn trailing_takes_hyphen_words() {
        let c = catalog();
        let p = c
            .parse(r#"debug sibling -- sh -c "exit 2""#)
            .expect("parses");
        assert_eq!(p.args, json!({"command": ["sh", "-c", "exit 2"]}));
    }

    #[test]
    fn invalid_values_are_refused_with_the_reason() {
        let c = catalog();
        let e = c.parse("debug echo --level two").expect_err("rejected");
        assert!(matches!(e.kind, LineErrorKind::BadValue { .. }), "{e}");
        assert_eq!(e.span, 19..22);
        let e = c.parse("debug echo --fail nope").expect_err("rejected");
        assert!(e.to_string().contains("is not one of"), "{e}");
        let e = c.parse("debug echo --level").expect_err("no value");
        assert_eq!(e.kind, LineErrorKind::MissingValue("--level".into()));
        let e = c
            .parse("debug echo --level 1 --level 2")
            .expect_err("twice");
        assert_eq!(e.kind, LineErrorKind::Repeated("--level".into()));
    }

    #[test]
    fn suggestions_for_nouns_and_verbs() {
        let c = catalog();
        assert_eq!(c.suggest(&["echo", "debug"]), ["debug echo"]);
        assert_eq!(c.suggest(&["echo"]), ["debug echo"]);
        assert_eq!(c.suggest(&["debug", "ecko"]), ["debug echo"]);
        assert_eq!(c.suggest(&["debgu", "echo"]), ["debug"]);
        assert_eq!(c.suggest(&["debug", "echo", "x"]), Vec::<String>::new());
    }

    #[test]
    fn unknown_commands_and_flags_say_the_nearest() {
        let c = catalog();
        let e = c.parse("flows lst status:5xx").expect_err("unknown");
        assert_eq!(e.kind, LineErrorKind::UnknownCommand("flows lst".into()));
        assert_eq!(e.span, 6..9);
        assert_eq!(e.help.as_deref(), Some("did you mean `flows list`?"));
        let e = c.parse("debug echo --levle 2").expect_err("unknown flag");
        assert_eq!(e.help.as_deref(), Some("did you mean --level?"));
        let e = c.parse("flows").expect_err("no verb");
        assert!(matches!(e.kind, LineErrorKind::MissingVerb { .. }), "{e}");
        assert!(e.to_string().contains("list"), "{e}");
        let e = c.parse("stop now").expect_err("extra");
        assert_eq!(e.kind, LineErrorKind::Extra("now".into()));
    }

    #[test]
    fn real_commands_parse_as_on_the_shell() {
        let c = catalog();
        let p = c
            .parse("flows list host:api status:5xx -n 5")
            .expect("parses");
        assert_eq!(p.info.name(), "flows.list");
        assert_eq!(
            p.args,
            json!({"filter": ["host:api", "status:5xx"], "limit": 5})
        );
        let p = c.parse("flows tag @sel todo later").expect("parses");
        assert_eq!(p.args, json!({"target": "@sel", "tags": ["todo", "later"]}));
        let p = c.parse("config set log.level warn --json").expect("parses");
        assert_eq!(p.args, json!({"key": "log.level", "value": "warn"}));
        let e = c.parse("config set log.level").expect_err("missing");
        assert_eq!(e.kind, LineErrorKind::Missing("<VALUE>".into()));
    }

    fn labels(c: &Completion) -> Vec<&str> {
        c.items.iter().map(|i| i.label.as_str()).collect()
    }

    #[test]
    fn completion_offers_nouns_verbs_flags_and_values() {
        let c = catalog();
        let seen = SeenValues::default();
        let at = |line: &str| c.complete(line, line.len(), &seen, false);
        let got = at("flo").expect("nouns");
        assert_eq!(labels(&got), ["flows"]);
        assert_eq!(got.apply("flo", &got.items[0]).0, "flows ");
        let got = at("flows l").expect("verbs");
        assert_eq!(labels(&got), ["list"]);
        assert!(
            at("flows ").is_some_and(|g| labels(&g).contains(&"show")),
            "verbs of a noun"
        );
        let got = at("flows list --li").expect("flags");
        assert_eq!(labels(&got), ["--limit"]);
        let got = at("flows show @").expect("selection");
        assert_eq!(labels(&got), ["@sel"]);
        let got = at("flows list sta").expect("filter fields");
        assert_eq!(labels(&got), ["status:", "state:"]);
        assert_eq!(
            got.apply("flows list sta", &got.items[0]).0,
            "flows list status:"
        );
        let got = at("debug echo --fail ").expect("choices");
        assert!(labels(&got).contains(&"gate"), "{:?}", labels(&got));
        assert!(at("").is_none(), "nothing until Tab");
        assert!(
            c.complete("", 0, &seen, true)
                .is_some_and(|g| g.items.len() > 5)
        );
        assert!(at("flows list 'sta").is_none(), "inside quotes");
    }

    #[test]
    fn hostile_lines_do_not_panic() {
        let c = catalog();
        for line in [
            "\"",
            "'",
            "\\",
            "-",
            "--",
            "--=",
            "-=",
            "flows list --=x",
            "é ü",
            "flows list -é",
            "debug echo -",
        ] {
            let _ = c.parse(line);
            for i in 0..=line.len() {
                let _ = c.complete(line, i, &SeenValues::default(), true);
            }
        }
    }
}
