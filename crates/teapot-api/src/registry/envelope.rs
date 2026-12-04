//! Result envelope: an object with a named collection key and an `advice` array
//! (plan 7.2, CLI conventions "JSON envelope convention").
//!
//! ```json
//! {"flow": {"id": 431, "status": 500},
//!  "advice": [{"level": "info", "type": "next", "message": "teapot flows diff 412 431"}]}
//! ```
//!
//! Errors use the same shape with the collection key `error`; see
//! [`CommandError::to_envelope`](super::CommandError::to_envelope).

use std::borrow::Cow;

use schemars::JsonSchema;
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Value};
use thiserror::Error;

use super::command::Redaction as ArgClass;
use super::error::{Exit, is_kebab};

/// How much an advice entry matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AdviceLevel {
    /// Something to know or do next.
    Info,
    /// Something probably wrong or guessed.
    Warn,
    /// Something failed (a gate, a partial batch).
    Error,
}

/// One advice entry: a level, a short kebab-case `type` for programs to match
/// on, a message, and optionally the one command that follows it up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Advice {
    /// Level.
    pub level: AdviceLevel,
    /// Stable kebab-case identifier: `next`, `guessed-scope`, `gate-failed`.
    #[serde(rename = "type")]
    pub kind: Cow<'static, str>,
    /// One line for people. For `next`, the command itself.
    pub message: String,
    /// The command that acts on this advice, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<CommandLine>,
}

/// The command a UI offers as the default action for `advice` (Enter on a
/// result).
///
/// bn-wg0a, one rule: when the result has a `next`, the default is the
/// `next`; another advice's command (`flows replay N`, a recording, a
/// `--help`) is offered, never the default. Without a `next`, the first
/// command any advice has.
#[must_use]
pub fn default_command(advice: &[Advice]) -> Option<&str> {
    advice
        .iter()
        .find(|a| a.kind == "next")
        .and_then(|a| a.command.as_deref())
        .or_else(|| advice.iter().find_map(|a| a.command.as_deref()))
}

/// A command line teapot prints for a person or an agent to run.
///
/// It is built from the arguments as the audit log records them (user
/// information removed, secret values masked). A line that recording changed
/// is not offered as a command: it is shown in a message with a note instead.
// There is no way to make one from a `String`. The constructors are:
// `fixed` (a `&'static str` literal), `with_ids` (a literal template and
// numbers), `with_classed` (a literal template and values, each with its
// argument class, recorded as the audit log records that class, then
// quoted), `call_command` (a registered command's call), `from_words` and
// `stored` (a line parsed as a registered command and recorded by its
// declared classes) and `withheld` (a literal whose arguments are left
// out). `with_tail*` and `then` add to a line. A line that recording
// changed serializes as null: it is never a command field.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema)]
#[serde(transparent)]
pub struct CommandLine {
    // A boxed string: the type stays the size of a `String`, so the errors
    // that hold one stay small.
    line: Box<str>,
    #[serde(skip)]
    redacted: bool,
    /// bn-13yf round 10: the line holds the text of an argument of no class,
    /// which the record keeps as its size alone. It is printed to the person
    /// who typed it ([`for_person`]); stored, logged or sent anywhere else it
    /// is null, like a redacted line.
    #[serde(skip)]
    held: bool,
    /// bn-1fva: read from storage and holding text of no class: not yet
    /// checked against the project's names ([`verify`](Self::verify)).
    /// Until then it is null everywhere, the person's reply included, is
    /// never runnable and never stands in advice.
    #[serde(skip)]
    unverified: bool,
}

// bn-3o32: a redacted line is never a command field. Every result, job row,
// stored record and event that holds one writes null; the line is in the
// text of a message, with the note.
impl Serialize for CommandLine {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.redacted || self.unverified || (self.held && !FOR_PERSON.with(std::cell::Cell::get))
        {
            serializer.serialize_none()
        } else {
            serializer.serialize_str(&self.line)
        }
    }
}

/// A number a command line may carry: an ID, a count, an offset. Not text.
pub trait CommandId {
    /// The number as it is written in a command.
    fn command_id(&self) -> String;
}

macro_rules! command_ids {
    ($($t:ty),*) => {$(impl CommandId for $t {
        fn command_id(&self) -> String { self.to_string() }
    })*};
}
command_ids!(u8, u16, u32, u64, usize, i32, i64);

impl CommandId for teapot_core::flow::FlowId {
    fn command_id(&self) -> String {
        self.0.to_string()
    }
}

impl<T: CommandId + ?Sized> CommandId for &T {
    fn command_id(&self) -> String {
        (**self).command_id()
    }
}

/// Fills the `{}` of `template` in order.
fn fill(template: &'static str, values: &[String]) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    let mut it = values.iter();
    while let Some(i) = rest.find("{}") {
        out.push_str(&rest[..i]);
        out.push_str(it.next().map_or("", String::as_str));
        rest = &rest[i + 2..];
    }
    out.push_str(rest);
    let spare = it.next().is_some();
    debug_assert!(!spare, "more values than `{{}}` in {template:?}");
    out
}

/// Single-quotes `word` for a POSIX shell, unless it needs no quotes.
fn quote(word: &str) -> String {
    let plain = !word.is_empty()
        && word.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'-' | b'_' | b'.' | b'/' | b':' | b'@' | b',' | b'=' | b'+' | b'%'
                )
        });
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// A `String` is not a command line (compile-time guard; hidden, since the
/// docs of [`CommandLine`] are the schema's description):
///
/// ```compile_fail
/// use teapot_api::registry::CommandLine;
/// let text = String::from("teapot scope add secret.example");
/// let _line: CommandLine = text.into();
/// ```
///
/// ```compile_fail
/// use teapot_api::registry::CommandLine;
/// let text = String::from("teapot scope add secret.example");
/// let _line = CommandLine::fixed(&text);
/// ```
///
/// ```compile_fail
/// use teapot_api::registry::{Advice, CommandLine};
/// let text = format!("teapot flows show {}", 7);
/// let _ = Advice::next(text);
/// ```
#[doc(hidden)]
pub const fn string_is_not_a_command_line() {}

impl CommandLine {
    /// A literal line with no argument in it.
    #[must_use]
    pub fn fixed(line: &'static str) -> Self {
        Self {
            line: line.into(),
            redacted: false,
            held: false,
            unverified: false,
        }
    }

    /// A line a rule or an earlier call stored (a lead's `follow_up`): one
    /// line of printable ASCII that starts with `teapot ` and parses as a
    /// registered command. It is recorded by that command's declared
    /// argument classes ([`from_words`](Self::from_words)) and marked when
    /// that changed it. `None` for anything else.
    #[must_use]
    pub fn stored(line: &str) -> Option<Self> {
        if !line.starts_with("teapot ") || !line.bytes().all(|b| (0x20..0x7f).contains(&b)) {
            return None;
        }
        crate::commands::line_of_text(line)
    }

    /// A one-line fix hint that crossed a boundary as text (a Lua operation's
    /// refusal): no control character. A hint that is a `teapot` line is
    /// recorded as [`stored`](Self::stored) records it; any other hint is
    /// prose and is recorded as text. `None` for anything else.
    #[must_use]
    pub fn stored_hint(line: &str) -> Option<Self> {
        if line.is_empty() || line.chars().any(char::is_control) {
            return None;
        }
        if line.starts_with("teapot ") {
            return Self::stored(line);
        }
        let recorded = super::redaction::filter_for_record(line);
        Some(Self {
            redacted: recorded != line,
            line: recorded.into_boxed_str(),
            held: false,
            unverified: false,
        })
    }

    /// The command-line words of a `teapot` call (without the program
    /// name), parsed as a registered command and recorded by its declared
    /// argument classes: a value a class records as a reference (a header,
    /// a body, a setting, a rule's words, a program's words) is left out and
    /// the line is marked redacted. `None` when the words are no registered
    /// command; the caller then prints [`withheld`](Self::withheld).
    #[must_use]
    pub fn from_words(words: &[String]) -> Option<Self> {
        Self::from_words_with(words, |_| {})
    }

    /// [`from_words`](Self::from_words) with the global flags changed
    /// first (the launcher's `--no-enforce` and `--project`).
    #[must_use]
    pub fn from_words_with(
        words: &[String],
        globals: impl FnOnce(&mut super::argv::GlobalFlags),
    ) -> Option<Self> {
        crate::commands::line_of_words(words, globals)
    }

    /// A literal line whose arguments are left out: it is marked redacted,
    /// so it is shown in a message with the note and never as a command.
    #[must_use]
    pub fn withheld(line: &'static str) -> Self {
        Self {
            line: line.into(),
            redacted: true,
            held: false,
            unverified: false,
        }
    }

    /// `teapot` followed by the space-separated `words` of a command's name
    /// (`flows list`), each recorded and quoted of its own.
    #[must_use]
    pub fn for_command(words: &str) -> Self {
        words
            .split(' ')
            .filter(|w| !w.is_empty())
            .fold(Self::fixed("teapot"), |line, word| {
                line.with_tail_classed("{}", &[(ArgClass::Filter, &word)])
            })
    }

    /// A literal `template` whose `{}` are numbers.
    #[must_use]
    pub fn with_ids(template: &'static str, ids: &[&dyn CommandId]) -> Self {
        let values: Vec<String> = ids.iter().map(|i| CommandId::command_id(*i)).collect();
        Self {
            line: fill(template, &values).into_boxed_str(),
            redacted: false,
            held: false,
            unverified: false,
        }
    }

    /// A literal `template` whose `{}` are values, each with the class of
    /// the argument it fills: recorded as the audit log records that class
    /// ([`ArgClass`]; a header, a body, a setting or a word list becomes a
    /// placeholder, a URL or a filter loses user information and secrets),
    /// then quoted for a shell. The line is marked redacted when recording
    /// changed a value.
    #[must_use]
    pub fn with_classed(
        template: &'static str,
        values: &[(ArgClass, &dyn std::fmt::Display)],
    ) -> Self {
        let mut redacted = false;
        let values: Vec<String> = values
            .iter()
            .map(|(class, v)| {
                let v = v.to_string();
                let recorded = super::redaction::text_for_line(*class, &v);
                redacted |= recorded != v;
                quote(&recorded)
            })
            .collect();
        Self {
            line: fill(template, &values).into_boxed_str(),
            redacted,
            held: false,
            unverified: false,
        }
    }

    /// The line from a registered command's recorded call (the registry's
    /// [`call_command`](super::call_command)).
    pub(crate) fn from_call(line: String, redacted: bool) -> Self {
        Self::from_call_held(line, redacted, false)
    }

    /// [`from_call`](Self::from_call) for a line that holds the text of an
    /// argument of no class (`held`): printed to its person, null anywhere
    /// else.
    pub(crate) fn from_call_held(line: String, redacted: bool, held: bool) -> Self {
        Self {
            line: line.into_boxed_str(),
            redacted,
            held,
            unverified: false,
        }
    }

    /// A line of this crate's own: its words come from the command
    /// declarations and its ids and names from the registry, never from an
    /// argument a person typed.
    pub(crate) fn from_call_clean(line: impl Into<String>) -> Self {
        Self {
            line: line.into().into_boxed_str(),
            redacted: false,
            held: false,
            unverified: false,
        }
    }

    /// The line with a literal `template` added after it, its `{}` numbers.
    #[must_use]
    pub fn with_tail_ids(mut self, template: &'static str, ids: &[&dyn CommandId]) -> Self {
        let values: Vec<String> = ids.iter().map(|i| CommandId::command_id(*i)).collect();
        self.push(&fill(template, &values));
        self
    }

    /// Adds a space and `tail` to the line.
    fn push(&mut self, tail: &str) {
        let mut line = std::mem::take(&mut self.line).into_string();
        line.push(' ');
        line.push_str(tail);
        self.line = line.into_boxed_str();
    }

    /// The line with a literal `template` added after it, its `{}` values
    /// recorded by their classes and quoted
    /// ([`with_classed`](Self::with_classed)).
    #[must_use]
    pub fn with_tail_classed(
        mut self,
        template: &'static str,
        values: &[(ArgClass, &dyn std::fmt::Display)],
    ) -> Self {
        let tail = Self::with_classed(template, values);
        self.redacted |= tail.redacted;
        self.held |= tail.held;
        self.unverified |= tail.unverified;
        self.push(&tail.line);
        self
    }

    /// The line with the words of another line added after it (recording
    /// that changed either one marks the whole line).
    #[must_use]
    pub fn then(mut self, tail: &Self) -> Self {
        self.redacted |= tail.redacted;
        self.held |= tail.held;
        self.unverified |= tail.unverified;
        self.push(&tail.line);
        self
    }

    /// The line with a literal added after it.
    #[must_use]
    pub fn with_tail(mut self, tail: &'static str) -> Self {
        self.push(tail);
        self
    }

    /// The same line after a front end added a recorded `part` of its own
    /// (the CLI adds `--project DIR` to the commands it prints): `change`
    /// gets the line and the part's text. The line is redacted when it was or
    /// when recording changed the part.
    #[must_use]
    pub fn reworded(
        mut self,
        part: &super::redaction::Recorded,
        change: impl FnOnce(&str, &str) -> String,
    ) -> Self {
        self.line = change(&self.line, part.as_str()).into_boxed_str();
        self.redacted |= part.changed();
        self
    }

    /// The line. bn-1fva: an [unverified](Self::is_unverified) line shows
    /// only the withheld mark: its text reaches no message, advice or fix.
    #[must_use]
    pub fn as_str(&self) -> &str {
        if self.unverified {
            super::redaction::WITHHELD
        } else {
            &self.line
        }
    }

    /// The line when it can be run as printed (recording did not change it),
    /// and whether it was changed: for a result field that is absent when the
    /// line is not runnable.
    #[must_use]
    pub fn runnable(self) -> (Option<Self>, bool) {
        let redacted = self.redacted;
        ((!redacted && !self.unverified).then_some(self), redacted)
    }

    /// bn-1fva: [`runnable`](Self::runnable) for a line read from storage:
    /// an unverified one is [`verify`](Self::verify)'d with `known` first.
    /// `(None, false)` when that drops it.
    #[must_use]
    pub fn runnable_known(self, known: &super::Known) -> (Option<Self>, bool) {
        if self.redacted {
            return (None, true);
        }
        self.verify(known).map_or((None, false), Self::runnable)
    }

    /// bn-1fva: whether the line was read from storage holding text of no
    /// class and is not yet [`verify`](Self::verify)'d: not a command.
    #[must_use]
    pub const fn is_unverified(&self) -> bool {
        self.unverified
    }

    /// bn-1fva: a line read from storage, checked against the project's
    /// names now (`known`: the sessions the store holds, the registered
    /// checks). The words are parsed again and recorded with `known`; the
    /// line comes back only when that records every argument to exactly the
    /// stored text (nothing held, nothing redacted). `None` otherwise: a
    /// session since removed, a check no longer registered, or any other
    /// typed text a row holds (an older teapot's, or an edited row). A line
    /// that needs no check is returned as it is.
    #[must_use]
    pub fn verify(self, known: &super::Known) -> Option<Self> {
        if !self.unverified {
            return Some(self);
        }
        let again = crate::commands::line_of_text_known(&self.line, known)?;
        (!again.redacted && !again.held && !again.unverified && again.line == self.line)
            .then_some(again)
    }

    /// Whether the line is null where it is stored: recording changed it, or
    /// it holds text of no class (bn-13yf round 10). A stored result that
    /// keeps this flag can still say a command exists.
    #[must_use]
    pub const fn is_unstored(&self) -> bool {
        self.redacted || self.held || self.unverified
    }

    /// Whether recording changed the line.
    #[must_use]
    pub const fn is_redacted(&self) -> bool {
        self.redacted
    }
}

// bn-3o32: a value read from storage or the wire is untrusted until the
// current rules have classed it. A string is never taken as it stands: a
// `teapot` line is parsed as a registered command and recorded by its declared
// classes (`stored`), any other text goes through the record rule
// (`stored_hint`), and a line that does not parse, holds a control character
// or is changed by recording is marked redacted (it serializes as null and is
// never offered as a command). A job row an older teapot wrote with a plain
// command string therefore cannot show a credential again.
impl<'de> Deserialize<'de> for CommandLine {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        // The one exception: text a front end reads from the engine's own
        // reply (`from_wire`), which the engine wrote with the current rules
        // and serialized as null when it was redacted.
        if FROM_WIRE.with(std::cell::Cell::get) {
            return Ok(Self {
                line: text.into_boxed_str(),
                redacted: false,
                held: false,
                unverified: false,
            });
        }
        Ok(Self::untrusted(&text))
    }
}

thread_local! {
    static FROM_WIRE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FOR_PERSON: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs `serialize` for the reply to the caller (bn-13yf round 10).
///
/// A command line that holds the text of an argument of no class is written
/// as the line, so it runs as printed. Everywhere else (a job row, a stored
/// result, a log line, an event) that line is null: what is stored carries
/// names and sizes, never values.
pub fn for_person<R>(serialize: impl FnOnce() -> R) -> R {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            FOR_PERSON.with(|w| w.set(self.0));
        }
    }
    let _reset = Reset(FOR_PERSON.with(|w| w.replace(true)));
    serialize()
}

/// `value` read as `T` from a reply of the engine (bn-3o32).
///
/// This is the only place a command line's text is taken as it stands.
/// Everything else that reads a `CommandLine` (a job row, a stored result, a
/// fixture) classes the text again by the current rules, so a value an older
/// teapot stored cannot come back as a command.
///
/// # Errors
///
/// The error of `serde_json::from_value`.
pub fn from_wire<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, serde_json::Error> {
    reading_wire(|| serde_json::from_value(value))
}

/// Runs `read` with command lines taken as they stand: for a decoder of the
/// engine's reply frames ([`from_wire`] is the same for one value).
pub fn reading_wire<R>(read: impl FnOnce() -> R) -> R {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            FROM_WIRE.with(|w| w.set(self.0));
        }
    }
    let _reset = Reset(FROM_WIRE.with(|w| w.replace(true)));
    read()
}

impl CommandLine {
    /// `text` as read from storage or the wire: recorded by the current
    /// rules, redacted when they cannot class it or change it.
    #[must_use]
    fn untrusted(text: &str) -> Self {
        let recorded = if text.starts_with("teapot ") {
            // bn-1fva: a stored line that holds text of no class is kept
            // only as unverified: null, not runnable, until a reader checks
            // it against the project's names (`verify`).
            Self::stored(text).map(|mut line| {
                if line.held {
                    line.unverified = true;
                }
                line
            })
        } else {
            Self::stored_hint(text)
        };
        // Text no current rule can class is never shown: only the mark.
        recorded.unwrap_or_else(|| Self {
            line: super::redaction::WITHHELD.into(),
            redacted: true,
            held: false,
            unverified: false,
        })
    }
}

impl std::ops::Deref for CommandLine {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for CommandLine {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl std::fmt::Display for CommandLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PartialEq<str> for CommandLine {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for CommandLine {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl From<&'static str> for CommandLine {
    fn from(line: &'static str) -> Self {
        Self::fixed(line)
    }
}

impl Advice {
    /// The command of this advice as a [`CommandLine`], to carry it on.
    #[must_use]
    pub fn command_line(&self) -> Option<CommandLine> {
        self.command
            .as_deref()
            .map(|c| CommandLine::from_call(c.to_owned(), false))
    }

    /// Advice with the given level, type and message.
    ///
    /// `kind` should be kebab-case; this is checked in debug builds.
    pub fn new(level: AdviceLevel, kind: &'static str, message: impl Into<String>) -> Self {
        debug_assert!(is_kebab(kind), "advice type {kind:?} is not kebab-case");
        Self {
            level,
            kind: Cow::Borrowed(kind),
            message: message.into(),
            command: None,
        }
    }

    /// The `Next:` advice: the command to run next.
    ///
    /// A [`CommandLine`] that recording changed is not runnable: the
    /// advice is an `Info` entry with the line and the note in its message
    /// and no `command`.
    pub fn next(command: impl Into<CommandLine>) -> Self {
        let command = command.into();
        // bn-1fva: a stored line not checked against the project's names is
        // no command, and its text is not shown.
        if command.unverified {
            return Self {
                level: AdviceLevel::Info,
                kind: Cow::Borrowed("next"),
                message: "the next command is not stored (its line held text the record \
                          does not keep)"
                    .to_owned(),
                command: None,
            };
        }
        if command.redacted {
            return Self {
                level: AdviceLevel::Info,
                kind: Cow::Borrowed("next"),
                message: format!("{}{}", command.line, super::REDACTED_COMMAND_NOTE),
                command: None,
            };
        }
        Self {
            level: AdviceLevel::Info,
            kind: Cow::Borrowed("next"),
            message: command.line.to_string(),
            command: Some(command),
        }
    }

    /// Adds the command that acts on this advice. A [`CommandLine`] that
    /// recording changed is shown in the message with the note, not as a
    /// command.
    #[must_use]
    pub fn with_command(mut self, command: impl Into<CommandLine>) -> Self {
        let command = command.into();
        if command.redacted {
            self.message = format!(
                "{}; `{}`{}",
                self.message,
                command.line,
                super::REDACTED_COMMAND_NOTE
            );
        } else {
            self.command = Some(command);
        }
        self
    }
}

/// A gate that failed: findings at or above `--fail-on`, or a run too
/// incomplete to judge. The result is still printed; the exit code is 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateFailed {
    /// Stable kebab-case reason, such as `findings-at-or-above-threshold`.
    pub reason: Cow<'static, str>,
    /// One line for people.
    pub message: String,
}

/// What a handler returns: the value for the collection key, advice, and
/// whether a gate failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply<T> {
    /// The value placed under the collection key.
    pub value: T,
    /// Advice, in order.
    pub advice: Vec<Advice>,
    /// Set when a gate failed (exit 3).
    pub gate: Option<GateFailed>,
}

impl<T> Reply<T> {
    /// A reply with no advice.
    pub const fn new(value: T) -> Self {
        Self {
            value,
            advice: Vec::new(),
            gate: None,
        }
    }

    /// Adds one advice entry.
    #[must_use]
    pub fn advise(mut self, advice: Advice) -> Self {
        self.advice.push(advice);
        self
    }

    /// Adds the `Next:` advice.
    #[must_use]
    pub fn next(self, command: impl Into<CommandLine>) -> Self {
        self.advise(Advice::next(command))
    }

    /// [`next`](Self::next) when there is a command.
    #[must_use]
    pub fn next_opt(self, command: Option<impl Into<CommandLine>>) -> Self {
        match command {
            Some(command) => self.next(command),
            None => self,
        }
    }

    /// Marks a failed gate: exit 3, and an error advice entry of type
    /// `gate-failed` so the JSON says so too.
    #[must_use]
    pub fn fail_gate(mut self, reason: &'static str, message: impl Into<String>) -> Self {
        debug_assert!(is_kebab(reason), "gate reason {reason:?} is not kebab-case");
        let message = message.into();
        self.advice.push(Advice::new(
            AdviceLevel::Error,
            "gate-failed",
            format!("{reason}: {message}"),
        ));
        self.gate = Some(GateFailed {
            reason: Cow::Borrowed(reason),
            message,
        });
        self
    }
}

impl<T> From<T> for Reply<T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

/// A finished result: collection key, value and advice. This is what the CLI
/// prints with `--format json` and the socket sends back.
///
/// The exit code is not part of the JSON body (the CLI uses it as the process
/// status); a transport that needs it carries [`Envelope::exit`] beside the
/// body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    /// The named collection key.
    pub key: Cow<'static, str>,
    /// The value under the key.
    pub value: Value,
    /// Advice, in order.
    pub advice: Vec<Advice>,
    /// 0, or 3 when a gate failed. Errors are [`CommandError`](super::CommandError).
    pub exit: Exit,
}

/// Why a JSON value is not a valid envelope.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EnvelopeError {
    /// Not an object.
    #[error("an envelope must be a JSON object")]
    NotAnObject,
    /// No `advice` array.
    #[error("an envelope must have an `advice` array")]
    NoAdvice,
    /// Not exactly one key besides `advice`.
    #[error("an envelope must have exactly one collection key besides `advice`, found {0}")]
    CollectionKeys(usize),
    /// An advice entry did not parse.
    #[error("invalid advice entry: {0}")]
    Advice(String),
}

impl Envelope {
    /// The JSON body.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut map = Map::with_capacity(2);
        map.insert(self.key.to_string(), self.value.clone());
        map.insert(
            "advice".to_owned(),
            Value::Array(self.advice.iter().map(advice_value).collect()),
        );
        Value::Object(map)
    }

    /// Parses a JSON body (as a socket client receives it). The exit code is
    /// not in the body, so it is set to 0, or 3 if an advice entry has type
    /// `gate-failed`.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError`] when the value is not an object with exactly one
    /// collection key and an `advice` array.
    pub fn from_value(value: Value) -> Result<Self, EnvelopeError> {
        let Value::Object(mut map) = value else {
            return Err(EnvelopeError::NotAnObject);
        };
        let advice = map.remove("advice").ok_or(EnvelopeError::NoAdvice)?;
        let advice: Vec<Advice> =
            from_wire(advice).map_err(|e| EnvelopeError::Advice(e.to_string()))?;
        if map.len() != 1 {
            return Err(EnvelopeError::CollectionKeys(map.len()));
        }
        let Some((key, value)) = map.into_iter().next() else {
            return Err(EnvelopeError::CollectionKeys(0));
        };
        let exit = if advice.iter().any(|a| a.kind == "gate-failed") {
            Exit::GateFailed
        } else {
            Exit::Success
        };
        Ok(Self {
            key: Cow::Owned(key),
            value,
            advice,
            exit,
        })
    }
}

fn advice_value(advice: &Advice) -> Value {
    // Serializing a struct of strings cannot fail. The envelope is the reply
    // to the caller.
    for_person(|| serde_json::to_value(advice).unwrap_or(Value::Null))
}

impl Serialize for Envelope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry(self.key.as_ref(), &self.value)?;
        for_person(|| map.serialize_entry("advice", &self.advice))?;
        map.end()
    }
}

#[cfg(test)]
mod command_line_guard {
    //! The public constructors of `CommandLine` are a closed list: a new one
    //! that takes text must be added here on purpose, with its reason, and
    //! none takes a value without the class that says how it is recorded.

    /// Constructors that take text, and why each is safe: `stored` and
    /// `stored_hint` parse a line as a registered command and record it by
    /// the command's classes (a hint that is not a command line is prose,
    /// recorded as text); `from_words` and `from_words_with` do the same
    /// for the words of a call; `for_command` takes command names, each
    /// recorded as a filter value.
    const TEXT_TAKING: &[&str] = &[
        "stored",
        "stored_hint",
        "from_words",
        "from_words_with",
        "for_command",
    ];

    /// Every `pub fn` of the `impl CommandLine` block: its name and its
    /// whole signature.
    fn signatures() -> Vec<(String, String)> {
        let source = include_str!("envelope.rs");
        let impl_start = source
            .find("impl CommandLine {")
            .expect("the CommandLine impl");
        let body = &source[impl_start..];
        let end = body.find("\n}\n").expect("the impl ends");
        let body = &body[..end];
        let mut out = Vec::new();
        let mut rest = body;
        while let Some(at) = rest.find("    pub fn ") {
            let from = &rest[at + "    pub fn ".len()..];
            let upto = from.find(" {\n").expect("a body");
            let signature = from[..upto].to_owned();
            let name = signature
                .split(['(', '<'])
                .next()
                .expect("a name")
                .to_owned();
            out.push((name, signature));
            rest = &from[upto..];
        }
        out
    }

    #[test]
    fn no_public_constructor_takes_a_string_unless_it_records_what_it_takes() {
        let all = signatures();
        assert!(
            all.len() >= 8,
            "the scan saw the constructors ({})",
            all.len()
        );
        for (name, signature) in &all {
            let takes_text = signature.contains("String")
                || signature.contains("&str")
                || signature.contains("impl Into")
                || signature.contains("AsRef");
            let returns_self =
                signature.contains("-> Self") || signature.contains("-> Option<Self>");
            let takes_static = signature.contains("&'static str");
            let takes_self = signature.contains("self");
            if returns_self && takes_text && !takes_static && !takes_self {
                assert!(
                    TEXT_TAKING.contains(&name.as_str()),
                    "`CommandLine::{name}` takes text: record it and list it in TEXT_TAKING, \
                     or take a `&'static str` template"
                );
            }
        }
        let source = include_str!("envelope.rs");
        for from in ["String", "&str", "&String", "Cow<'_, str>"] {
            let forbidden = format!("impl From<{from}> for {}", "CommandLine");
            assert!(!source.contains(&forbidden), "{forbidden}");
        }
    }

    /// bn-3o32: a value that goes into a line carries the class that says
    /// how the audit log records it. No constructor takes a bare value (a
    /// `Display`, a `ToString`, a `&dyn`) without it.
    #[test]
    fn no_public_constructor_takes_a_value_without_its_class() {
        let mut classed = 0;
        for (name, signature) in signatures() {
            let bare = signature.contains("Display")
                || signature.contains("ToString")
                || signature.contains("&dyn");
            if bare && !signature.contains("CommandId") {
                assert!(
                    signature.contains("(ArgClass,"),
                    "`CommandLine::{name}` takes a value with no argument class: {signature}"
                );
                classed += 1;
            }
        }
        assert!(
            classed >= 2,
            "the scan saw with_classed and with_tail_classed"
        );
    }
}

#[cfg(test)]
mod classed_values {
    use super::*;
    use crate::registry::CommandError;

    /// A credential no format detector knows.
    const OPAQUE: &str = "zq8Lw2vT0pOpaqueMarker";

    #[test]
    fn a_value_is_recorded_by_the_class_of_its_argument() {
        for (class, value) in [
            (ArgClass::Header, format!("X-Custom: {OPAQUE}")),
            (ArgClass::Set, format!("json:a.b={OPAQUE}")),
            (ArgClass::Body, OPAQUE.to_owned()),
            (ArgClass::Words, OPAQUE.to_owned()),
            (ArgClass::RuleArgs, OPAQUE.to_owned()),
            (ArgClass::Program, OPAQUE.to_owned()),
            (ArgClass::Cookie, format!("sid={OPAQUE}")),
        ] {
            let line = CommandLine::with_classed("teapot x {}", &[(class, &value)]);
            assert!(line.is_redacted(), "{class:?}: {}", line.as_str());
            assert!(
                !line.as_str().contains(OPAQUE),
                "{class:?}: {}",
                line.as_str()
            );
        }
        // A file or standard input is not the bytes: kept.
        let line = CommandLine::with_classed("teapot x {}", &[(ArgClass::Body, &"@body.json")]);
        assert!(!line.is_redacted(), "{}", line.as_str());
        // A header keeps its name; a plain id is kept by any class that keeps.
        let header = CommandLine::with_classed("teapot x {}", &[(ArgClass::Header, &"X-A: v")]);
        assert!(header.as_str().contains("X-A"), "{}", header.as_str());
        let kept =
            CommandLine::with_classed("teapot x {}", &[(ArgClass::Filter, &"host:a.example")]);
        assert!(!kept.is_redacted());
    }

    #[test]
    fn a_redacted_line_serializes_as_null_and_is_never_a_command() {
        let line = CommandLine::with_classed("teapot x {}", &[(ArgClass::Words, &OPAQUE)]);
        assert_eq!(serde_json::to_value(&line).expect("json"), Value::Null);
        let held = serde_json::to_value(Some(&line)).expect("json");
        assert_eq!(held, Value::Null);
        let plain = CommandLine::fixed("teapot flows list");
        assert_eq!(
            serde_json::to_value(&plain).expect("json"),
            Value::String("teapot flows list".into())
        );
        let next = Advice::next(line.clone());
        assert!(next.command.is_none());
        assert!(!next.message.contains(OPAQUE), "{}", next.message);
        let fix = CommandError::refused("x-reason", "no").with_fix(line);
        assert!(fix.fix_line().is_none());
        let shown = format!("{fix:?}");
        assert!(!shown.contains(OPAQUE), "{shown}");
    }
}
