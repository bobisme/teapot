//! bn-20av: the one rule for the commands a result prints.
//!
//! A command a result tells someone to run (an advice line's command, a
//! `Next:` line, an error's `Fix:`, a `fix` or `command` field of a row, a
//! command quoted in backticks in a message) must reach the project the
//! result came from. It carries `--project <dir>` only when the command was
//! given `--project` and the working directory does not lead to that project
//! (no `.teapot/` at or above it, or another one): typed in the same
//! directory without the flag, the command would resolve another project.
//! With no `--project` (a project found from the working directory, or the
//! default one) and with a `--project` the directory leads to anyway, nothing
//! is added. Every command gets the rule, including those that use no project
//! (`guide`, `version`): the registry does not say which those are.
//!
//! A command already naming a project (`--project` in it) is left alone, so
//! is any text that is not a `teapot ...` command. The flag goes where the
//! command's own words end: before a ` -- ` (the words after it are another
//! program's) or before prose that follows it (`, or ...`), else at the end.
//! JSON carries the same commands as text.
//!
//! bn-1n7m: under `--remote` a printed command must reach the engine on
//! DEST: it gets ` --remote DEST [--project DIR]`, each value written by the
//! one shell quoting (`teapot_api::shell`) ([`Printed::remote`]). A command
//! that already names `--remote` is left alone.
//!
//! What the engine on DEST sends is that host's text, and a person runs its
//! commands here: the connection's filter ([`Printed::from_remote`], a
//! [`ReplyFilter`]) writes each one again before anything else sees it, in
//! every frame the connection reads, the handshake's and an error read after
//! a failed write included (`Connection::handshake_remote`). A
//! command is split into its words by teapot's grammar and written with
//! `--remote DEST [--project DIR]`, every word by the shell quoting, and
//! prose after it is left out. A command that does not split is not
//! printed, and a command field that is no `teapot` command is shown as the
//! remote's words, labelled, never as a command.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use serde_json::Value;
use teapot_api::registry::{CommandError, Envelope, Recorded, redacted_note};
use teapot_api::shell;
use teapot_api::socket::client::ReplyFilter;
use teapot_store::project::{Found, locate};

/// The text to add to a printed command: ` --project <dir>`, the directory
/// recorded (bn-3o32: a secret-format component masked, a control character
/// withheld) and quoted for a shell, and whether recording changed it. A
/// command that carries a changed path is not runnable: it is withheld.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flag {
    part: Recorded,
    text: String,
    /// bn-1n7m: `--remote DEST`: the text is ` --remote DEST [--project
    /// DIR]`.
    dest: Option<String>,
    /// bn-1n7m: rebuild every command, as from the engine on another host
    /// ([`Printed::from_remote`]).
    remote: Option<Target>,
}

/// bn-1n7m: `--remote DEST [--project DIR]`, which every printed command
/// gets, rebuilt from its words.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    dest: String,
    dir: Option<String>,
}

/// What stands for a command from the remote engine that teapot cannot
/// print safely.
const NOT_PRINTED: &str = "(a command from the remote engine that teapot cannot print safely)";

impl Target {
    /// A `teapot` command from the remote engine, rebuilt to run here.
    fn command(&self, line: &str) -> Option<String> {
        shell::remote_command(line, &self.dest, self.dir.as_deref())
    }

    /// The value of a command field: a rebuilt `teapot` command (null if it
    /// cannot be); any other text is the remote's words, labelled.
    fn field(&self, text: &str) -> Value {
        if text.starts_with("teapot ") {
            self.command(text).map_or(Value::Null, Value::String)
        } else {
            Value::String(format!(
                "on {}, the engine suggests: {}",
                self.dest,
                shell::data(text)
            ))
        }
    }

    /// `text` with each `teapot` command quoted in backticks rebuilt.
    fn message(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut parts = text.split('`');
        if let Some(first) = parts.next() {
            out.push_str(first);
        }
        let rest: Vec<&str> = parts.collect();
        let closed = rest.len() - rest.len() % 2;
        for (i, part) in rest.iter().enumerate() {
            out.push('`');
            if i % 2 == 0 && i < closed && part.starts_with("teapot ") {
                out.push_str(&self.command(part).unwrap_or_else(|| NOT_PRINTED.to_owned()));
            } else {
                out.push_str(part);
            }
        }
        out
    }
}

impl Flag {
    fn of(root: &Path) -> Self {
        let part = Recorded::path(&root.to_string_lossy());
        let text = format!(" --project {}", shell::word(part.as_str()));
        Self {
            part,
            text,
            dest: None,
            remote: None,
        }
    }

    /// The text to add with the directory recorded as `part`.
    fn text_for(&self, part: &str) -> String {
        match &self.dest {
            None => format!(" --project {}", shell::word(part)),
            Some(dest) if part.is_empty() => format!(" --remote {}", shell::word(dest)),
            Some(dest) => format!(
                " --remote {} --project {}",
                shell::word(dest),
                shell::word(part)
            ),
        }
    }

    /// The text to add: ` --project <dir>`, the recorded directory.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Whether the directory was changed by recording: no command that
    /// carries it is runnable.
    #[must_use]
    pub const fn redacted(&self) -> bool {
        self.part.changed()
    }
}

/// The flag to add to a printed command; `None` when the command finds the
/// project unaided.
#[must_use]
pub fn project_flag(
    explicit: Option<&Path>,
    cwd: &Path,
    env: &teapot_core::dirs::Env,
) -> Option<Flag> {
    let used = locate(explicit, cwd, env).ok()?;
    let root = canonical(used.dir.root());
    // Without `--project` the same command typed here finds the same
    // project (the nearest `.teapot/`, or the default one): nothing to add.
    let needed = used.found == Found::Explicit
        && locate(None, cwd, env).map_or(true, |own| canonical(own.dir.root()) != root);
    needed.then(|| Flag::of(&root))
}

/// The rule for one run: the flag its printed commands need, if any.
#[derive(Debug, Clone, Default)]
pub struct Printed {
    flag: Option<Flag>,
}

impl Printed {
    /// For `--project` `explicit` given from `cwd` (`None`: nothing is
    /// added) with the environment `env`.
    #[must_use]
    pub fn new(explicit: Option<&Path>, cwd: Option<&Path>, env: &teapot_core::dirs::Env) -> Self {
        Self {
            flag: cwd.and_then(|cwd| project_flag(explicit, cwd, env)),
        }
    }

    /// bn-1n7m: under `--remote`, every printed command carries `--remote
    /// DEST` and the remote `--project`: typed here without them, it would
    /// reach a local project. Each value is written by the shell quoting.
    #[must_use]
    pub fn remote(remote: &crate::remote::Remote) -> Self {
        let part = Recorded::path(remote.dir().unwrap_or_default());
        let mut flag = Flag {
            part,
            text: String::new(),
            dest: Some(remote.dest().to_owned()),
            remote: None,
        };
        flag.text = flag.text_for(flag.part.as_str());
        Self { flag: Some(flag) }
    }

    /// bn-1n7m: the filter of what the engine on DEST sends: every command
    /// in it rebuilt from its words (the module docs).
    #[must_use]
    pub fn from_remote(remote: &crate::remote::Remote) -> Self {
        Self {
            flag: Some(Flag {
                part: Recorded::path(remote.dir().unwrap_or_default()),
                text: String::new(),
                dest: Some(remote.dest().to_owned()),
                remote: Some(Target {
                    dest: remote.dest().to_owned(),
                    dir: remote.dir().map(str::to_owned),
                }),
            }),
        }
    }

    /// `err` with the flag in its printed commands.
    #[must_use]
    pub fn error(&self, err: CommandError) -> CommandError {
        match &self.flag {
            Some(flag) => error(&err, flag),
            None => err,
        }
    }

    /// A command's result or error with the flag in its printed commands.
    ///
    /// # Errors
    ///
    /// The command's error, with the flag.
    pub fn result(&self, result: Result<Envelope, CommandError>) -> Result<Envelope, CommandError> {
        match result {
            Ok(mut env) => {
                if let Some(flag) = &self.flag {
                    envelope(&mut env, flag);
                }
                Ok(env)
            }
            Err(err) => Err(self.error(err)),
        }
    }
}

/// bn-1n7m: a connection to the engine on DEST runs what it sends through
/// [`Printed::from_remote`].
impl ReplyFilter for Printed {
    fn reply(&self, mut reply: Envelope) -> Envelope {
        if let Some(flag) = &self.flag {
            envelope(&mut reply, flag);
        }
        reply
    }

    fn error(&self, err: CommandError) -> CommandError {
        match &self.flag {
            Some(flag) => error(&err, flag),
            None => err,
        }
    }

    fn item(&self, mut item: Value) -> Value {
        match &self.flag {
            Some(
                flag @ Flag {
                    remote: Some(target),
                    ..
                },
            ) => remote_value(&mut item, flag, target),
            Some(flag) => value(&mut item, flag),
            None => {}
        }
        item
    }
}

fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// `command` with `flag`, if it is a `teapot` command that names no project
/// and no remote (bn-1n7m).
fn command<'a>(command: &'a str, flag: &str) -> Cow<'a, str> {
    if !command.starts_with("teapot ")
        || command.contains("--project")
        || command.contains("--remote")
    {
        return Cow::Borrowed(command);
    }
    let at = end(command);
    Cow::Owned(format!("{}{flag}{}", &command[..at], &command[at..]))
}

/// Where the command's own words end in `text`: at a ` -- ` (the words after
/// it are another program's) or at prose after it (`, or kill ...`, `; ...`,
/// ` (...)`), outside quotes; else the end.
fn end(text: &str) -> usize {
    let mut quote: Option<char> = None;
    for (i, c) in text.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(c),
            (None, _) => {
                let rest = &text[i..];
                if rest.starts_with(" -- ")
                    || rest.starts_with(", ")
                    || rest.starts_with("; ")
                    || rest.starts_with(" (")
                {
                    return i;
                }
            }
        }
    }
    text.len()
}

/// `text` with `flag` added to each `teapot` command quoted in backticks.
fn message(text: &str, flag: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut parts = text.split('`');
    if let Some(first) = parts.next() {
        out.push_str(first);
    }
    // Odd parts are inside backticks; a last odd part with no closing
    // backtick is left as it is.
    let rest: Vec<&str> = parts.collect();
    let closed = rest.len() - rest.len() % 2;
    for (i, part) in rest.iter().enumerate() {
        out.push('`');
        if i % 2 == 0 && i < closed {
            out.push_str(&command(part, flag));
        } else {
            out.push_str(part);
        }
    }
    out
}

/// The result fields that hold a command to run: a row's `fix`, a gap's or a
/// listing's `command`, `scope suggest`'s `add` and `add_subdomains`, a
/// body's `rest`, `config keys`'s `change_with`. Only these: other strings
/// may be captured data or a person's note, which are never changed (so a
/// command quoted inside a row's prose, such as a `scripts list` note, is
/// left as it is; the row's `fix` carries the flag).
const COMMAND_FIELDS: &[&str] = &[
    "fix",
    "command",
    "add",
    "add_subdomains",
    "rest",
    "change_with",
];

/// Result fields that hold a list of commands (`mode_guess.overrides`,
/// bn-2u26).
const COMMAND_LISTS: &[&str] = &["overrides"];

/// Adds `flag` to the commands in a result's value: string fields named in
/// [`COMMAND_FIELDS`], at any depth, including commands quoted in a `fix`.
/// A flag that recording changed makes every such command non-runnable: the
/// field is null (bn-3o32).
fn value(value: &mut Value, flag: &Flag) {
    match value {
        Value::Object(map) => {
            for (key, field) in map.iter_mut() {
                match field {
                    Value::String(s) if COMMAND_FIELDS.contains(&key.as_str()) => {
                        if flag.redacted() {
                            *field = Value::Null;
                            continue;
                        }
                        let printed = command(s, flag.text());
                        if key == "fix" && s.contains('`') {
                            *s = message(&printed, flag.text());
                        } else if let Cow::Owned(new) = printed {
                            *s = new;
                        }
                    }
                    Value::Array(items) if COMMAND_LISTS.contains(&key.as_str()) => {
                        for item in items {
                            if flag.redacted() {
                                *item = Value::Null;
                            } else if let Value::String(s) = item
                                && let Cow::Owned(new) = command(s, flag.text())
                            {
                                *s = new;
                            }
                        }
                    }
                    other => self::value(other, flag),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|v| self::value(v, flag)),
        _ => {}
    }
}

/// A message with `flag` in its commands; with the note when the flag's
/// directory was changed by recording (the command it names is not runnable).
fn message_with(text: &str, flag: &Flag) -> String {
    if let Some(target) = &flag.remote {
        return if flag.redacted() && target.message(text) != text {
            format!("{}{}", target.message(text), redacted_note(true))
        } else {
            target.message(text)
        };
    }
    let printed = message(text, flag.text());
    if flag.redacted() && printed != text {
        format!("{printed}{}", redacted_note(true))
    } else {
        printed
    }
}

/// Adds `flag` to every command a result prints.
pub fn envelope(env: &mut Envelope, flag: &Flag) {
    if let Some(target) = &flag.remote {
        remote_envelope(env, flag, target);
        return;
    }
    for advice in &mut env.advice {
        // `Next:` advice: the message is the command itself.
        let next = advice.command.as_deref() == Some(advice.message.as_str());
        if let Some(cmd) = advice.command.take() {
            let cmd = cmd.reworded(&flag.part, |line, part| {
                command(line, &flag.text_for(part)).into_owned()
            });
            // A line the recording changed is not a command field: the
            // message keeps the guidance, the field is null.
            advice.command = (!cmd.is_redacted()).then_some(cmd);
        }
        advice.message = if next {
            let printed = command(&advice.message, flag.text()).into_owned();
            if flag.redacted() {
                format!("{printed}{}", redacted_note(true))
            } else {
                printed
            }
        } else {
            message_with(&advice.message, flag)
        };
    }
    value(&mut env.value, flag);
}

/// bn-1n7m: [`envelope`] under `--remote`: every command rebuilt from its
/// words (the module docs); one that cannot be is not printed.
fn remote_envelope(env: &mut Envelope, flag: &Flag, target: &Target) {
    for advice in &mut env.advice {
        let next = advice.command.as_deref() == Some(advice.message.as_str());
        if let Some(cmd) = advice.command.take() {
            advice.command = target
                .command(cmd.as_str())
                .map(|line| cmd.reworded(&flag.part, |_, _| line))
                .filter(|cmd| !cmd.is_redacted());
        }
        advice.message = if next {
            target
                .command(&advice.message)
                .unwrap_or_else(|| NOT_PRINTED.to_owned())
        } else {
            message_with(&advice.message, flag)
        };
    }
    remote_value(&mut env.value, flag, target);
}

/// [`value`] under `--remote`.
fn remote_value(value: &mut Value, flag: &Flag, target: &Target) {
    match value {
        Value::Object(map) => {
            for (key, field) in map.iter_mut() {
                match field {
                    Value::String(s) if COMMAND_FIELDS.contains(&key.as_str()) => {
                        *field = if flag.redacted() {
                            Value::Null
                        } else {
                            target.field(s)
                        };
                    }
                    Value::Array(items) if COMMAND_LISTS.contains(&key.as_str()) => {
                        for item in items {
                            if let Value::String(s) = item {
                                *item = if flag.redacted() {
                                    Value::Null
                                } else {
                                    target.field(s)
                                };
                            }
                        }
                    }
                    other => remote_value(other, flag, target),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|v| remote_value(v, flag, target)),
        _ => {}
    }
}

/// Adds `flag` to an error's fix, the commands its message quotes and its
/// advice.
#[must_use]
pub fn error(err: &CommandError, flag: &Flag) -> CommandError {
    let mut env = err.to_envelope();
    envelope(&mut env, flag);
    if let Value::Object(body) = &mut env.value
        && let Some(Value::String(text)) = body.get_mut("message")
    {
        *text = message_with(text, flag);
    }
    CommandError::from_envelope(&env).unwrap_or_else(|| err.clone())
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use serde_json::json;
    use teapot_api::registry::{Advice, AdviceLevel, ArgClass, CommandLine, Exit};

    use super::*;

    const FLAG: &str = " --project /p";

    #[test]
    fn a_teapot_command_gets_the_flag_once_before_a_separator() {
        assert_eq!(
            command("teapot proxy start", FLAG),
            "teapot proxy start --project /p"
        );
        assert_eq!(
            command("teapot run -- curl x", FLAG),
            "teapot run --project /p -- curl x"
        );
        assert_eq!(
            command("teapot x --project /q", FLAG),
            "teapot x --project /q"
        );
        assert_eq!(command("export X=1", FLAG), "export X=1");
        assert_eq!(
            command("teapot proxy stop --timeout 2, or kill -TERM 7", FLAG),
            "teapot proxy stop --timeout 2 --project /p, or kill -TERM 7"
        );
        assert_eq!(
            command("teapot rules add 'a, b' (then list)", FLAG),
            "teapot rules add 'a, b' --project /p (then list)"
        );
        assert_eq!(
            message(
                "check `teapot a b`, then `teapot c` and `ls`; `unclosed teapot",
                FLAG
            ),
            "check `teapot a b --project /p`, then `teapot c --project /p` and `ls`; `unclosed teapot"
        );
    }

    #[test]
    fn advice_fix_fields_and_errors_get_it() {
        let mut env = Envelope {
            key: Cow::Borrowed("rows"),
            value: json!([{"fix": "teapot scripts trust a", "note": "teapot x", "gap": {"command": "teapot flows list"}}]),
            advice: vec![
                Advice::next("teapot scripts list"),
                Advice::new(AdviceLevel::Warn, "w", "run `teapot scripts trust a`")
                    .with_command("teapot scripts trust a"),
            ],
            exit: Exit::Success,
        };
        envelope(&mut env, &project_flag_for("/p"));
        assert_eq!(env.value[0]["fix"], "teapot scripts trust a --project /p");
        assert_eq!(env.value[0]["note"], "teapot x", "only commands");
        assert_eq!(
            env.value[0]["gap"]["command"],
            "teapot flows list --project /p"
        );
        assert_eq!(env.advice[0].message, "teapot scripts list --project /p");
        assert_eq!(
            env.advice[0].command.as_deref(),
            Some("teapot scripts list --project /p")
        );
        assert_eq!(
            env.advice[1].message,
            "run `teapot scripts trust a --project /p`"
        );
        let err = CommandError::usage("bad", "see `teapot doctor`").with_fix("teapot proxy start");
        let err = error(&err, &project_flag_for("/p"));
        assert_eq!(err.fix(), Some("teapot proxy start --project /p"));
        assert_eq!(err.message(), "see `teapot doctor --project /p`");
    }

    /// bn-2u26: the crawl's mode override carries the project, in the advice
    /// text and in JSON, for a path with spaces too (no crawl runs).
    #[test]
    fn the_crawl_mode_override_keeps_the_project_path() {
        let flag = project_flag_for("/work dir/p q");
        let overrides: Vec<CommandLine> = ["--mode http", "--mode browser"]
            .into_iter()
            .map(|m| {
                CommandLine::with_classed(
                    "teapot crawl start {} --session alice",
                    &[(ArgClass::Url, &"http://x.test/a b")],
                )
                .with_tail(m)
            })
            .collect();
        let guess = teapot_api::commands::crawl::ModeGuess {
            decided: true,
            mode: Some("http".to_owned()),
            reason: Some("static-html".to_owned()),
            overrides: overrides.iter().cloned().map(Some).collect(),
            ..Default::default()
        };
        let mut env = Envelope {
            key: Cow::Borrowed("crawl"),
            value: json!({"mode_guess": {"overrides": overrides}}),
            advice: vec![Advice::new(
                AdviceLevel::Info,
                "mode-guess",
                teapot_engine::crawl::guess::describe(&guess),
            )],
            exit: Exit::Success,
        };
        envelope(&mut env, &flag);
        let want = "teapot crawl start 'http://x.test/a b' --session alice --mode browser --project '/work dir/p q'";
        assert!(
            env.advice[0].message.contains(&format!("`{want}`")),
            "{}",
            env.advice[0].message
        );
        assert_eq!(env.value["mode_guess"]["overrides"][1], want);
        assert!(
            env.value["mode_guess"]["overrides"][0]
                .as_str()
                .is_some_and(|o| o.ends_with("--mode http --project '/work dir/p q'"))
        );
    }

    fn project_flag_for(path: &str) -> Flag {
        Flag::of(Path::new(path))
    }

    /// bn-3o32: a project path that recording changes (a secret-format
    /// component, a newline) is never in a runnable command: the advice
    /// command and the result's command fields are null, and the guidance
    /// message and the error's message keep the recorded path with the note.
    #[test]
    fn a_project_path_that_recording_changes_withholds_every_command() {
        for path in ["/w/AKIAM3MARKQ7Z3X9W2V4/p", "/w/a\nb/p"] {
            let flag = project_flag_for(path);
            assert!(flag.redacted(), "{path:?}");
            let mut env = Envelope {
                key: Cow::Borrowed("rows"),
                value: json!([{"fix": "teapot scripts trust a", "gap": {"command": "teapot flows list"}}]),
                advice: vec![
                    Advice::next("teapot scripts list"),
                    Advice::new(AdviceLevel::Warn, "w", "run `teapot scripts trust a`")
                        .with_command("teapot scripts trust a"),
                ],
                exit: Exit::Success,
            };
            envelope(&mut env, &flag);
            let all = serde_json::to_string(&env.value).expect("json");
            assert!(
                env.value[0]["fix"].is_null() && env.value[0]["gap"]["command"].is_null(),
                "{all}"
            );
            for advice in &env.advice {
                assert!(advice.command.is_none(), "{advice:?}");
                assert!(
                    advice.message.contains("redacted in that command"),
                    "{advice:?}"
                );
                assert!(
                    !advice.message.contains("AKIAM3MARKQ7Z3X9W2V4"),
                    "{advice:?}"
                );
            }
            let err =
                CommandError::usage("bad", "see `teapot doctor`").with_fix("teapot proxy start");
            let err = error(&err, &flag);
            assert_eq!(err.fix(), None);
            assert!(
                !err.message().contains("AKIAM3MARKQ7Z3X9W2V4"),
                "{}",
                err.message()
            );
            assert!(
                err.message().contains("redacted in that command"),
                "{}",
                err.message()
            );
        }
    }

    #[test]
    fn the_rule_follows_where_the_working_directory_leads() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = canonical(tmp.path());
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project");
        let elsewhere = root.join("w");
        std::fs::create_dir_all(&elsewhere).expect("dir");
        let env = teapot_core::dirs::Env::new().with("XDG_DATA_HOME", root.join("data"));
        // Given, and the working directory leads there: nothing to add.
        assert_eq!(project_flag(Some(&project), &project, &env), None);
        // Found from the working directory: nothing to add.
        assert_eq!(project_flag(None, &project.join(".teapot"), &env), None);
        // Given, and the working directory leads elsewhere.
        assert_eq!(
            project_flag(Some(&project), &elsewhere, &env).map(|f| f.text().to_owned()),
            Some(format!(" --project {}", project.display()))
        );
        // A relative --project is made absolute.
        assert_eq!(
            project_flag(Some(Path::new("../p")), &elsewhere, &env).map(|f| f.text().to_owned()),
            Some(format!(" --project {}", project.display()))
        );
        // The default project, no `--project`: typed here again, the command
        // reaches it anyway.
        assert_eq!(project_flag(None, &elsewhere, &env), None);
        // The default project named with `--project` from a directory that
        // leads there anyway: nothing either.
        let default = root.join("data/teapot/projects/default");
        assert_eq!(project_flag(Some(&default), &elsewhere, &env), None);
    }
}
