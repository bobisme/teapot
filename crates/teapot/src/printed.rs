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

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use serde_json::Value;
use teapot_api::registry::{CommandError, Envelope};
use teapot_store::project::{Found, locate};

/// The text to add to a printed command: ` --project <dir>`, the directory
/// quoted for a shell; `None` when the command finds the project unaided.
#[must_use]
pub fn project_flag(
    explicit: Option<&Path>,
    cwd: &Path,
    env: &teapot_core::dirs::Env,
) -> Option<String> {
    let used = locate(explicit, cwd, env).ok()?;
    let root = canonical(used.dir.root());
    // Without `--project` the same command typed here finds the same
    // project (the nearest `.teapot/`, or the default one): nothing to add.
    let needed = used.found == Found::Explicit
        && locate(None, cwd, env).map_or(true, |own| canonical(own.dir.root()) != root);
    needed.then(|| format!(" --project {}", shell_quote(&root.to_string_lossy())))
}

/// The rule for one run: the flag its printed commands need, if any.
#[derive(Debug, Clone, Default)]
pub struct Printed {
    flag: Option<String>,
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

fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// A word for a shell: bare when it is plain, else in single quotes.
fn shell_quote(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+=,:@%".contains(c));
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// `command` with `flag`, if it is a `teapot` command that names no project.
fn command<'a>(command: &'a str, flag: &str) -> Cow<'a, str> {
    if !command.starts_with("teapot ") || command.contains("--project") {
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
fn value(value: &mut Value, flag: &str) {
    match value {
        Value::Object(map) => {
            for (key, field) in map.iter_mut() {
                match field {
                    Value::String(s) if COMMAND_FIELDS.contains(&key.as_str()) => {
                        let printed = command(s, flag);
                        if key == "fix" && s.contains('`') {
                            *s = message(&printed, flag);
                        } else if let Cow::Owned(new) = printed {
                            *s = new;
                        }
                    }
                    Value::Array(items) if COMMAND_LISTS.contains(&key.as_str()) => {
                        for item in items {
                            if let Value::String(s) = item
                                && let Cow::Owned(new) = command(s, flag)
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

/// Adds `flag` to every command a result prints.
pub fn envelope(env: &mut Envelope, flag: &str) {
    for advice in &mut env.advice {
        // `Next:` advice: the message is the command itself.
        let next = advice.command.as_deref() == Some(advice.message.as_str());
        if let Some(cmd) = &mut advice.command
            && let Cow::Owned(new) = command(cmd, flag)
        {
            *cmd = new;
        }
        advice.message = if next {
            command(&advice.message, flag).into_owned()
        } else {
            message(&advice.message, flag)
        };
    }
    value(&mut env.value, flag);
}

/// Adds `flag` to an error's fix, the commands its message quotes and its
/// advice.
#[must_use]
pub fn error(err: &CommandError, flag: &str) -> CommandError {
    let mut env = err.to_envelope();
    envelope(&mut env, flag);
    if let Value::Object(body) = &mut env.value
        && let Some(Value::String(text)) = body.get_mut("message")
    {
        *text = message(text, flag);
    }
    CommandError::from_envelope(&env).unwrap_or_else(|| err.clone())
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use serde_json::json;
    use teapot_api::registry::{Advice, AdviceLevel, Exit};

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
        envelope(&mut env, FLAG);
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
        let err = error(&err, FLAG);
        assert_eq!(err.fix(), Some("teapot proxy start --project /p"));
        assert_eq!(err.message(), "see `teapot doctor --project /p`");
    }

    /// bn-2u26: the crawl's mode override carries the project, in the advice
    /// text and in JSON, for a path with spaces too (no crawl runs).
    #[test]
    fn the_crawl_mode_override_keeps_the_project_path() {
        let flag = project_flag_for("/work dir/p q");
        let overrides: Vec<String> = ["http", "browser"]
            .iter()
            .map(|m| format!("teapot crawl start 'http://x.test/a b' --session alice --mode {m}"))
            .collect();
        let guess = teapot_api::commands::crawl::ModeGuess {
            decided: true,
            mode: Some("http".to_owned()),
            reason: Some("static-html".to_owned()),
            overrides: overrides.clone(),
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

    fn project_flag_for(path: &str) -> String {
        format!(" --project {}", shell_quote(path))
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
            project_flag(Some(&project), &elsewhere, &env),
            Some(format!(" --project {}", project.display()))
        );
        // A relative --project is made absolute.
        assert_eq!(
            project_flag(Some(Path::new("../p")), &elsewhere, &env),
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
