//! Global flags of plan 7.1.
//!
//! `--project`, `--pass`, `--enforce`/`--no-enforce`, `--lock-policy`,
//! `--format`, `--json`, `--no-color`, `--quiet`, `--yes`, `--dry-run`.
//!
//! Owner: bn-1qi.
//!
//! Three more are global because the front end applies them to every command's
//! output: `--raw` (no terminal escaping), `--no-header` (bn-20av: tables
//! without their header row) and `--fields` (columns). `--no-header` has no
//! environment variable: of the output flags only `--format` has one
//! (`TEAPOT_FORMAT`).
//!
//! bn-1n7m: `--remote DEST` runs the command, or the TUI, on the engine of
//! another host over SSH (plan 10.4, [`crate::remote`]); `--project` then
//! names the remote directory.
//!
//! `--json` is a documented flag, shown in every command's help, as plan 7
//! decided ("you asked for `--json` everywhere"). The CLI conventions file
//! says to hide it; the plan's decision is the later one and wins.
//!
//! Some globals are also command arguments: when a command declares an
//! argument named `dry_run`, `fields`, `pass`, `enforce` or
//! `lock_policy`, the global flag fills it (see [`argv::SHARED`]). The
//! engine-start flags (`--pass`, `--enforce`, `--no-enforce`,
//! `--lock-policy`) are refused on a command that does not take them, rather
//! than silently ignored.
//!
//! The flags' names and which take a value are the shared grammar's
//! ([`argv::GLOBALS`], bn-2c0y), which also reads them; this module gives
//! them their help for clap and turns what the grammar read into
//! [`Globals`].

use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::PathBuf;

use clap::{Arg, ArgAction, Command, ValueHint, builder::PossibleValuesParser};
use teapot_api::registry::argv::{self, GlobalFlags};

use crate::format::{Format, Style};

/// The heading global flags are listed under in help.
pub const HEADING: &str = "Global options";

/// A global switch.
fn flag(id: &'static str, long: &'static str, help: &'static str) -> Arg {
    Arg::new(id)
        .long(long)
        .help(help)
        .action(ArgAction::SetTrue)
        .global(true)
        .help_heading(HEADING)
}

/// A global flag that takes a value.
fn value(id: &'static str, long: &'static str, help: &'static str) -> Arg {
    Arg::new(id)
        .long(long)
        .help(help)
        .action(ArgAction::Set)
        .global(true)
        .help_heading(HEADING)
}

/// Adds the global flags to the root command.
#[must_use]
pub fn add(root: Command) -> Command {
    root.arg(
        value(
            "project",
            "project",
            "Project directory [default: nearest .teapot/ upward from here]",
        )
        .value_name("DIR")
        .value_parser(clap::value_parser!(PathBuf))
        .value_hint(ValueHint::DirPath),
    )
    .arg(
        value(
            "pass",
            "pass",
            "hallpass pass file to start the engine with",
        )
        .value_name("FILE")
        .value_parser(clap::value_parser!(PathBuf))
        .value_hint(ValueHint::FilePath),
    )
    .arg(flag("enforce", "enforce", "Run the engine under playpen").conflicts_with("no_enforce"))
    .arg(flag(
        "no_enforce",
        "no-enforce",
        "Do not run the engine under playpen",
    ))
    .arg(flag(
        "lock_policy",
        "lock-policy",
        "Lock the engine's policy for its lifetime",
    ))
    .arg(
        value(
            "format",
            "format",
            "Output format [default: pretty at a terminal, text otherwise]",
        )
        .value_name("FORMAT")
        .value_parser(PossibleValuesParser::new(argv::FORMATS)),
    )
    .arg(flag("json", "json", "Same as --format json: the JSON envelope").conflicts_with("format"))
    .arg(flag(
        "no_color",
        "no-color",
        "No colour (also NO_COLOR, TERM=dumb)",
    ))
    .arg(flag("quiet", "quiet", "Leave out Next: and note lines"))
    .arg(flag(
        "yes",
        "yes",
        "Confirm a level-2 destructive command without a prompt",
    ))
    .arg(flag(
        "dry_run",
        "dry-run",
        "Show what would change and change nothing",
    ))
    .arg(flag(
        "raw",
        "raw",
        "Print captured data unescaped (terminal control sequences included)",
    ))
    .arg(flag(
        "no_header",
        "no-header",
        "Leave out the header row of a table (text and pretty)",
    ))
    .arg(
        value(
            "fields",
            "fields",
            "Columns to show, in order (text and pretty)",
        )
        .value_name("FIELD,...")
        .value_delimiter(',')
        .action(ArgAction::Append),
    )
    // bn-1nb: which attached TUI's selection `@sel` is.
    .arg(
        value(
            "client",
            "client",
            "The attached TUI whose selection @sel is, when several are (teapot clients list)",
        )
        .value_name("CLIENT"),
    )
    // bn-1n7m: the engine on another host, over SSH.
    .arg(
        value(
            "remote",
            "remote",
            "Use the engine on DEST over SSH (ssh DEST teapot engine pipe); --project is then the remote directory (teapot guide remote)",
        )
        .value_name("DEST"),
    )
}

/// The help `args` ask for with `-h` or `--help`, if `parser` has it; for a front-end
/// command that takes only some of the global flags (`oob serve`, `engine pipe`).
///
/// Help works whatever global flags are given (bn-1lnmj), so those that `parser` does not
/// take are left out first. This never gives anything but a help text: a line without one
/// is for the caller to parse as it was given.
#[must_use]
pub fn help_asked(parser: Command, args: &[OsString]) -> Option<String> {
    let taken = |long: &str| parser.get_arguments().any(|a| a.get_long() == Some(long));
    let mut kept = Vec::with_capacity(args.len());
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let text = word.to_string_lossy();
        let (name, has_value) = match text.split_once('=') {
            Some((name, _)) => (name, true),
            None => (text.as_ref(), false),
        };
        let global = name.strip_prefix("--").and_then(argv::global_flag);
        match global.filter(|flag| !taken(flag.long)) {
            None => kept.push(word),
            Some(flag) if flag.takes_value && !has_value => {
                words.next();
            }
            Some(_) => {}
        }
    }
    let shown = parser.try_get_matches_from(kept).err()?;
    (shown.kind() == clap::error::ErrorKind::DisplayHelp).then(|| shown.render().to_string())
}

/// Facts about the process that change the defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts about the process, not states of one thing"
)]
pub struct Env {
    /// Standard input is a terminal.
    pub stdin_tty: bool,
    /// Standard output is a terminal.
    pub stdout_tty: bool,
    /// Standard error is a terminal.
    pub stderr_tty: bool,
    /// `TEAPOT_FORMAT`: used when no flag gives one. The CLI conventions name
    /// a bare `FORMAT`; teapot reads only `TEAPOT_FORMAT`, because a generic
    /// name may be set for something else. A bare `FORMAT` is ignored.
    pub format: Option<String>,
    /// `NO_COLOR` is set and not empty.
    pub no_color: bool,
    /// `TERM=dumb`.
    pub term_dumb: bool,
    /// bn-20av: the working directory, for the `--project` printed commands
    /// need ([`crate::printed`]); `None` adds none.
    pub cwd: Option<PathBuf>,
    /// bn-20av: the environment the default project is found from.
    pub vars: teapot_core::dirs::Env,
}

impl Env {
    /// Reads the real process.
    #[must_use]
    pub fn from_process() -> Self {
        Self {
            stdin_tty: std::io::stdin().is_terminal(),
            stdout_tty: std::io::stdout().is_terminal(),
            stderr_tty: std::io::stderr().is_terminal(),
            format: std::env::var("TEAPOT_FORMAT")
                .ok()
                .filter(|f| !f.is_empty()),
            no_color: std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()),
            term_dumb: std::env::var_os("TERM").is_some_and(|t| t == "dumb"),
            cwd: std::env::current_dir().ok(),
            vars: std::env::vars_os().collect(),
        }
    }

    /// Whether a person can answer a prompt: input and the prompt's output
    /// (stderr) are both terminals.
    #[must_use]
    pub const fn interactive(&self) -> bool {
        self.stdin_tty && self.stderr_tty
    }
}

/// The parsed global flags.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "one field per independent command-line switch"
)]
pub struct Globals {
    /// `--project`.
    pub project: Option<PathBuf>,
    /// `--pass`.
    pub pass: Option<PathBuf>,
    /// `Some(true)` for `--enforce`, `Some(false)` for `--no-enforce`.
    pub enforce: Option<bool>,
    /// `--lock-policy`.
    pub lock_policy: bool,
    /// `--format`, or `json` for `--json`.
    pub format: Option<Format>,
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
    /// bn-20av: `--no-header`.
    pub no_header: bool,
    /// `--fields`.
    pub fields: Vec<String>,
    /// bn-1nb: `--client`.
    pub client: Option<String>,
    /// bn-1n7m: `--remote`.
    pub remote: Option<String>,
}

impl Globals {
    /// The global flags the grammar read, with `--project` as clap read it
    /// (a path need not be UTF-8).
    #[must_use]
    pub fn from_flags(flags: &GlobalFlags, project: Option<PathBuf>) -> Self {
        let format = if flags.json {
            Some(Format::Json)
        } else {
            flags.format.as_deref().and_then(Format::parse)
        };
        Self {
            project,
            pass: flags.pass.as_ref().map(PathBuf::from),
            enforce: flags.enforce,
            lock_policy: flags.lock_policy,
            format,
            no_color: flags.no_color,
            quiet: flags.quiet,
            yes: flags.yes,
            dry_run: flags.dry_run,
            raw: flags.raw,
            no_header: flags.no_header,
            fields: flags.fields.clone(),
            client: flags.client.clone(),
            remote: flags.remote.clone(),
        }
    }

    /// The output style: flag, then `TEAPOT_FORMAT`, then pretty at a terminal and
    /// text elsewhere. An unknown `TEAPOT_FORMAT` is ignored.
    #[must_use]
    pub fn style(&self, env: &Env) -> Style {
        let format = self
            .format
            .or_else(|| env.format.as_deref().and_then(Format::parse))
            .unwrap_or(if env.stdout_tty {
                Format::Pretty
            } else {
                Format::Text
            });
        Style {
            format,
            color: format == Format::Pretty
                && !self.no_color
                && !env.no_color
                && !env.term_dumb
                && env.stdout_tty,
            quiet: self.quiet,
            raw: self.raw,
            fields: self.fields.clone(),
            blocks: false,
            ascii: false,
            header: !self.no_header,
            bool_words: &[],
            null_words: &[],
            rows_field: None,
            omit_empty: false,
            fields_given: false,
            fold_long: false,
            facts: false,
        }
    }
}

/// The output format and colour implied by the raw command line, for errors
/// found before clap has parsed it (clap's own errors).
#[must_use]
pub fn prescan(args: &[OsString], env: &Env) -> Style {
    let mut globals = Globals::default();
    let mut words = args.iter().skip(1).map(|a| a.to_string_lossy());
    while let Some(word) = words.next() {
        match word.as_ref() {
            "--" => break,
            "--json" => globals.format = Some(Format::Json),
            "--no-color" => globals.no_color = true,
            "--format" => {
                if let Some(f) = words.next().as_deref().and_then(Format::parse) {
                    globals.format = Some(f);
                }
            }
            w => {
                if let Some(f) = w.strip_prefix("--format=").and_then(Format::parse) {
                    globals.format = Some(f);
                }
            }
        }
    }
    globals.style(env)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Globals {
        let catalog = argv::Catalog::new(
            Vec::new(),
            teapot_api::commands::debug::all().expect("valid"),
        )
        .expect("builds");
        let words = argv::Word::from_args(args);
        let parsed = catalog.parse(&words, 0).expect("parses");
        let project = parsed.globals.project.as_ref().map(PathBuf::from);
        Globals::from_flags(&parsed.globals, project)
    }

    #[test]
    fn flags_parse() {
        let g = parse(&[
            "--json",
            "--project",
            "p",
            "debug",
            "echo",
            "--no-enforce",
            "--fields",
            "id,host",
            "--fields",
            "status",
            "--yes",
        ]);
        assert_eq!(g.format, Some(Format::Json));
        assert_eq!(g.project, Some(PathBuf::from("p")));
        assert_eq!(g.enforce, Some(false));
        assert_eq!(g.fields, ["id", "host", "status"]);
        assert!(g.yes && !g.dry_run);
    }

    /// clap's global flags are the grammar's: same names, and a value
    /// exactly where the grammar takes one.
    #[test]
    fn clap_defines_the_grammars_globals() {
        let root = add(Command::new("teapot"));
        let defined: Vec<(String, String, bool)> = root
            .get_arguments()
            .map(|a| {
                (
                    a.get_id().to_string(),
                    a.get_long().unwrap_or_default().to_owned(),
                    a.get_action().takes_values(),
                )
            })
            .collect();
        let grammar: Vec<(String, String, bool)> = argv::GLOBALS
            .iter()
            .map(|g| (g.id.to_owned(), g.long.to_owned(), g.takes_value))
            .collect();
        assert_eq!(defined, grammar);
    }

    #[test]
    fn json_conflicts_with_format() {
        let err = add(Command::new("teapot"))
            .try_get_matches_from(["teapot", "--json", "--format", "text"])
            .expect_err("conflict");
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn format_resolution_order() {
        let tty = Env {
            stdout_tty: true,
            ..Env::default()
        };
        assert_eq!(Globals::default().style(&tty).format, Format::Pretty);
        assert!(Globals::default().style(&tty).color);
        assert_eq!(
            Globals::default().style(&Env::default()).format,
            Format::Text
        );
        let env_json = Env {
            format: Some("json".into()),
            stdout_tty: true,
            ..Env::default()
        };
        assert_eq!(Globals::default().style(&env_json).format, Format::Json);
        let flag = Globals {
            format: Some(Format::Text),
            ..Globals::default()
        };
        assert_eq!(flag.style(&env_json).format, Format::Text);
        let no_color = Env {
            no_color: true,
            ..tty
        };
        assert!(!Globals::default().style(&no_color).color);
    }

    #[test]
    fn prescan_finds_json() {
        let args: Vec<OsString> = ["teapot", "nope", "--format=json"]
            .iter()
            .map(OsString::from)
            .collect();
        assert_eq!(prescan(&args, &Env::default()).format, Format::Json);
    }
}
