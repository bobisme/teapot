//! Global flags of plan 7.1.
//!
//! `--project`, `--pass`, `--enforce`/`--no-enforce`, `--lock-policy`,
//! `--format`, `--json`, `--no-color`, `--quiet`, `--yes`, `--dry-run`.
//!
//! Owner: bn-1qi.
//!
//! Two more are global because the front end applies them to every command's
//! output: `--raw` (no terminal escaping) and `--fields` (columns). `--remote`
//! is a later release (10.4) and is not here.
//!
//! `--json` is a documented flag, shown in every command's help, as plan 7
//! decided ("you asked for `--json` everywhere"). The CLI conventions file
//! says to hide it; the plan's decision is the later one and wins.
//!
//! Some globals are also command arguments: when a command declares an
//! argument named `dry_run`, `fields`, `pass`, `enforce` or
//! `lock_policy`, the global flag fills it (see [`SHARED`]). The engine-start
//! flags (`--pass`, `--enforce`, `--no-enforce`, `--lock-policy`) are refused
//! on a command that does not take them, rather than silently ignored.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::PathBuf;

use clap::{Arg, ArgAction, ArgMatches, Command, ValueHint, builder::PossibleValuesParser};

use crate::format::{Format, Style};

/// The heading global flags are listed under in help.
pub const HEADING: &str = "Global options";

/// Global flag ids that may also be a command's argument of the same name.
pub const SHARED: &[&str] = &["dry_run", "fields", "pass", "enforce", "lock_policy"];

/// Every global flag id. A command argument with one of these names that is
/// not in [`SHARED`] is a declaration the CLI cannot build.
pub const IDS: &[&str] = &[
    "project",
    "pass",
    "enforce",
    "no_enforce",
    "lock_policy",
    "format",
    "json",
    "no_color",
    "quiet",
    "yes",
    "dry_run",
    "raw",
    "fields",
    // bn-1nb: the attached TUI `@sel` names.
    "client",
];

/// Adds the global flags to the root command.
#[must_use]
pub fn add(root: Command) -> Command {
    let flag = |id: &'static str, long: &'static str, help: &'static str| {
        Arg::new(id)
            .long(long)
            .help(help)
            .action(ArgAction::SetTrue)
            .global(true)
            .help_heading(HEADING)
    };
    let value = |id: &'static str, long: &'static str, help: &'static str| {
        Arg::new(id)
            .long(long)
            .help(help)
            .action(ArgAction::Set)
            .global(true)
            .help_heading(HEADING)
    };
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
        .value_parser(PossibleValuesParser::new(["text", "pretty", "json"])),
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
    /// `--fields`.
    pub fields: Vec<String>,
    /// bn-1nb: `--client`.
    pub client: Option<String>,
}

impl Globals {
    /// Reads the global flags from the matches of the root command.
    #[must_use]
    pub fn from_matches(m: &ArgMatches) -> Self {
        let flag = |id: &str| m.get_flag(id);
        let format = if flag("json") {
            Some(Format::Json)
        } else {
            m.get_one::<String>("format").and_then(|f| Format::parse(f))
        };
        let enforce = if flag("enforce") {
            Some(true)
        } else if flag("no_enforce") {
            Some(false)
        } else {
            None
        };
        Self {
            project: m.get_one::<PathBuf>("project").cloned(),
            pass: m.get_one::<PathBuf>("pass").cloned(),
            enforce,
            lock_policy: flag("lock_policy"),
            format,
            no_color: flag("no_color"),
            quiet: flag("quiet"),
            yes: flag("yes"),
            dry_run: flag("dry_run"),
            raw: flag("raw"),
            fields: m
                .get_many::<String>("fields")
                .map_or_else(Vec::new, |v| v.filter(|f| !f.is_empty()).cloned().collect()),
            client: m.get_one::<String>("client").cloned(),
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
        let m = add(Command::new("teapot"))
            .try_get_matches_from(args)
            .expect("parses");
        Globals::from_matches(&m)
    }

    #[test]
    fn flags_parse() {
        let g = parse(&[
            "teapot",
            "--json",
            "--project",
            "p",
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
