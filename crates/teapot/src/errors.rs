//! Errors on stderr with the fixing command; exit codes 0 to 4.
//!
//! Owner: bn-1qi.
//!
//! | Code | Meaning |
//! |---|---|
//! | 0 | Success (help and `--version` included) |
//! | 1 | Usage or input error: unknown command or flag, bad value, missing `--yes` |
//! | 2 | System or runtime error: I/O, engine unreachable or not running |
//! | 3 | A gate failed; the result is still printed on stdout |
//! | 4 | Refused: scope, pass, policy lock, a missing human confirmation |
//!
//! clap's own exit code for a usage error is 2; teapot maps it to 1.
//!
//! Every error goes to stderr. In text and pretty it is `Error: <message>
//! (<reason>)` and a `Fix: <command>` line; in JSON it is the error envelope
//! `{"error": {"code", "reason", "message", "fix"}, "advice": []}` on one line,
//! as the registry documents. stdout stays empty, so a program that reads
//! stdout gets either a result or nothing, and the exit code says which.
//!
//! Where teapot wraps hallpass or playpen and reports their verdict, their exit
//! 2 ("refused") becomes teapot's 4 and their 1 becomes 2, through
//! [`Exit::from_sibling_tool`](teapot_api::registry::Exit::from_sibling_tool)
//! (decided 2026-11-19). `teapot debug sibling` exercises it end to end.

use std::io::Write;

use teapot_api::registry::{CommandError, ErrorClass, Exit, Failure, RegistryError};
use thiserror::Error;

use crate::cli::{self, BuildError, Catalog};
use crate::format::escape::{Mode, escape_str};
use crate::format::{self, Style};

/// A failure before any command runs: the declarations cannot be built into
/// a CLI. A bug, reported as exit 2.
#[derive(Debug, Error)]
pub enum StartupError {
    /// A declaration breaks a registry rule.
    #[error("a command declaration is invalid: {0}")]
    Registry(#[from] RegistryError),
    /// A declaration the CLI cannot build.
    #[error("a command declaration cannot be built: {0}")]
    Build(#[from] BuildError),
}

impl Failure for StartupError {
    fn class(&self) -> ErrorClass {
        ErrorClass::System
    }

    fn reason(&self) -> &'static str {
        teapot_api::registry::reason::INTERNAL
    }
}

/// Writes `err` to `stderr` and returns its exit code.
pub fn report(stderr: &mut dyn Write, err: &CommandError, style: &Style) -> Exit {
    // Nothing more can be done if stderr itself is gone.
    let _ = format::write_error(stderr, err, style);
    err.exit()
}

/// Handles a clap error: help and version go to stdout with exit 0; anything
/// else is a usage error (exit 1) with clap's message and suggestions, plus the
/// fixing command.
pub fn clap_failure(
    err: &clap::Error,
    catalog: &Catalog,
    words: &[String],
    style: &Style,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Exit {
    use clap::error::ErrorKind;
    if matches!(
        err.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    ) {
        let rendered = cli::compact_globals(catalog, words, &err.render().to_string());
        let _ = write!(stdout, "{rendered}");
        let _ = stdout.flush();
        return Exit::Success;
    }
    let usage = cli::usage_error(err, catalog, words);
    if style.format == format::Format::Json {
        return report(stderr, &usage, style);
    }
    // clap repeats words of the command line, which may carry captured data:
    // escaped like any other data, so without clap's colours. bn-13yf: and a
    // word it repeats may be a credential (a URL's user information, a
    // `token=` value, a secret-formatted value): recorded like any message.
    let rendered = teapot_api::registry::message_for_record(&err.render().to_string());
    let _ = write!(stderr, "{}", escape_str(&rendered, Mode::Block));
    if let Some(fix) = usage.fix() {
        let _ = writeln!(stderr, "Fix: {fix}");
    }
    let _ = stderr.flush();
    Exit::Usage
}
