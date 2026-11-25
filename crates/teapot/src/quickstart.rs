//! `teapot` with no arguments off a terminal prints a quick start.
//!
//! Owner: bn-1qi.
//!
//! At a terminal, `teapot` with no arguments opens the TUI. The front-end
//! fallback prints [`TUI_NOTICE`]. Off a terminal (an agent,
//! a pipe) it prints [`text`]: what teapot is, how to learn the commands, the
//! output contract and the exit codes, and the command list, all in a few
//! hundred tokens.

use std::fmt::Write as _;

use crate::cli::{Catalog, EXIT_CODES};

/// A fallback when terminal dispatch does not open the TUI.
pub const TUI_NOTICE: &str =
    "teapot: run `teapot --help` for the commands or `teapot demo` to try the TUI.\n";

/// The quick start for an agent.
#[must_use]
pub fn text(catalog: &Catalog) -> String {
    let mut out = String::from(
        "teapot: intercepting proxy and web security testing, driven from the shell.\n\
         \n\
         Learn it:\n\
         \x20 teapot --help                  every command\n\
         \x20 teapot <command> --help        arguments, examples, agent workflow\n",
    );
    if catalog.get("guide").is_some() {
        out.push_str("  teapot guide                   task recipes\n");
    }
    if catalog.get("schema").is_some() {
        out.push_str("  teapot schema <command>        JSON schema of arguments and result\n");
    }
    out.push_str(
        "\nOutput: text off a terminal. Add --json to any command for the JSON\n\
         envelope {\"<key>\": ..., \"advice\": [...]} on stdout; errors go to stderr\n\
         with the command that fixes them. Text ends with a `Next:` line.\n",
    );
    out.push_str(EXIT_CODES);
    out.push('\n');
    let commands: Vec<_> = catalog.public().collect();
    if !commands.is_empty() {
        out.push_str("\nCommands:\n");
        let width = commands
            .iter()
            .map(|c| c.spec().words().len())
            .max()
            .unwrap_or(0);
        for info in commands {
            let words = info.spec().words();
            let _ = writeln!(out, "  teapot {words:<width$}  {}", info.spec().summary);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use teapot_api::commands::debug;

    use super::*;

    #[test]
    fn lists_public_commands_only() {
        let catalog = Catalog::new(Vec::new(), debug::all().expect("valid")).expect("builds");
        let text = text(&catalog);
        assert!(!text.contains("debug"));
        assert!(text.contains("--json"));
        assert!(text.contains("Exit codes"));
    }
}
