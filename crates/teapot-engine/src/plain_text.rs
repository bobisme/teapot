//! Reading another program's human text (bn-3huj).
//!
//! teapot reads the `--version` and `--help` text of playpen and of the
//! browser. A program that colours its output even into a pipe (clap does
//! under `CLICOLOR_FORCE=1`) wraps each word in escape sequences, so
//! `--only` arrives as `ESC[1m--onlyESC[0m` and no word equals it. Two
//! guards, both used: [`colour_off`] asks the child not to colour, and
//! [`strip_escapes`] removes what it printed anyway.

use std::process::Command;

/// Variables that force colour on, removed from a probe child's environment.
pub const FORCE_COLOUR_VARS: &[&str] = &[
    "CLICOLOR_FORCE",
    "CLICOLOR",
    "CARGO_TERM_COLOR",
    "FORCE_COLOR",
];

/// Sets `command` up to print plain text: `NO_COLOR=1`, and every variable
/// of [`FORCE_COLOUR_VARS`] removed. For the child only; teapot's own
/// environment is not touched.
pub fn colour_off(command: &mut Command) -> &mut Command {
    for name in FORCE_COLOUR_VARS {
        command.env_remove(name);
    }
    command.env("NO_COLOR", "1")
}

/// `text` without its escape sequences: CSI (`ESC [ ... final`), OSC
/// (`ESC ] ... BEL` or `ESC \`) and the two-byte `ESC x` forms.
#[must_use]
pub fn strip_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('[') => {
                // Parameter and intermediate bytes, then one final byte.
                for next in chars.by_ref() {
                    if ('\u{40}'..='\u{7e}').contains(&next) {
                        break;
                    }
                }
            }
            Some(']') => {
                while let Some(next) = chars.next() {
                    if next == '\u{7}' {
                        break;
                    }
                    if next == '\u{1b}' {
                        chars.next_if_eq(&'\\');
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_csi_and_osc() {
        assert_eq!(
            strip_escapes("\u{1b}[1m--only\u{1b}[0m <LABEL>"),
            "--only <LABEL>"
        );
        assert_eq!(strip_escapes("\u{1b}[1;38;5;9mred\u{1b}[m"), "red");
        assert_eq!(
            strip_escapes("\u{1b}]8;;http://x\u{7}link\u{1b}]8;;\u{7}"),
            "link"
        );
        assert_eq!(strip_escapes("plain, no escapes ü"), "plain, no escapes ü");
        assert_eq!(strip_escapes("cut\u{1b}["), "cut");
    }

    #[test]
    fn colour_off_sets_and_removes() {
        let mut command = Command::new("x");
        command.env("CLICOLOR_FORCE", "1");
        colour_off(&mut command);
        let envs: Vec<_> = command.get_envs().collect();
        let get = |k: &str| envs.iter().find(|(n, _)| *n == k).map(|(_, v)| *v);
        assert_eq!(get("NO_COLOR"), Some(Some(std::ffi::OsStr::new("1"))));
        for name in FORCE_COLOUR_VARS {
            assert_eq!(get(name), Some(None), "{name} must be removed");
        }
    }
}
