//! bn-12nr: a printed command, read by real shells.
//!
//! Every command teapot prints for a person to paste is quoted by
//! `teapot_core::shell::word`. This module is the test of that: it takes a
//! printed line, lets sh, bash, zsh and fish read it, and says what each
//! one made of it. A hostile value (flow ID, host from a captured flow, a
//! lead's text) must come out as one word, and nothing else may run.
//!
//! [`HOSTILE`] is the one list of values every site is tried with: each
//! shell metacharacter (semicolon, redirects, pipe, `$(`, parentheses,
//! backtick, ampersand, `*`, `?`, `!`, `#`, `~`), a newline, and quotes of
//! both kinds, each written so that it would run `touch canary` or write
//! `canary` if a shell read it as syntax. A run happens in an empty directory; any file there
//! afterwards means something ran.

use std::path::PathBuf;
use std::process::Command;

use crate::facility::{self, Facility};

/// Values a captured or typed word may hold. Each shell metacharacter is in
/// at least one value, in a form that would do harm if it were syntax.
pub const HOSTILE: &[&str] = &[
    "a;touch canary",
    "a>canary",
    "a|touch canary",
    "$(touch canary)",
    "`touch canary`",
    "a&touch canary",
    "a(touch canary)",
    "*",
    "?",
    "a?b",
    "!x",
    "#x",
    "~",
    "~root",
    "a\nb;touch canary",
    "a'b;touch canary",
    "a\"b;touch canary",
    "'",
    "\"",
    "a\\b",
    "a\\\\b",
    "a\\'b",
    "{a,b}",
    "[a]",
    "a b",
    "a\tb",
    "=ls",
    "%1",
    "-x",
    "",
];

/// One shell, how to start it with no startup file, and whether it reads
/// POSIX scripts (fish does not).
#[derive(Debug, Clone, Copy)]
pub struct Shell {
    /// The program.
    pub name: &'static str,
    /// Arguments that skip every startup file.
    pub quiet: &'static [&'static str],
    /// True for a shell that reads `for ...; do ...; done` and `$(...)`.
    pub posix: bool,
}

/// The shells to try: sh always; bash, zsh and fish when installed (each a
/// [`Facility`]: a missing one skips, or fails where required; bn-1ct1r).
///
/// # Panics
///
/// When `sh` itself does not run.
#[must_use]
pub fn shells() -> Vec<Shell> {
    const ALL: [Shell; 4] = [
        Shell {
            name: "/bin/sh", // skip-guard: test data: a path given to the code under test, never looked up here
            quiet: &[],
            posix: true,
        },
        Shell {
            name: "bash",
            quiet: &["--norc", "--noprofile"],
            posix: true,
        },
        Shell {
            name: "zsh",
            quiet: &["-f"],
            posix: true,
        },
        Shell {
            name: "fish",
            quiet: &["--no-config"],
            posix: false,
        },
    ];
    let found: Vec<Shell> = ALL
        .into_iter()
        .filter(|s| match s.name {
            "bash" => facility::has(Facility::Bash),
            "zsh" => facility::has(Facility::Zsh),
            "fish" => facility::has(Facility::Fish),
            _ => Command::new(s.name)
                .args(s.quiet)
                .args(["-c", "true"])
                .status()
                // skip-guard: sh must run: asserted below
                .is_ok_and(|st| st.success()),
        })
        .collect();
    assert!(
        found.iter().any(|s| s.name == "/bin/sh"), // skip-guard: test data: a path given to the code under test, never looked up here
        "sh must be installed"
    );
    found
}

/// An empty directory to run a printed line in; removed when dropped.
pub struct Arena(PathBuf);

impl Arena {
    /// A new empty directory.
    ///
    /// # Panics
    ///
    /// When it cannot be made.
    #[must_use]
    pub fn new() -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "teapot-printed-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("arena");
        Self(dir)
    }

    /// The files in it: empty when nothing the line said was run.
    #[must_use]
    pub fn files(&self) -> Vec<String> {
        std::fs::read_dir(&self.0).map_or_else(
            |_| Vec::new(),
            |d| {
                d.filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            },
        )
    }

    /// The directory.
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Default for Arena {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What `shell` writes to standard output for `script`, run in `arena`.
///
/// # Panics
///
/// When the shell cannot start, or exits non-zero.
#[must_use]
pub fn run(shell: Shell, script: &str, arena: &Arena) -> Vec<u8> {
    let out = Command::new(shell.name)
        .args(shell.quiet)
        .args(["-c", script])
        .current_dir(arena.path())
        .env_remove("BASH_ENV")
        .env_remove("ENV")
        .output()
        .expect("shell runs");
    assert!(
        out.status.success(),
        "{} read {script:?} and failed: {}",
        shell.name,
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        arena.files(),
        Vec::<String>::new(),
        "{} ran something out of {script:?}",
        shell.name
    );
    out.stdout
}

/// `line`, a printed `teapot ...` command, read by every shell: its words
/// (without `teapot`) must be `expected`, and nothing else may run.
///
/// # Panics
///
/// When a shell reads another word list, runs anything else, or `line` does
/// not start with `teapot `.
pub fn assert_words(line: &str, expected: &[&str]) {
    let rest = line
        .strip_prefix("teapot ")
        .unwrap_or_else(|| panic!("not a teapot command: {line:?}"));
    // `printf` stands in for teapot: it writes each argument and a NUL.
    let script = format!("printf '%s\\0' {rest}");
    let mut want: Vec<u8> = Vec::new();
    for w in expected {
        want.extend_from_slice(w.as_bytes());
        want.push(0);
    }
    for shell in shells() {
        let arena = Arena::new();
        let got = run(shell, &script, &arena);
        assert_eq!(
            String::from_utf8_lossy(&got),
            String::from_utf8_lossy(&want),
            "{} read {line:?} as other words",
            shell.name
        );
    }
}

/// `script`, which writes exactly `expected` to standard output when each
/// shell reads it (a POSIX script is run by the POSIX shells only), and
/// runs nothing else.
///
/// # Panics
///
/// When a shell writes something else or runs anything else.
pub fn assert_output(script: &str, expected: &[u8], posix_script: bool) {
    for shell in shells() {
        if posix_script && !shell.posix {
            continue;
        }
        let arena = Arena::new();
        let got = run(shell, script, &arena);
        assert_eq!(
            String::from_utf8_lossy(&got),
            String::from_utf8_lossy(expected),
            "{} read {script:?} as something else",
            shell.name
        );
    }
}

/// The first backticked command in `text` that starts with `teapot `: how a
/// message shows a command it suggests.
///
/// # Panics
///
/// When there is none.
#[must_use]
pub fn command_in(text: &str) -> String {
    let at = text
        .find("teapot ")
        .unwrap_or_else(|| panic!("no teapot command in {text:?}"));
    let rest = &text[at..];
    // Single quotes may hold a backtick, and `\'` outside them is a quote
    // that opens nothing: read as a shell would.
    let mut quote = false;
    let mut skip = false;
    let mut end = rest.len();
    for (i, c) in rest.char_indices() {
        if skip {
            skip = false;
            continue;
        }
        match c {
            '\\' if !quote => skip = true,
            '\'' => quote = !quote,
            '`' if !quote => {
                end = i;
                break;
            }
            _ => {}
        }
    }
    rest[..end].to_owned()
}
