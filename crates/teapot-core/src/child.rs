//! What a child process must not inherit from an engine (bn-3mc2).
//!
//! A detached engine (bn-mnt4) is started with three things that belong to
//! it alone: [`ENGINE_LOG_ENV`] (the name of its log, which also says "my
//! standard input is my liveness lock"), [`DETACHED_ENV`] ("I run the engine
//! in the foreground of my own process group") and, when the TUI started it,
//! [`TUI_STARTED_ENV`]. A child teapot that inherits them takes itself for
//! that engine: it looks for the lock on its standard input and fails closed
//! when it is not there, so the child never starts. A child that inherits a
//! standard input that is the lock file also keeps the engine's lock held
//! after the engine has gone.
//!
//! It sits in the bottom crate so that the API, the store, the engine and the
//! CLI all reach it; it only sets up a [`Command`], it runs nothing.
//!
//! **Every place teapot starts a program that is not its own engine goes
//! through one of the two functions here.** `crates/teapot/tests/cli/
//! child_spawns.rs` fails on a file that starts a process and does neither.
//!
//! - [`without_engine_markers`]: removes the three variables. For a child
//!   whose standard input is its own already (a pipe, or the caller's
//!   terminal).
//! - [`plain_child`]: that, and a `/dev/null` standard input. For a probe or
//!   a program that reads nothing.
//!
//! Two places set the markers on purpose and never come through here: the
//! start of a background engine (`DetachLog::apply`, `proxy start --detach`
//! and `demo --detach`), and the launcher's start of playpen, whose inner
//! engine is the engine the markers are for (it inherits them and, as the
//! lock holder is the launcher's wrapper, its standard input as well).

use std::process::{Command, Stdio};

/// The name of a detached engine's own log; see the module docs.
pub const ENGINE_LOG_ENV: &str = "TEAPOT_ENGINE_LOG";

/// Set in the environment of the background process `--detach` starts.
pub const DETACHED_ENV: &str = "TEAPOT_DETACHED";

/// Set for an engine the TUI started in the background.
pub const TUI_STARTED_ENV: &str = "TEAPOT_STARTED_BY_TUI";

/// The variables an engine's child must not inherit.
pub const ENGINE_MARKERS: [&str; 3] = [ENGINE_LOG_ENV, DETACHED_ENV, TUI_STARTED_ENV];

/// Removes [`ENGINE_MARKERS`] from `command`'s environment, for the child
/// only. Leaves its standard input as it is.
pub fn without_engine_markers(command: &mut Command) -> &mut Command {
    for name in ENGINE_MARKERS {
        command.env_remove(name);
    }
    command
}

/// [`without_engine_markers`], and a `/dev/null` standard input: the child
/// holds no file of the engine's (the lock, in particular).
pub fn plain_child(command: &mut Command) -> &mut Command {
    without_engine_markers(command).stdin(Stdio::null())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt as _;

    /// Prints what a child sees: the three variables, and where its
    /// standard input points.
    const PROBE: &str = r#"echo "log=${TEAPOT_ENGINE_LOG-unset}"
echo "detached=${TEAPOT_DETACHED-unset}"
echo "tui=${TEAPOT_STARTED_BY_TUI-unset}"
echo "stdin=$(readlink /proc/$$/fd/0)""#;

    fn probe(command: &mut Command) -> String {
        let out = command
            .args(["-c", PROBE])
            .output()
            .expect("sh runs and prints");
        assert!(out.status.success(), "{:?}", out.status.signal());
        String::from_utf8(out.stdout).expect("utf-8")
    }

    fn with_markers(command: &mut Command) -> &mut Command {
        command
            .env(ENGINE_LOG_ENV, "engine-1-0000000000000000.log")
            .env(DETACHED_ENV, "1")
            .env(TUI_STARTED_ENV, "1")
    }

    #[test]
    fn the_markers_would_reach_a_child_without_the_functions() {
        let mut command = Command::new("sh");
        let seen = probe(with_markers(&mut command));
        assert!(seen.contains("log=engine-1-0000000000000000.log"), "{seen}");
        assert!(
            seen.contains("detached=1") && seen.contains("tui=1"),
            "{seen}"
        );
    }

    #[test]
    fn a_child_gets_none_of_the_markers() {
        let mut command = Command::new("sh");
        let seen = probe(without_engine_markers(with_markers(&mut command)));
        assert!(
            seen.contains("log=unset\ndetached=unset\ntui=unset\n"),
            "{seen}"
        );
    }
}
