//! Lab tests of bn-3v8u (M4, notes/m4-layout.md).
//!
//! The bone's criteria (the testbed checkout run twice with different
//! nonces and one order each, act-then-drop as a step with one action, a
//! missing extraction naming step and rule, `compute` through a Lua command
//! fixture, `--dry-run`) and its hostile cases (a 10 MiB answer to extract
//! from, a redirect off the origin from a step with a secret, a macro naming
//! another session's secret, a compute command that tries to send) run
//! through a real engine on loopback against the real testbed, in
//! `crates/teapot/tests/cli/macros_run.rs`: the runner needs the whole
//! engine (jobs, the session sender, the store for secrets and job rows,
//! the Lua check state for `compute`), and the CLI test reads what a person
//! and an agent see (text, JSON, exit codes, the audit row, the job row).
//! The runner's pure parts have unit tests in `teapot-engine::macros::run`.
