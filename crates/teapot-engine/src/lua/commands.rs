//! Script commands in the engine (plan 2, 8.2; bn-6keo).
//!
//! A dynamic layer beside the static registry (`commands::ENGINE`): each
//! loaded `t.command` becomes a command with a name, help, an argument spec
//! and a handler that runs as a job in the check state. It exists only
//! while this engine runs with the script loaded; a reload that removes it
//! makes the name unknown (with the nearest name suggested). A name that
//! collides with a built-in fails the script's load. Calls go through the
//! same middleware as built-ins (policy lock, levels, audit). How a
//! dynamic command meets `policy_lock::every_mutating_command_is_classified`
//! (which reads the static lists) is bn-6keo's to settle and report.
//!
//! Owner: bn-6keo (with the registry change in `teapot-api/src/registry/`
//! and the CLI's unknown-name lookup in `crates/teapot/src/`).
