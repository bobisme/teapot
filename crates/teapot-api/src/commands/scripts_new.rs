//! `scripts new hook|command [name]`: types (plan 8.3; bn-2wv9).
//!
//! Offline, `.offline()` mutating: writes a commented template into the
//! user's script directory (or the project's with `--project-script`),
//! refuses to overwrite, and prints the next commands (`scripts check`,
//! `scripts reload`, and for a project script `scripts trust`). Asking for
//! a check template says it is M5.
//!
//! Handler: `teapot-engine::commands::scripts_new` over
//! `teapot_lua::templates`. Owner: bn-2wv9.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example};

/// The dotted name of `scripts new`.
pub const NAME: &str = "scripts.new";

/// Reasons `scripts new` fails with (kebab-case, stable).
pub mod reasons {
    /// The kind is not `hook` or `command`.
    pub const UNKNOWN_KIND: &str = "unknown-kind";
    /// A check template: it arrives with `t.check` in M5.
    pub const NOT_YET: &str = "not-yet-available";
    /// The name is not a valid script name.
    pub const BAD_NAME: &str = "bad-script-name";
    /// The file exists; it is never overwritten.
    pub const EXISTS: &str = "script-exists";
    /// No directory to write to (no project, no user config directory).
    pub const NO_DIRECTORY: &str = "no-script-directory";
    /// The file could not be written.
    pub const WRITE_FAILED: &str = "write-failed";
}

/// Arguments of `teapot scripts new`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScriptsNewArgs {
    /// The template: `hook` or `command`.
    pub kind: String,
    /// The script's name, the file stem: 1 to 64 letters, digits, `-` and
    /// `_`. Defaults to `my-hook` or `my-command`.
    #[serde(default)]
    pub name: Option<String>,
    /// Write to this project's `.teapot/scripts/` instead of the user's
    /// script directory. A project script runs only after `scripts trust`.
    #[serde(default)]
    pub in_project: bool,
    /// Show the path and write nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// What `scripts new` wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NewScript {
    /// The script's name.
    pub name: String,
    /// `hook` or `command`.
    pub kind: String,
    /// `user` or `project`.
    pub source: String,
    /// The file written.
    pub file: String,
    /// Bytes written.
    pub bytes: u64,
    /// True when the script needs `scripts trust` before it runs.
    pub needs_trust: bool,
    /// True for a dry run: nothing was written.
    pub dry_run: bool,
}

const EXAMPLE_JSON: &str = r#"{"script":{"name":"orders","kind":"hook","source":"user","file":"/home/me/.config/teapot/scripts/orders.lua","bytes":2290,"needs_trust":false,"dry_run":false},"advice":[{"level":"info","type":"next","message":"teapot scripts check orders"},...]}"#;

/// `teapot scripts new`.
#[derive(Debug)]
pub struct ScriptsNew;

impl Command for ScriptsNew {
    type Args = ScriptsNewArgs;
    type Output = NewScript;
    const SPEC: CommandSpec = CommandSpec::new(
        NAME,
        "Write a commented script template: a hook or a command",
        "script",
    )
    .about(
        "Writes a template script that passes `scripts check` and explains, in its comments, the two Lua states (hooks run in the path of live traffic and cannot wait; \
         commands run as jobs and can; keep shared data in `t.store`). `hook` is a `t.on` script, `command` a `t.command` script. \
         The file goes to the user's script directory (~/.config/teapot/scripts/), which needs no approval; \
         with `--in-project` it goes to the project's .teapot/scripts/, where it runs only after `scripts trust <name>`, \
         and the output says so. An existing file is never overwritten: pick another name or delete the file. \
         The name is the file stem: 1 to 64 letters, digits, `-` and `_`. \
         The API a script can call is in `teapot guide lua-api`. Check templates (passive and active) arrive with `t.check` in M5. \
         The result lists the next commands: `scripts check`, `scripts reload`. Works with no engine running; --dry-run shows the path and writes nothing.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::positional("kind").value_name("hook|command"),
        ArgHint::positional("name").value_name("NAME"),
    ])
    .examples(&[
        Example::new("A hook script for yourself", "teapot scripts new hook add-debug-header"),
        Example::new("A command script", "teapot scripts new command orders"),
        Example::new("A script that travels with the project", "teapot scripts new hook audit --in-project"),
        Example::new("See where it would go", "teapot scripts new hook audit --dry-run"),
    ])
    .workflow(&[
        Example::new("Write the template", "teapot scripts new hook orders --json").output(EXAMPLE_JSON),
        Example::new("Edit it, then check it", "teapot scripts check orders"),
        Example::new("Load it into the running engine", "teapot scripts reload"),
    ]);
}
