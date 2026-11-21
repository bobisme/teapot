//! `macros list|show|remove`: types (plan 7.1, 9.8).
//!
//! `list` (name, steps, state-changing steps, verified or unverified, last
//! run), `show <name>` (steps, rules, substitutions, references; never a
//! value), `remove <name>` (level 2; a session whose login is the macro is
//! named in the refusal). Offline. The other verbs of the noun have their
//! own files: `macros_record.rs` (record, stop, create; bn-1752),
//! `macros_check.rs` (bn-211n), `macros_run.rs` (bn-3v8u),
//! `macros_verify.rs` (bn-1ocx). Handlers: `teapot-engine::commands::macros`.
//!
//! # Conventions of the `macros` group (the later verbs follow them)
//!
//! - The noun is `macros`; a macro is named by its file name without
//!   `.toml` in `.teapot/macros/`, one positional argument `name`
//!   (letters, digits, `-` and `_`; see `teapot_core::macros::check_name`).
//! - The JSON of one macro is [`MacroShown`] (`macros show`); one line of a
//!   listing is [`MacroRow`]. A step is [`StepView`], numbered from 1.
//! - A macro is `verified` or `unverified` (the word in `status`), or
//!   `broken` when its file cannot be read. A macro whose file changed since
//!   it was verified is `unverified` with `verified_cleared: true`.
//! - Macro files are hostile input: a listing never fails because one file
//!   is broken, and names and messages are escaped text. No output holds a
//!   credential value: references are shown by name.
//!
//! Owner: bn-2mm2 (M4, notes/m4-layout.md).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example};

/// `status` of a macro whose `[verified]` matches the file.
pub const VERIFIED: &str = "verified";
/// `status` of a readable macro that is not verified.
pub const UNVERIFIED: &str = "unverified";
/// `status` of a macro file that cannot be read.
pub const BROKEN: &str = "broken";

/// One line of `macros list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MacroRow {
    /// The file name without `.toml`. Text from a directory: escaped before
    /// it reaches a terminal.
    pub name: String,
    /// `verified`, `unverified` or `broken`.
    pub status: String,
    /// Steps; null for a broken file.
    pub steps: Option<u32>,
    /// Steps marked state-changing; null for a broken file.
    pub state_changing: Option<u32>,
    /// When the macro last ran (its latest `macros run` job ended, or
    /// started if it is still running), as RFC 3339; null when it never
    /// did.
    pub last_run: Option<String>,
    /// bn-3v8u: how that run ended: the job's state (`completed`, `failed`,
    /// `stopped`, `budget`, `running`, ...); null when it never ran.
    pub last_run_state: Option<String>,
    /// For an unverified macro that had `[verified]`: the file changed
    /// since, so the mark was cleared.
    pub verified_cleared: bool,
    /// For a broken file, the reason word: `syntax`, `invalid`,
    /// `literal-secret`, `link`, `not-regular`, `replaced`, `too-large`,
    /// `not-utf8`, `bad-name`, `io`. Null otherwise.
    pub reason: Option<String>,
    /// For a broken file, the line (from 1) of the error when the file's
    /// text has one.
    pub line: Option<u32>,
    /// For a broken file, the column (from 1) of the error.
    pub column: Option<u32>,
    /// For a broken file, what is wrong, and for a literal credential how to
    /// fix it. Never a credential value. Null otherwise.
    pub error: Option<String>,
}

/// Arguments of `teapot macros list`: none.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct MacrosListArgs {}

/// `teapot macros list`.
#[derive(Debug)]
pub struct MacrosList;

impl Command for MacrosList {
    type Args = MacrosListArgs;
    type Output = Vec<MacroRow>;
    const SPEC: CommandSpec = CommandSpec::new(
        "macros.list",
        "List the project's macros and whether each is verified",
        "macros",
    )
    .about(
        "Lists the macros in .teapot/macros/: name, steps, how many of them \
         change state on the target, `verified` or `unverified` (a macro that \
         was only checked, or changed since it was verified, is unverified \
         wherever it is used), and when it last ran. A file that cannot be \
         read is listed as `broken` with the reason word, line and column, \
         and the command still exits 0: look at the `status` of each row. \
         Macro files can come from someone else's project, so names are \
         escaped, and no credential value is ever shown (a file that holds \
         one is broken). Read-only; works with or without a running engine.",
    )
    .columns(&["name", "status", "steps", "state_changing", "last_run", "error"])
    .ascii_text()
    .examples(&[
        Example::new("What macros are there", "teapot macros list"),
        Example::new("As JSON for an agent", "teapot macros list --json"),
    ])
    .workflow(&[
        Example::new("List them", "teapot macros list --json").output(
            r#"{"macros":[{"name":"checkout","status":"unverified","steps":3,"state_changing":1,"last_run":null,"last_run_state":null,"verified_cleared":false,"reason":null,"line":null,"column":null,"error":null}],"advice":[...]}"#,
        ),
        Example::new("Read one", "teapot macros show checkout"),
    ]);
}

/// One step of a macro, as `macros show` prints it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StepView {
    /// The step, from 1.
    pub step: u32,
    /// The request method.
    pub method: String,
    /// The URL as written, references by name (`{{csrf}}`), never a value.
    pub url: String,
    /// The step changes state on the target.
    pub state_changing: bool,
    /// The Lua command that computes values for the step (`orders.sign`),
    /// or null.
    pub compute: Option<String>,
    /// Values read from the response: `<variable> <- <from> <expression>`.
    pub extracts: Vec<String>,
    /// Values put into the request: `<location> = <value template>`.
    pub substitutes: Vec<String>,
    /// The references the step uses, by name, in file order, each once.
    pub references: Vec<String>,
}

/// One macro, as `macros show` prints it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MacroShown {
    /// The name.
    pub name: String,
    /// `verified` or `unverified`.
    pub status: String,
    /// When it was verified, as RFC 3339; null when it is not verified.
    pub verified_at: Option<String>,
    /// The file had `[verified]` and the macro changed since: the mark was
    /// cleared and the macro is unverified until `macros verify` runs.
    pub verified_cleared: bool,
    /// Why it is unverified, in words; null when verified.
    pub reason: Option<String>,
    /// When it last ran (as [`MacroRow::last_run`]); null when never.
    pub last_run: Option<String>,
    /// bn-3v8u: how that run ended (as [`MacroRow::last_run_state`]).
    pub last_run_state: Option<String>,
    /// Steps.
    pub step_count: u32,
    /// The steps (from 1) marked state-changing.
    pub state_changing: Vec<u32>,
    /// Every reference in the macro, by name, each once, as written in the
    /// file: `{{csrf}}`, `{{session.cookie.sid}}`,
    /// `{{secret:alice.password}}`.
    pub references: Vec<String>,
    /// The session secrets the macro refers to, as `<session>.<name>`:
    /// `macros check` looks them up. Never a value.
    pub secrets: Vec<String>,
    /// The steps.
    pub steps: Vec<StepView>,
    /// The file.
    pub file: String,
}

/// Arguments of `teapot macros show`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct MacrosShowArgs {
    /// The macro: its file name without `.toml`.
    pub name: String,
}

/// `teapot macros show`.
#[derive(Debug)]
pub struct MacrosShow;

impl Command for MacrosShow {
    type Args = MacrosShowArgs;
    type Output = MacroShown;
    const SPEC: CommandSpec = CommandSpec::new(
        "macros.show",
        "Show a macro: its steps, what each reads and substitutes, and its references",
        "macro",
    )
    .about(
        "Shows one macro: the steps in order with method and URL, which \
         steps change state on the target, what each step extracts from its \
         response and substitutes into its request, the references it uses \
         by name (`{{csrf}}`, `{{session.cookie.sid}}`, \
         `{{secret:alice.password}}`), and whether it is verified. A macro \
         that changed since it was verified is `unverified`, and the reason \
         says so. Nothing shown is a credential value: macros hold references \
         only, and a file with a literal value is refused. A file that \
         cannot be read is an error with the reason, line and column, and the \
         fix. Read-only; works with or without a running engine.",
    )
    .rows_field("steps")
    .columns(&[
        "step",
        "method",
        "url",
        "state_changing",
        "extracts",
        "substitutes",
        "references",
    ])
    .ascii_text()
    .bool_words(&[("state_changing", "changes-state", "-")])
    .args(&[ArgHint::positional("name").value_name("NAME")])
    .examples(&[
        Example::new("Read a macro", "teapot macros show checkout"),
        Example::new("As JSON for an agent", "teapot macros show checkout --json"),
    ])
    .workflow(&[
        Example::new("Find the macro", "teapot macros list"),
        Example::new("Read it", "teapot macros show checkout --json").output(
            r#"{"macro":{"name":"checkout","status":"unverified","verified_at":null,"verified_cleared":false,"reason":"never verified","last_run":null,"step_count":2,"state_changing":[2],"references":["csrf"],"secrets":[],"steps":[{"step":1,"method":"GET","url":"https://shop.test/cart","state_changing":false,...}],"file":"..."},"advice":[...]}"#,
        ),
    ]);
}

/// Arguments of `teapot macros remove`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct MacrosRemoveArgs {
    /// The macro: its file name without `.toml`.
    pub name: String,
    /// Say what would be removed, and remove nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// What `macros remove` did, or with `--dry-run` would do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MacroRemoved {
    /// The name.
    pub name: String,
    /// True for a dry run: nothing was removed.
    pub dry_run: bool,
    /// The file removed (or that would be).
    pub file: String,
    /// True when the file is gone now.
    pub removed: bool,
}

/// `teapot macros remove`.
#[derive(Debug)]
pub struct MacrosRemove;

impl Command for MacrosRemove {
    type Args = MacrosRemoveArgs;
    type Output = MacroRemoved;
    const SPEC: CommandSpec = CommandSpec::new(
        "macros.remove",
        "Delete a macro file",
        "removed",
    )
    .about(
        "Deletes the macro's file from .teapot/macros/. Only a regular file \
         directly in that directory is removed: a name with a path in it, a \
         directory and a symbolic link are refused. The macro cannot be got \
         back from teapot: keep a copy first (`projects backup`). \
         Destructive level 2: off a terminal it needs --yes, and without it \
         exits 1 and removes nothing. --dry-run says what would go. A broken \
         file can be removed too. A macro that a session logs in with is \
         refused, with `--yes` and with `--dry-run` too (exit 1, reason \
         `macro-in-use`, naming the sessions): `sessions set <name> --login \
         none` first. Recorded in the audit log. Works with or \
         without a running engine.",
    )
    .mutating()
    .offline()
    .destructive(Destructive::Confirm)
    .args(&[ArgHint::positional("name").value_name("NAME")])
    .examples(&[
        Example::new("See what would go", "teapot macros remove checkout --dry-run"),
        Example::new("Remove it", "teapot macros remove checkout --yes"),
    ])
    .workflow(&[
        Example::new("Keep a copy", "teapot projects backup ~/backups/acme"),
        Example::new("See what goes", "teapot macros remove checkout --dry-run --json").output(
            r#"{"removed":{"name":"checkout","dry_run":true,"file":"...","removed":false},"advice":[...]}"#,
        ),
        Example::new("Remove it", "teapot macros remove checkout --yes"),
        Example::new("Look again", "teapot macros list"),
    ]);

    fn destructive(args: &MacrosRemoveArgs) -> Destructive {
        if args.dry_run {
            Destructive::Reversible
        } else {
            Destructive::Confirm
        }
    }
}
