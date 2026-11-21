//! `scripts trust [name...]`, `scripts trust --follow`, `scripts untrust`:
//! types (plan 7, 8.3, 13; bn-1s43).
//!
//! Shows each file, its digest and what it registers, then records the
//! approval outside the project. First trust of a project: level 3 (typed
//! confirmation at a terminal; no flag skips it; off a terminal exit 4 and
//! the error says a person must run it). Re-trusting a changed script in a
//! project trusted before: level 2 (`--yes`), with a diff summary.
//! `--follow` is held by the running engine only. Locked policy: `trust` and
//! `--follow` refused (exit 4), `untrust` allowed.
//!
//! bn-2o5i wrote the first form of `scripts trust`, `scripts untrust` and
//! `scripts approvals` (the trust store must be usable for its acceptance
//! tests): `scripts trust` is level 3 always (the safe side of the
//! decision above; bn-1s43 makes re-trust level 2 and adds the diff summary,
//! what it registers, and `--follow`). `--dry-run` shows what would be
//! trusted (file, digest, size, modules, first lines) and records nothing;
//! `--digest` pins what was looked at, so a file changed between the look
//! and the trust is refused.
//!
//! Owner: bn-1s43 (bn-2o5i: the first form).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example};

/// The columns `scripts trust` and `scripts untrust` print.
const COLUMNS: &[&str] = &[
    "name", "change", "state", "digest", "size", "modules", "path",
];

/// The columns `scripts approvals` prints.
const APPROVAL_COLUMNS: &[&str] = &["name", "state", "digest", "path"];

/// Arguments of `teapot scripts trust`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScriptsTrustArgs {
    /// The project scripts to trust, by name (the file name in
    /// `.teapot/scripts/` without `.lua`).
    pub names: Vec<String>,
    /// Show what would be trusted (file, digest, size, modules, first
    /// lines) and trust nothing.
    #[serde(default)]
    pub dry_run: bool,
    /// Trust only these digests (64 hex digits, from `--dry-run`): a script
    /// whose file no longer has one of them is refused. Repeatable.
    #[serde(default)]
    pub digest: Vec<String>,
}

/// One script `scripts trust` or `scripts untrust` looked at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TrustRow {
    /// The script's name.
    pub name: String,
    /// What was done: `trusted`, `already-trusted`, `would-trust` (a dry
    /// run), `untrusted` (approvals withdrawn) or `not-trusted` (nothing to
    /// withdraw).
    pub change: String,
    /// Where it stood before: `trusted`, `untrusted` (never trusted here)
    /// or `changed` (another revision was trusted).
    pub state: String,
    /// The digest of the file and its modules as read now (64 hex digits);
    /// empty when the file is gone.
    pub digest: String,
    /// Bytes the digest covers: the file and every module.
    pub size: u64,
    /// Module files the digest covers (every requirable file under the
    /// subdirectories of `.teapot/scripts/`).
    pub modules: u64,
    /// The file.
    pub path: String,
    /// Its first lines, escaped (control characters shown as escapes),
    /// for a person to read before trusting.
    pub first_lines: Vec<String>,
    /// Its line count.
    pub lines: u64,
}

/// `teapot scripts trust`.
#[derive(Debug)]
pub struct ScriptsTrust;

impl Command for ScriptsTrust {
    type Args = ScriptsTrustArgs;
    type Output = Vec<TrustRow>;
    const SPEC: CommandSpec = CommandSpec::new(
        "scripts.trust",
        "Trust project scripts at their current digest",
        "scripts",
    )
    .about(
        "Records that you allow the named project scripts (`.teapot/scripts/`) to \
         run, at the digest of their file and of every module they can require, \
         read now. Until then nothing of a project script runs, not even its top \
         level, and it does not replace a user script of its name. The approval \
         is kept in your state directory against this project and this path, so \
         a copied project brings none, and it lapses when a byte changes (the \
         engine disables a changed script within a second). User scripts \
         (`~/.config/teapot/scripts/`) need no trust. Human only (destructive \
         level 3): you type the confirmation at a terminal, and no flag skips \
         it; an agent cannot trust scripts. --dry-run shows each file, its \
         digest, size and first lines, and trusts nothing; --digest refuses a \
         file that changed since you looked. A locked engine refuses it. A \
         running engine loads the trusted scripts at once. Recorded in the \
         audit log.",
    )
    .mutating()
    .offline()
    .destructive(Destructive::HumanOnly)
    .args(&[
        ArgHint::positional("names").value_name("NAME"),
        ArgHint::flag("digest").value_name("HEX"),
    ])
    .columns(COLUMNS)
    .examples(&[
        Example::new(
            "Look before you trust",
            "teapot scripts trust add-debug-header --dry-run",
        ),
        Example::new(
            "Trust exactly what you looked at (at a terminal)",
            "teapot scripts trust add-debug-header --digest 3f1c...",
        ),
    ])
    .workflow(&[
        Example::new(
            "See what would run",
            "teapot scripts trust add-debug-header --dry-run --json",
        )
        .output(
            r#"{"scripts":[{"name":"add-debug-header","change":"would-trust","state":"untrusted","digest":"3f1c...","size":412,"modules":0,"path":"/home/me/shop/.teapot/scripts/add-debug-header.lua","first_lines":["local t = require('teapot')"],"lines":9}],"advice":[...]}"#,
        ),
        Example::new(
            "A person trusts it at a terminal",
            "teapot scripts trust add-debug-header --digest 3f1c...",
        ),
        Example::new("See the approvals", "teapot scripts approvals --json"),
    ]);

    fn destructive(args: &ScriptsTrustArgs) -> Destructive {
        if args.dry_run {
            Destructive::Reversible
        } else {
            Destructive::HumanOnly
        }
    }
}

/// Arguments of `teapot scripts untrust`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScriptsUntrustArgs {
    /// The project scripts, by name.
    pub names: Vec<String>,
}

/// `teapot scripts untrust`.
#[derive(Debug)]
pub struct ScriptsUntrust;

impl Command for ScriptsUntrust {
    type Args = ScriptsUntrustArgs;
    type Output = Vec<TrustRow>;
    const SPEC: CommandSpec = CommandSpec::new(
        "scripts.untrust",
        "Withdraw the trust of project scripts",
        "scripts",
    )
    .about(
        "Withdraws every approval of the named project scripts (every revision \
         trusted at this path), so they do not run until trusted again. A running \
         engine stops them within a second. It only narrows what runs, so a \
         locked engine accepts it. Recorded in the audit log.",
    )
    .mutating()
    .offline()
    .args(&[ArgHint::positional("names").value_name("NAME")])
    .columns(COLUMNS)
    .examples(&[Example::new(
        "Stop trusting one",
        "teapot scripts untrust add-debug-header",
    )])
    .workflow(&[
        Example::new("See what is trusted", "teapot scripts approvals"),
        Example::new(
            "Withdraw it",
            "teapot scripts untrust add-debug-header --json",
        ),
    ]);
}

/// One approval of a project script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalRow {
    /// The script's name.
    pub name: String,
    /// The file now: `current` (this digest is the file's), `old` (the file
    /// has another digest) or `missing` (no file).
    pub state: String,
    /// The approved digest.
    pub digest: String,
    /// The file the approval names.
    pub path: String,
}

/// `teapot scripts approvals`.
#[derive(Debug)]
pub struct ScriptsApprovals;

impl Command for ScriptsApprovals {
    type Args = crate::registry::NoArgs;
    type Output = Vec<ApprovalRow>;
    const SPEC: CommandSpec = CommandSpec::new(
        "scripts.approvals",
        "List the trusted digests of this project's scripts",
        "approvals",
    )
    .about(
        "Lists every digest trusted for this project's scripts at this path, \
         one row each, and whether it is the file's digest now. Read from your \
         state directory, never from the project. Works with or without an \
         engine.",
    )
    .columns(APPROVAL_COLUMNS)
    .examples(&[Example::new("Every approval", "teapot scripts approvals")])
    .workflow(&[
        Example::new("What is trusted", "teapot scripts approvals --json"),
        Example::new(
            "Withdraw an old one",
            "teapot scripts untrust add-debug-header",
        ),
    ]);
}
