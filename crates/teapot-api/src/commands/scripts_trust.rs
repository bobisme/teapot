//! `scripts trust [name...]`, `scripts trust --follow`, `scripts untrust`:
//! types (plan 7, 8.3, 13; bn-1s43).
//!
//! Shows each file, its digest, what it registers (a static read, as
//! `scripts check` does; nothing of the script runs) and, for a script that
//! changed since it was trusted, a diff summary against the revision trusted
//! before; then records the approval outside the project.
//!
//! # Levels
//!
//! - `--dry-run`: level 1. Records nothing; allowed on a locked engine (it
//!   reads the files and the approvals only).
//! - plain `scripts trust NAME`: level 3 (typed confirmation at a terminal;
//!   no flag skips it; off a terminal exit 4 and the error says a person
//!   must run it). This is the first trust of a script, and always works
//!   for a re-trust too.
//! - `scripts trust NAME --changed --digest HEX`: level 2 (`--yes` works
//!   off a terminal). Only a re-trust: every script named must have an
//!   earlier revision trusted at this path in this project, the text of
//!   that revision must be kept (so the diff can be made), and the whole
//!   diff must be shown in full ([`DiffSummary::complete`]); each must be
//!   pinned with `--digest` to the digest `--dry-run` showed with the diff,
//!   so what is recorded is the bytes the diff was made from. Anything else
//!   is refused with exit 4 and needs the level-3 form.
//! - `--follow NAME...`: level 3. The running engine trusts the named files
//!   at whatever digest they are saved with, until it stops; held in memory
//!   only, never stored.
//!
//! At a terminal, the CLI first runs the `--dry-run` look ([`Preview`]),
//! prints each row's `preview` lines, then asks for the confirmation and
//! sends the trust pinned with `--digest` to the digests it showed, so a
//! file changed between the look and the phrase is refused.
//!
//! Never callable from a script in any form (the policy-lock middleware
//! refuses `scripts.trust` from a Lua client: `not-from-script`). Locked
//! policy: everything but `--dry-run` refused (exit 4); `untrust` allowed.
//!
//! Owner: bn-1s43 (bn-2o5i: the first form: level 3, `--dry-run`,
//! `--digest`, `untrust`, `approvals`).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example, Preview};

/// The columns `scripts trust` and `scripts untrust` print.
const COLUMNS: &[&str] = &[
    "name", "change", "state", "level", "digest", "size", "modules", "path",
];

/// The columns `scripts approvals` prints.
const APPROVAL_COLUMNS: &[&str] = &["name", "state", "digest", "path"];

/// Arguments of `teapot scripts trust`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScriptsTrustArgs {
    /// The project scripts to trust, by name (the file name in
    /// `.teapot/scripts/` without `.lua`).
    #[serde(default)]
    pub names: Vec<String>,
    /// Show what would be trusted (file, digest, size, modules, first
    /// lines) and trust nothing.
    #[serde(default)]
    pub dry_run: bool,
    /// Trust only these digests (64 hex digits, from `--dry-run`), one per
    /// name, in the order of the names: a script whose file is no longer at
    /// its digest is refused, and so is any other number of digests.
    #[serde(default)]
    pub digest: Vec<String>,
    /// Re-trust scripts that changed since they were trusted (level 2:
    /// `--yes` works). Each must have an earlier trusted revision whose
    /// text is kept, a diff shown in full by `--dry-run`, and be pinned
    /// with `--digest`; otherwise refused (use the level-3 form).
    #[serde(default)]
    pub changed: bool,
    /// The running engine trusts the named scripts at whatever digest they
    /// are saved with, and loads each saved change, until it stops (level
    /// 3; held in memory only; refused while the policy is locked).
    #[serde(default)]
    pub follow: bool,
}

/// What changed in a script since the revision trusted before, line by
/// line, over the script file and every module its digest covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DiffSummary {
    /// The digest of the revision trusted before that the diff is against.
    pub against: String,
    /// Lines added (exact when `complete`; otherwise at most this many).
    pub added: u64,
    /// Lines removed (exact when `complete`; otherwise at most this many).
    pub removed: u64,
    /// Files that differ (the script and its modules).
    pub files: u64,
    /// The changed lines, as `+ file:line: text` or `- file:line: text`,
    /// escaped, at most 200 of at most 160 characters each.
    pub lines: Vec<String>,
    /// Every changed line is in `lines`, whole, and is plain printable
    /// ASCII, so what is shown is all that changed. Level 2 (`--changed`)
    /// needs it.
    pub complete: bool,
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
    /// The confirmation level trusting it needs now: 2 for a re-trust that
    /// `--changed` can do (`--yes` works), 3 otherwise (a person types the
    /// confirmation at a terminal), 0 when there is nothing to trust.
    pub level: u8,
    /// Why trusting it needs level 3 when it changed since trusted (no
    /// kept text of the earlier revision, a diff too large or not plain).
    pub level_note: Option<String>,
    /// What changed since the revision trusted before; null when it was
    /// never trusted here or no text of that revision is kept.
    pub diff: Option<DiffSummary>,
    /// What it registers, from a static read of the file (`line 3: on
    /// request`, `line 9: command orders.dump`); names built at run time
    /// and code in modules are not seen. Nothing of the script runs.
    pub registers: Vec<String>,
    /// The running engine follows it (`--follow`): each saved change is
    /// trusted and loaded until the engine stops.
    pub followed: bool,
    /// What a person reads before trusting it, one line each, escaped and
    /// bounded: file, digest, size, what it registers, and the diff since
    /// the revision trusted before (or the first lines of a script never
    /// trusted). At a terminal the CLI prints it before the confirmation
    /// prompt and then trusts exactly this digest.
    pub preview: Vec<String>,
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
         (`~/.config/teapot/scripts/`) need no trust. --dry-run shows each file, \
         its digest, size, first lines, what it registers (read from the source; \
         nothing runs) and, for a script that changed since it was trusted, the \
         lines added and removed; it trusts nothing and works on a locked engine. \
         --digest refuses a file that changed since you looked. Trusting is human \
         only (destructive level 3): you type the confirmation at a terminal, and \
         no flag skips it; an agent cannot trust a script that was never trusted. \
         --changed re-trusts a script that changed since it was trusted at level 2 \
         (--yes works): only with --digest from a --dry-run whose diff was shown in \
         full, and only for a script with an earlier trusted revision whose text \
         teapot kept. --follow (level 3, needs a running engine) makes the engine \
         trust and load each saved change of the named scripts until it stops; it \
         is kept in memory only, so after a restart a changed file is untrusted \
         again. Never from a script (t.cmd). A locked engine refuses all but \
         --dry-run. A running engine loads the trusted scripts at once. Recorded \
         in the audit log.",
    )
    .mutating()
    .offline()
    .destructive(Destructive::HumanOnly)
    // bn-1s43: at a terminal, the look is shown before the phrase, and the
    // trust is pinned to the digests shown.
    .preview(Preview {
        flag: "dry_run",
        text: "preview",
        pin_field: "digest",
        pin_arg: "digest",
    })
    .args(&[
        ArgHint::positional("names").value_name("NAME"),
        ArgHint::flag("digest").value_name("HEX"),
    ])
    .columns(COLUMNS)
    .ascii_text()
    .examples(&[
        Example::new(
            "Look before you trust",
            "teapot scripts trust add-debug-header --dry-run",
        ),
        Example::new(
            "Trust exactly what you looked at (at a terminal)",
            "teapot scripts trust add-debug-header --digest 3f1c...",
        ),
        Example::new(
            "Re-trust a changed script after reading its diff (--yes off a terminal)",
            "teapot scripts trust add-debug-header --changed --digest 3f1c... --yes",
        ),
        Example::new(
            "While writing a script: load each saved change until the engine stops",
            "teapot scripts trust add-debug-header --follow",
        ),
    ])
    .workflow(&[
        Example::new(
            "See what would run",
            "teapot scripts trust add-debug-header --dry-run --json",
        )
        .output(
            r#"{"scripts":[{"name":"add-debug-header","change":"would-trust","state":"changed","digest":"3f1c...","size":412,"modules":0,"path":"/home/me/shop/.teapot/scripts/add-debug-header.lua","first_lines":["local t = require('teapot')"],"lines":9,"level":2,"level_note":null,"diff":{"against":"9e0a...","added":1,"removed":1,"files":1,"lines":["- add-debug-header.lua:4:   h:set('X-Debug', '1')","+ add-debug-header.lua:4:   h:set('X-Debug', '2')"],"complete":true},"registers":["line 3: on request"],"followed":false}],"advice":[...]}"#,
        ),
        Example::new(
            "Re-trust the change you read (level 2; a never-trusted script needs a person)",
            "teapot scripts trust add-debug-header --changed --digest 3f1c... --yes",
        ),
        Example::new("See the approvals", "teapot scripts approvals --json"),
    ]);

    /// `--dry-run` 1; `--follow` and a plain trust 3; `--changed` 2 (the
    /// handler then refuses what is not a re-trust it can show in full).
    fn destructive(args: &ScriptsTrustArgs) -> Destructive {
        if args.dry_run {
            Destructive::Reversible
        } else if args.changed && !args.follow {
            Destructive::Confirm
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
         trusted at this path), so they do not run until trusted again, and stops \
         following them (--follow). A running engine stops them within a second. \
         It only narrows what runs, so a locked engine accepts it. Recorded in \
         the audit log.",
    )
    .mutating()
    .offline()
    .args(&[ArgHint::positional("names").value_name("NAME")])
    .columns(COLUMNS)
    .ascii_text()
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
    .ascii_text()
    .examples(&[Example::new("Every approval", "teapot scripts approvals")])
    .workflow(&[
        Example::new("What is trusted", "teapot scripts approvals --json"),
        Example::new(
            "Withdraw an old one",
            "teapot scripts untrust add-debug-header",
        ),
    ]);
}
