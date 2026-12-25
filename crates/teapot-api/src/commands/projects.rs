//! `projects init|list|show|remove|backup|verify` arguments and results.
//!
//! Owner: bn-lxs.
//!
//! A project is a directory with a `.teapot/` store in it (plan 6.6). `init`,
//! `remove` and `backup` change files and are declared `.offline()`: they run
//! in the CLI process when no engine runs for the project. `verify` returns
//! its report and, when the project is not clean, exits 3 (a gate), while a
//! project that cannot be examined at all is exit 2.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{
    ArgHint, Command, CommandSpec, Destructive, Example, NoArgs, PathForm, Redaction, ValueHint,
};

/// Arguments of `teapot projects init`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ProjectsInitArgs {
    /// The directory to create the project in. Defaults to `--project`, else
    /// the working directory.
    #[serde(default)]
    pub dir: Option<String>,
    /// Show what would be created without creating it.
    #[serde(default)]
    pub dry_run: bool,
}

/// A project that `init` created or found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectInit {
    /// The project ID: 32 hex digits, random, kept for the project's life.
    pub id: Option<String>,
    /// The project directory.
    pub path: String,
    /// The `.teapot/` store directory.
    pub store: String,
    /// False when the project already existed (running `init` again is safe).
    pub created: bool,
    /// The schema version of the database.
    pub schema_version: Option<u32>,
    /// True for a dry run: nothing was created.
    pub dry_run: bool,
}

/// `teapot projects init [dir]`.
#[derive(Debug)]
pub struct ProjectsInit;

impl Command for ProjectsInit {
    type Args = ProjectsInitArgs;
    type Output = ProjectInit;
    const SPEC: CommandSpec = CommandSpec::new(
        "projects.init",
        "Create a project in a directory",
        "project",
    )
    .about(
        "Creates .teapot/ with the database, blob directory, config.toml, scripts/ and \
         macros/. The directory is owner-only (0700) and every file in it 0600. \
         Running it in a directory that already has a project changes nothing and \
         says so.",
    )
    .mutating()
    .offline()
    // The audit row names the directory: it is recorded in the project made
    // there (bn-13yf round 10: a path is kept, as `Kept` says).
    .args(&[ArgHint::positional("dir")
        .value_name("DIR")
        .hint(ValueHint::DirPath)
        .path(PathForm::File)
        .redact(Redaction::Kept)])
    .examples(&[
        Example::new("A project in this directory", "teapot projects init"),
        Example::new(
            "A project somewhere else",
            "teapot projects init ~/tests/acme",
        ),
        Example::new("Preview", "teapot projects init --dry-run"),
    ])
    .workflow(&[
        Example::new("Create it", "teapot projects init ~/tests/acme --json"),
        Example::new("Check it", "teapot projects show --project ~/tests/acme"),
        Example::new("Start the proxy in it", "teapot proxy start"),
    ]);
}

/// One project on this machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectEntry {
    /// The project ID, or null when its database cannot be read.
    pub id: Option<String>,
    /// The project directory.
    pub path: String,
    /// True for the project this command found for the current directory.
    pub current: bool,
    /// Why the id is missing, when it is, or, for the current project, what
    /// holds it when no engine of it answers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// `teapot projects list`.
#[derive(Debug)]
pub struct ProjectsList;

impl Command for ProjectsList {
    type Args = NoArgs;
    type Output = Vec<ProjectEntry>;
    const SPEC: CommandSpec = CommandSpec::new(
        "projects.list",
        "List the projects on this machine",
        "projects",
    )
    .about(
        "Lists the current project (or --project), projects in the user data directory's \
         projects/ folder, demo projects, and external directories registered by projects init. To inspect any other \
         project, use teapot projects show --project DIR.",
    )
    .examples(&[Example::new("Known projects", "teapot projects list")])
    .workflow(&[
        Example::new("See the projects", "teapot projects list --json"),
        Example::new(
            "Look closer at one",
            "teapot projects show --project ~/tests/acme",
        ),
    ]);
}

/// The project a command would use, and what is in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectInfo {
    /// The project ID, or null before `init`.
    pub id: Option<String>,
    /// The project directory.
    pub path: String,
    /// How it was found: `explicit` (`--project`), `ancestor` (a `.teapot/` above
    /// the working directory) or `default` (the scratch project).
    pub found: String,
    /// Whether the project exists (has been created).
    pub exists: bool,
    /// The database's schema version.
    pub schema_version: Option<u32>,
    /// The newest schema version this build writes.
    pub latest_schema: u32,
    /// Where `config.toml` is.
    pub config: String,
    /// Process ID of the engine running for it, if one does.
    pub engine_pid: Option<u32>,
    /// Flows in the database.
    pub flows: u64,
    /// Size of `project.db` in bytes.
    pub db_bytes: u64,
    /// Size of the write-ahead log in bytes.
    pub wal_bytes: u64,
    /// Blob files under `blobs/`.
    pub blob_files: u64,
    /// Their size in bytes.
    pub blob_bytes: u64,
}

/// `teapot projects show`.
#[derive(Debug)]
pub struct ProjectsShow;

impl Command for ProjectsShow {
    type Args = NoArgs;
    type Output = ProjectInfo;
    const SPEC: CommandSpec = CommandSpec::new(
        "projects.show",
        "Show the project in use and its size",
        "project",
    )
    .about(
        "The project is `--project`, else the nearest .teapot/ above the working \
         directory, else the default scratch project. Reads the database read-only, so \
         it works with an engine running and on a copied project.",
    )
    .examples(&[
        Example::new("The current project", "teapot projects show"),
        Example::new("A named one", "teapot projects show --project ~/tests/acme"),
    ])
    .workflow(&[
        Example::new("Which project is this", "teapot projects show --json"),
        Example::new("Check it is whole", "teapot projects verify"),
    ]);
}

/// Arguments of `teapot projects remove`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ProjectsRemoveArgs {
    /// Show what would be removed without removing it.
    #[serde(default)]
    pub dry_run: bool,
}

/// What `remove` deleted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectRemoved {
    /// The project directory (kept: only its `.teapot/` goes).
    pub path: String,
    /// The project ID that was removed.
    pub id: Option<String>,
    /// True for a dry run: nothing was removed.
    pub dry_run: bool,
}

/// `teapot projects remove`.
#[derive(Debug)]
pub struct ProjectsRemove;

impl Command for ProjectsRemove {
    type Args = ProjectsRemoveArgs;
    type Output = ProjectRemoved;
    const SPEC: CommandSpec = CommandSpec::new(
        "projects.remove",
        "Delete the project's .teapot/ directory",
        "removed",
    )
    .about(
        "Deletes everything captured and declared in the project: flows, blobs, \
         config.toml, scripts and macros. The directory itself stays. Refused while an \
         engine runs for the project. The audit log goes with the project.",
    )
    .mutating()
    .offline()
    .destructive(Destructive::Confirm)
    .examples(&[
        Example::new("Preview", "teapot projects remove --dry-run"),
        Example::new("Delete it", "teapot projects remove --yes"),
    ])
    .workflow(&[
        Example::new("Back it up first", "teapot projects backup ~/backups/acme"),
        Example::new("See what goes", "teapot projects remove --dry-run"),
        Example::new("Remove it", "teapot projects remove --yes --json"),
    ]);

    fn destructive(args: &ProjectsRemoveArgs) -> Destructive {
        if args.dry_run {
            Destructive::Reversible
        } else {
            Destructive::Confirm
        }
    }
}

/// Arguments of `teapot projects backup`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ProjectsBackupArgs {
    /// The directory to write the backup into: new, or existing and empty.
    #[serde(default)]
    pub dest: Option<String>,
    /// Same destination directory as the positional argument.
    #[serde(default)]
    pub output: Option<String>,
}

/// What a backup made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectBackup {
    /// The backup's project directory; open it with `--project`.
    pub dest: String,
    /// Size of the copied database.
    pub db_bytes: u64,
    /// Blob rows whose bytes are inline in the database.
    pub inline_blobs: u64,
    /// Blob files copied and verified.
    pub blob_files: u64,
    /// Bytes in those files.
    pub blob_bytes: u64,
    /// `config.toml`, scripts and macros copied.
    pub other_files: u64,
    /// Entries not copied (links, special files, files over the size limit).
    pub skipped: u64,
}

/// `teapot projects backup <dest>`.
#[derive(Debug)]
pub struct ProjectsBackup;

impl Command for ProjectsBackup {
    type Args = ProjectsBackupArgs;
    type Output = ProjectBackup;
    const SPEC: CommandSpec = CommandSpec::new(
        "projects.backup",
        "Copy the project, consistently, to a new directory",
        "backup",
    )
    .about(
        "Takes a consistent database snapshot (copying project.db alone could miss \
         committed data still in the WAL) and the blobs it refers to, while an engine \
         may be running. The result is a project directory that opens like any other. \
         Give the destination as DEST or --output DIR. It must be a new or empty directory outside the project; \
         anything else is refused and nothing is created.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::positional("dest").value_name("DEST").hint(ValueHint::DirPath).path(PathForm::File),
        ArgHint::flag("output").value_name("DIR").hint(ValueHint::DirPath).path(PathForm::File),
    ])
    .examples(&[Example::new(
        "Back up",
        "teapot projects backup ~/backups/acme",
    )])
    .workflow(&[
        Example::new("Back it up", "teapot projects backup ~/backups/acme --json"),
        Example::new(
            "Check the copy",
            "teapot projects verify --project ~/backups/acme",
        ),
    ]);
}

/// Arguments of `teapot projects verify`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ProjectsVerifyArgs {
    /// How many offenders to list per kind of problem. Counts are always exact.
    #[serde(default)]
    pub sample: Option<usize>,
}

/// One problem found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VerifyProblem {
    /// The kind, such as `blob_missing`.
    pub kind: String,
    /// What is wrong.
    pub message: String,
    /// The blob hash, when the problem is about one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    /// The path relative to `.teapot/`, when the problem is about one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Flows that refer to it (a few).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flow_ids: Vec<i64>,
}

/// The verify report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VerifyResult {
    /// True when nothing was found.
    pub clean: bool,
    /// Problems found, by kind.
    pub counts: BTreeMap<String, u64>,
    /// The first offenders of each kind.
    pub problems: Vec<VerifyProblem>,
    /// Rows in `blobs`.
    pub blob_rows: u64,
    /// Of those, stored as files.
    pub file_rows: u64,
    /// Files found under `blobs/`.
    pub files_on_disk: u64,
    /// Bytes read and hashed.
    pub bytes_rehashed: u64,
    /// Temporary files a crash left (not a problem).
    pub temp_files: u64,
}

/// `teapot projects verify`.
#[derive(Debug)]
pub struct ProjectsVerify;

impl Command for ProjectsVerify {
    type Args = ProjectsVerifyArgs;
    type Output = VerifyResult;
    const SPEC: CommandSpec = CommandSpec::new(
        "projects.verify",
        "Check every reference and hash in the project",
        "verify",
    )
    .about(
        "Re-hashes every blob and checks the database, the layout and the file modes. \
         Changes nothing and needs no engine. Exits 3 when the project is not clean; \
         exits 2 when it could not be examined at all. With an engine running, a \
         project that is changing can show passing findings: verify a stopped project \
         or a backup for a final answer.",
    )
    .examples(&[
        Example::new("Verify this project", "teapot projects verify"),
        Example::new(
            "Verify a backup",
            "teapot projects verify --project ~/backups/acme",
        ),
    ])
    .workflow(&[
        Example::new("Back up", "teapot projects backup ~/backups/acme --json"),
        Example::new(
            "Verify the copy; exit 3 means damage",
            "teapot projects verify --project ~/backups/acme --json",
        ),
    ]);
}
