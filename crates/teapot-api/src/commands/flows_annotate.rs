// base blob: 4ca2667c48ed7b24815d7ddc09a714c39ae46b4b
// side epoch blob: 768eaaa5013e0d6e0f8aeacca7b09b76607e2c69
// side bn-3o32 blob: 794e5731005a6779edb5b9572459c70c1803baa6

//! `flows tag|note|delete` arguments and results (plan 6.4, 6.6, 7 levels, 7.1).
//! `delete` is destructive level 2.
//!
//! Owner: bn-pfv.
//!
//! All three name flows the same way: `<target>` is one argument, either a
//! comma-separated list of flow selectors (`412`, `412,413`, `@last`, `@-2`, `@sel`)
//! or a filter in the filter language (`'host:api.example.com status:5xx'`,
//! `tag:todo`). Selectors name flows that must exist; a filter names whatever
//! matches now. Quote a filter that has several terms, so it stays one
//! argument.
//!
//! The results hold flow IDs, counts and text the caller typed (tags and
//! notes). They carry no bytes a peer sent.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example, Redaction};

/// Flow IDs a result lists; past it `truncated` is set and `count` has the
/// total.
pub const LISTED_MAX: usize = 1000;

/// Arguments of `teapot flows tag`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FlowsTagArgs {
    /// The flows: comma-separated IDs or selectors (`@last`, `@-n`, `@sel`);
    /// or a filter (one quoted argument). In a list, repeats name a flow once.
    pub target: String,
    /// The tags to add (to remove with `--remove`): letters, digits and
    /// `_ - . : / @ + =`, up to 64 bytes each.
    pub tags: Vec<String>,
    /// Remove the tags instead of adding them.
    #[serde(default)]
    pub remove: bool,
}

/// What `flows tag` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FlowsTagged {
    /// How many flows were named.
    pub count: u64,
    /// The flows named, up to 1000.
    pub flows: Vec<u64>,
    /// More flows were named than `flows` lists.
    pub truncated: bool,
    /// The tags given.
    pub tags: Vec<String>,
    /// `add` or `remove`.
    pub action: String,
    /// Tag rows added (a flow that had the tag already adds none).
    pub added: u64,
    /// Tag rows removed (a flow without the tag removes none).
    pub removed: u64,
}

/// `teapot flows tag`.
#[derive(Debug)]
pub struct FlowsTag;

impl Command for FlowsTag {
    type Args = FlowsTagArgs;
    type Output = FlowsTagged;
    const SPEC: CommandSpec = CommandSpec::new(
        "flows.tag",
        "Add or remove tags on flows",
        "tagged",
    )
    .about(
        "Adds tags to the flows <target> names, or with --remove takes them off. \
         Find tagged flows with the filter `tag:NAME` in `flows list`, `flows \
         export` and the TUI. Every named flow must exist, or nothing changes. \
         Adding a tag a flow has, or removing one it lacks, changes nothing and \
         is not an error; the result counts what changed. Recorded in the audit \
         log. Works with or without a running engine.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::positional("target").flow_list()
                .redact(Redaction::Filter).value_name("FLOW|FILTER"),
        ArgHint::positional("tags").value_name("TAG"),
    ])
    .examples(&[
        Example::new("Mark one flow", "teapot flows tag 412 todo"),
        Example::new(
            "Mark every server error from one API",
            "teapot flows tag 'host:api.example.com status:5xx' todo suspect",
        ),
        Example::new("Take a tag off", "teapot flows tag 412 todo --remove"),
        Example::new("Tag the newest flow", "teapot flows tag @last reviewed"),
    ])
    .workflow(&[
        Example::new("Tag the flows to come back to", "teapot flows tag 412,398 todo --json")
            .output(
                r#"{"tagged":{"count":2,"flows":[412,398],"truncated":false,"tags":["todo"],"action":"add","added":2,"removed":0},"advice":[...]}"#,
            ),
        Example::new("Find them again", "teapot flows list tag:todo"),
        Example::new("Done with them", "teapot flows tag tag:todo todo --remove"),
    ]);
}

/// Arguments of `teapot flows note`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FlowsNoteArgs {
    /// The flow: an ID, `@last`, `@-n` or `@sel`.
    pub flow: String,
    /// The note text (up to 64 KiB). Replaces any note the flow has.
    #[serde(default)]
    pub text: Option<String>,
    /// Remove the note instead of setting one.
    #[serde(default)]
    pub clear: bool,
}

/// What `flows note` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FlowsNoted {
    /// The flow.
    pub flow: u64,
    /// The selector as given (`@last`, `@-2`, `@sel` or `@sel:<client>`),
    /// when it was not a plain ID; absent for a plain ID. `flow` is the flow
    /// it named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    /// The note now; null after `--clear`.
    pub note: Option<String>,
    /// The note before; null when there was none.
    pub previous: Option<String>,
}

/// `teapot flows note`.
#[derive(Debug)]
pub struct FlowsNote;

impl Command for FlowsNote {
    type Args = FlowsNoteArgs;
    type Output = FlowsNoted;
    const SPEC: CommandSpec = CommandSpec::new("flows.note", "Set or clear a flow's note", "noted")
        .about(
            "Sets the note of one flow, replacing the one it has (the result shows \
             the note before), or with --clear removes it. The note shows in `flows \
             show` and in the TUI's Notes tab. Give the text or --clear, not both. \
             Recorded in the audit log. Works with or without a running engine.",
        )
        .mutating()
        .offline()
        .args(&[
            ArgHint::positional("flow").flow().redact(Redaction::Filter).value_name("FLOW"),
            ArgHint::positional("text").value_name("TEXT"),
        ])
        .examples(&[
            Example::new(
                "Write down what you found",
                "teapot flows note 412 'token is reflected in the error page'",
            ),
            Example::new("Remove the note", "teapot flows note 412 --clear"),
        ])
        .workflow(&[
            Example::new("Note it", "teapot flows note 412 'check the Origin header' --json")
                .output(
                    r#"{"noted":{"flow":412,"note":"check the Origin header","previous":null},"advice":[...]}"#,
                ),
            Example::new("Read it back", "teapot flows show 412"),
        ]);
}

/// Arguments of `teapot flows delete`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FlowsDeleteArgs {
    /// The flows: comma-separated IDs or selectors (`@last`, `@-n`, `@sel`);
    /// or a filter (one quoted argument). In a list, repeats name a flow once.
    pub target: String,
    /// List the flows that would be deleted, and delete nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// What `flows delete` did, or with `--dry-run` would do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FlowsDeleted {
    /// True for a dry run: nothing was deleted.
    pub dry_run: bool,
    /// How many flows were named.
    pub count: u64,
    /// The flows named, up to 1000.
    pub flows: Vec<u64>,
    /// More flows were named than `flows` lists.
    pub truncated: bool,
    /// Flow rows deleted (0 for a dry run).
    pub deleted: u64,
    /// How the blobs were collected afterwards: `done`, `deferred` (a backup
    /// holds the collection; the engine collects when it ends), `failed`,
    /// `unavailable`, or `not-run` for a dry run.
    pub collection: String,
    /// Blob rows removed because no flow refers to them any more.
    pub blobs_removed: u64,
    /// Blob files removed.
    pub files_removed: u64,
    /// Bytes those blobs held.
    pub bytes_freed: u64,
}

/// `teapot flows delete`.
#[derive(Debug)]
pub struct FlowsDelete;

impl Command for FlowsDelete {
    type Args = FlowsDeleteArgs;
    type Output = FlowsDeleted;
    const SPEC: CommandSpec = CommandSpec::new(
        "flows.delete",
        "Delete flows and the bodies only they hold",
        "deleted",
    )
    .about(
        "Deletes the flows <target> names, with their messages, tags, notes and \
         search-index rows, in one transaction; then removes the blobs no flow \
         refers to any more, so the bodies leave the disk (a body another flow \
         shares stays). This loses evidence: `projects backup` first. Destructive \
         level 2: off a terminal it needs --yes, and without it exits 1 and \
         deletes nothing. --dry-run lists what would go. Refused, with nothing \
         deleted, when a named flow is still being captured or sits in the \
         intercept queue. Recorded in the audit log. Works with or without a \
         running engine; with one, the store writer does the deleting.",
    )
    .mutating()
    .offline()
    .destructive(Destructive::Confirm)
    .args(&[ArgHint::positional("target").flow_list()
                .redact(Redaction::Filter).value_name("FLOW|FILTER")])
    .examples(&[
        Example::new("See what would go", "teapot flows delete 412 --dry-run"),
        Example::new("Delete one flow", "teapot flows delete 412 --yes"),
        Example::new(
            "Delete every flow from one host",
            "teapot flows delete host:ads.example.com --yes",
        ),
    ])
    .workflow(&[
        Example::new("Keep a copy", "teapot projects backup ~/backups/acme"),
        Example::new("See what goes", "teapot flows delete host:ads.example.com --dry-run --json")
            .output(
                r#"{"deleted":{"dry_run":true,"count":3,"flows":[7,9,12],"deleted":0,"collection":"not-run",...},"advice":[...]}"#,
            ),
        Example::new("Delete them", "teapot flows delete host:ads.example.com --yes --json"),
        Example::new("Check the project is whole", "teapot projects verify"),
    ]);

    fn destructive(args: &FlowsDeleteArgs) -> Destructive {
        if args.dry_run {
            Destructive::Reversible
        } else {
            Destructive::Confirm
        }
    }
}
