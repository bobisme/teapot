//! `rules add|list|remove|toggle|approve|revoke` arguments and results
//! (plan 6.6, 7.1, 13).
//!
//! Owner: bn-2us.
//!
//! The rules are the `[[rules]]` list of `config.toml` (`teapot_store::config::rules`,
//! bn-g4f). A rule is named by its place in `rules list` (1 is the rule that
//! runs first) or by its name. The results carry text the operator typed,
//! never bytes a peer sent.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example, NoArgs, Redaction};

/// The columns `rules list` prints.
const LIST_COLUMNS: &[&str] = &[
    "n", "name", "kind", "filter", "status", "matched", "summary",
];

/// The columns a change prints.
const CHANGE_COLUMNS: &[&str] = &["change", "n", "name", "kind", "filter", "status", "summary"];

/// What a rule does (`config.toml` `kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuleKind {
    /// Answer `403` locally; nothing is sent.
    Block,
    /// Send the request to another destination.
    MapRemote,
    /// Answer from a local file (needs an approval).
    MapLocal,
    /// Set or remove a header.
    SetHeader,
    /// Replace text in the body or the header values.
    Replace,
}

/// Which message a rule acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuleDirection {
    /// The request.
    Request,
    /// The response.
    Response,
    /// Both.
    Both,
}

/// What a `replace` rule searches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuleTarget {
    /// The body.
    Body,
    /// Each header value.
    Headers,
}

/// One rule, as `rules list` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RuleRow {
    /// Its place in the run order (1 runs first); `rules remove`, `toggle`
    /// and `approve` take it.
    pub n: u32,
    /// Its name; flows it matched carry the tag `rule:<name>`.
    pub name: String,
    /// What it does.
    pub kind: RuleKind,
    /// Which flows it applies to; `in:scope` when none was given.
    pub filter: String,
    /// Which message it acts on.
    pub direction: RuleDirection,
    /// False for a rule switched off.
    pub enabled: bool,
    /// `running`, `off` (switched off), `unapproved` (a `map-local` rule
    /// whose file is not approved, so it is never read), `invalid`
    /// (it did not compile), or `unknown` when the state cannot be read.
    pub status: String,
    /// What it does with its arguments: the header, the destination, the
    /// file, the pattern.
    pub summary: String,
    /// How many recorded flows carry the tag `rule:<name>`. Null when the
    /// store cannot be read.
    pub matched: Option<u64>,
}

/// One rule an `add`, `remove`, `toggle`, `approve` or `revoke` looked at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RuleChange {
    /// The rule (for a removed rule, as it was).
    #[serde(flatten)]
    pub rule: RuleRow,
    /// `added`, `removed`, `enabled`, `disabled`, `approved`, `revoked`, or,
    /// for `--dry-run`, `would-add`.
    pub change: String,
    /// With `--dry-run` on an add: how many recorded flows the filter
    /// matches. Null otherwise.
    pub flows: Option<u64>,
    /// With `--dry-run` on an add: the newest matching flows (at most 20).
    pub flow_ids: Vec<u64>,
}

/// Arguments of `teapot rules add`.
#[allow(
    clippy::struct_excessive_bools,
    reason = "each bool is a command-line switch (--remove, --regex, --approve, --dry-run)"
)]
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RulesAddArgs {
    /// What the rule does: `block`, `map-remote`, `map-local`, `set-header`
    /// or `replace`.
    pub kind: RuleKind,
    /// The filter that picks the flows, in the filter language (quote it);
    /// `-` for none, which means `in:scope`. A `host:` term must name a host
    /// in scope.
    pub filter: String,
    /// What the kind needs. `block`: nothing. `map-remote`: the destination
    /// (`http://staging.example.com:8080`). `map-local`: the file.
    /// `set-header`: `'Name: value'`, or `Name` with `--remove`. `replace`:
    /// the pattern, then the replacement (default empty).
    #[serde(default)]
    pub args: Vec<String>,
    /// The rule's name (`a-z 0-9 - _ .`, not only digits); default
    /// `<kind>-<number>`.
    #[serde(default)]
    pub name: Option<String>,
    /// Act on the request, the response or both (default: the request).
    /// `block`, `map-remote` and `map-local` act on requests only.
    #[serde(default)]
    pub direction: Option<RuleDirection>,
    /// Run order; lower runs first (default 0, after the rules already there).
    #[serde(default)]
    pub order: Option<i32>,
    /// `set-header`: remove the header instead of setting it.
    #[serde(default)]
    pub remove: bool,
    /// `replace`: the pattern is a regular expression, and `$1` in the
    /// replacement names a group.
    #[serde(default)]
    pub regex: bool,
    /// `replace`: search the `body` (default) or the `headers`.
    #[serde(default)]
    pub target: Option<RuleTarget>,
    /// `map-local`: the status of the answer (default 200).
    #[serde(default)]
    pub status: Option<u16>,
    /// `map-local`: the `Content-Type` of the answer.
    #[serde(default)]
    pub content_type: Option<String>,
    /// `map-local`: approve the file as well; asks you to type the command
    /// at a terminal.
    #[serde(default)]
    pub approve: bool,
    /// List the recorded flows the rule would match, and change nothing.
    #[serde(default)]
    pub dry_run: bool,
}

impl RulesAddArgs {
    /// The arguments of `kind` on `filter`, every option at its default.
    #[must_use]
    pub fn new(kind: RuleKind, filter: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            kind,
            filter: filter.into(),
            args,
            name: None,
            direction: None,
            order: None,
            remove: false,
            regex: false,
            target: None,
            status: None,
            content_type: None,
            approve: false,
            dry_run: false,
        }
    }
}

/// `teapot rules add`.
#[derive(Debug)]
pub struct RulesAdd;

impl Command for RulesAdd {
    type Args = RulesAddArgs;
    type Output = Vec<RuleChange>;
    const SPEC: CommandSpec = CommandSpec::new(
        "rules.add",
        "Add a match-and-replace rule",
        "added",
    )
    .about(
        "Adds a rule that changes or answers matching traffic as it passes the \
         proxy: `block` answers 403 and sends nothing, `map-remote` sends the \
         request elsewhere, `map-local` answers from a local file, `set-header` \
         sets or removes a header, `replace` rewrites text in the body or the \
         header values. The filter is the filter language; `-` means none, and a \
         rule with no filter applies to in-scope traffic only (`rules list` shows \
         it as `in:scope`). A `host:` term naming a host that no scope entry \
         covers is refused with exit 4; the error names the `teapot scope add` \
         that fixes it. The rule is written to `[[rules]]` in config.toml \
         atomically and a running engine applies it to the next request. A \
         `map-local` rule reads a file on this machine, so it does nothing until \
         you approve it (it is listed as `unapproved`): `--approve` asks you to type the command at a \
         terminal, and off a terminal the advice carries `teapot rules approve`, \
         which a locked engine refuses. --dry-run lists the recorded flows the \
         filter matches and changes nothing. Recorded in the audit log.",
    )
    .mutating()
    .offline()
    .destructive(Destructive::HumanOnly)
    .args(&[
        ArgHint::positional("kind").value_name("KIND"),
        ArgHint::positional("filter").value_name("FILTER").redact(Redaction::Filter),
        ArgHint::positional("args")
            .redact(Redaction::RuleArgs)
            .value_name("ARGS"),
        ArgHint::flag("name").value_name("NAME"),
        ArgHint::flag("direction").value_name("DIRECTION"),
        ArgHint::flag("order").value_name("N"),
        ArgHint::flag("target")
                .redact(Redaction::Kept).value_name("TARGET"),
        ArgHint::flag("status").value_name("CODE"),
        ArgHint::flag("content_type").value_name("TYPE"),
    ])
    .columns(CHANGE_COLUMNS)
    .examples(&[
        Example::new(
            "Add a header to one host's requests",
            "teapot rules add set-header host:api.example.com 'X-Test: 1'",
        ),
        Example::new(
            "Block a host",
            "teapot rules add block host:analytics.example.com",
        ),
        Example::new(
            "Send a host's requests to staging",
            "teapot rules add map-remote host:app.example.com http://staging.example.com:8080",
        ),
        Example::new(
            "Edit responses, whatever the host (in scope only)",
            "teapot rules add replace - '\"beta\":false' '\"beta\":true' --direction response",
        ),
        Example::new(
            "Answer from a file you approve",
            "teapot rules add map-local path:/config.json fixtures/config.json --approve",
        ),
        Example::new(
            "See what a rule would match first",
            "teapot rules add block host:ads.example.com --dry-run",
        ),
    ])
    .workflow(&[
        Example::new("Preview the flows it matches", "teapot rules add set-header host:api.example.com 'X-Test: 1' --dry-run --json")
            .output(
                r#"{"added":[{"n":1,"name":"set-header-1",...,"change":"would-add","flows":12,"flow_ids":[412,409,...]}],"advice":[...]}"#,
            ),
        Example::new("Add it", "teapot rules add set-header host:api.example.com 'X-Test: 1' --json"),
        Example::new("Check it runs", "teapot rules list --json"),
        Example::new("Find what it touched", "teapot flows list tag:rule:set-header-1"),
    ]);

    /// Level 3 with `--approve`: that lets a rule read a local file.
    fn destructive(args: &RulesAddArgs) -> Destructive {
        if args.approve && args.kind == RuleKind::MapLocal && !args.dry_run {
            Destructive::HumanOnly
        } else {
            Destructive::Reversible
        }
    }
}

/// `teapot rules list`.
#[derive(Debug)]
pub struct RulesList;

impl Command for RulesList {
    type Args = NoArgs;
    type Output = Vec<RuleRow>;
    const SPEC: CommandSpec = CommandSpec::new("rules.list", "List the rules", "rules")
        .about(
            "Shows the rules in the order they run: their number, name, kind, \
             filter (`in:scope` when none was given), whether they are enabled, \
             what state they are in and how many recorded flows each has matched. \
             A `map-local` rule that is not approved shows as `unapproved` and \
             never reads its file. Read-only; works with no engine running.",
        )
        .columns(LIST_COLUMNS)
        .examples(&[
            Example::new("Every rule", "teapot rules list"),
            Example::new("The same as JSON", "teapot rules list --json"),
        ])
        .workflow(&[
            Example::new("Read the rules", "teapot rules list --json").output(
                r#"{"rules":[{"n":1,"name":"set-header-1","kind":"set-header","filter":"host:api.example.com","enabled":true,"status":"running","matched":3,...}],"advice":[...]}"#,
            ),
            Example::new("Switch one off", "teapot rules toggle 1"),
        ]);
}

/// Arguments of `rules remove`, `toggle`, `approve` and `revoke`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RuleTargetArgs {
    /// The rule: its number in `rules list`, or its name.
    pub rule: String,
}

/// `teapot rules remove`.
#[derive(Debug)]
pub struct RulesRemove;

impl Command for RulesRemove {
    type Args = RuleTargetArgs;
    type Output = Vec<RuleChange>;
    const SPEC: CommandSpec =
        CommandSpec::new("rules.remove", "Delete a rule", "removed")
            .about(
                "Deletes one rule from config.toml; a running engine stops applying \
                 it from the next request. The numbers of the rules after it move \
                 up, so list again before the next change. This is destructive \
                 level 1 (reversible): the advice carries the `rules add` command \
                 that puts the rule back. Recorded in the audit log.",
            )
            .mutating()
            .offline()
            .args(&[ArgHint::positional("rule").value_name("N|NAME")])
            .columns(CHANGE_COLUMNS)
            .examples(&[
                Example::new("By number", "teapot rules remove 2"),
                Example::new("By name", "teapot rules remove set-header-1"),
            ])
            .workflow(&[
                Example::new("See the numbers", "teapot rules list --json"),
                Example::new("Remove one", "teapot rules remove 2 --json").output(
                    r#"{"removed":[{"n":2,"name":"block-1",...,"change":"removed"}],"advice":[{"type":"restore","command":"teapot rules add block host:ads.example.com --name block-1",...}]}"#,
                ),
            ]);
}

/// `teapot rules toggle`.
#[derive(Debug)]
pub struct RulesToggle;

impl Command for RulesToggle {
    type Args = RuleTargetArgs;
    type Output = Vec<RuleChange>;
    const SPEC: CommandSpec =
        CommandSpec::new("rules.toggle", "Switch a rule off or on", "toggled")
            .about(
                "Flips a rule's `enabled` flag in config.toml; a running engine uses \
                 the change from the next request. A switched-off rule is kept. \
                 Switching a `map-local` rule on does not approve it. Recorded in \
                 the audit log.",
            )
            .mutating()
            .offline()
            .args(&[ArgHint::positional("rule").value_name("N|NAME")])
            .columns(CHANGE_COLUMNS)
            .examples(&[
                Example::new("By number", "teapot rules toggle 1"),
                Example::new("By name", "teapot rules toggle set-header-1"),
            ])
            .workflow(&[
                Example::new("See the state", "teapot rules list"),
                Example::new("Flip it", "teapot rules toggle 1 --json").output(
                    r#"{"toggled":[{"n":1,"name":"set-header-1",...,"enabled":false,"change":"disabled"}],"advice":[...]}"#,
                ),
            ]);
}

/// `teapot rules approve`.
#[derive(Debug)]
pub struct RulesApprove;

impl Command for RulesApprove {
    type Args = RuleTargetArgs;
    type Output = Vec<RuleChange>;
    const SPEC: CommandSpec = CommandSpec::new(
        "rules.approve",
        "Approve a map-local rule's file",
        "approved",
    )
    .about(
        "Records that you allow a `map-local` rule to read its file, for \
                 this project, against the rule's text and the file's path. \
                 Changing either lapses the approval; switching the rule off and on \
                 does not. The approval is kept outside the project, so a copied \
                 project does not carry it. Human only (destructive level 3): you \
                 type the command at a terminal, and no flag skips that. A locked \
                 engine refuses it. A running engine reads the file from the next \
                 request. Recorded in the audit log.",
    )
    .mutating()
    .offline()
    .destructive(Destructive::HumanOnly)
    .args(&[ArgHint::positional("rule").value_name("N|NAME")])
    .columns(CHANGE_COLUMNS)
    .examples(&[
        Example::new("By number", "teapot rules approve 3"),
        Example::new("By name", "teapot rules approve fixture"),
    ])
    .workflow(&[
        Example::new("Find the unapproved rule", "teapot rules list"),
        Example::new("Approve it (at a terminal)", "teapot rules approve 3"),
        Example::new("Check it runs", "teapot rules list --json"),
    ]);
}

/// `teapot rules revoke`.
#[derive(Debug)]
pub struct RulesRevoke;

impl Command for RulesRevoke {
    type Args = RuleTargetArgs;
    type Output = Vec<RuleChange>;
    const SPEC: CommandSpec = CommandSpec::new(
        "rules.revoke",
        "Withdraw a map-local rule's approval",
        "revoked",
    )
    .about(
        "Withdraws the approval of a `map-local` rule, so it never reads \
                 its file again until it is approved again. It only narrows what \
                 runs, so a locked engine accepts it. A running engine stops \
                 reading the file from the next request. Recorded in the audit log.",
    )
    .mutating()
    .offline()
    .args(&[ArgHint::positional("rule").value_name("N|NAME")])
    .columns(CHANGE_COLUMNS)
    .examples(&[Example::new("Withdraw it", "teapot rules revoke fixture")])
    .workflow(&[
        Example::new("Withdraw it", "teapot rules revoke fixture --json"),
        Example::new("Check", "teapot rules list"),
    ]);
}
