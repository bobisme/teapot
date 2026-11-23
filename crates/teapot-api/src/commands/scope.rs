//! `scope add|remove|list|clear` arguments and results (plan 4, 6.6, 7.1, 7.2),
//! including `scope add --from-pass` and `--dry-run`.
//!
//! Owner: bn-3hf.
//!
//! The scope is the `[[scope]]` list of `config.toml`; the entry types are
//! `teapot_core::scope`. A result row names an entry by its target text
//! (`example.com`, `https://app.example.net:8443`), the form `scope add`
//! reads back, so a row can be fed to the next command.
//!
//! The results carry names the operator typed or a pass lists, never bytes a
//! peer sent.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, NoArgs, Redaction};

/// One scope entry, as `scope list` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScopeRow {
    /// The target as `scope add` reads it: `example.com`, `*.example.com`,
    /// `https://example.com`, `example.com:8443`.
    pub entry: String,
    /// The entry also covers the name's subdomains (`--subdomains`).
    pub subdomains: bool,
    /// The path glob; `/*` covers every path.
    pub path: String,
}

/// One entry a `scope add`, `scope remove` or `scope clear` looked at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScopeChange {
    /// The target, as in [`ScopeRow::entry`].
    pub entry: String,
    /// The entry also covers subdomains.
    pub subdomains: bool,
    /// The path glob.
    pub path: String,
    /// `added`, `already-in-scope` (an add that changed nothing), `removed`,
    /// or, for `--dry-run`, `would-add` and `would-remove`.
    pub status: String,
    /// With `--dry-run` on an add: how many recorded flows this entry would
    /// put in scope. Null otherwise.
    pub flows: Option<u64>,
}

/// Arguments of `teapot scope add`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScopeAddArgs {
    /// What to add: a host (`example.com`, `192.0.2.1`), a host and port
    /// (`example.com:8443`), a pattern (`*.example.com`) or an origin
    /// (`https://example.com`). Not with `--from-pass`.
    #[serde(default)]
    pub target: Option<String>,
    /// Cover the subdomains of the name too (`example.com` and
    /// `api.example.com`, not `badexample.com`).
    #[serde(default)]
    pub subdomains: bool,
    /// Cover only paths that match this glob (it starts with `/`; `*` crosses
    /// `/`).
    #[serde(default)]
    pub path: Option<String>,
    /// Add the destination names (and `hostname` hints) of the attached pass,
    /// each as one host entry without subdomains.
    #[serde(default)]
    pub from_pass: bool,
    /// Show the entries and how many recorded flows each would put in scope,
    /// and change nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// `teapot scope add`.
#[derive(Debug)]
pub struct ScopeAdd;

impl Command for ScopeAdd {
    type Args = ScopeAddArgs;
    type Output = Vec<ScopeChange>;
    const SPEC: CommandSpec = CommandSpec::new(
        "scope.add",
        "Put a host, origin or pattern in scope",
        "added",
    )
    .about(
        "Adds an entry to the project's scope, the list of what is interesting \
         and, for traffic teapot originates (replay, send, rules that send), of \
         what it may touch. Empty scope refuses all originated traffic. Adding an \
         entry that is there already changes nothing and exits 0, and the result \
         says so. Written to `[[scope]]` in config.toml atomically; a running \
         engine uses the new scope at once. Scope is not policy: a locked engine \
         accepts it, and the pass still decides what may be sent. --dry-run \
         shows the entry and how many recorded flows it would put in scope. \
         `--from-pass` adds the attached pass's destination names, each shown \
         and added as one host entry; it exits 1 with no pass attached, and \
         scope is never filled without it. Recorded in the audit log.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::positional("target")
                .redact(Redaction::Url).value_name("HOST|ORIGIN|PATTERN"),
        ArgHint::flag("path").value_name("GLOB"),
    ])
    .examples(&[
        Example::new("One host", "teapot scope add app.example.com"),
        Example::new(
            "A host and its subdomains",
            "teapot scope add example.com --subdomains",
        ),
        Example::new(
            "One origin, only the API",
            "teapot scope add https://app.example.net:8443 --path '/api/*'",
        ),
        Example::new("See the effect first", "teapot scope add example.com --dry-run"),
        Example::new("Take the names the pass lists", "teapot scope add --from-pass"),
    ])
    .workflow(&[
        Example::new("See what a refusal asks for", "teapot pass check app.example.com:443"),
        Example::new("Preview the entry", "teapot scope add app.example.com --dry-run --json")
            .output(
                r#"{"added":[{"entry":"app.example.com","subdomains":false,"path":"/*","status":"would-add","flows":12}],"advice":[...]}"#,
            ),
        Example::new("Add it", "teapot scope add app.example.com --json"),
        Example::new("Find the flows in scope", "teapot flows list in:scope"),
    ]);
}

/// Arguments of `teapot scope remove`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScopeRemoveArgs {
    /// The entry to remove, spelled as it was added (see `scope list`).
    pub target: String,
    /// The entry was added with `--subdomains`.
    #[serde(default)]
    pub subdomains: bool,
    /// The entry was added with this `--path`.
    #[serde(default)]
    pub path: Option<String>,
    /// Show what would be removed, and change nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// `teapot scope remove`.
#[derive(Debug)]
pub struct ScopeRemove;

impl Command for ScopeRemove {
    type Args = ScopeRemoveArgs;
    type Output = Vec<ScopeChange>;
    const SPEC: CommandSpec = CommandSpec::new(
        "scope.remove",
        "Take an entry out of scope",
        "removed",
    )
    .about(
        "Removes one entry from the scope. Spell it as `scope list` shows it, \
         with `--subdomains` and `--path` if it has them: an entry is the whole \
         combination. An entry that is not in scope is an error that lists what \
         is. A running engine refuses originated traffic to the host from the \
         moment this returns. Recorded in the audit log.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::positional("target")
                .redact(Redaction::Url).value_name("ENTRY"),
        ArgHint::flag("path").value_name("GLOB"),
    ])
    .examples(&[
        Example::new("Remove a host", "teapot scope remove app.example.com"),
        Example::new(
            "Remove a host with subdomains",
            "teapot scope remove example.com --subdomains",
        ),
    ])
    .workflow(&[
        Example::new("See the entries", "teapot scope list --json"),
        Example::new("Remove one", "teapot scope remove app.example.com --json")
            .output(
                r#"{"removed":[{"entry":"app.example.com","subdomains":false,"path":"/*","status":"removed","flows":null}],"advice":[...]}"#,
            ),
    ]);
}

/// `teapot scope list`.
#[derive(Debug)]
pub struct ScopeList;

impl Command for ScopeList {
    type Args = NoArgs;
    type Output = Vec<ScopeRow>;
    const SPEC: CommandSpec = CommandSpec::new("scope.list", "List the scope", "scope")
        .about(
            "Shows the project's scope, the `[[scope]]` entries of config.toml in \
             the order they were added. Read-only; works with no engine running. \
             In text a row is `entry  path  subdomains|exact` (`subdomains` in \
             --json: whether the entry also covers the name's subdomains). \
             An empty scope refuses all originated traffic.",
        )
        .bool_words(&[("subdomains", "subdomains", "exact")])
        .examples(&[
            Example::new("Every entry", "teapot scope list"),
            Example::new("The same as JSON", "teapot scope list --json"),
        ])
        .workflow(&[
            Example::new("Read the scope", "teapot scope list --json").output(
                r#"{"scope":[{"entry":"example.com","subdomains":true,"path":"/*"}],"advice":[...]}"#,
            ),
            Example::new("Add what is missing", "teapot scope add app.example.com"),
        ]);
}

/// Arguments of `teapot scope clear`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScopeClearArgs {
    /// Show what would be removed, and change nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// `teapot scope clear`.
#[derive(Debug)]
pub struct ScopeClear;

impl Command for ScopeClear {
    type Args = ScopeClearArgs;
    type Output = Vec<ScopeChange>;
    const SPEC: CommandSpec = CommandSpec::new("scope.clear", "Empty the scope", "cleared")
        .about(
            "Removes every entry, so teapot refuses all traffic it originates \
             until something is added again. This only narrows what may be sent, \
             so it is destructive level 1 (reversible): the result lists the \
             removed entries and the advice carries the commands that add them \
             back. Recorded in the audit log.",
        )
        .mutating()
        .offline()
        .examples(&[
            Example::new("See what would go", "teapot scope clear --dry-run"),
            Example::new("Empty the scope", "teapot scope clear"),
        ])
        .workflow(&[
            Example::new("See what goes", "teapot scope clear --dry-run --json"),
            Example::new("Clear it", "teapot scope clear --json"),
            Example::new("Check it is empty", "teapot scope list"),
        ]);
}
