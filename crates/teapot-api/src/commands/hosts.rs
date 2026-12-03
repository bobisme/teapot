//! `hosts add|remove|list|suggest` arguments and results.
//!
//! Owner: bn-2sh.
//!
//! A pin fixes what a name resolves to for this project (plan 9.5, "Pinned
//! names"). The upstream connector looks here first; under `--enforce` every
//! pin is passed to playpen as `--host NAME=ADDR`, and an unpinned name does
//! not resolve at all.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, NoArgs, ValueHint};

/// One pinned name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Pin {
    /// The name, in canonical form.
    pub name: String,
    /// The addresses, in the order the connector tries them.
    pub addresses: Vec<String>,
}

/// `teapot hosts list`.
#[derive(Debug)]
pub struct HostsList;

impl Command for HostsList {
    type Args = NoArgs;
    type Output = Vec<Pin>;
    const SPEC: CommandSpec = CommandSpec::new("hosts.list", "List pinned names", "hosts")
        .about(
            "Shows the `[hosts]` section of config.toml. Read-only; works with no \
             engine running.",
        )
        .examples(&[
            Example::new("Every pinned name", "teapot hosts list"),
            Example::new("The same as JSON", "teapot hosts list --json"),
        ])
        .workflow(&[
            Example::new("See what is pinned", "teapot hosts list --json"),
            Example::new(
                "Pin a missing name",
                "teapot hosts add app.example.test=192.0.2.10",
            ),
        ]);
}

/// Arguments of `teapot hosts add`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HostsAddArgs {
    /// `NAME=ADDR`, or `NAME=ADDR,ADDR` for several addresses in the order to
    /// try them.
    pub pin: String,
    /// Replace the addresses when the name is already pinned to others.
    #[serde(default)]
    pub replace: bool,
    /// Check the pin and show it without writing `config.toml`.
    #[serde(default)]
    pub dry_run: bool,
}

/// What `hosts add` and `hosts remove` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PinChange {
    /// The name, in canonical form.
    pub name: String,
    /// The addresses now, or empty after a remove.
    pub addresses: Vec<String>,
    /// The addresses before, or empty if the name was not pinned.
    pub previous: Vec<String>,
    /// Whether `config.toml` was written (false for a dry run or no change).
    pub saved: bool,
    /// The file.
    pub config: String,
}

/// `teapot hosts add NAME=ADDR`.
#[derive(Debug)]
pub struct HostsAdd;

impl Command for HostsAdd {
    type Args = HostsAddArgs;
    type Output = PinChange;
    const SPEC: CommandSpec = CommandSpec::new("hosts.add", "Pin a name to addresses", "pin")
        .about(
            "Fixes what a name resolves to for this project: the connector looks here \
             before the system resolver, and under --enforce the pin is passed to \
             playpen as `--host NAME=ADDR`. The name is written in canonical form \
             (lower case, internationalized labels as `xn--`); an IP address is not a \
             name. A name already pinned to other addresses needs `--replace`. Edits \
             config.toml atomically and keeps your comments. A running engine reads \
             pins at start, so restart it to apply.",
        )
        .mutating()
        .offline()
        .args(&[ArgHint::positional("pin").value_name("NAME=ADDR")])
        .examples(&[
            Example::new(
                "Pin one address",
                "teapot hosts add app.example.test=192.0.2.10",
            ),
            Example::new(
                "Pin two, tried in order",
                "teapot hosts add api.example.test=192.0.2.11,2001:db8::11",
            ),
            Example::new(
                "Change an existing pin",
                "teapot hosts add app.example.test=192.0.2.20 --replace",
            ),
        ])
        .workflow(&[
            Example::new("See what the pass lists", "teapot hosts suggest --json"),
            Example::new("Pin one", "teapot hosts add app.example.test=192.0.2.10"),
            Example::new(
                "Check the gate agrees",
                "teapot pass check app.example.test:443",
            ),
        ]);
}

/// Arguments of `teapot hosts remove`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HostsRemoveArgs {
    /// The pinned name.
    pub name: String,
    /// Show the change without writing `config.toml`.
    #[serde(default)]
    pub dry_run: bool,
}

/// `teapot hosts remove NAME`.
#[derive(Debug)]
pub struct HostsRemove;

impl Command for HostsRemove {
    type Args = HostsRemoveArgs;
    type Output = PinChange;
    const SPEC: CommandSpec = CommandSpec::new("hosts.remove", "Remove a pinned name", "pin")
        .about(
            "The name resolves through the system resolver again (under --enforce, not \
             at all). A name that is not pinned is an error that lists the pinned names. \
             A running engine reads pins at start, so restart it to apply.",
        )
        .mutating()
        .offline()
        .args(&[ArgHint::positional("name")
            .value_name("NAME")
            .hint(ValueHint::Hostname)])
        .examples(&[Example::new(
            "Unpin a name",
            "teapot hosts remove app.example.test",
        )])
        .workflow(&[
            Example::new("See what is pinned", "teapot hosts list"),
            Example::new("Unpin one", "teapot hosts remove app.example.test --json"),
        ]);
}

/// One name `hosts suggest` looked at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Suggestion {
    /// The name, in canonical form (or as the pass wrote it when it is not a
    /// usable name).
    pub name: String,
    /// `suggested` (resolves to addresses the pass lists, not pinned),
    /// `pinned` (already pinned to those addresses), `unlisted` (resolves, but
    /// no address is one the pass lists), `unresolved` or `invalid-name`.
    pub status: String,
    /// The addresses the pass lists, to pin.
    pub addresses: Vec<String>,
    /// Addresses the name resolved to that the pass does not list.
    pub unlisted: Vec<String>,
    /// The pass destination it came from.
    pub destination: String,
    /// Where the name is in the pass: `names` (the owner's list) or `hostname`
    /// (informational only: it grants nothing).
    pub from: String,
    /// The command that pins it. Running it is the confirmation: nothing is
    /// pinned until you do.
    pub command: Option<crate::registry::CommandLine>,
    /// Why, for the statuses that need it.
    pub detail: Option<String>,
}

/// `teapot hosts suggest`.
#[derive(Debug)]
pub struct HostsSuggest;

impl Command for HostsSuggest {
    type Args = NoArgs;
    type Output = Vec<Suggestion>;
    const SPEC: CommandSpec = CommandSpec::new(
        "hosts.suggest",
        "Suggest pins from the attached pass",
        "suggestions",
    )
    .about(
        "Resolves each `names` entry and `hostname` of the attached pass and lists the \
         names whose address the pass lists, each with the `hosts add` command that \
         pins it. It never pins anything: you confirm each pin by running its \
         command. The pass's text never decides what a name means; a name is offered \
         only when the system resolver returns an address the pass lists. Read-only.",
    )
    .examples(&[
        Example::new("What could be pinned", "teapot hosts suggest"),
        Example::new("As JSON", "teapot hosts suggest --json"),
    ])
    .workflow(&[
        Example::new("Attach the pass", "teapot pass attach engagement.pass.toml"),
        Example::new("See the suggestions", "teapot hosts suggest --json"),
        Example::new(
            "Confirm one",
            "teapot hosts add app.example.test=192.0.2.10",
        ),
    ]);
}
