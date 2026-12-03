//! `scope suggest`: types (plan 4, 7.1; bn-1wd5).
//!
//! Candidate origins with the exact `teapot scope add ...` command for each;
//! hosts from the pass marked as such; a host the pass cannot cover listed
//! with the reason and no add command. Read-only; works offline from
//! stored flows. The command is `scope.suggest` (noun `scope`, bn-3hf's
//! file is `scope.rs`).
//!
//! A suggestion is an offer and nothing more: it never changes scope, and the
//! gates read only the scope that was confirmed with `scope add`.
//!
//! The rows carry host names that peers chose (the `Host` of a captured
//! request), so they are shown escaped like any captured text.
//!
//! Owner: bn-1wd5.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example};

/// Most rows one `scope suggest` returns unless `--limit` says less.
pub const DEFAULT_LIMIT: usize = 10;

/// One offer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Suggestion {
    /// 1 for the best offer, counting up.
    pub rank: u32,
    /// What the offer is, as `scope add` reads it back: the exact origin
    /// (`https://app.example.test`, `http://app.example.test:8080`) for a host
    /// seen in traffic, the host alone for one only the pass names.
    pub entry: String,
    /// The host.
    pub host: String,
    /// Why it is offered: `first-site` (the first navigated document came from
    /// here), `traffic` (non-noise requests went here) and `pass` (the
    /// attached pass names the host), strongest first.
    pub sources: Vec<String>,
    /// Non-noise flows that went to this origin; 0 for a host only the pass
    /// names.
    pub flows: u64,
    /// The exact command that adds the entry. Null when an attached pass
    /// cannot cover the host (`refused` says why): scope never grants
    /// anything the pass does not, so no add command is offered.
    pub add: Option<crate::registry::CommandLine>,
    /// The separate command that adds the host and its subdomains. Null for
    /// an address, and when the pass cannot cover the subdomains.
    pub add_subdomains: Option<crate::registry::CommandLine>,
    /// Why the pass cannot cover this host, as a pass refusal code
    /// (`name-not-listed`, `port-not-listed`, `address-not-listed`) and text.
    /// Null when nothing stops the add.
    pub refused: Option<String>,
}

/// Arguments of `teapot scope suggest`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScopeSuggestArgs {
    /// Most offers to list (default 10, at most 50).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// `teapot scope suggest`.
#[derive(Debug)]
pub struct ScopeSuggest;

impl Command for ScopeSuggest {
    type Args = ScopeSuggestArgs;
    type Output = Vec<Suggestion>;
    const SPEC: CommandSpec = CommandSpec::new(
        "scope.suggest",
        "Offer what to put in scope, from recorded traffic and the pass",
        "suggestions",
    )
    .about(
        "Lists origins you may want in scope, best first: the origin of the \
         first page you navigated to, then every host by how many requests \
         that are not noise went to it, then the hostnames the attached pass \
         names (marked `pass`). Each row carries the exact `teapot scope add` \
         command that adds it, and the separate command that also covers its \
         subdomains. Telemetry, browser and static-asset hosts are left out: \
         the noise class stored with each flow decides. A host the pass cannot \
         cover is listed with the reason and with no add command. This only \
         reads: a suggestion is never scope, and a send to a host that is \
         suggested but not added is refused exactly as before. Read-only; \
         works from the stored flows with no engine running; entries the \
         scope covers already are not offered again.",
    )
    .offline()
    // Text columns: rank, host, why and how many first; the rest in name order.
    .columns(&[
        "rank",
        "host",
        "sources",
        "flows",
        "add",
        "add_subdomains",
        "entry",
        "refused",
    ])
    .args(&[ArgHint::flag("limit").short('n').value_name("N")])
    .examples(&[
        Example::new("What to put in scope", "teapot scope suggest"),
        Example::new("As JSON for an agent", "teapot scope suggest --json"),
        Example::new("Only the best three", "teapot scope suggest --limit 3"),
    ])
    .workflow(&[
        Example::new("See the offers", "teapot scope suggest --json").output(
            r#"{"suggestions":[{"rank":1,"entry":"https://app.example.test","host":"app.example.test","sources":["first-site","traffic"],"flows":41,"add":"teapot scope add https://app.example.test","add_subdomains":"teapot scope add app.example.test --subdomains","refused":null}],"advice":[...]}"#,
        ),
        Example::new("Preview the one you want", "teapot scope add https://app.example.test --dry-run"),
        Example::new("Add it", "teapot scope add https://app.example.test"),
        Example::new("Find the flows in scope", "teapot flows list in:scope"),
    ]);
}
