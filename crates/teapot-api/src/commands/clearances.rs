//! `clearances list|show|drop` arguments and results.
//!
//! Owner: bn-2m4t (`drop`); bn-nfl4 (`list`, `show`).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, NoArgs, ValueHint};

/// One stored clearance as `clearances list` and `show` print it: the host,
/// the ALPN offer it was earned with and its times. Never a cookie, the
/// User-Agent, a client hint or the egress route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClearanceInfo {
    /// Exact canonical host.
    pub host: String,
    /// The TLS ALPN offer of the hello that earned it, which every send that
    /// carries it makes: `h2,http/1.1` or `http/1.1`; `unrecorded` for a
    /// clearance stored before teapot recorded the offer (it is never sent;
    /// drop it and earn it again).
    pub alpn: String,
    /// When it was earned (RFC 3339).
    pub earned_at: String,
    /// When it expires (RFC 3339), or null for no stated expiry.
    pub expires_at: Option<String>,
    /// True once `expires_at` has passed: it is no longer sent.
    pub expired: bool,
}

/// `teapot clearances list`.
#[derive(Debug)]
pub struct ClearancesList;

impl Command for ClearancesList {
    type Args = NoArgs;
    type Output = Vec<ClearanceInfo>;

    const SPEC: CommandSpec = CommandSpec::new(
        "clearances.list",
        "List the stored browser clearances",
        "clearances",
    )
    .about(
        "One row per stored browser clearance: its exact host, the ALPN offer it was earned \
         with (`h2,http/1.1` or `http/1.1`, which every send that carries it makes; \
         `unrecorded` for a clearance stored before teapot recorded the offer, which is never \
         sent), when it was earned and when it expires. Cookies, the User-Agent and client \
         hints are never shown. Read-only; works with or without a running engine.",
    )
    .columns(&["host", "alpn", "earned_at", "expires_at", "expired"])
    .bool_words(&[("expired", "expired", "-")])
    .examples(&[
        Example::new("Every stored clearance", "teapot clearances list"),
        Example::new("The same as JSON", "teapot clearances list --json"),
    ])
    .workflow(&[
        Example::new(
            "Browse through teapot",
            "teapot browser https://app.example.test",
        ),
        Example::new("See what was earned", "teapot clearances list"),
    ]);
}

/// Arguments of `teapot clearances show HOST`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ClearancesShowArgs {
    /// Exact host whose stored browser clearance is shown.
    pub host: String,
}

/// `teapot clearances show HOST`.
#[derive(Debug)]
pub struct ClearancesShow;

impl Command for ClearancesShow {
    type Args = ClearancesShowArgs;
    type Output = ClearanceInfo;

    const SPEC: CommandSpec = CommandSpec::new(
        "clearances.show",
        "Show the stored browser clearance for one exact host",
        "clearance",
    )
    .about(
        "The stored browser clearance for exactly HOST: the ALPN offer it was earned with \
         (`h2,http/1.1`, `http/1.1`, or `unrecorded` for a clearance stored before teapot \
         recorded the offer), and when it was earned and expires. Cookies, the User-Agent \
         and client hints are never shown, except that a warning names the browser version \
         when it has no impersonation profile. Parent names and \
         subdomains are never matched; a host with none is a usage error. Read-only; works \
         with or without a running engine.",
    )
    .args(&[ArgHint::positional("host")
        .value_name("HOST")
        .hint(ValueHint::Hostname)])
    .bool_words(&[("expired", "expired", "-")])
    .examples(&[
        Example::new("One exact host", "teapot clearances show app.example.test"),
        Example::new(
            "Machine-readable result",
            "teapot clearances show app.example.test --json",
        ),
    ])
    .workflow(&[
        Example::new("See what was earned", "teapot clearances list"),
        Example::new(
            "Inspect one host",
            "teapot clearances show app.example.test",
        ),
    ]);
}

/// Arguments of `teapot clearances drop HOST`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ClearancesDropArgs {
    /// Exact host whose stored browser clearance is revoked.
    pub host: String,
}

/// What `clearances drop` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClearanceDropped {
    /// Exact canonical host.
    pub host: String,
    /// Whether a stored clearance existed and was removed.
    pub dropped: bool,
}

/// `teapot clearances drop HOST`.
#[derive(Debug)]
pub struct ClearancesDrop;

impl Command for ClearancesDrop {
    type Args = ClearancesDropArgs;
    type Output = ClearanceDropped;

    const SPEC: CommandSpec = CommandSpec::new(
        "clearances.drop",
        "Drop a browser clearance for one exact host",
        "clearance",
    )
    .about(
        "Revokes the stored browser clearance for exactly HOST. Parent names, subdomains, \
         and sibling names are never matched. It is safe and idempotent when the host has no \
         clearance. Works through a running engine or directly while it is stopped.",
    )
    .mutating()
    .offline()
    .args(&[ArgHint::positional("host")
        .value_name("HOST")
        .hint(ValueHint::Hostname)])
    .examples(&[
        Example::new(
            "Drop one exact host",
            "teapot clearances drop app.example.test",
        ),
        Example::new(
            "Machine-readable result",
            "teapot clearances drop app.example.test --json",
        ),
    ])
    .workflow(&[
        Example::new(
            "Browse through teapot",
            "teapot browser https://app.example.test",
        ),
        Example::new(
            "Revoke the earned clearance",
            "teapot clearances drop app.example.test",
        ),
    ]);
}
