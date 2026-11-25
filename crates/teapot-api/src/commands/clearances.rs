//! `clearances drop` arguments and result.
//!
//! Owner: bn-2m4t.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, ValueHint};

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
