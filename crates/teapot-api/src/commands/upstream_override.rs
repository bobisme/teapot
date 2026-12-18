//! `upstream override list|clear` arguments and results.
//!
//! Owner: bn-2zg9.
//!
//! With `[challenge] auto-impersonate` on, the first challenge a job meets on
//! a native host switches that exact host to the impersonate backend for the
//! rest of the engine's life, on every port. A later request to that host
//! that the impersonate backend cannot send unchanged (a raw send, a race, a
//! body past its limit) is refused before anything is sent. These commands show those runtime overrides and
//! return one host to native without a restart. They never touch
//! `config.toml`: `upstream backend set|unset` edit the persistent map.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, NoArgs, ValueHint};

/// One exact host's runtime override, as `upstream override list` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OverrideRow {
    /// The exact host (a canonical name or an address).
    pub host: String,
    /// `active` (the override selects the backend now) or `cleared` (an
    /// operator cleared it: the host is native and automatic switching is
    /// off for it until the engine stops).
    pub state: String,
    /// The backend the host selects now: `impersonate` while active,
    /// `native` once cleared.
    pub backend: String,
    /// The ports it covers: always `all`.
    pub ports: String,
    /// The challenge vendor that caused the switch.
    pub vendor: Option<String>,
    /// The challenged flow, kept as evidence.
    pub flow: Option<u64>,
    /// When the challenge switched the host (RFC 3339).
    pub switched_at: Option<String>,
    /// When an operator cleared it (RFC 3339); null while active.
    pub cleared_at: Option<String>,
}

/// `teapot upstream override list`.
#[derive(Debug)]
pub struct UpstreamOverrideList;

impl Command for UpstreamOverrideList {
    type Args = NoArgs;
    type Output = Vec<OverrideRow>;
    const SPEC: CommandSpec = CommandSpec::new(
        "upstream.override.list",
        "List the runtime upstream backend overrides",
        "overrides",
    )
    .about(
        "Shows each exact host that a challenge switched to the impersonate backend in the \
         running engine (with `challenge.auto-impersonate` on), on every port, with its cause: \
         the challenge vendor, the challenged flow and when. A host an operator cleared is \
         listed as `cleared`: it uses native and automatic switching stays off for it until \
         the engine stops. Overrides live only in a running engine; with none running the \
         list is empty. `upstream backend list` shows the persistent config entries.",
    )
    .columns(&[
        "host",
        "state",
        "backend",
        "ports",
        "vendor",
        "flow",
        "switched_at",
    ])
    .examples(&[
        Example::new("Every runtime override", "teapot upstream override list"),
        Example::new("The same as JSON", "teapot upstream override list --json"),
    ])
    .workflow(&[
        Example::new("See the overrides", "teapot upstream override list"),
        Example::new(
            "Return one host to native",
            "teapot upstream override clear app.example.test",
        ),
        Example::new(
            "See the challenge evidence",
            "teapot flows list tag:challenge",
        ),
    ]);
}

/// Arguments of `teapot upstream override clear`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UpstreamOverrideClearArgs {
    /// The exact host, as `upstream override list` shows it (any spelling
    /// `upstream backend set` takes; no `*.` pattern, scheme, port or path).
    pub host: String,
}

/// What `upstream override clear` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OverrideCleared {
    /// The exact host.
    pub host: String,
    /// The backend the host selects now: `native`.
    pub backend: String,
    /// The backend the override selected: `impersonate`.
    pub previous: String,
    /// The ports it covered: always `all`.
    pub ports: String,
    /// Always `off`: no later challenge switches this host again while the
    /// engine runs.
    pub auto_switch: String,
    /// The challenge vendor that caused the switch.
    pub vendor: Option<String>,
    /// The challenged flow, kept as evidence.
    pub flow: Option<u64>,
    /// When the challenge switched the host (RFC 3339).
    pub switched_at: Option<String>,
}

/// `teapot upstream override clear HOST`.
#[derive(Debug)]
pub struct UpstreamOverrideClear;

impl Command for UpstreamOverrideClear {
    type Args = UpstreamOverrideClearArgs;
    type Output = OverrideCleared;
    const SPEC: CommandSpec = CommandSpec::new(
        "upstream.override.clear",
        "Return one host from its runtime override to native",
        "override",
    )
    .needs_engine("clears an override that only a running engine holds")
    .about(
        "Clears the runtime impersonate override of exactly HOST in the running engine, on \
         every port, so its requests use the native backend again at once, with no restart. \
         Use it when a request with a body was refused because a challenge switched the host. \
         Scope, the pass, the request allocator and the audit log still decide every request. \
         Automatic switching then stays off for HOST until the engine stops, so a later \
         challenge is recorded and reported but never switches it back; to present a browser \
         fingerprint for HOST again, run `teapot upstream backend set HOST impersonate` and \
         restart the engine. Other hosts keep their overrides. A host that config.toml sets to \
         impersonate has no runtime override: the command refuses and names \
         `teapot upstream backend unset`. The host is normalised like `upstream backend set`. \
         Each clear is audited.",
    )
    .mutating()
    .args(&[ArgHint::positional("host")
        .value_name("HOST")
        .hint(ValueHint::Hostname)])
    .examples(&[
        Example::new(
            "Send app.example.test with native again",
            "teapot upstream override clear app.example.test",
        ),
        Example::new(
            "Machine-readable result",
            "teapot upstream override clear app.example.test --json",
        ),
    ])
    .workflow(&[
        Example::new("See the overrides", "teapot upstream override list"),
        Example::new(
            "Clear one host",
            "teapot upstream override clear app.example.test",
        ),
        Example::new("Check the result", "teapot upstream override list --json"),
    ]);
}
