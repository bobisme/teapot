//! `upstream backend set|unset|list` arguments and results.
//!
//! Owner: bn-2fg4.
//!
//! `upstream.backend` in `config.toml` maps hosts to the transport that
//! reaches them (`native` or `impersonate`). `config set upstream.backend`
//! replaces the whole map, so a second host would wipe the first. These
//! commands edit one host's entry and leave every other entry alone. The
//! write is the same as `config set`: the section checks the result, then
//! the file is replaced atomically.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, NoArgs, ValueHint};

/// One host's backend, as `upstream.backend` holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BackendRule {
    /// The host key: an exact canonical host or a `*.example.com` pattern.
    pub host: String,
    /// `native` or `impersonate`.
    pub backend: String,
}

/// `teapot upstream backend list`.
#[derive(Debug)]
pub struct UpstreamBackendList;

impl Command for UpstreamBackendList {
    type Args = NoArgs;
    type Output = Vec<BackendRule>;
    const SPEC: CommandSpec = CommandSpec::new(
        "upstream.backend.list",
        "List the per-host upstream backends",
        "hosts",
    )
    .about(
        "Shows the `[upstream.backend]` table of config.toml: each host or `*.example.com` \
         pattern and the backend that reaches it. A host with no entry uses native. \
         Read-only; works with no engine running.",
    )
    .columns(&["host", "backend"])
    .examples(&[
        Example::new("Every host with a backend", "teapot upstream backend list"),
        Example::new("The same as JSON", "teapot upstream backend list --json"),
    ])
    .workflow(&[
        Example::new("See what is set", "teapot upstream backend list --json"),
        Example::new(
            "Switch one host",
            "teapot upstream backend set app.example.test impersonate",
        ),
    ]);
}

/// Arguments of `teapot upstream backend set`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UpstreamBackendSetArgs {
    /// The host: an exact host name or a `*.example.com` pattern.
    pub host: String,
    /// `native` or `impersonate`.
    pub backend: String,
    /// Check the change and show it without writing `config.toml`.
    #[serde(default)]
    pub dry_run: bool,
}

/// What `upstream backend set` and `unset` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BackendChange {
    /// The host key, in canonical form.
    pub host: String,
    /// The backend now, or null after an unset.
    pub backend: Option<String>,
    /// The backend before, or null if the host had no entry.
    pub previous: Option<String>,
    /// Whether `config.toml` was written (false for a dry run or no change).
    pub saved: bool,
    /// The file.
    pub config: String,
}

/// `teapot upstream backend set HOST BACKEND`.
#[derive(Debug)]
pub struct UpstreamBackendSet;

impl Command for UpstreamBackendSet {
    type Args = UpstreamBackendSetArgs;
    type Output = BackendChange;
    const SPEC: CommandSpec = CommandSpec::new(
        "upstream.backend.set",
        "Set the upstream backend of one host",
        "backend",
    )
    .about(
        "Sets one entry of `upstream.backend` in config.toml and leaves every other entry \
         alone (`config set upstream.backend` replaces the whole map). BACKEND is `native` \
         or `impersonate`. The host is written in canonical form (lower case, \
         internationalized labels as `xn--`); a `*.example.com` pattern is allowed, a \
         scheme, port or path is not. Edits config.toml atomically and keeps your \
         comments. A running engine reads the map at start, so restart it to apply. The \
         impersonate backend sends GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS, request \
         bodies up to the proxy buffer limit, up to `[jobs] concurrency` requests at once to one \
         host with the rest queued. It cannot send through an upstream proxy, so setting \
         it is refused while the engine or `proxy.mode` uses one. It needs a host name, so \
         setting it for an IP address is refused too; a config.toml that already has such an \
         entry still loads, and every request to the address is refused until the entry is \
         removed (`upstream backend unset`) and the engine restarted.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::positional("host")
            .value_name("HOST")
            .hint(ValueHint::Hostname),
        ArgHint::positional("backend")
            .value_name("BACKEND")
            .words(&["native", "impersonate"]),
    ])
    .examples(&[
        Example::new(
            "Present a browser fingerprint for one host",
            "teapot upstream backend set app.example.test impersonate",
        ),
        Example::new(
            "A second host keeps the first",
            "teapot upstream backend set api.example.test impersonate",
        ),
        Example::new(
            "Preview a change",
            "teapot upstream backend set app.example.test native --dry-run",
        ),
    ])
    .workflow(&[
        Example::new("See what is set", "teapot upstream backend list"),
        Example::new(
            "Switch one host",
            "teapot upstream backend set app.example.test impersonate",
        ),
        Example::new("Check the result", "teapot upstream backend list --json"),
        Example::new("Undo it", "teapot upstream backend unset app.example.test"),
    ]);
}

/// Arguments of `teapot upstream backend unset`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UpstreamBackendUnsetArgs {
    /// The host key, as `upstream backend list` shows it.
    pub host: String,
    /// Check the change and show it without writing `config.toml`.
    #[serde(default)]
    pub dry_run: bool,
}

/// `teapot upstream backend unset HOST`.
#[derive(Debug)]
pub struct UpstreamBackendUnset;

impl Command for UpstreamBackendUnset {
    type Args = UpstreamBackendUnsetArgs;
    type Output = BackendChange;
    const SPEC: CommandSpec = CommandSpec::new(
        "upstream.backend.unset",
        "Remove the upstream backend entry of one host",
        "backend",
    )
    .about(
        "Removes one entry of `upstream.backend` and leaves every other entry alone; the \
         host uses native again. A host with no entry is an error that lists the hosts \
         that have one. A running engine reads the map at start, so restart it to apply.",
    )
    .mutating()
    .offline()
    .args(&[ArgHint::positional("host")
        .value_name("HOST")
        .hint(ValueHint::Hostname)])
    .examples(&[Example::new(
        "Back to native",
        "teapot upstream backend unset app.example.test",
    )])
    .workflow(&[
        Example::new("See what is set", "teapot upstream backend list"),
        Example::new(
            "Remove one",
            "teapot upstream backend unset app.example.test --json",
        ),
    ]);
}
