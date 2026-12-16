//! `proxy setup`: serve the phone setup page and the public CA certificate
//! on a direct address the operator chose (plan 4, 9.5, 13).
//!
//! - `teapot proxy setup --address ADDR[:PORT]` opens the setup listener on
//!   exactly that address, after the operator confirms it: a prompt at a
//!   terminal, `--yes` without one (level 2). It prints the URL once. The
//!   URL's path holds a random secret; nothing else shows it.
//! - `teapot proxy setup --stop` closes it.
//! - `teapot proxy status` says whether it runs, on which address and until
//!   when (`setup`), never the URL.
//!
//! Owner: bn-1wcr (M6.5, notes/m6-5-layout.md). Handler and listener:
//! `teapot-engine::commands::proxy_setup`, `teapot-engine::setup_listener`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example};

/// The default of `--minutes`.
pub const DEFAULT_MINUTES: u32 = 15;

/// The longest `--minutes` allowed.
pub const MAX_MINUTES: u32 = 60;

/// The refusal under enforcement (exit 4).
pub const ENFORCED: &str = "setup-enforced";

/// Arguments of `teapot proxy setup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProxySetupArgs {
    /// The one local address to serve on, with an optional port:
    /// `192.168.1.20`, `192.168.1.20:8090`, `fd00::20` or `[fd00::20]:8090`.
    /// No port, or port 0, takes a free one. `0.0.0.0` and `::` are refused.
    #[serde(default)]
    pub address: Option<String>,
    /// Minutes until the listener closes by itself, 1 to 60.
    #[serde(default = "default_minutes")]
    pub minutes: u32,
    /// Close the running setup listener instead.
    #[serde(default)]
    pub stop: bool,
}

impl Default for ProxySetupArgs {
    fn default() -> Self {
        Self {
            address: None,
            minutes: DEFAULT_MINUTES,
            stop: false,
        }
    }
}

const fn default_minutes() -> u32 {
    DEFAULT_MINUTES
}

/// What `proxy setup` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SetupOutcome {
    /// The setup listener is open.
    Serving,
    /// `--stop` closed it.
    Stopped,
    /// `--stop` found none open.
    NotServing,
}

/// The result of `teapot proxy setup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProxySetup {
    /// What the command did.
    pub state: SetupOutcome,
    /// The setup URL, `http://ADDR:PORT/<secret>/` (IPv6 in brackets). Only
    /// in the reply of the call that opened it (and `proxy qr`); shown
    /// nowhere else.
    // bn-gg3q: issued on purpose (`teapot_core::session::Secret::issue_to_reply`).
    #[serde(default)]
    pub url: Option<teapot_core::session::Issued>,
    /// The address the setup listener is bound to, `address:port`.
    #[serde(default)]
    pub address: Option<String>,
    /// When it closes by itself, RFC 3339.
    #[serde(default)]
    pub expires_at: Option<String>,
    /// The SHA-256 fingerprint of the CA certificate it serves, as `teapot
    /// ca show` prints it.
    #[serde(default)]
    pub ca_sha256: Option<String>,
    /// The proxy listener, `address:port`. Setup does not change it.
    pub proxy_listener: String,
}

/// The setup listener as `proxy status` shows it (`setup`). Never the URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SetupStatus {
    /// Whether the setup listener is open.
    pub active: bool,
    /// Its address, `address:port`, while open.
    #[serde(default)]
    pub address: Option<String>,
    /// When it closes by itself, RFC 3339, while open.
    #[serde(default)]
    pub expires_at: Option<String>,
}

/// `teapot proxy setup`: the setup page on a direct address.
#[derive(Debug)]
pub struct ProxySetupCommand;

impl Command for ProxySetupCommand {
    type Args = ProxySetupArgs;
    type Output = ProxySetup;
    const SPEC: CommandSpec = CommandSpec::new(
        "proxy.setup",
        "Serve the setup page and the CA certificate on an address you choose, for a phone",
        "setup",
    )
    .needs_engine("opens the setup listener in a running engine")
    .about(
        "Opens the setup listener on exactly --address: one address of this machine, such \
         as its LAN address, never 0.0.0.0 or ::. It serves the setup page and teapot's \
         public CA certificate (never the key) under a random path, and nothing else: any \
         other request gets a bare 404. It relays nothing, does not touch the control \
         socket and does not change the proxy listener. It is a person's choice: at a \
         terminal it asks to confirm the address, and without one it needs --yes. The URL \
         is printed once, by this command; `proxy status` shows only the address and when \
         it closes. It closes by itself after --minutes (15 by default, 60 at most), at \
         `proxy setup --stop`, and when the engine stops. One runs at a time. Under \
         enforcement it is always refused (exit 4), before anything is bound: playpen \
         admits no inbound connection; copy the certificate with `teapot ca export` \
         instead. A locked policy does not refuse it: it changes no pass, scope or what \
         the proxy may reach. Scripts cannot call it. Point the device's proxy at the \
         proxy listener: if that is on loopback, start the engine on a reachable address \
         (`proxy start --listen`).",
    )
    .mutating()
    .destructive(Destructive::Confirm)
    .args(&[
        ArgHint::flag("address").value_name("ADDR[:PORT]"),
        ArgHint::flag("minutes").value_name("N"),
        ArgHint::flag("stop"),
    ])
    .examples(&[
        Example::new(
            "Serve the setup page on the LAN address, after confirming it",
            "teapot proxy setup --address 192.168.1.20",
        ),
        Example::new(
            "The same without a terminal, for 5 minutes on a fixed port",
            "teapot proxy setup --address 192.168.1.20:8090 --minutes 5 --yes",
        ),
        Example::new("Close it early", "teapot proxy setup --stop"),
    ])
    .workflow(&[
        Example::new(
            "Start the proxy on the LAN address",
            "teapot proxy start --detach --listen 192.168.1.20:8080",
        ),
        Example::new(
            "Open the setup listener; open its URL on the phone",
            "teapot proxy setup --address 192.168.1.20 --yes --json",
        )
        .output(
            r#"{"setup":{"state":"serving","url":"http://192.168.1.20:41234/<secret>/","expires_at":"...",...},"advice":[...]}"#,
        ),
        Example::new("See that it runs, and until when", "teapot proxy status --json"),
        Example::new("Close it once the phone has the certificate", "teapot proxy setup --stop"),
    ]);
}
