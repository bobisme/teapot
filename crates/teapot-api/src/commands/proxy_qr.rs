//! `proxy qr`: the URL of the running setup listener as a QR code a phone
//! can scan (plan 4).
//!
//! - The engine answers from the setup listener that is bound and running
//!   (`teapot-engine::setup_listener`): its URL, its address, its expiry, the
//!   proxy address its page names, the proxy listener and the fingerprint of
//!   the CA certificate it serves.
//!   Nothing is guessed or worked out again in the CLI.
//! - No setup listener open: `setup-not-running` (exit 2), with `proxy
//!   setup` as the fix. Under enforcement: `setup-enforced` (exit 4), like
//!   `proxy setup`, whatever address is meant.
//! - The CLI encodes [`ProxyQr::url`] and fills [`ProxyQr::code`]; text output
//!   draws it with half blocks (`teapot::qr`). The engine leaves it out.
//! - The URL holds the setup secret. It is printed by this command and by
//!   `proxy setup`, and nowhere else: the audit row has the command and its
//!   arguments, never the reply, and the stored data and the logs mask it.
//!
//! Owner: bn-2id7 (M6.5, notes/m6-5-layout.md). Handler:
//! `teapot-engine::commands::proxy_qr`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example};

/// The dotted name.
pub const NAME: &str = "proxy.qr";

/// The refusal when no setup listener is open (exit 2).
pub const NOT_RUNNING: &str = "setup-not-running";

/// Modules of light margin on each side of the code: the standard's
/// quiet zone.
pub const QUIET_ZONE: u8 = 4;

/// Arguments of `teapot proxy qr`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProxyQrArgs {
    /// Swap dark and light in text without colour, for a terminal with a
    /// light background. Colour output and JSON ignore it.
    #[serde(default)]
    pub invert: bool,
}

/// The QR code of the URL, as modules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct QrModules {
    /// The QR version, 1 to 40.
    pub version: u8,
    /// Modules on each side, without the quiet zone: `17 + 4 * version`.
    pub size: u16,
    /// The error correction level: `low`, `medium`, `quartile` or `high`.
    pub ecc: String,
    /// The light margin to keep on each side, in modules.
    pub quiet_zone: u8,
    /// One string per row, top first, without the quiet zone: `1` is a dark
    /// module, `0` a light one.
    pub rows: Vec<String>,
}

/// The result of `teapot proxy qr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProxyQr {
    /// The setup URL, `http://ADDR:PORT/<secret>/` (IPv6 in brackets): what
    /// the code holds.
    // bn-gg3q: issued on purpose (`teapot_core::session::Secret::issue_to_reply`).
    pub url: teapot_core::session::Issued,
    /// The address the setup listener is bound to, `address:port`.
    pub address: String,
    /// When it closes by itself, RFC 3339.
    pub expires_at: String,
    /// The proxy address the setup page names, `address:port`: set it as
    /// the device's HTTP proxy. The proxy listener as bound, except that a
    /// listener on every interface is named by the setup address with the
    /// proxy's port.
    pub proxy: String,
    /// The proxy listener as bound, `address:port`.
    pub proxy_listener: String,
    /// The SHA-256 fingerprint of the CA certificate the page serves, as
    /// `teapot ca show` prints it; absent when no CA is loaded.
    #[serde(default)]
    pub ca_sha256: Option<String>,
    /// The code itself. The CLI fills it from `url`; the engine leaves it
    /// out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<QrModules>,
}

/// `teapot proxy qr`: the setup URL as a QR code.
#[derive(Debug)]
pub struct ProxyQrCommand;

impl Command for ProxyQrCommand {
    type Args = ProxyQrArgs;
    type Output = ProxyQr;
    const SPEC: CommandSpec = CommandSpec::new(
        NAME,
        "Show the setup URL of `proxy setup` as a QR code for a phone",
        "qr",
    )
    .needs_engine("reads the setup listener of a running engine")
    .about(
        "Prints the URL of the running setup listener as a QR code. Scan it with the phone's \
         camera to open the setup page. The page has the CA certificate, its SHA-256 \
         fingerprint and the proxy address. Run `proxy setup --address ADDR` first. With no \
         setup listener open this fails (setup-not-running).\n\n\
         The URL holds a secret path. Only this command and `proxy setup` print it. The audit \
         log records the command, never the URL.\n\n\
         On the device, after the scan:\n\
         - Android: download teapot-ca.crt. Install it in Settings, Security, Encryption & \
         credentials, Install a certificate, CA certificate. Set the proxy in the Wi-Fi \
         network's settings (Advanced, Proxy, Manual). Most apps ignore user certificates; \
         browsers that use them still work.\n\
         - iOS: download the profile and install it in Settings. Switch the root on in \
         Settings, General, About, Certificate Trust Settings. Set the proxy in Settings, \
         Wi-Fi, the network, Configure Proxy, Manual.\n\
         - A desktop: install teapot-ca.pem in the browser or the system store (`teapot ca \
         install` prints the steps on this machine). Set the HTTP and HTTPS proxy to the proxy \
         address.\n\
         - Everywhere: compare the fingerprint on the page with `teapot ca show` before you \
         trust the certificate. Remove it when the test is over (`teapot ca removal`).\n\n\
         Under enforcement (playpen, --enforce) it is refused with exit 4 (setup-enforced), \
         like `proxy setup`, whatever address you mean: the sandbox admits no inbound \
         connection. Copy the certificate with `teapot ca export` instead.\n\n\
         In colour the code is black on white, so it scans on a dark and on a light terminal. \
         Without colour (--no-color, NO_COLOR, --format text) the light modules are drawn and \
         the dark ones left blank, for a dark background. Add --invert on a light one. --json \
         gives the URL, the proxy address, the fingerprint and the modules. Scripts cannot \
         call it.",
    )
    .mutating()
    .args(&[ArgHint::flag("invert")])
    .examples(&[
        Example::new("Show the code of the running setup listener", "teapot proxy qr"),
        Example::new(
            "The same on a light terminal without colour",
            "teapot proxy qr --no-color --invert",
        ),
        Example::new(
            "The URL, the proxy, the fingerprint and the modules",
            "teapot proxy qr --json",
        ),
    ])
    .workflow(&[
        Example::new(
            "Start the proxy on the LAN address",
            "teapot proxy start --detach --listen 192.168.1.20:8080",
        ),
        Example::new(
            "Open the setup listener on the same address",
            "teapot proxy setup --address 192.168.1.20 --yes",
        ),
        Example::new("Scan the code with the phone", "teapot proxy qr")
            .output("(a QR code)\nurl: http://192.168.1.20:41234/<secret>/\nproxy: 192.168.1.20:8080\nca_sha256: 3A:1F:..."),
        Example::new("Close it once the phone has the certificate", "teapot proxy setup --stop"),
    ]);
}
