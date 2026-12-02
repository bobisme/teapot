//! `browser` arguments and results.
//!
//! `teapot browser [url]` starts a Chromium-based browser that already uses
//! the proxy and trusts the project's CA by key pin, with a throwaway profile
//! (plan 4, 9.1). The engine starts it, so under enforcement it runs inside
//! the sandbox too. The command streams one item, the browser as launched,
//! and returns when the browser has exited and its profile is removed.
//! `--headless` loads the page, reports it and closes the browser.
//!
//! With no engine running, the CLI starts one through `proxy start --detach`
//! and stops it again afterwards.
//!
//! Owner: bn-1a5.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{
    ArgHint, Command, CommandSpec, Destructive, Example, Redaction, Streaming, ValueHint,
};

/// The dotted name of `browser`.
pub const NAME: &str = "browser";

/// The default of `browser --timeout`, in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Arguments of `teapot browser`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BrowserArgs {
    /// The page to open. Needed with --headless.
    #[serde(default)]
    pub url: Option<String>,
    /// Run without a window: load the page, report it, close the browser.
    #[serde(default)]
    pub headless: bool,
    /// Seconds a headless page may take to load.
    #[serde(default = "default_timeout")]
    pub timeout: u64,
    /// Approve the project's `browser.path` and `browser.args` as they are
    /// now (a typed confirmation at a terminal), then launch.
    #[serde(default)]
    pub approve_config: bool,
    /// `--pass FILE` (global flag), for the engine this command starts.
    #[serde(default)]
    pub pass: Option<String>,
    /// `--enforce` / `--no-enforce` (global flags), for the engine this
    /// command starts.
    #[serde(default)]
    pub enforce: Option<bool>,
}

impl Default for BrowserArgs {
    fn default() -> Self {
        Self {
            url: None,
            headless: false,
            timeout: DEFAULT_TIMEOUT_SECS,
            approve_config: false,
            pass: None,
            enforce: None,
        }
    }
}

const fn default_timeout() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

/// The browser as launched: the stream item of `teapot browser`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BrowserLaunched {
    /// The browser's process ID.
    pub pid: u32,
    /// The executable.
    pub executable: String,
    /// How it was found: `config`, `path` or `playwright`.
    pub found_by: String,
    /// The throwaway profile directory (mode 0700), removed on exit.
    pub profile: String,
    /// The proxy it uses, `http://address:port`: the session's own loopback
    /// listener, open while it runs.
    pub proxy: String,
    /// The base64 SHA-256 of the CA's public key, the only certificate pin
    /// the browser accepts besides its normal roots.
    pub spki_pin: String,
    /// Whether it runs headless.
    pub headless: bool,
    /// Every argument it was started with.
    pub args: Vec<String>,
    /// Maximum capture-window length in seconds, counted from private
    /// listener creation just before browser launch. Absent when capture is
    /// not armed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clearance_capture_window_seconds: Option<u64>,
    /// How to obtain a fresh capture window after it expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clearance_capture_rearm: Option<String>,
}

/// A headless page load.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PageLoad {
    /// The URL asked for.
    pub url: String,
    /// Where the page ended up (`location.href`), once loaded.
    #[serde(default)]
    pub href: Option<String>,
    /// The page title, once loaded.
    #[serde(default)]
    pub title: Option<String>,
    /// The browser's network error, such as `net::ERR_CERT_AUTHORITY_INVALID`.
    #[serde(default)]
    pub error: Option<String>,
}

/// One renderer process and its seccomp mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Renderer {
    /// Its process ID (as this engine sees it).
    pub pid: u32,
    /// `Seccomp:` of `/proc/<pid>/status`: 2 is a filter (the sandbox).
    pub seccomp: u8,
}

/// What `/proc` showed of the browser's sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SandboxReport {
    /// A renderer was seen and every one ran seccomp mode 2.
    pub verified: bool,
    /// The renderers seen.
    pub renderers: Vec<Renderer>,
    /// In words.
    pub detail: String,
}

/// The result of `teapot browser`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BrowserClosed {
    /// The browser as launched.
    pub launched: BrowserLaunched,
    /// Its exit code, when it exited normally.
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// The signal that ended it, if one did.
    #[serde(default)]
    pub signal: Option<i32>,
    /// Who ended it: `browser` (closed by the user or itself), `teapot`
    /// (headless run done), `cancelled` (the command went away).
    pub ended_by: String,
    /// The page, for a headless run.
    #[serde(default)]
    pub page: Option<PageLoad>,
    /// Renderer sandbox, read from `/proc` while it ran.
    pub sandbox: SandboxReport,
    /// The profile directory is gone.
    pub profile_removed: bool,
    /// This command started the engine (and stopped it again).
    #[serde(default)]
    pub engine_started: bool,
    /// Requests the browser made on its own (time checks, account checks,
    /// updates, and any request no page you browsed led to) that its
    /// listener refused and recorded, tagged `browser-own`
    /// (`[browser] refuse-own-traffic`).
    #[serde(default)]
    pub refused_own_traffic: u64,
    /// The hosts of the refused requests that no known own call matched and
    /// no page you browsed led to (tagged `browser-own-unknown`), at most 64.
    /// If one is your browsing, add it to scope: `teapot scope add HOST`.
    #[serde(default)]
    pub refused_unknown_hosts: Vec<String>,
}

/// `teapot browser`: launch a pre-configured browser.
#[derive(Debug)]
pub struct Browser;

impl Command for Browser {
    type Args = BrowserArgs;
    type Output = BrowserClosed;
    const SPEC: CommandSpec = CommandSpec::new(
        NAME,
        "Launch a browser that uses the proxy and trusts the CA",
        "browser",
    )
    .about(
        "Starts the first stock Chromium, Chrome, Brave or Edge found (on PATH, then \
         Playwright's under ~/.cache/ms-playwright), or browser.path, with a throwaway \
         profile under the cache directory, every request through a proxy listener of its \
         own on loopback (loopback targets included; open while the browser runs, shown by \
         proxy status), and the project's CA trusted by key pin for that profile only: \
         no system certificate install. Background traffic and WebRTC leaks are switched \
         off; what the browser still sends on its own (time checks, account checks, \
         updates) is refused by its listener, recorded with the tag browser-own, and never \
         sent, unless the pass lists the host (browser.refuse-own-traffic, on by default). \
         Its listener relays a request as browsing only when it is a navigation, comes \
         from a page you loaded in this browser (its host, Referer or Origin), or goes to \
         a host in scope or on the pass; any other request is refused the same way, \
         tagged browser-own-unknown, and its host listed with the fix (teapot scope add). \
         The browser's own sandbox always stays on; if it cannot start, nothing is \
         launched. The engine starts the browser, so under enforcement it runs inside the \
         sandbox. Returns when the browser exits; the profile is then removed. With no \
         engine running, one is started for the browser and stopped afterwards. \
         --headless loads URL, reports title and errors, and closes. browser.path and \
         browser.args from config.toml are used only once approved (--approve-config, \
         typed at a terminal, or teapot browser approve with no terminal).",
    )
    .mutating()
    .json_only_items()
    .destructive(Destructive::HumanOnly)
    .args(&[
        ArgHint::positional("url")
                .redact(Redaction::Url).hint(ValueHint::Url),
        ArgHint::flag("timeout").value_name("SECS"),
    ])
    .examples(&[
        Example::new("Browse through the proxy", "teapot browser https://example.com"),
        Example::new(
            "Load one page headless and report it",
            "teapot browser --headless https://example.com --json",
        ),
        Example::new(
            "Use the project's browser.path, approving it",
            "teapot browser --approve-config",
        ),
    ])
    .workflow(&[
        Example::new(
            "Load the page through the proxy",
            "teapot browser --headless https://example.com --json",
        )
        .output(
            r#"{"browser":{"page":{"title":"Example Domain","error":null,...},"sandbox":{"verified":true,...},"profile_removed":true,...},"advice":[]}"#,
        ),
        Example::new("See what it sent", "teapot flows list host:example.com"),
    ]);

    /// Level 3 only when approving `browser.path`/`browser.args`: that
    /// decides which program runs.
    fn destructive(args: &BrowserArgs) -> Destructive {
        if args.approve_config {
            Destructive::HumanOnly
        } else {
            Destructive::Reversible
        }
    }
}

impl Streaming for Browser {
    type Item = BrowserLaunched;
}

/// The dotted name of `browser approve`.
pub const APPROVE: &str = "browser.approve";

/// Arguments of `teapot browser approve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BrowserApproveArgs {
    /// The browser executable: exactly the project's `browser.path`.
    pub path: String,
    /// The digest of `browser.path` and `browser.args` (64 hex digits), as
    /// `teapot doctor` and the refusal show it. Values with another digest
    /// are refused.
    pub digest: String,
}

/// The result of `teapot browser approve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BrowserApproval {
    /// The approved `browser.path`.
    pub path: String,
    /// The approved `browser.args`.
    pub args: Vec<String>,
    /// The digest of both, as recorded.
    pub digest: String,
    /// `approved`, or `unchanged` when exactly these values were approved
    /// already.
    pub change: String,
}

/// `teapot browser approve PATH --digest HEX`: approve the project's
/// `browser.path` and `browser.args` without a terminal.
#[derive(Debug)]
pub struct BrowserApprove;

impl Command for BrowserApprove {
    type Args = BrowserApproveArgs;
    type Output = BrowserApproval;
    const SPEC: CommandSpec = CommandSpec::new(
        APPROVE,
        "Approve the project's browser.path by its exact path and digest",
        "approval",
    )
    .about(
        "Records that you allow this project's browser.path and browser.args, so \
         teapot browser and the browser crawl may run them. It is the form a script \
         or an agent can use: PATH must be exactly browser.path, and --digest the \
         digest of browser.path and browser.args that teapot doctor (or the refusal) \
         shows; any other path or digest is refused and nothing is recorded, so \
         values that changed after you looked are not approved. PATH must be an \
         executable file; it is not run. The approval is what teapot browser \
         --approve-config records at a terminal: kept in your state directory, \
         against the project ID and the digest, never in the project, and it lapses \
         when either value changes. Destructive level 2: --yes off a terminal. A \
         locked engine refuses it, and a script cannot call it. Recorded in the \
         audit log.",
    )
    .mutating()
    .offline()
    .destructive(Destructive::Confirm)
    .args(&[
        ArgHint::positional("path").value_name("PATH"),
        ArgHint::flag("digest").value_name("HEX"),
    ])
    .examples(&[Example::new(
        "Approve what teapot doctor showed",
        "teapot browser approve /opt/chrome/chrome --digest 3f1c... --yes",
    )])
    .workflow(&[
        Example::new("See the browser and its digest", "teapot doctor --json"),
        Example::new(
            "Approve it",
            "teapot browser approve /opt/chrome/chrome --digest 3f1c... --yes --json",
        )
        .output(
            r#"{"approval":{"path":"/opt/chrome/chrome","args":[],"digest":"3f1c...","change":"approved"},"advice":[]}"#,
        ),
        Example::new("Check it", "teapot doctor"),
    ]);
}
