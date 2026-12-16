//! `run -- <cmd>` arguments and results.
//!
//! `teapot run -- curl https://example.com` runs the command with the proxy
//! and CA variables set for it alone (plan 4). The engine says what to set
//! (its listener and CA file); the CLI runs the command in its own process,
//! with the terminal, and exits with the command's status. With no engine
//! running, the CLI starts one through `proxy start --detach` and stops it
//! again afterwards.
//!
//! The command owns standard output, so teapot's own result goes to
//! standard error, and only with `--json`.
//!
//! Owner: bn-1a5.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, Redaction};

/// The dotted name of `run`.
pub const NAME: &str = "run";

/// Arguments of `teapot run`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunArgs {
    /// The command and its arguments, after `--`.
    pub command: Vec<String>,
    /// `--pass FILE` (global flag), for the engine this command starts.
    #[serde(default)]
    pub pass: Option<String>,
    /// `--enforce` / `--no-enforce` (global flags), for the engine this
    /// command starts.
    #[serde(default)]
    pub enforce: Option<bool>,
    /// Suppress both SOCKS5 proxy variables for the child.
    #[serde(default)]
    pub no_socks: bool,
}

/// One variable set for the command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EnvVar {
    /// Its name.
    pub name: String,
    /// Its value.
    pub value: String,
    /// Who reads it.
    pub why: String,
}

/// The result of `teapot run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunOutcome {
    /// The command run.
    pub command: Vec<String>,
    /// The main proxy URL, `http://address:port` or `socks5h://address:port`
    /// in SOCKS-only mode. See `set` for every exported variable.
    pub proxy: String,
    /// The CA certificate file (PEM) the CA variables name.
    pub ca_file: String,
    /// Whether the engine runs under playpen.
    pub enforced: bool,
    /// Variables set for the command alone.
    pub set: Vec<EnvVar>,
    /// Variables removed for the command alone.
    pub unset: Vec<String>,
    /// The command's exit code, once it exited normally.
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// The signal that ended it, if one did; teapot then exits 128 + it.
    #[serde(default)]
    pub signal: Option<i32>,
    /// This command started the engine (and stopped it again).
    #[serde(default)]
    pub engine_started: bool,
}

/// `teapot run -- <cmd…>`: run a command through the proxy.
#[derive(Debug)]
pub struct Run;

impl Command for Run {
    type Args = RunArgs;
    type Output = RunOutcome;
    const SPEC: CommandSpec = CommandSpec::new(
        NAME,
        "Run a command with the proxy and CA variables set",
        "run",
    )
    .about(
        "Runs the command with HTTP_PROXY, HTTPS_PROXY (and their lowercase forms) naming \
         the engine's listener where HTTP proxying is available. When the listener serves SOCKS5, \
         ALL_PROXY and all_proxy name the socks5h:// endpoint so teapot resolves destination names. \
         --no-socks removes both variables and requires an HTTP-capable listener. \
         SOCKS-only mode removes the HTTP proxy variables. Inherited ASCII case variants of proxy names are cleared before setting the intended values; NO_PROXY variants are removed \
         so loopback goes through the listener too. The child gets the \
         CA certificate named for curl (CURL_CA_BUNDLE, SSL_CERT_FILE), Python \
         (REQUESTS_CA_BUNDLE, SSL_CERT_FILE), Node (NODE_EXTRA_CA_CERTS, and \
         NODE_USE_ENV_PROXY=1, without which Node 24.5 and later ignore the proxy \
         variables) and Go (SSL_CERT_FILE). Only the command's environment changes. The command gets the \
         terminal, and every descriptor teapot was given (`3<file`): unlike the other programs \
         teapot starts, which get only standard input, output and error. Teapot exits with its status (128 + N when signal N ended it) and \
         passes SIGTERM on to it. With --json, teapot's own result goes to standard \
         error. With no \
         engine running, one is started for the command and stopped afterwards. Under \
         enforcement it is refused from outside the sandbox: start it from a shell inside.",
    )
    .mutating()
    .args(&[
        ArgHint::flag("no_socks"),
        ArgHint::trailing("command")
            .redact(Redaction::Program)
            .value_name("CMD"),
    ])
    .examples(&[
        Example::new(
            "Fetch a page through the proxy",
            "teapot run -- curl https://example.com",
        ),
        Example::new("Run a test suite through it", "teapot run -- pytest -q"),
        Example::new("Use the HTTP proxy only", "teapot run --no-socks -- curl https://example.com"),
    ])
    .workflow(&[
        Example::new(
            "Run the tool",
            "teapot run --json -- curl -s https://example.com",
        )
        .output(
            r#"(stderr) {"run":{"exit_code":0,"proxy":"http://127.0.0.1:8080",...},"advice":[]}"#,
        ),
        Example::new("See what it sent", "teapot flows list host:example.com"),
    ]);
}
