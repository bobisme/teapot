//! `proxy start|stop|status` and `proxy capture resume`: arguments and
//! results. Status carries the health snapshot of bn-1du.
//!
//! - `proxy start` runs the engine headless, in the foreground until it
//!   stops, or in the background with `--detach`. It is idempotent: when an
//!   engine already runs for the project the command reaches it and gets the
//!   running instance back, unless what was asked for (`--listen`, `--pass`,
//!   `--enforce`, `--lock-policy`, ...) differs from what it runs with, which
//!   is refused with the fix (stop it first). It streams one item, the
//!   engine as started, then the result when the engine stops.
//! - `proxy stop` asks the engine for its graceful shutdown and waits for
//!   it to be gone (lock released, socket removed), up to `--timeout`.
//! - `proxy status` shows the engine and its health; with no engine it says
//!   so (exit 0).
//! - `proxy capture resume` restarts capture after it failed (disk budget,
//!   writer failure).
//!
//! Owner: bn-6vy.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::registry::{ArgHint, Command, CommandSpec, Example, NoArgs, Redaction, Streaming};

/// The dotted name of `proxy start`: the CLI runs it in its own process when
/// no engine runs.
pub const START: &str = "proxy.start";

/// The dotted name of `proxy stop`: the CLI waits for the engine to be gone
/// after the engine accepted it.
pub const STOP: &str = "proxy.stop";

/// The default of `proxy stop --timeout`, in seconds.
pub const DEFAULT_STOP_TIMEOUT_SECS: u64 = 30;

// ---- shared ---------------------------------------------------------------

/// A running engine, as `proxy start`, `proxy status` and `version` show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EngineInfo {
    /// The engine instance ID (also in the lock file and the handshake).
    pub instance: String,
    /// The engine's process ID.
    pub pid: u32,
    /// The project ID.
    pub project_id: String,
    /// The project directory.
    pub project: String,
    /// The proxy listener, `address:port`.
    pub listener: String,
    /// The control socket.
    pub control_socket: String,
    /// When the engine started, RFC 3339.
    pub started_at: String,
    /// Whether the engine's policy is locked for its lifetime (plan 13).
    pub policy_locked: bool,
    /// Whether the engine runs under playpen.
    pub enforced: bool,
    /// The pass file the engine was started with, if any.
    #[serde(default)]
    pub pass: Option<String>,
    /// Who initiated this engine: `tui` or `cli`.
    #[serde(default = "default_starter")]
    pub started_by: String,
    /// The engine's build (its `teapot` version).
    pub build: String,
    /// The listener mode it runs in: `regular`, `reverse:<url>`,
    /// `upstream:<url>` or `socks5`.
    #[serde(default = "default_mode")]
    pub mode: String,
    /// The main listener's SOCKS5 URL (`socks5h://address:port`) when served.
    #[serde(default)]
    pub socks5: Option<String>,
}

fn default_starter() -> String {
    "cli".to_owned()
}

fn default_mode() -> String {
    "regular".to_owned()
}

// ---- proxy start ----------------------------------------------------------

/// Arguments of `teapot proxy start`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "one field per independent command-line switch"
)]
pub struct ProxyStartArgs {
    /// Listen on this address instead of `[proxy] address` and `port`, such
    /// as `127.0.0.1:8080` (port 0 picks a free one).
    #[serde(default)]
    pub listen: Option<String>,
    /// Start the engine in the background and return once it answers on its
    /// control socket.
    #[serde(default)]
    pub detach: bool,
    /// `--pass FILE` (global flag).
    #[serde(default)]
    pub pass: Option<String>,
    /// `--enforce` / `--no-enforce` (global flags).
    #[serde(default)]
    pub enforce: Option<bool>,
    /// `--lock-policy` (global flag).
    #[serde(default)]
    pub lock_policy: bool,
    /// Keep `lua eval` while the policy is locked.
    #[serde(default)]
    pub allow_eval: bool,
    /// Let a failed upstream certificate verification through for every
    /// host. When verification evidence is recorded, flows show reports an override.
    #[serde(default)]
    pub insecure: bool,
    /// The listener mode instead of `[proxy] mode`: `regular`,
    /// `reverse:<http(s)://host[:port]>` or `upstream:<http://host[:port]>`.
    /// Changing it needs a restart.
    #[serde(default)]
    pub mode: Option<String>,
    /// In reverse mode, send the client's `Host` to the target instead of
    /// the target's own (virtual-host testing); the name is still checked
    /// against the pass. Only with a reverse mode.
    #[serde(default)]
    pub keep_host: bool,
}

/// How `proxy start` ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum StartState {
    /// Started in the background (`--detach`) and running.
    Running,
    /// An engine was already running for the project; this is it.
    AlreadyRunning,
    /// Ran in the foreground and has stopped.
    Stopped,
}

/// How a foreground engine stopped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StopSummary {
    /// Every proxy connection ended within the shutdown grace.
    pub quiescent: bool,
    /// The control server's error, if it stopped with one.
    #[serde(default)]
    pub control_error: Option<String>,
    /// The store writer's error, if it had failed.
    #[serde(default)]
    pub capture_error: Option<String>,
    /// Why the engine stopped itself before its pass's window ended.
    #[serde(default)]
    pub self_stop: Option<String>,
    /// Lines from the playpen launcher (the drop list), when enforced.
    #[serde(default)]
    pub lines: Vec<String>,
}

/// The result of `teapot proxy start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProxyStarted {
    /// How the command ended.
    pub state: StartState,
    /// The engine. `None` only for an enforced run, whose engine ran inside
    /// playpen and printed its own.
    pub engine: Option<EngineInfo>,
    /// How a foreground engine stopped.
    #[serde(default)]
    pub stopped: Option<StopSummary>,
}

/// `teapot proxy start`: run the engine headless.
#[derive(Debug)]
pub struct ProxyStart;

impl Command for ProxyStart {
    type Args = ProxyStartArgs;
    type Output = ProxyStarted;
    const SPEC: CommandSpec = CommandSpec::new(
        "proxy.start",
        "Run the engine headless; returns the running one if there is one",
        "proxy",
    )
    .about(
        "Starts the engine for the project: the proxy listener, the store writer and the \
         control socket other teapot commands reach it on. In the foreground it runs until \
         SIGINT or SIGTERM (a second one exits at once) or `teapot proxy stop`; with \
         --detach it runs in the background and the command returns once it answers. If an \
         engine already runs for the project, the command returns that one and starts \
         nothing; asking for different settings than it runs with is refused. \
         --mode (or `[proxy] mode`, `teapot config set proxy.mode`) is the listener mode: \
         `regular` (the default), `reverse:https://target`, `upstream:http://corp:3128` or `socks5`. \
         A bad mode is refused with the forms that are valid (exit 1), and changing it \
         needs a restart. The listener binds to loopback by default. SOCKS5 uses no authentication \
         and accepts CONNECT only. Regular mode serves HTTP and SOCKS5 by default (`proxy.socks = false` \
         disables SOCKS5 detection). Explicit `socks5` mode serves SOCKS5 alone. \
         In reverse mode every request on the listener goes to the target \
         (TLS and plain HTTP both served), with the target's Host unless --keep-host; \
         CONNECT and absolute-form requests are refused 400, redirects (Location) and \
         cookies are passed through unrewritten, and a target the pass does not permit \
         stops the start. With a pass \
         attached it runs under playpen when playpen is installed and `playpen doctor` \
         passes (--no-enforce opts out). The policy of an engine started with a pass or \
         --lock-policy is locked until it stops.",
    )
    .mutating()
    .args(&[
        ArgHint::flag("listen").value_name("ADDR:PORT"),
        ArgHint::flag("mode")
                .redact(Redaction::Url).value_name("MODE"),
        ArgHint::flag("detach").short('d'),
    ])
    .examples(&[
        Example::new("Run in the foreground", "teapot proxy start"),
        Example::new(
            "Choose the listener mode (regular is the default)",
            "teapot proxy start --mode regular",
        ),
        Example::new(
            "Run in the background on a chosen port",
            "teapot proxy start --detach --listen 127.0.0.1:8080",
        ),
        Example::new(
            "Run with a pass, under playpen",
            "teapot proxy start --pass engagement.pass.toml --enforce --detach",
        ),
    ])
    .workflow(&[
        Example::new("Start the engine", "teapot proxy start --detach --json").output(
            r#"{"proxy":{"state":"running","engine":{"listener":"127.0.0.1:8080",...}},"advice":[...]}"#,
        ),
        Example::new("Check its health", "teapot proxy status --json"),
        Example::new("Stop it", "teapot proxy stop"),
    ]);
}

impl Streaming for ProxyStart {
    type Item = EngineInfo;
}

// ---- proxy stop -----------------------------------------------------------

/// Arguments of `teapot proxy stop`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProxyStopArgs {
    /// Seconds to wait for the engine to be gone before giving up (exit 2).
    #[serde(default = "default_stop_timeout")]
    pub timeout: u64,
    /// Forward paused requests unchanged before shutting down.
    #[serde(default)]
    pub forward_paused: bool,
}

impl Default for ProxyStopArgs {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_STOP_TIMEOUT_SECS,
            forward_paused: false,
        }
    }
}

const fn default_stop_timeout() -> u64 {
    DEFAULT_STOP_TIMEOUT_SECS
}

/// The result of `teapot proxy stop`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProxyStopped {
    /// An engine was running when the command started.
    pub was_running: bool,
    /// Its instance ID.
    #[serde(default)]
    pub instance: Option<String>,
    /// Its process ID.
    #[serde(default)]
    pub pid: Option<u32>,
    /// The engine is gone: its lock is released and its socket removed.
    pub stopped: bool,
}

/// `teapot proxy stop`: graceful shutdown of the running engine.
#[derive(Debug)]
pub struct ProxyStop;

impl Command for ProxyStop {
    type Args = ProxyStopArgs;
    type Output = ProxyStopped;
    const SPEC: CommandSpec = CommandSpec::new(
        "proxy.stop",
        "Stop the running engine gracefully and wait until it is gone",
        "proxy",
    )
    .about(
        "Asks the engine for the same graceful shutdown as SIGTERM: stop accepting, give \
         open connections the shutdown grace, drain the store writer, remove the control \
         socket, release the project. Waits up to --timeout seconds for it to be gone \
         (exit 2 if it is not). With --forward-paused, paused requests are forwarded \
         unchanged before shutdown; otherwise paused requests receive a 502. With no \
         engine running it changes nothing and succeeds.",
    )
    .mutating()
    .offline()
    .args(&[ArgHint::flag("forward_paused")])
    .examples(&[
        Example::new("Stop the engine", "teapot proxy stop"),
        Example::new("Wait at most 5 s", "teapot proxy stop --timeout 5"),
    ])
    .workflow(&[
        Example::new("See what runs", "teapot proxy status --json"),
        Example::new("Stop it", "teapot proxy stop --json")
            .output(r#"{"proxy":{"was_running":true,"stopped":true,...},"advice":[]}"#),
        Example::new(
            "Start it again with other settings",
            "teapot proxy start --detach",
        ),
    ]);
}

// ---- proxy status ---------------------------------------------------------

/// The result of `teapot proxy status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProxyStatus {
    /// Whether an engine runs for the project.
    pub running: bool,
    /// The project directory.
    pub project: String,
    /// The engine, when one runs.
    #[serde(default)]
    pub engine: Option<EngineInfo>,
    /// The engine's health snapshot (listener counters, flows, capture,
    /// store writer, index backlog, pass, policy lock, browser listeners,
    /// process): always present when `running` is true, null when it is
    /// false. Should the snapshot ever fail to serialize, it is
    /// `{"unavailable": "<why>"}`, never left out.
    #[serde(default)]
    pub health: Option<Value>,
    /// The setup listener of `proxy setup`: whether it is open, its address
    /// and when it closes; never its URL. Null when no engine runs.
    #[serde(default)]
    pub setup: Option<crate::commands::proxy_setup::SetupStatus>,
}

/// `teapot proxy status`: the engine and its health.
#[derive(Debug)]
pub struct ProxyStatusCommand;

impl Command for ProxyStatusCommand {
    type Args = NoArgs;
    type Output = ProxyStatus;
    const SPEC: CommandSpec = CommandSpec::new(
        "proxy.status",
        "Show the running engine and its health counters",
        "proxy",
    )
    .omit_empty()
    .about(
        "Text and pretty show a short summary. --json has the full record, and \
         `--fields engine,health` shows it in text, one fact per line. \
         Shows the engine running for the project (instance, starter, listener, control socket, \
         whether it is enforced and its policy locked) and its health. `engine.socks5` \
         is the SOCKS5 URL when the main listener serves it and null otherwise. Health includes connections, flows \
         by outcome, upstream and TLS counters, capture state and the store writer's queue \
         and WAL (`wal_bytes` against `wal_cap_bytes`, which is not a hard bound: a reader \
         that holds an old snapshot keeps the WAL growing until it ends, and then \
         `wal_warning` and the `wal-over-cap` advice say so), the disk budget, the full-text index backlog, the pass state, the policy lock, \
         the `ignore-hosts` pass-through report (hosts switched, findings), the \
         `teapot browser` sessions' own listeners with the browser's own requests they \
         refused, and the process. With no engine running it says so and succeeds; \
         `health` is there whenever `running` is true. `health.requests` (a pass with a \
         `requests` ceiling) shows how the engine draws units from hallpass in blocks. \
         `ledger` is the pass-wide debit total last seen by the engine. \
         `total_at_start` is the starting ceiling, and `total` can fall when the \
         engine observes a lower ceiling during a spend. \
         `in_hand` is drawn or carried units still available to hand out, included \
         in `left` (the units the engine can still hand out or draw). \
         `unused` is units a previous engine recorded that this engine \
         could not take. `spent` is the remaining ledger debit after those two counts \
         are subtracted. A refused request costs no units. `drawn` and `blocks` \
         count this engine's units and block debits. `carried` counts the units it \
         took over from an earlier engine, and `handed` counts units handed to \
         requests, less units returned. A reservation in progress can take units \
         out of `in_hand` before they count as `handed`. A clean stop records the \
         units in hand for the next engine of this project on the same pass. A crash \
         or kill -9 can lose unrecorded units, which then count as spent. \
         `health.gate.refusals` counts every request the gate refused, by code: \
         proxied, replayed, sent and resumed after an intercept edit. \
         `health.scripts` is the Lua hooks' health: `disable_after` (failures in a row that \
         disable a script), `disabled` (how many are), and per script `calls`, `errors`, \
         `limits`, `timeouts`, `busy`, `p95_us` (round trip), `consecutive_failures`, \
         `state` (`running` or `disabled`), the same per hook event, the `last_failure` \
         (hook, kind, line, escaped message) and the `t.log` lines kept and dropped, and \
         while disabled the `reason` (its failures, or the watchdog: it held a Lua thread \
         past its limits and the state was replaced without it); `lua_off` once Lua is off \
         and `host` while a stuck Lua state was replaced or Lua is off. A reload zeroes them \
         and enables every script; once Lua is off only an engine restart turns it on. \
         `health.scripts_following` lists the project scripts a person is having the engine \
         follow (`scripts trust --follow`: it loads each saved change until it stops; empty \
         otherwise), and `scripts list` says `followed` in the `note` of each. \
         `health.script_refusals` counts the scripts' sends the pass or the scope \
         refused since the engine started: `total`, the audit rows written for them \
         (`rows`; the first per script, reason and destination at once, repeats as \
         one counted row a minute), `pending` (counted, not written yet) and \
         `failed_writes`; `scripts list` has the count per script. The full text record \
         (`--fields`) is one fact per line (`health.flows.total  12`), without the empty ones.",
    )
    .facts_as_lines()
    .examples(&[
        Example::new("Show the engine", "teapot proxy status"),
        Example::new("Every health counter, one per line", "teapot proxy status --fields health"),
        Example::new("Everything, as JSON", "teapot proxy status --json"),
    ])
    .workflow(&[
        Example::new("Start the engine", "teapot proxy start --detach"),
        Example::new("Read its health", "teapot proxy status --json").output(
            r#"{"proxy":{"running":true,"engine":{...},"health":{"capture":{"state":"capturing",...},...}},"advice":[]}"#,
        ),
        Example::new(
            "Capture failed? Free space, then resume",
            "teapot proxy capture resume",
        ),
    ]);
}

// ---- proxy capture resume -------------------------------------------------

/// The result of `teapot proxy capture resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaptureResumed {
    /// The failure that was cleared, as a stable code (`budget-store`,
    /// `disk-full`, ...).
    pub cleared: String,
    /// The same, in words.
    pub cleared_text: String,
    /// When capture had failed, RFC 3339.
    pub since: String,
    /// Bytes the store uses now.
    pub store_bytes: u64,
    /// Bytes free on its filesystem now.
    pub free_bytes: u64,
    /// The last flow ID before the resume; new flows follow it.
    pub last_flow_id: u64,
}

/// `teapot proxy capture resume`: capture again after it failed.
#[derive(Debug)]
pub struct ProxyCaptureResume;

impl Command for ProxyCaptureResume {
    type Args = NoArgs;
    type Output = CaptureResumed;
    const SPEC: CommandSpec = CommandSpec::new(
        "proxy.capture.resume",
        "Capture to the store again after capture failed",
        "capture",
    )
    .needs_engine("starts the running engine's capture writer again")
    .about(
        "Once capture has failed (the disk budget was reached, the disk filled, the store \
         writer failed) the engine keeps relaying without capture until this command. It \
         runs start-up recovery, measures the disk and starts a new store writer. Refused \
         with exit 2 while the disk is still over a limit: free space or raise [budget] \
         first.",
    )
    .mutating()
    .examples(&[Example::new(
        "Resume capture",
        "teapot proxy capture resume",
    )])
    .workflow(&[
        Example::new("See why capture stopped", "teapot proxy status --json"),
        Example::new(
            "Raise the budget",
            "teapot config set budget.max-store-mib 4096",
        ),
        Example::new("Resume", "teapot proxy capture resume --json"),
    ]);
}
