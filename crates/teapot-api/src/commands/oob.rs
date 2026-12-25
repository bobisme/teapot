//! `oob status|mint|poll|show|export`: the engine binding of the
//! out-of-band interaction server (plan 9.12, notes/oob-layout.md section 5,
//! docs/oob.md). Types and declarations.
//!
//! A project names at most one server in `[oob]` of `config.toml`: the API
//! URL, its certificate pin and `secret`, the name of the session secret
//! that holds the client secret (`SESSION.NAME`; the value lives only in
//! `project.db`). The engine is the only client of the API: every command
//! here runs in the engine, which reaches the server over pinned TLS only
//! where the pass allows, and never prints, logs or records the secret.
//! `show` and `export` read the project store alone, so they also run with
//! no engine.
//!
//! `oob serve` and `oob client` are front-end commands (`teapot::oob`): they
//! run the server and manage its clients and never reach an engine.
//!
//! Handlers: `teapot-engine::commands::oob`.
//!
//! Owner: bn-a4rr.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, NoArgs, PathForm, ValueHint};

/// One check of `oob status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OobCheck {
    /// `config`, `resolve`, `connect`, `pin`, `credential`, `listener` or
    /// `delegation` (the server's NS delegation check), in the order
    /// they run.
    pub check: String,
    /// `ok`, `failed`, `warn`, `skipped` (an earlier check failed) or
    /// `not-applicable` (`delegation` on a server with no DNS listener).
    pub state: String,
    /// What was found.
    pub detail: String,
    /// What to run about a failure.
    pub fix: Option<crate::registry::CommandLine>,
}

/// One listener the server reports in `/v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OobListener {
    /// `http` (interactions) or `api`.
    pub role: String,
    /// The bound address and port.
    pub addr: String,
    /// `loopback`, `private`, `public` or `wildcard`.
    pub class: String,
    /// True while the listener accepts.
    pub bound: bool,
}

/// What `oob status` found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OobStatusReport {
    /// `oob.server`, as configured.
    pub server: Option<String>,
    /// `oob.pin`.
    pub pin: Option<String>,
    /// `oob.client`: the session secret that holds the client secret (`SESSION.NAME`), never its value.
    pub client: Option<String>,
    /// The addresses the server resolved to.
    pub addresses: Vec<String>,
    /// The address the checks used.
    pub connected: Option<String>,
    /// Each check, in order.
    pub checks: Vec<OobCheck>,
    /// The server's listeners, from `/v1/health`.
    pub listeners: Vec<OobListener>,
    /// The base of the callback URLs.
    pub public_http: Option<String>,
    /// What the server's operator should fix.
    pub warnings: Vec<String>,
    /// The server's clock (RFC 3339).
    pub server_time: Option<String>,
    /// Labels this project minted on this server.
    pub labels: u64,
    /// Interactions this project holds from them.
    pub interactions: u64,
    /// Interactions of the blind checks' labels of scans that ended
    /// that no collection has judged yet (pending ones among them):
    /// `teapot oob poll` judges them.
    #[serde(default)]
    pub undecided: u64,
}

/// `teapot oob status`.
#[derive(Debug)]
pub struct OobStatus;

impl Command for OobStatus {
    type Args = NoArgs;
    type Output = OobStatusReport;
    const SPEC: CommandSpec = CommandSpec::new(
        "oob.status",
        "Check the project's out-of-band interaction server",
        "status",
    )
    .needs_engine("reaches the out-of-band server, which only a running engine does")
    .about(
        "Checks the interaction server named in `[oob]` of config.toml, in order: the \
         configuration, the address resolves (pinned hosts first, as for any upstream), the \
         pass allows it, a TCP connection opens, the TLS certificate matches `oob.pin`, the \
         client secret is accepted, and the server's interaction listener is bound. Each \
         check is its own result with a fix; the first one that fails ends the run, and the \
         command exits 3. A destination the pass does not allow is refused (exit 4) with the \
         pass's reason: under `--enforce` this is playpen's policy, and teapot never widens \
         it. The client secret is read from project.db and never printed. Runs in the \
         engine: with none running it says so.",
    )
    .facts_as_lines()
    .omit_empty()
    .columns(&["check", "state", "detail"])
    .rows_field("checks")
    .examples(&[
        Example::new("Check the server", "teapot oob status"),
        Example::new("The same as JSON", "teapot oob status --json"),
    ])
    .workflow(&[
        Example::new("Check the server", "teapot oob status --json"),
        Example::new(
            "Mint a label for a check",
            "teapot oob mint --purpose ssrf --json",
        ),
        Example::new("Collect what arrived", "teapot oob poll --json"),
    ]);
}

/// Arguments of `teapot oob mint`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct OobMintArgs {
    /// What the label is for, at most 128 bytes. It is sent to the server
    /// and stored as data.
    #[serde(default)]
    pub purpose: Option<String>,
    /// The job it is for.
    #[serde(default)]
    pub job: Option<u64>,
    /// The check it is for (a check ID).
    #[serde(default)]
    pub check: Option<String>,
    /// The flow it is for: an ID, `@last`, `@-n` or `@sel`.
    #[serde(default)]
    pub flow: Option<String>,
    /// The insertion point it is for (a point ID).
    #[serde(default)]
    pub point: Option<String>,
}

/// A label this project minted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OobLabel {
    /// The label: 26 lowercase base32 characters.
    pub label: String,
    /// Where a target sends it: `http://<public-http>/<label>/`.
    pub callback_http: String,
    /// The label as a host under the server's domain,
    /// `http://<label>.<domain>/`; absent when the server gives none (no
    /// `--domain`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_host: Option<String>,
    /// The HTTPS callback URL, `https://<label>.<domain>/`; absent
    /// when the server gives none (no `--https`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_https: Option<String>,
    /// The DNS name `<label>.<domain>`; absent when the server
    /// gives none (no `--dns`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_dns: Option<String>,
    /// What it is for.
    pub purpose: Option<String>,
    /// The job it is for.
    pub job: Option<u64>,
    /// The check it is for.
    pub check: Option<String>,
    /// The flow it is for.
    pub flow: Option<u64>,
    /// The insertion point it is for.
    pub point: Option<String>,
    /// The API it was minted on.
    pub server: String,
    /// When the server minted it (RFC 3339, UTC).
    pub minted_at: String,
}

/// `teapot oob mint`.
#[derive(Debug)]
pub struct OobMint;

impl Command for OobMint {
    type Args = OobMintArgs;
    type Output = OobLabel;
    const SPEC: CommandSpec = CommandSpec::new(
        "oob.mint",
        "Mint an out-of-band label and its callback URL",
        "label",
    )
    .needs_engine("reaches the out-of-band server, which only a running engine does")
    .about(
        "Asks the project's interaction server for a new label (128 random bits, never \
         reused) and records it in the project with what it is for: --purpose, and the \
         --job, --check, --flow and --point it belongs to, when given. Returns the label and \
         every callback name the server gives to put in a payload: the HTTP URL, and with a \
         domain the label's host URL, the HTTPS URL and the DNS name (each absent when the \
         server has no such listener). The server binds the label to this project's \
         client, and the project keeps it, so `oob poll` collects its interactions for this \
         project only. A server at its store cap refuses with `oob-store-full` and nothing \
         is recorded. Runs in the engine; the pass decides whether the server may be \
         reached, as for `oob status`.",
    )
    .mutating()
    .omit_empty()
    .args(&[
        ArgHint::flag("purpose").value_name("TEXT"),
        ArgHint::flag("job").value_name("JOB"),
        ArgHint::flag("check").value_name("CHECK"),
        ArgHint::flag("flow").flow().value_name("FLOW"),
        ArgHint::flag("point").value_name("POINT"),
    ])
    .examples(&[
        Example::new(
            "A label for a blind SSRF probe",
            "teapot oob mint --purpose ssrf",
        ),
        Example::new(
            "A label tied to a job and a point",
            "teapot oob mint --job 3 --point p1:query:url --json",
        ),
    ])
    .workflow(&[
        Example::new("Mint a label", "teapot oob mint --purpose ssrf --json"),
        Example::new(
            "Collect its interactions",
            "teapot oob poll --label 7q3vxm2kd4hp6rt5wjc2bne4aa --json",
        ),
    ]);
}

/// Arguments of `teapot oob poll`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct OobPollArgs {
    /// Only this label's interactions (one this project minted).
    #[serde(default)]
    pub label: Option<String>,
    /// Only interactions received at or after this time (RFC 3339).
    #[serde(default)]
    pub since: Option<String>,
    /// Only interactions received before this time (RFC 3339).
    #[serde(default)]
    pub until: Option<String>,
}

/// One interaction, as the project holds it. `head` and `body` are
/// standard base64; `method`, `target` and `host` are for display, and the
/// exact bytes are in `head` and in `oob export`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each flag is its own fact about the interaction, as the server gave it"
)]
pub struct OobInteraction {
    /// The server's id (a ULID; ids sort in arrival order).
    pub id: String,
    /// The label it carried.
    pub label: String,
    /// When its first byte arrived (RFC 3339, UTC, microseconds); for a
    /// handshake row, when the server read the TLS `ClientHello`.
    pub received_at: String,
    /// `http`, `https` or `dns`.
    pub protocol: String,
    /// The sender's address and port.
    pub source: String,
    /// The listener's address and port.
    pub local: String,
    /// The method.
    pub method: String,
    /// The request target.
    pub target: String,
    /// The `Host` header, if any.
    pub host: Option<String>,
    /// The head as received, base64.
    pub head: String,
    /// The head was cut.
    pub head_truncated: bool,
    /// The body, chunk framing removed, base64.
    pub body: String,
    /// The body was cut.
    pub body_truncated: bool,
    /// Bytes in the raw export.
    pub raw_len: u64,
    /// SHA-256 of the raw export, lowercase hex (checked against the
    /// server's when it was copied).
    pub raw_sha256: String,
    /// True when the source came over TCP (HTTP, HTTPS, DNS over
    /// TCP). False for DNS over UDP: the source address is a claim anyone
    /// can forge, not proof of who sent it. Also false for a DNS row copied
    /// before teapot kept the transport. Null (`unknown` in text) when the
    /// server did not say: an older server.
    pub source_verified: Option<bool>,
    /// For `https`, the TLS server name the client sent.
    #[serde(default)]
    pub sni: Option<String>,
    /// For `dns`, the question; `method`, `target`, `head` and
    /// `body` are empty.
    #[serde(default)]
    pub dns: Option<OobDnsQuestion>,
    /// What the server noticed while matching (the path carried
    /// another label than the `Host`; a request after the handshake carried
    /// no known label).
    #[serde(default)]
    pub note: Option<String>,
    /// For `https`, a TLS handshake whose SNI carried the label,
    /// and no request followed: the request fields and the raw export are
    /// empty.
    #[serde(default)]
    pub no_request: bool,
    /// For `https`, a TLS handshake whose SNI carried the label,
    /// followed by a request whose `Host` carried no label the server
    /// minted (`host` is that `Host`). The request itself is not this
    /// project's: the server counts it as unmatched.
    #[serde(default)]
    pub request_unmatched: bool,
    /// The text fields the server cut to fit its bounds: `method`,
    /// `target`, `host`, `sni` or `note`. Each text field is the bytes the
    /// target sent with every byte outside printable ASCII, and `\` and
    /// `"`, escaped (`\xff`, `\r`); the exact bytes are in `head` and in
    /// `oob export`. Absent when none was cut.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cut: Vec<String>,
    /// True when this poll copied it; false when the project held it.
    pub new: bool,
}

/// The question of a DNS interaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OobDnsQuestion {
    /// The query name in master-file form (`\DDD` for a byte outside
    /// `!` to `~`); the exact bytes are in `oob export`.
    pub name: String,
    /// The type, as a number.
    pub qtype: u16,
    /// Its mnemonic (`A`, `AAAA`, `TYPE<n>` for the rest).
    pub type_name: String,
    /// The class, as a number (1 is `IN`).
    pub qclass: u16,
    /// `udp` or `tcp`.
    pub transport: String,
}

/// What `oob poll` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OobPolled {
    /// Interactions the server listed for this project's labels.
    pub listed: u64,
    /// Copied now.
    pub copied: u64,
    /// Held already: the same id, label, SHA-256 and length as the stored
    /// row.
    pub held: u64,
    /// Listed with an id the project holds under another label, digest or
    /// length: never copied over the stored row. Any makes the poll fail
    /// its gate (`oob-interaction-changed`, exit 3).
    pub changed: u64,
    /// The first of their ids (at most 32).
    pub changed_ids: Vec<String>,
    /// Listed under labels this project did not mint (the client is shared
    /// with another project): never copied, never shown.
    pub foreign: u64,
    /// Interactions of this server's labels that the project holds and that
    /// match, in all.
    pub matched: u64,
    /// The first of them, oldest first (at most 1000).
    pub interactions: Vec<OobInteraction>,
    /// The verdicts on the blind checks' interactions this poll
    /// judged (labels of scans that ended); absent when it judged none and
    /// marked no finding doubtful.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blind: Option<OobBlind>,
}

/// bn-283t: the most finding ids an [`OobBlind`] lists (50).
pub const BLIND_LISTED: usize = 50;

/// The verdicts on the interactions of the blind checks' labels.
///
/// Each interaction is judged once. Only one that arrived after the first
/// send that carried its label and within the scan's window, from an
/// address other than the one the server saw the mint come from, at a
/// point whose control label nothing called by the time the window closed,
/// is a finding. Until the window has closed such an interaction is
/// pending: counted and listed, never a finding, and judged by a later
/// collection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OobBlind {
    /// Interactions judged.
    pub judged: u64,
    /// Distinct findings recorded (a finding found again is merged, not
    /// counted twice), however many are listed.
    pub findings: u64,
    /// Their ids (the first 50).
    pub finding_ids: Vec<i64>,
    /// Of the findings, those recorded after their scan ended (`late` in
    /// the finding's detail).
    pub late: u64,
    /// From an excluded source (verified only): the address the server saw
    /// the mint come from (teapot's own egress, or a target on the same
    /// host or behind the same NAT), or a network of
    /// `oob.excluded-sources`. Inconclusive, never a finding
    /// (`inconclusive`).
    pub source_excluded: u64,
    /// Arrived before the first send that carried the label.
    pub before_send: u64,
    /// Arrived after the scan's window (`--oob-window`) from the
    /// first send.
    pub after_window: u64,
    /// The label was never sent.
    pub no_send: u64,
    /// The source address does not read, so it cannot be told from
    /// teapot's own.
    pub unknown_source: u64,
    /// The point's control label was called too: something on the
    /// path fetches every URL it sees, so the point cannot be decided.
    /// Inconclusive, never a finding (`inconclusive`).
    pub path_fetch: u64,
    /// Interactions of a control label (the URL sent in a
    /// parameter the target ignores).
    pub control: u64,
    /// The label has no control that was sent with every send
    /// of it (a label from an older build): it cannot be decided.
    pub no_control: u64,
    /// Interactions that would be findings, left undecided because their
    /// point's window has not closed (or this collection was filtered or
    /// cut): a later collection judges them (`inconclusive`, `pending`).
    #[serde(default)]
    pub pending: u64,
    /// The latest time (RFC 3339, the engine's clock) after which a
    /// collection can decide every `pending` interaction; absent when none
    /// is pending or no pending point has its times.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decide_after: Option<String>,
    /// At least one interaction came from teapot's own egress
    /// address: the target shares it (the same host or NAT), so the blind
    /// checks cannot decide there.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub same_egress: bool,
    /// Of `source_excluded`, those from teapot's own egress address.
    #[serde(default)]
    pub excluded_egress: u64,
    /// Of `source_excluded`, those from a network of
    /// `oob.excluded-sources`. With `excluded_egress` it makes
    /// `source_excluded`.
    #[serde(default)]
    pub excluded_listed: u64,
    /// Findings this collection marked doubtful (`doubt:
    /// control-late`): their point's control label was called after the
    /// finding was decided. They stay findings and still fail `--fail-on`.
    #[serde(default)]
    pub doubted: u64,
    /// Their ids (the first 50). Absent when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub doubted_ids: Vec<i64>,
    /// Findings this collection recorded doubtful by the identity
    /// bracket of a send that carried their label (`doubt: session-drift`,
    /// `identity-probe-failed` or `identity-unread`). They stay findings
    /// and still fail `--fail-on`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub identity_doubted: u64,
    /// Their ids (the first 50). Absent when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity_doubted_ids: Vec<i64>,
    /// A send that carried the label has no known write time (its
    /// write failed midway, or the transport does not say when it ended),
    /// so the send window has no lower bound: never a finding
    /// (`inconclusive`).
    #[serde(default)]
    pub write_unknown: u64,
    /// The points that could not be decided (the first 50), once
    /// per label and verdict.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inconclusive: Vec<OobInconclusive>,
    /// Entries past the 50 in `inconclusive`. Absent when none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub inconclusive_omitted: u64,
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
const fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// A blind check's point that could not be decided.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OobInconclusive {
    /// `source-excluded`, `path-fetch`, `no-control` or `pending`.
    pub verdict: String,
    /// The check.
    pub check: String,
    /// The endpoint: method and `scheme://host:port/template`.
    pub endpoint: String,
    /// The point's id.
    pub point: String,
    /// The label.
    pub label: String,
    /// `pending` only: when (RFC 3339, the engine's clock) a collection
    /// can decide the point: its window has closed and the server has
    /// stored every interaction of it. Absent when this collection could
    /// not decide whatever the time (filtered or cut).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decide_after: Option<String>,
}

/// `teapot oob poll`.
#[derive(Debug)]
pub struct OobPoll;

impl Command for OobPoll {
    type Args = OobPollArgs;
    type Output = OobPolled;
    const SPEC: CommandSpec = CommandSpec::new(
        "oob.poll",
        "Copy this project's out-of-band interactions into the project",
        "polled",
    )
    .needs_engine("reaches the out-of-band server, which only a running engine does")
    .null_words(&[("source_verified", "unknown")])
    .about(
        "Asks the interaction server for the interactions of this project's labels (one with \
         --label), in a window (--since inclusive, --until exclusive, RFC 3339), and copies \
         each new one into the project: its head, its body and its raw bytes byte for byte, \
         after checking their SHA-256 against the server's. It is idempotent by interaction \
         id: a second poll copies nothing new. An interaction under a label this project did \
         not mint is never copied, even when another project shares the client. Returns \
         what the project holds that matches, oldest first. The interactions of a blind \
         check's labels (`scan start` with `[oob]`) whose scan has ended are judged once \
         each: one from another address than the server saw the label minted from, after \
         the first send that carried it and within the scan's window, at a point whose \
         control label nothing called, is recorded as that check's finding, marked late \
         (`blind`); the points that cannot be decided are listed (`blind.inconclusive`). Runs in the engine; the pass decides whether the server may be reached, \
         as for `oob status`.",
    )
    .mutating()
    .omit_empty()
    .args(&[
        ArgHint::flag("label").value_name("LABEL"),
        ArgHint::flag("since").value_name("TIME"),
        ArgHint::flag("until").value_name("TIME"),
    ])
    .columns(&[
        "id",
        "label",
        "received_at",
        "protocol",
        "source",
        "source_verified",
        "method",
        "target",
        "raw_len",
        "new",
    ])
    .rows_field("interactions")
    .examples(&[
        Example::new("Collect everything new", "teapot oob poll"),
        Example::new(
            "One label in a window",
            "teapot oob poll --label 7q3vxm2kd4hp6rt5wjc2bne4aa --since 2026-12-15T10:00:00Z --json",
        ),
    ])
    .workflow(&[
        Example::new("Collect", "teapot oob poll --json"),
        Example::new("Read one", "teapot oob show 01JFZ8K3W4XQ0B6V9T2N5R7M1C --json"),
        Example::new(
            "Keep its exact bytes",
            "teapot oob export 01JFZ8K3W4XQ0B6V9T2N5R7M1C --output request.bin",
        ),
    ]);
}

/// Arguments of `teapot oob show`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct OobShowArgs {
    /// The interaction id, as `oob poll` lists it.
    pub id: String,
}

/// One interaction with its label's record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OobShown {
    /// The interaction.
    pub interaction: OobInteraction,
    /// Its label as this project minted it.
    pub label: OobLabel,
}

/// `teapot oob show`.
#[derive(Debug)]
pub struct OobShow;

impl Command for OobShow {
    type Args = OobShowArgs;
    type Output = OobShown;
    const SPEC: CommandSpec = CommandSpec::new(
        "oob.show",
        "Show one out-of-band interaction this project holds",
        "shown",
    )
    .null_words(&[("source_verified", "unknown")])
    .about(
        "Shows one interaction `oob poll` copied into the project, with its label's record \
         (purpose, job, check, flow, point, callback names). Every field the server gave is \
         kept: for HTTPS the SNI and whether a request followed the handshake (`no_request`, \
         `request_unmatched`), for DNS the question, the server's matching `note`, and \
         `source_verified`, which is false for DNS over UDP: that source address is a claim, \
         not proof, and unknown when the server did not say. Text the server cut to its bound \
         is named in `cut`. It reads the project alone: it never reaches the server, and works with \
         no engine running. An id this project does not hold is exit 1.",
    )
    .facts_as_lines()
    .args(&[ArgHint::positional("id").value_name("ID")])
    .examples(&[Example::new(
        "One interaction",
        "teapot oob show 01JFZ8K3W4XQ0B6V9T2N5R7M1C",
    )])
    .workflow(&[
        Example::new("Find the id", "teapot oob poll --json"),
        Example::new(
            "Read it",
            "teapot oob show 01JFZ8K3W4XQ0B6V9T2N5R7M1C --json",
        ),
    ]);
}

/// Arguments of `teapot oob export`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct OobExportArgs {
    /// The interaction id.
    pub id: String,
    /// The file to write the raw bytes to (mode 0600; a regular file there
    /// is replaced, only once the new one is whole). A relative path is
    /// relative to where you run teapot. Without it, the bytes are in the
    /// result as `raw` (base64).
    #[serde(default)]
    pub output: Option<String>,
}

/// What `oob export` wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OobExported {
    /// The interaction id.
    pub id: String,
    /// The file written, when `--output` was given.
    pub path: Option<String>,
    /// Bytes.
    pub bytes: u64,
    /// SHA-256 of the bytes, lowercase hex: the server's digest.
    pub sha256: String,
    /// The bytes, standard base64, when no `--output` was given.
    pub raw: Option<String>,
}

/// `teapot oob export`.
#[derive(Debug)]
pub struct OobExport;

impl Command for OobExport {
    type Args = OobExportArgs;
    type Output = OobExported;
    const SPEC: CommandSpec = CommandSpec::new(
        "oob.export",
        "Write one out-of-band interaction's raw bytes",
        "exported",
    )
    .about(
        "Writes the exact bytes the server read for one interaction (head and the bounded \
         body, chunk framing kept) to --output, mode 0600, through a temporary file and a \
         rename. The SHA-256 of what is written is checked against the digest stored at the \
         poll, which is the server's, so the file is byte-exact and digest-stable. Without \
         --output the bytes are in the result as base64 (`raw`). It reads the project \
         alone and works with no engine running. The audit log records the export.",
    )
    .mutating()
    .offline()
    .omit_empty()
    .args(&[
        ArgHint::positional("id").value_name("ID"),
        ArgHint::flag("output")
            .short('o')
            .value_name("FILE")
            .hint(ValueHint::FilePath)
            .path(PathForm::File),
    ])
    .examples(&[
        Example::new(
            "Keep the exact bytes",
            "teapot oob export 01JFZ8K3W4XQ0B6V9T2N5R7M1C --output request.bin",
        ),
        Example::new(
            "The bytes as base64 in JSON",
            "teapot oob export 01JFZ8K3W4XQ0B6V9T2N5R7M1C --json",
        ),
    ])
    .workflow(&[
        Example::new("Find the id", "teapot oob poll --json"),
        Example::new(
            "Write its bytes",
            "teapot oob export 01JFZ8K3W4XQ0B6V9T2N5R7M1C --output request.bin --json",
        ),
    ]);
}
