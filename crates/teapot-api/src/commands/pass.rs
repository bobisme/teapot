//! `pass attach|show|detach|check` arguments and results.
//!
//! Owner: bn-2sh.
//!
//! The operator attaches a pass and teapot never writes it (plan 9.5):
//! `attach` records the path in `config.toml`, `detach` forgets it, `show`
//! says what the engine does with the pass, and `check` asks the same
//! question the gate asks of every connection, for one destination.
//!
//! `pass resume` is not here: the stop path and `resume` are M2 (bn-1ih).
//! `attach` and `detach` are in the policy lock's table by name (bn-3p1): a
//! locked engine refuses them with exit 4.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{
    ArgHint, Command, CommandSpec, Destructive, Example, NoArgs, PathForm, Redaction, ValueHint,
};

/// Arguments of `teapot pass attach`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PassAttachArgs {
    /// The pass file, such as `engagement.pass.toml`. It is read and
    /// validated, never written.
    pub file: String,
    /// Check the pass and show the change without writing `config.toml`.
    #[serde(default)]
    pub dry_run: bool,
}

/// What `pass attach` and `pass detach` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PassChange {
    /// The path now in `[pass] path`, or null after a detach.
    pub attached: Option<String>,
    /// The path before, or null if no pass was attached.
    pub previous: Option<String>,
    /// Whether `config.toml` was written (false for a dry run or no change).
    pub saved: bool,
    /// The file that was (or would be) changed.
    pub config: String,
    /// The attached pass's `id`, for an attach.
    pub id: Option<String>,
    /// Who approved it, for an attach.
    pub owner: Option<String>,
    /// End of the window, for an attach.
    pub valid_until: Option<String>,
    /// `valid`, `not-yet-valid`, `expired` or `revoked` now, for an attach.
    pub window: Option<String>,
}

/// `teapot pass attach <file>`.
#[derive(Debug)]
pub struct PassAttach;

impl Command for PassAttach {
    type Args = PassAttachArgs;
    type Output = PassChange;
    const SPEC: CommandSpec = CommandSpec::new(
        "pass.attach",
        "Attach a hallpass pass to this project",
        "attached",
    )
    .about(
        "Reads and validates the pass, then records its path in `[pass] path` of \
         config.toml; teapot never writes the pass. A pass that does not validate \
         is not attached. A running engine fixed its pass at start, so this takes \
         effect at the next start. Refused while an engine's policy is locked \
         (exit 4); stop the engine first.",
    )
    .mutating()
    .offline()
    .args(&[ArgHint::positional("file")
        .value_name("FILE")
        .hint(ValueHint::FilePath)
        .path(PathForm::File)])
    .examples(&[
        Example::new(
            "Attach the owner's pass",
            "teapot pass attach engagement.pass.toml",
        ),
        Example::new(
            "Check it without attaching",
            "teapot pass attach engagement.pass.toml --dry-run",
        ),
    ])
    .workflow(&[
        Example::new("Attach", "teapot pass attach engagement.pass.toml --json"),
        Example::new("See how teapot applies it", "teapot pass show --json"),
        Example::new(
            "Ask about one destination",
            "teapot pass check https://app.example.test",
        ),
    ]);
}

/// Arguments of `teapot pass detach`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PassDetachArgs {
    /// Show the change without writing `config.toml`.
    #[serde(default)]
    pub dry_run: bool,
}

/// `teapot pass detach`.
#[derive(Debug)]
pub struct PassDetach;

impl Command for PassDetach {
    type Args = PassDetachArgs;
    type Output = PassChange;
    const SPEC: CommandSpec = CommandSpec::new(
        "pass.detach",
        "Detach the pass from this project",
        "detached",
    )
    .about(
        "Removes `[pass] path` from config.toml; the pass file itself is left \
                 alone. Level 2: needs `--yes` when not interactive. Detaching with no \
                 pass attached changes nothing. Refused while an engine's policy is \
                 locked (exit 4); stop the engine first.",
    )
    .mutating()
    .offline()
    .destructive(Destructive::Confirm)
    .examples(&[
        Example::new("Detach (asks first at a terminal)", "teapot pass detach"),
        Example::new("Detach in a script", "teapot pass detach --yes --json"),
    ])
    .workflow(&[
        Example::new("See what is attached", "teapot pass show --json"),
        Example::new("Detach it", "teapot pass detach --yes --json"),
    ]);

    fn destructive(args: &PassDetachArgs) -> Destructive {
        if args.dry_run {
            Destructive::Reversible
        } else {
            Destructive::Confirm
        }
    }
}

/// One destination of the pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DestinationInfo {
    /// The destination's label, named in every decision.
    pub label: String,
    /// The address or network.
    pub network: String,
    /// The protocol.
    pub protocol: String,
    /// The ports.
    pub ports: String,
    /// The names the owner approved for it; empty when the owner set no name
    /// rule.
    pub names: Vec<String>,
    /// Who holds names to a rule: `pass` when the owner listed names (they
    /// bind), `scope` when the list is empty (only the operator's scope rule
    /// applies, which is weaker).
    pub name_rules: String,
}

/// One ceiling of the pass and what the ledger has recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CeilingInfo {
    /// The counter, such as `requests`.
    pub counter: String,
    /// The total the owner approved.
    pub total: u64,
    /// Units used, or null when the ledger cannot be read. For `requests`:
    /// requests teapot sent, plus anything spent on the ledger outside
    /// teapot. A refused request is never counted, and neither is a unit
    /// teapot drew in a block and did not use (see `unused`).
    pub spent: Option<u64>,
    /// Units the ceiling still allows, or null when the ledger cannot be
    /// read: the total less `spent`. For `requests` in a running engine
    /// (bn-ppz): what the ledger has left under the total the engine started
    /// with, plus units it has in hand; with no engine running, what the
    /// ledger has left plus `unused`, which the next engine starts with
    /// (bn-isq4).
    #[serde(default)]
    pub left: Option<u64>,
    /// `requests` only (bn-3akz, bn-isq4): units an engine of this project
    /// drew from hallpass in a block and never used before it stopped.
    /// hallpass spends are final (no refund), so the ledger counts them;
    /// the next engine of this project on this pass starts with them in
    /// hand. With no engine running they are part of `left`; a running
    /// engine has taken them (its `in_hand`), so this is then 0 unless the
    /// ceiling was lowered below them or the note could not be rewritten
    /// (they are then not `left`).
    #[serde(default)]
    pub unused: u64,
}

/// One destination playpen dropped packets for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DroppedDestination {
    /// The address.
    pub address: String,
    /// The protocol.
    pub protocol: String,
    /// The port.
    pub port: Option<u64>,
    /// Packets dropped.
    pub packets: u64,
}

/// playpen's last drop list, from `.teapot/playpen-report.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DropList {
    /// Packets dropped in all. Zero is the target: a drop means something got
    /// past teapot's gate.
    pub packets: u64,
    /// Where they were going.
    pub destinations: Vec<DroppedDestination>,
}

/// Whether playpen enforces the pass for the engine, and why not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EnforcementInfo {
    /// Whether the engine runs under playpen.
    pub on: bool,
    /// A stable code: `on`, `no-pass`, `not-enforceable` (playpen cannot
    /// enforce this pass: see `not_enforceable`), `not-linux`,
    /// `playpen-unavailable` (`playpen doctor` did not pass), `not-enforced`
    /// (everything needed is there, but this engine was started without it:
    /// `--no-enforce`) or `default-on` (no engine runs; the next start is
    /// enforced).
    pub code: String,
    /// The reason in words.
    pub why: String,
    /// Whether playpen can enforce this pass at all. False when a destination
    /// includes a loopback address, which playpen refuses: with enforcement
    /// on, the engine does not start (`pass-not-enforceable`, exit 4) and
    /// `--no-enforce` runs it on teapot's own gate. True with no pass.
    #[serde(default = "enforceable_default")]
    pub enforceable: bool,
    /// Why not, one line per destination playpen refuses (its label and
    /// address); empty when `enforceable`.
    #[serde(default)]
    pub not_enforceable: Vec<String>,
    /// Always false: playpen sees packets and never enforces a destination's
    /// `names`. Name rules are teapot's alone, enforced or not.
    pub playpen_enforces_names: bool,
    /// The last drop list playpen reported, or null when there is none.
    pub last_drop_list: Option<DropList>,
}

const fn enforceable_default() -> bool {
    true
}

/// The policy lock, as `proxy status` reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LockReport {
    /// Whether the policy is locked.
    pub locked: bool,
    /// Why, in words; empty when not locked.
    pub reasons: Vec<String>,
    /// What is refused while locked.
    pub refused: Vec<String>,
    /// The locked settings.
    pub locked_keys: Vec<String>,
    /// What the lock is not.
    pub note: String,
}

/// What the pass file's edits have done to the running engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NewerPass {
    /// Digest of the newer pass waiting, when a widening edit is waiting.
    pub digest: Option<String>,
    /// What a newer pass would widen: ignored until the engine is started
    /// again.
    pub widens: Vec<String>,
    /// What narrowing edits the gate has applied: in force from the next
    /// request, with no restart.
    pub narrows: Vec<String>,
}

/// What `pass show` reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PassReport {
    /// `unbound` (no pass), `bound`, `stopped` (a pass stop is latched) or
    /// `invalid` (the named pass could not be loaded: nothing is permitted).
    pub state: String,
    /// The pass file.
    pub pass_file: Option<String>,
    /// Where its path came from: `flag`, `env` or `config`.
    pub source: Option<String>,
    /// The pass `id`.
    pub id: Option<String>,
    /// The pass `name`.
    pub name: Option<String>,
    /// Who approved it.
    pub owner: Option<String>,
    /// The owner's reference.
    pub reference: Option<String>,
    /// Who runs the test.
    pub operator: Option<String>,
    /// Window start.
    pub valid_from: Option<String>,
    /// Window end.
    pub valid_until: Option<String>,
    /// `valid`, `not-yet-valid`, `expired` or `revoked`, now.
    pub window: Option<String>,
    /// Digest of the pass the engine loaded.
    pub digest: Option<String>,
    /// The destinations.
    pub destinations: Vec<DestinationInfo>,
    /// The ceilings and what is spent.
    pub ceilings: Vec<CeilingInfo>,
    /// `pass.relay` in force (`allow` or `block`; forced to `block` under
    /// enforcement).
    pub relay: String,
    /// `pass.required`.
    pub required: bool,
    /// Who holds names to a rule, in words.
    pub names: String,
    /// Why the pass stopped or could not be loaded, when it did not.
    pub stop: Option<String>,
    /// Requests the gate refused so far.
    pub refusals: u64,
    /// Relayed connections let through off-pass so far.
    pub off_pass: u64,
    /// Edits of the pass file the gate has seen (widening waiting, narrowing
    /// applied), or null when there are none.
    pub newer_pass: Option<NewerPass>,
    /// Enforcement by playpen.
    pub enforcement: EnforcementInfo,
    /// The policy lock.
    pub lock: LockReport,
    /// bn-24i0: the upstream proxy, when the listener mode (the running
    /// engine's, else the next start's) is `upstream:`; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_proxy: Option<UpstreamProxyInfo>,
}

/// bn-24i0: the upstream proxy as the gate sees it, and what is still
/// checked behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UpstreamProxyInfo {
    /// `http://host:port` (never credentials).
    pub proxy: String,
    /// Where its addresses came from: `literal`, `pinned` or `system`.
    pub resolved_by: String,
    /// Each of the proxy's addresses and the gate's answer: with a pass
    /// attached the proxy's own address must be permitted like any
    /// destination.
    pub addresses: Vec<AddressVerdict>,
    /// Whether the engine can use it: some address is permitted and none is
    /// teapot's own listener. When false the engine does not start in this
    /// mode (exit 4).
    pub usable: bool,
    /// Whether `TEAPOT_UPSTREAM_PROXY_AUTH` is set in this process's
    /// environment (the value is never shown).
    pub credentials: bool,
    /// What teapot still checks behind the proxy, in words.
    pub checked: String,
    /// What playpen (and teapot) can no longer see, in words.
    pub not_checked: String,
}

/// `teapot pass show`.
#[derive(Debug)]
pub struct PassShow;

impl Command for PassShow {
    type Args = NoArgs;
    type Output = PassReport;
    const SPEC: CommandSpec = CommandSpec::new(
        "pass.show",
        "Show the attached pass and how teapot applies it",
        "pass",
    )
    .about(
        "Prints what `hallpass status` prints (owner, reference, window, destinations, \
         counters) and how teapot applies it: the relay policy, the policy lock, \
         whether playpen enforces the pass (and why not), the last playpen drop list, \
         and who holds names to a rule. When playpen cannot enforce the pass at all \
         (a destination includes a loopback address), that comes first: \
         `enforcement.enforceable` is false with the reasons, and a start with \
         enforcement on is refused (`pass-not-enforceable`, exit 4) until it is \
         given `--no-enforce`. playpen does not enforce a destination's \
         `names`; name rules are teapot's alone. When the pass file was edited so \
         that it would widen what the engine allows, says a newer pass is waiting and \
         what would change at the next start. Each ceiling has `spent` (units \
         used: requests teapot sent, never a refused one), `left` (what the \
         ceiling still allows; `spent + left` is the total) and, for `requests`, \
         `unused`: the engine draws units from hallpass in blocks and hallpass \
         spends are final, so units an engine drew and never used stay in the \
         ledger. A clean stop notes them in the project, and the next engine of \
         this project on this pass starts with them in hand and draws from \
         hallpass only when they run out: with no engine running they are part of \
         `left`, in a running engine `unused` is 0. An engine killed without a \
         clean stop (kill -9, a crash) notes nothing: the units it had in hand are \
         lost and show as spent (a block is at most a tenth of what is left, so \
         under a ceiling of 20 units are drawn one at a time). The ledger is the \
         pass's, not the project's: its spent count includes other projects' draws \
         on the same pass and units an engine holds unused, so it is not what one \
         send or run cost; what one `requests send --ref REF` was charged is in \
         `teapot requests lookup REF` (`accounting`). In upstream mode \
         (`--mode upstream:http://host:port`), `upstream_proxy` says that a proxy is in \
         use, whether the pass permits the proxy's own address (it must, like any \
         destination), and what playpen sees: only the proxy, not where it forwards; \
         teapot still checks every target by name and address and asks the proxy for \
         the checked address. Read-only; works with no engine running.",
    )
    .examples(&[
        Example::new("The pass and how it is applied", "teapot pass show"),
        Example::new("The same as JSON", "teapot pass show --json"),
    ])
    .workflow(&[
        Example::new("Attach a pass", "teapot pass attach engagement.pass.toml"),
        Example::new("Check how it is applied", "teapot pass show --json"),
        Example::new(
            "Ask about a destination",
            "teapot pass check app.example.test:443",
        ),
    ]);
}

/// Arguments of `teapot pass check`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PassCheckArgs {
    /// A URL (`https://app.example.test/login`) or `HOST:PORT`
    /// (`192.0.2.10:443`, `[2001:db8::1]:8443`).
    pub target: String,
}

/// What the gate says about one resolved address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AddressVerdict {
    /// The address and port asked about.
    pub address: String,
    /// Whether the gate would let a connection to it through.
    pub allowed: bool,
    /// The pass destination that allows it, when one does.
    pub destination: Option<String>,
    /// The refusal code (hallpass's, verbatim), when it is refused.
    pub code: Option<String>,
    /// The refusal in words, with the address, the rule and the fix.
    pub message: Option<String>,
}

/// The answer of `pass check` when the destination is allowed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PassVerdict {
    /// The target as given.
    pub target: String,
    /// The host in the canonical form the gate asks with: lower case, no
    /// trailing dot, internationalized names in `xn--` form.
    pub host: String,
    /// The port.
    pub port: u16,
    /// Where the addresses came from: `literal`, `pinned` or `system`.
    pub resolved_by: String,
    /// Each address, in the order the connector tries them.
    pub addresses: Vec<AddressVerdict>,
    /// How a connection is treated: `allowed` by a pass destination, or
    /// `unbound` when no pass is attached.
    pub verdict: String,
    /// Whether playpen can enforce the pass at all (as in `pass show`'s
    /// `enforcement.enforceable`): false when a destination includes a
    /// loopback address. True with no pass.
    #[serde(default = "enforceable_default")]
    pub enforceable: bool,
    /// Why not, one line per destination playpen refuses; empty when
    /// `enforceable`.
    #[serde(default)]
    pub not_enforceable: Vec<String>,
    /// bn-24i0: in upstream mode, the proxy the connection would go through
    /// (asked for the first allowed address with `CONNECT`); absent
    /// otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_proxy: Option<UpstreamProxyInfo>,
}

/// `teapot pass check <url|host:port>`.
#[derive(Debug)]
pub struct PassCheck;

impl Command for PassCheck {
    type Args = PassCheckArgs;
    type Output = PassVerdict;
    const SPEC: CommandSpec = CommandSpec::new(
        "pass.check",
        "Ask whether the pass would allow a destination",
        "check",
    )
    .about(
        "Resolves the host as the connector does (pinned names first, then the system \
         resolver), then asks the gate's own decision for each address with the port \
         and the canonical name. Allowed when at least one address is allowed, as the \
         connector would connect. When every address is refused it exits 4 with the \
         address, hallpass's refusal code and message verbatim, and the fix. Upper \
         case, a trailing dot and internationalized spellings are read as the gate \
         reads them. Says first when playpen cannot enforce the pass at all \
         (`enforceable` false, with the reasons). In upstream mode the proxy's own \
         address is checked too (`via_proxy`): when the pass permits none of it, the \
         answer is exit 4 (`upstream-proxy-not-permitted`), as the engine start would be. \
         Sends no traffic and spends nothing.",
    )
    .args(&[ArgHint::positional("target")
        .redact(Redaction::Url)
        .value_name("URL|HOST:PORT")
        .hint(ValueHint::Url)])
    .examples(&[
        Example::new("A URL", "teapot pass check https://app.example.test/login"),
        Example::new("A host and port", "teapot pass check app.example.test:8443"),
        Example::new("An address", "teapot pass check 192.0.2.10:443 --json"),
    ])
    .workflow(&[
        Example::new("Ask", "teapot pass check https://app.example.test --json"),
        Example::new(
            "If the name does not resolve, pin it",
            "teapot hosts add app.example.test=192.0.2.10",
        ),
        Example::new("Ask again", "teapot pass check https://app.example.test"),
    ]);
}
