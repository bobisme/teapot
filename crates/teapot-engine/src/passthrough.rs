//! Pass-through for `ignore-hosts`, and an opt-in switch for pinned clients.
//!
//! The switch follows repeated client TLS failures, only when the operator
//! turned on `proxy.auto-passthrough`, and never for an in-scope host or a
//! name-restricted pass destination. Tunnels go through the same gate.
//!
//! # What passes through (plan 3.1, 4 "Pinned clients", 6.3 step 3)
//!
//! [`Passthrough::choose`] is asked by `crate::connect` once the `CONNECT`
//! was admitted by the gate and answered `200`, before the tunnel is peeked
//! and before any certificate is minted. A host it names is relayed as a raw
//! tunnel through the connector's gate ([`crate::connect::TunnelDial`]), its
//! first bytes (the codec's leftover) included: no handshake on teapot's
//! side, no leaf. Off name-restricted destinations nothing inside is looked
//! at (no peek). It is recorded as a
//! `passthrough` flow with the TCP summary (bytes each way), start and end
//! from the engine's clock, the tag naming why ([`Reason::tag`]) and the tag
//! naming how the tunnel ended ([`end_tag`]). Its content is never recorded.
//!
//! - **`ignore-hosts`** (`teapot_store::config::ignore`): an entry matches the
//!   canonical `CONNECT` host by the filter language's `host:` rules (a name
//!   and its subdomains, a glob, an exact address). The operator's choice:
//!   it applies wherever the gate admitted the `CONNECT`, also on a
//!   destination that lists names (screened, below), where the plan gives
//!   exactly this command as the way to pass a pinned client through.
//! - **Pinned clients** (only with `proxy.auto-passthrough` on; it is off by
//!   default, below): when the client of a host has rejected teapot's
//!   certificate [`AUTO_SWITCH_AFTER`] times in a row
//!   (`tls::client_failures`), *and* some client has completed a handshake
//!   with teapot's certificate for another host in this run (the evidence
//!   that the CA is installed, [`Passthrough::note_success`]), the host is
//!   switched to pass-through with a
//!   notice: the failed flow that crossed the line is tagged
//!   [`SWITCHED_TAG`] and its message says so and gives the command that
//!   keeps it, a warning is logged, and [`Passthrough::status`] lists it.
//!   The switch lasts until the engine stops or the host comes into scope.
//!   It never happens for a host that is held ([`Hold`]):
//!   - **in scope** (`teapot_core::scope::Scope::covers_host`, the gate's
//!     scope snapshot, the host question every other host check asks): the
//!     host is the engagement target, and a switch would end capture, rules,
//!     intercept and passive checks on it without anyone deciding so;
//!   - **on a name-restricted destination**: any of its admitted addresses
//!     is on a pass destination that lists names
//!     ([`crate::gate::Gate::names_restricted`]): pass-through ends the name
//!     checks of plan 9.5 (the server name and the `Host` inside the tunnel
//!     are no longer seen).
//!
//!   For those the failed flow is tagged [`SUGGESTED_TAG`] and carries the
//!   exact `teapot config set ignore-hosts` command, and the status has the
//!   same as a finding (`pinned-client-in-scope` or
//!   `pinned-client-suggested`). Both holds are asked again on every
//!   `CONNECT`, so a switched host whose addresses move onto such a
//!   destination is intercepted again; when they move off it, it is passed
//!   through again and its finding turns back to `pinned-client-switched`,
//!   so the switch is told anew. A switched host that comes into scope
//!   is no longer switched at all ([`Passthrough::rescope`] when `scope add`
//!   puts the new scope in force, which tells the operator in its advice, or
//!   [`Passthrough::choose`] at its next `CONNECT`): its finding turns to
//!   `pinned-client-in-scope`, saying it was passed through, that it is
//!   intercepted again, and the command that passes it through for good.
//!   Without that evidence
//!   the rejections more likely mean the CA is not installed: nothing is
//!   switched, the flow is tagged [`SUGGESTED_TAG`] and its message and the
//!   finding (`client-does-not-trust-ca`) say `teapot ca install` (or the
//!   setup page) first, and the `ignore-hosts` command only after it.
//!   [`PassthroughStatus::client_trusts_ca`] shows the state.
//!
//!   **Off by default** (bn-zir9). A switch relays the tunnel raw, and the
//!   encrypted `Host` (or HTTP/2 `:authority`) inside it is never seen: a
//!   client can open `CONNECT` to a switched host, name that host in its
//!   server name (or name nothing, for an address), and ask a shared server
//!   for an in-scope name inside. That is domain fronting, and for
//!   `ignore-hosts` the operator accepted it by writing the entry. A switch
//!   made by teapot itself has no such approval, so it happens only when the
//!   operator turns on `proxy.auto-passthrough`
//!   ([`Passthrough::with_auto_passthrough`]), the same kind of choice.
//!   Off, a host that would have been switched stays intercepted: the failed
//!   flow is tagged [`SUGGESTED_TAG`], and its finding
//!   ([`AUTO_OFF_CODE`]) gives the `ignore-hosts` command for the host and
//!   names the setting. A switch finding names the setting that allowed it
//!   ([`Finding::allowed_by`]), and [`PassthroughStatus::auto_passthrough`]
//!   shows it.
//!
//!   Switches and findings are bounded ([`MAX_REMEMBERED`] hosts each), and
//!   no host is switched without its finding: advice and the TUI read the
//!   findings only, so a switch whose finding is gone would be passed
//!   through raw with no warning. When the bound evicts a switched host's
//!   finding, that switch ends too, and the host is intercepted again from
//!   its next `CONNECT` (a later rejection switches it anew, with a new
//!   generation and a new warning). Each use of a switch also makes its
//!   finding recent, so a host in use is not the one evicted.
//!
//! # A switch holds for its own server name only (bn-zir9)
//!
//! A switch is decided for the `CONNECT` host, but a client chooses its TLS
//! server name freely. So every `CONNECT` to a switched host has its
//! `ClientHello` read first ([`read_hello`], as below), whatever the
//! destination. The tunnel is relayed raw only when the server name is
//! absent or is the switched host itself (canonical), that host is out of
//! scope, and the gate's names check with that server name passes. Any
//! other hello is intercepted like any tunnel: an in-scope name is then
//! captured as usual, and a name that disagrees with the `CONNECT` host is
//! refused by the interception path's own check. Bytes that are no
//! `ClientHello` are refused and closed, never relayed. The raw flow
//! records the server name (`client_tls.sni`), and the host's finding
//! records the last hello seen and whether it was relayed
//! ([`Finding::last_hello`]).
//!
//! # Name-restricted destinations: the `ClientHello` is screened
//!
//! An ignored or switched tunnel to an address on a destination that lists
//! names is not opened blind. `crate::connect` reads the `ClientHello` with
//! [`read_hello`] (rustls `server::Acceptor`, which only parses: teapot
//! answers nothing and keeps no TLS state), within the header timeout and
//! [`MAX_HELLO`], and puts its server name through the gate exactly as the
//! intercepting path does (it joins the wire names: a disagreement with the
//! `CONNECT`'s `Host`, or a name the destination does not list, is refused
//! with the gate's code). Bytes that are not a TLS `ClientHello`, or no
//! complete hello in time, are refused too ([`HelloError`]). A refusal closes
//! the tunnel, is recorded with [`PASSTHROUGH_REFUSED_TAG`], and nothing is
//! dialled. An accepted hello's bytes are replayed to the server unchanged.
//!
//! Residual: the `Host` header inside the TLS cannot be seen, so a client
//! could still send a listed server name and another tenant's `Host`
//! (domain fronting). That is so for any TLS teapot does not inspect; an
//! operator who adds a host on such a destination to `ignore-hosts` accepts
//! it. A hello with no server name is checked with the `CONNECT` names only.
//!
//! An ignore entry never widens the pass: the `CONNECT` was admitted (request
//! check and every address) before this is asked, and the tunnel's dial is
//! checked again by the connector. A refused `CONNECT` gets the gate's `403`
//! whatever the list says.
//!
//! Plain HTTP sent to the proxy for an ignored host is not a tunnel: plan 6.3
//! puts `ignore-hosts` in the `CONNECT` path only, so such requests are
//! proxied and recorded as usual. Plain HTTP *inside* an ignored host's
//! tunnel is relayed untouched with the rest of the tunnel.
//!
//! # Seams
//!
//! - The threshold is not in the plan; three rejections in a row is this
//!   bone's choice ([`AUTO_SWITCH_AFTER`]).
//! - `crate::connect` builds the [`Hold`] on every `CONNECT` and again after
//!   a failed handshake, from the gate (names) and its scope snapshot.
//! - `scope add|remove|clear` calls [`Passthrough::rescope`] after the new
//!   scope is in force; `proxy status` and `flows list` advise each switched
//!   host, and the TUI shows each new finding as a toast (bn-zir9).
//! - The engine builds this from `[ignore-hosts]` at start
//!   ([`Passthrough::from_config`]) and hands it to
//!   `tls::intercept::Interception::with_passthrough`; `proxy status`
//!   (bn-6vy) shows [`Passthrough::status`].
//!
//! Owner: bn-1v0.

use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use teapot_api::registry::{ArgClass, CommandLine};

use asupersync::Cx;
use asupersync::io::AsyncRead;

use lru::LruCache;
use serde::Serialize;
use teapot_api::registry::{Advice, AdviceLevel};
use teapot_core::names::canonical::WireHost;
use teapot_core::scope::Scope;
use teapot_store::config::ignore::{HostPattern, IgnoreError, IgnoreHosts};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::stream::read_some;
use crate::tls::client_failures::HostFailures;
use crate::tls::intercept::FailureKind;
use crate::tunnel::TunnelEnd;

/// Tag on the flow of a tunnel passed through for `ignore-hosts`.
pub const IGNORED_TAG: &str = "ignored";

/// Tag on the flow of a tunnel passed through because the host was switched
/// automatically (its client pins).
pub const PINNED_CLIENT_TAG: &str = "pinned-client";

/// Tag on the failed handshake's flow that switched its host to
/// pass-through.
pub const SWITCHED_TAG: &str = "passthrough-switched";

/// Tag on a failed handshake's flow whose host is not switched: the flow
/// carries the command.
///
/// The host is held ([`Hold`]: in scope or on a name-restricted
/// destination), or its client may not trust the CA.
pub const SUGGESTED_TAG: &str = "passthrough-suggested";

/// Finding code: the host was switched to pass-through.
pub const SWITCHED_CODE: &str = "pinned-client-switched";

/// Finding code: the host is in scope, so it is not switched (or its switch
/// ended when it came into scope); the fix is the `ignore-hosts` command.
pub const IN_SCOPE_CODE: &str = "pinned-client-in-scope";

/// Finding code: the host is on a name-restricted destination, so it is not
/// switched; the fix is the `ignore-hosts` command.
pub const RESTRICTED_CODE: &str = "pinned-client-suggested";

/// Finding code: the host would have been switched, but
/// `proxy.auto-passthrough` is off, so it stays intercepted; the fix is the
/// `ignore-hosts` command.
pub const AUTO_OFF_CODE: &str = "pinned-client-not-switched";

/// The setting that allows automatic switches.
pub const AUTO_PASSTHROUGH_KEY: &str = "proxy.auto-passthrough";

/// The command that turns automatic switches on.
const AUTO_PASSTHROUGH_ON: &str = "teapot config set proxy.auto-passthrough true";

/// What every switch message says about its limit.
const SWITCH_LIMIT: &str = "proxy.auto-passthrough is on, so teapot switched it by itself; the \
     encrypted Host inside the tunnel is not seen, so a client can reach an in-scope name through \
     it, uncaptured";

/// Finding code: no client has shown that it trusts the CA; the fix is
/// `teapot ca install`.
pub const NO_TRUST_CODE: &str = "client-does-not-trust-ca";

/// Tag on the flow of a pass-through tunnel refused because its `ClientHello`
/// was missing, not TLS, or named a host the gate refuses.
pub const PASSTHROUGH_REFUSED_TAG: &str = "passthrough-refused";

/// The command that installs the CA.
const INSTALL_CA: &str = "teapot ca install";

/// Largest `ClientHello` read before a tunnel on a name-restricted
/// destination: a hello is a few kilobytes, post-quantum key shares
/// included.
pub const MAX_HELLO: usize = 64 * 1024;

/// Certificate rejections in a row after which a host is switched (or the
/// command suggested).
pub const AUTO_SWITCH_AFTER: u32 = 3;

/// Findings [`Passthrough::advice`] spells out one by one.
pub const ADVISED: usize = 5;

/// Hosts remembered as switched, and findings kept: bounded, so a client
/// that invents names cannot grow them. A switch ends with its finding
/// (module docs).
const MAX_REMEMBERED: NonZeroUsize = match NonZeroUsize::new(1024) {
    Some(n) => n,
    None => NonZeroUsize::MIN,
};

/// Why a tunnel is passed through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    /// The host matches `ignore-hosts`.
    Ignored,
    /// The host was switched after its client kept rejecting the
    /// certificate.
    PinnedClient,
}

impl Reason {
    /// The tag on the tunnel's flow.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Ignored => IGNORED_TAG,
            Self::PinnedClient => PINNED_CLIENT_TAG,
        }
    }
}

/// The tag that says how a passed-through tunnel ended.
#[must_use]
pub const fn end_tag(end: TunnelEnd) -> &'static str {
    match end {
        TunnelEnd::Closed => "tunnel-closed",
        TunnelEnd::IdleTimeout => "tunnel-idle-timeout",
        TunnelEnd::ClientFailed(_) => "tunnel-client-failed",
        TunnelEnd::ServerFailed(_) => "tunnel-server-failed",
        TunnelEnd::Cancelled => "tunnel-cancelled",
        // bn-2iq: the gate's reason (`pass-window-ended`, ...).
        TunnelEnd::Revoked(reason) => reason.tag(),
        TunnelEnd::SandboxGate => crate::browser::gate::SANDBOX_UNVERIFIED,
    }
}

/// What keeps a host from being switched automatically (module docs). Asked
/// again on every `CONNECT`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hold {
    /// Some admitted address is on a pass destination that lists names.
    pub restricted: bool,
    /// Scope covers the host (`Scope::covers_host`).
    pub in_scope: bool,
}

/// What a failed handshake's flow gets after [`Passthrough::after_failure`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// [`SWITCHED_TAG`] or [`SUGGESTED_TAG`].
    pub tag: &'static str,
    /// One line for people, with the command.
    pub message: String,
}

/// One entry of [`PassthroughStatus::findings`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// [`SWITCHED_CODE`], [`IN_SCOPE_CODE`], [`RESTRICTED_CODE`],
    /// [`AUTO_OFF_CODE`] or [`NO_TRUST_CODE`].
    pub code: &'static str,
    /// The host.
    pub host: String,
    /// What happened.
    pub message: String,
    /// The command that makes it permanent or does it.
    pub fix: CommandLine,
    /// What to do if `fix` does not help: the `ignore-hosts` command after
    /// `teapot ca install` for a client that does not trust the CA yet.
    pub then: Option<String>,
    /// When it was last seen (RFC 3339, engine clock).
    pub at: String,
    /// Certificate rejections in a row when last seen.
    pub rejected_in_a_row: u32,
    /// Which instance of the finding this is: a number from one counter
    /// that grows with each new state of a host (a new switch, a switch
    /// renewed after it was forgotten or ended, a new code). A failure that
    /// only refreshes the same state keeps it. A UI tells each new
    /// `(host, generation)` once.
    pub generation: u64,
    /// The last `ClientHello` seen on a `CONNECT` to the host while it was
    /// switched (bn-zir9), or `None`.
    pub last_hello: Option<HelloSeen>,
    /// The setting that allowed a switch ([`AUTO_PASSTHROUGH_KEY`]) on a
    /// [`SWITCHED_CODE`] finding; `None` on the others.
    pub allowed_by: Option<&'static str>,
}

/// A `ClientHello` read on a `CONNECT` to a switched host, before deciding
/// whether to relay it raw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HelloSeen {
    /// Its server name (SNI), as the client sent it; `None` without one.
    pub server_name: Option<String>,
    /// Relayed raw: the name was absent or the switched host's own, out of
    /// scope, and the gate's names check passed. `false`: intercepted (or
    /// closed) instead.
    pub passed_through: bool,
    /// When (RFC 3339, engine clock).
    pub at: String,
}

/// What `proxy status` shows about pass-through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PassthroughStatus {
    /// `ignore-hosts` as configured.
    pub ignore_hosts: Vec<String>,
    /// The rejections in a row that switch a host.
    pub auto_switch_after: u32,
    /// `proxy.auto-passthrough`: hosts are switched by themselves only when
    /// it is on.
    pub auto_passthrough: bool,
    /// Some client completed a handshake with teapot's certificate in this
    /// run. Until one has, for a host other than the rejecting one, nothing
    /// is switched: the rejections more likely mean the CA is not
    /// installed.
    pub client_trusts_ca: bool,
    /// Hosts switched since the engine started.
    pub switched: Vec<String>,
    /// Switches and suggestions, most recent first.
    pub findings: Vec<Finding>,
}

struct Remembered {
    /// The first host whose client completed a handshake with teapot's
    /// certificate in this run, and whether another host's did too.
    trusted_by: Option<WireHost>,
    trusted_by_two: bool,
    /// Switched hosts. Each has a finding ([`Remembered::put_finding`]).
    switched: LruCache<WireHost, ()>,
    /// Findings by host. Written only through [`Remembered::put_finding`].
    findings: LruCache<WireHost, Finding>,
    /// The last [`Finding::generation`] given.
    generation: u64,
}

impl Remembered {
    /// The generation for `host`'s finding with `code`: its current one
    /// when it has that code already and the state is not `renewed`, else
    /// the next.
    fn generation_for(&mut self, host: &WireHost, code: &str, renewed: bool) -> u64 {
        match self.findings.peek(host) {
            Some(f) if f.code == code && !renewed => f.generation,
            _ => {
                self.generation += 1;
                self.generation
            }
        }
    }

    /// Records `host`'s finding. When the bound evicts another host's
    /// finding for it, that host's switch ends too: no switch without its
    /// finding, because advice and the TUI read only the findings, and a
    /// switch nobody is warned about would pass the host through raw
    /// unseen. The host is intercepted again from its next `CONNECT`.
    fn put_finding(&mut self, host: &WireHost, finding: Finding) {
        if let Some((evicted, old)) = self.findings.push(host.clone(), finding)
            && evicted != *host
            && self.switched.pop(&evicted).is_some()
        {
            tracing::warn!(
                code = SWITCHED_CODE,
                "{}: more than {MAX_REMEMBERED} hosts have pass-through findings, so teapot \
                 forgets this one and ends its switch: it intercepts {} again from its next \
                 connection",
                old.host,
                old.host
            );
        }
        self.check_switches();
    }

    /// True when `host` is switched. Using the switch makes its finding
    /// recent as well, so the bound does not evict the finding (and end the
    /// switch) of a host in use before the findings of idle ones.
    fn use_switch(&mut self, host: &WireHost) -> bool {
        if self.switched.get(host).is_none() {
            return false;
        }
        if self.findings.get(host).is_none() {
            // Cannot happen (`put_finding`); fail closed all the same.
            self.switched.pop(host);
            return false;
        }
        true
    }

    /// Every switched host has its finding.
    fn check_switches(&self) {
        debug_assert!(
            self.switched
                .iter()
                .all(|(h, ())| self.findings.contains(h)),
            "a switched host has no finding"
        );
    }
}

/// The pass-through decisions of one engine (module docs).
pub struct Passthrough {
    entries: Vec<String>,
    patterns: Vec<HostPattern>,
    /// `proxy.auto-passthrough`.
    auto: bool,
    remembered: Mutex<Remembered>,
}

impl Default for Passthrough {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            patterns: Vec::new(),
            auto: false,
            remembered: Mutex::new(Remembered {
                trusted_by: None,
                trusted_by_two: false,
                generation: 0,
                switched: LruCache::new(MAX_REMEMBERED),
                findings: LruCache::new(MAX_REMEMBERED),
            }),
        }
    }
}

impl fmt::Debug for Passthrough {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Passthrough")
            .field("ignore_hosts", &self.entries)
            .field("auto_passthrough", &self.auto)
            .field("switched", &self.lock().switched.len())
            .finish_non_exhaustive()
    }
}

/// How a host is written in an `ignore-hosts` entry and in messages.
fn entry_for(host: &WireHost) -> Option<String> {
    match host {
        WireHost::Name(name) => Some(name.as_str().to_owned()),
        WireHost::Address(ip) => Some(IpAddr::to_canonical(ip).to_string()),
        _ => None,
    }
}

fn stamp(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).unwrap_or_default()
}

impl Passthrough {
    /// From `[ignore-hosts]`.
    ///
    /// # Errors
    ///
    /// The first bad entry (the section's own check, so engine start refuses
    /// what `config set` refuses).
    pub fn from_config(section: &IgnoreHosts) -> Result<Self, IgnoreError> {
        Ok(Self {
            entries: section.0.clone(),
            patterns: section.patterns()?,
            ..Self::default()
        })
    }

    /// With `proxy.auto-passthrough` (module docs): `on` lets a pinned
    /// client's host be switched by itself. Off by default.
    #[must_use]
    pub const fn with_auto_passthrough(mut self, on: bool) -> Self {
        self.auto = on;
        self
    }

    fn lock(&self) -> MutexGuard<'_, Remembered> {
        // Plain map updates: a poisoned lock leaves nothing inconsistent.
        self.remembered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// True when `host` matches `ignore-hosts`.
    #[must_use]
    pub fn is_ignored(&self, host: &WireHost) -> bool {
        self.patterns.iter().any(|p| p.matches(host))
    }

    /// Whether a `CONNECT` to `host`, already admitted by the gate, is
    /// passed through, and why. `hold`: what keeps the host from a switch,
    /// asked for this `CONNECT`. A switched host now in scope is switched no
    /// longer ([`Passthrough::rescope`]); `now` stamps that finding.
    #[must_use]
    pub fn choose(&self, host: &WireHost, hold: Hold, now: OffsetDateTime) -> Option<Reason> {
        if self.is_ignored(host) {
            return Some(Reason::Ignored);
        }
        if hold.in_scope {
            // Scope changed since the switch (a `scope add` already ended
            // it; this covers any other way the scope came to cover it).
            let _ = self.end_switch(host, now);
            return None;
        }
        if hold.restricted || !self.auto {
            return None;
        }
        if !self.lock().use_switch(host) {
            return None;
        }
        self.resume_switch(host, now);
        Some(Reason::PinnedClient)
    }

    /// A switched host is passed through again after a `CONNECT` that held
    /// it (its addresses were on a name-restricted destination, and a failure
    /// there turned its finding to a suggestion): its finding says it is
    /// switched again, so `proxy status` and the TUI tell the switch anew.
    fn resume_switch(&self, host: &WireHost, now: OffsetDateTime) {
        let current = |r: &Remembered| r.findings.peek(host).map(|f| f.code);
        if current(&self.lock()) == Some(SWITCHED_CODE) {
            return;
        }
        let Some(shown) = entry_for(host) else {
            return;
        };
        let ignore = self.ignore_command(host);
        let mut remembered = self.lock();
        if current(&remembered) == Some(SWITCHED_CODE) || remembered.switched.peek(host).is_none() {
            return;
        }
        let in_a_row = remembered
            .findings
            .peek(host)
            .map_or(0, |f| f.rejected_in_a_row);
        let message = format!(
            "its client rejected teapot's certificate {in_a_row} times in a row (it may pin the \
             server's certificate), so teapot passes {shown} through without interception again \
             until the engine stops ({SWITCH_LIMIT}); to keep it so: `{ignore}`"
        );
        let generation = remembered.generation_for(host, SWITCHED_CODE, true);
        remembered.put_finding(
            host,
            Finding {
                code: SWITCHED_CODE,
                host: shown,
                message: message.clone(),
                fix: ignore,
                then: None,
                at: stamp(now),
                rejected_in_a_row: in_a_row,
                generation,
                last_hello: None,
                allowed_by: Some(AUTO_PASSTHROUGH_KEY),
            },
        );
        drop(remembered);
        tracing::warn!(code = SWITCHED_CODE, "{message}");
    }

    /// Ends the switch of every switched host `scope` covers: each is
    /// intercepted again from its next `CONNECT`. Returns their findings
    /// (code [`IN_SCOPE_CODE`]: what happened, and the command that passes
    /// the host through for good), for the command that changed the scope to
    /// show.
    pub fn rescope(&self, scope: &Scope, now: OffsetDateTime) -> Vec<Finding> {
        let covered: Vec<WireHost> = self
            .lock()
            .switched
            .iter()
            .filter(|(h, ())| scope.covers_host(h))
            .map(|(h, ())| h.clone())
            .collect();
        covered
            .iter()
            .filter_map(|h| self.end_switch(h, now))
            .collect()
    }

    /// Ends `host`'s switch, if it is switched: its finding says so. `None`
    /// when it was not switched.
    fn end_switch(&self, host: &WireHost, now: OffsetDateTime) -> Option<Finding> {
        let shown = entry_for(host)?;
        let ignore = self.ignore_command(host);
        let mut remembered = self.lock();
        remembered.switched.pop(host)?;
        let rejected_in_a_row = remembered
            .findings
            .peek(host)
            .map_or(0, |f| f.rejected_in_a_row);
        let message = format!(
            "its client rejected teapot's certificate, so teapot passed {shown} through without \
             interception; {shown} is in scope now, so teapot intercepts it again from its next \
             connection; to pass it through: `{ignore}` (read at the next engine start)"
        );
        let generation = remembered.generation_for(host, IN_SCOPE_CODE, true);
        let finding = Finding {
            code: IN_SCOPE_CODE,
            host: shown,
            message: message.clone(),
            fix: ignore,
            then: None,
            at: stamp(now),
            rejected_in_a_row,
            generation,
            last_hello: None,
            allowed_by: None,
        };
        remembered.put_finding(host, finding.clone());
        drop(remembered);
        tracing::warn!(code = IN_SCOPE_CODE, "{message}");
        Some(finding)
    }

    /// The command that adds `host` to `ignore-hosts`, keeping the entries
    /// the engine started with.
    #[must_use]
    pub fn ignore_command(&self, host: &WireHost) -> CommandLine {
        let mut entries: Vec<String> = self.entries.clone();
        if let Some(entry) = entry_for(host)
            && !entries.contains(&entry)
        {
            entries.push(entry);
        }
        // Every entry passed the section's check (or is a canonical host),
        // so none holds a quote or a space.
        let list = entries
            .iter()
            .map(|e| format!("\"{e}\""))
            .collect::<Vec<_>>()
            .join(", ");
        CommandLine::with_classed(
            "teapot config set ignore-hosts {}",
            &[(ArgClass::Filter, &format!("[{list}]"))],
        )
    }

    /// After a failed client handshake for a `CONNECT` to `host` (`counts`:
    /// that host's entry in `tls::client_failures`, this failure included):
    /// switches the host, or records the suggestion, once the client has
    /// rejected the certificate [`AUTO_SWITCH_AFTER`] times in a row. A held
    /// host ([`Hold`]) is never switched, and no host is with
    /// `proxy.auto-passthrough` off: it gets the suggestion. `None` when
    /// nothing changes.
    #[must_use]
    pub fn after_failure(
        &self,
        host: &WireHost,
        kind: FailureKind,
        counts: Option<HostFailures>,
        hold: Hold,
        now: OffsetDateTime,
    ) -> Option<Notice> {
        let in_a_row = counts.map_or(0, |c| c.rejected_in_a_row);
        if kind != FailureKind::CertificateRejected || in_a_row < AUTO_SWITCH_AFTER {
            return None;
        }
        let shown = entry_for(host)?;
        let ignore = self.ignore_command(host);
        let trusted = {
            let r = self.lock();
            r.trusted_by_two || r.trusted_by.as_ref().is_some_and(|h| h != host)
        };
        let Judged {
            code,
            tag,
            message,
            fix,
            then,
        } = judge(trusted, hold, self.auto, in_a_row, &shown, ignore);
        let switch = code == SWITCHED_CODE;
        let mut remembered = self.lock();
        let first = if switch {
            remembered.switched.put(host.clone(), ()).is_none()
        } else {
            !remembered.findings.contains(host)
        };
        // A switch newly made (also one the bound had forgotten) is a new
        // instance even when the finding still says switched.
        let generation = remembered.generation_for(host, code, switch && first);
        remembered.put_finding(
            host,
            Finding {
                code,
                host: shown,
                message: message.clone(),
                fix,
                then,
                at: stamp(now),
                rejected_in_a_row: in_a_row,
                generation,
                last_hello: None,
                allowed_by: (code == SWITCHED_CODE).then_some(AUTO_PASSTHROUGH_KEY),
            },
        );
        drop(remembered);
        if first {
            tracing::warn!(code, "{message}");
        }
        if switch && !first {
            // Already switched by a concurrent connection's failure.
            return None;
        }
        Some(Notice { tag, message })
    }

    /// Records the `ClientHello` read on a `CONNECT` to the switched `host`
    /// (bn-zir9: `crate::connect` reads it on every use of a switch): its
    /// server name, and whether the tunnel was relayed raw. Shown in the
    /// host's finding, and makes that finding recent (a used switch).
    pub fn note_hello(
        &self,
        host: &WireHost,
        server_name: Option<&str>,
        passed_through: bool,
        now: OffsetDateTime,
    ) {
        if let Some(finding) = self.lock().findings.get_mut(host) {
            finding.last_hello = Some(HelloSeen {
                server_name: server_name.map(str::to_owned),
                passed_through,
                at: stamp(now),
            });
        }
    }

    /// Advice for the findings whose code is in `codes`, most recent first:
    /// one entry each (the host, what happened, the command), at most
    /// [`ADVISED`], then how many more `proxy status` lists.
    #[must_use]
    pub fn advice(&self, codes: &[&str]) -> Vec<Advice> {
        let findings: Vec<Finding> = self
            .lock()
            .findings
            .iter()
            .map(|(_, f)| f)
            .filter(|f| codes.contains(&f.code))
            .cloned()
            .collect();
        let mut advice: Vec<Advice> = findings
            .iter()
            .take(ADVISED)
            .map(|f| {
                Advice::new(
                    AdviceLevel::Warn,
                    f.code,
                    format!("{}: {}", f.host, f.message),
                )
                .with_command(f.fix.clone())
            })
            .collect();
        if findings.len() > ADVISED {
            advice.push(
                Advice::new(
                    AdviceLevel::Warn,
                    "passthrough-more",
                    format!(
                        "and {} more pass-through findings",
                        findings.len() - ADVISED
                    ),
                )
                .with_command("teapot proxy status --fields health"),
            );
        }
        advice
    }

    /// Notes a completed client handshake for `host`: some client trusts
    /// the CA, so another host's rejections point at pinning.
    pub fn note_success(&self, host: &WireHost) {
        let mut remembered = self.lock();
        match &remembered.trusted_by {
            None => remembered.trusted_by = Some(host.clone()),
            Some(first) if first != host => remembered.trusted_by_two = true,
            Some(_) => {}
        }
    }

    /// The report for `proxy status`.
    #[must_use]
    pub fn status(&self) -> PassthroughStatus {
        let remembered = self.lock();
        PassthroughStatus {
            ignore_hosts: self.entries.clone(),
            auto_switch_after: AUTO_SWITCH_AFTER,
            auto_passthrough: self.auto,
            client_trusts_ca: remembered.trusted_by.is_some(),
            switched: remembered
                .switched
                .iter()
                .filter_map(|(h, ())| entry_for(h))
                .collect(),
            findings: remembered.findings.iter().map(|(_, f)| f.clone()).collect(),
        }
    }
}

/// What a failure past the threshold makes of a host.
struct Judged {
    code: &'static str,
    tag: &'static str,
    message: String,
    fix: CommandLine,
    then: Option<String>,
}

/// The finding for a host whose client rejected teapot's certificate
/// `in_a_row` times: `trusted`, some other client trusts the CA; `auto`,
/// `proxy.auto-passthrough`. Only [`SWITCHED_CODE`] switches.
fn judge(
    trusted: bool,
    hold: Hold,
    auto: bool,
    in_a_row: u32,
    shown: &str,
    ignore: CommandLine,
) -> Judged {
    // Plan 4: an in-scope host, or one on a name-restricted destination,
    // is suggested, never switched.
    let (code, tag, message, fix, then) = if !trusted {
        (
            NO_TRUST_CODE,
            SUGGESTED_TAG,
            format!(
                "its client rejected teapot's certificate {in_a_row} times in a row, and no \
                 client has completed a handshake with teapot's certificate in this run, so \
                 the client most likely does not trust the teapot CA: install it with \
                 `{INSTALL_CA}` (or from http://teapot.invalid/ through the proxy); if it does \
                 trust it, check the date on the client and on this machine; only if \
                 the client pins the server's certificate, pass {shown} through: `{ignore}` \
                 (read at the next engine start)"
            ),
            CommandLine::fixed(INSTALL_CA),
            Some(ignore.as_str().to_owned()),
        )
    } else if hold.in_scope {
        (
            IN_SCOPE_CODE,
            SUGGESTED_TAG,
            format!(
                "its client rejected teapot's certificate {in_a_row} times in a row (it may \
                 pin the server's certificate, or its clock or this machine's is days off); {shown} is in scope, so teapot keeps \
                 intercepting it and does not pass it through by itself; to pass it through \
                 (its traffic is then not captured, checked or intercepted): `{ignore}` \
                 (read at the next engine start)"
            ),
            ignore,
            None,
        )
    } else if hold.restricted {
        (
            RESTRICTED_CODE,
            SUGGESTED_TAG,
            format!(
                "its client rejected teapot's certificate {in_a_row} times in a row (it may \
                 pin the server's certificate, or its clock or this machine's is days off); {shown} is on a pass destination that lists \
                 names, so teapot does not pass it through by itself, because pass-through \
                 ends the name checks; to pass it through: `{ignore}` (read at the next \
                 engine start)"
            ),
            ignore,
            None,
        )
    } else if !auto {
        (
            AUTO_OFF_CODE,
            SUGGESTED_TAG,
            format!(
                "its client rejected teapot's certificate {in_a_row} times in a row (it may \
                 pin the server's certificate, or its clock or this machine's is days off); teapot keeps intercepting {shown}, because \
                 {AUTO_PASSTHROUGH_KEY} is off; to pass it through: `{ignore}` (read at the \
                 next engine start). `{AUTO_PASSTHROUGH_ON}` passes such hosts through by \
                 themselves, but the encrypted Host inside the tunnel is then not seen, so a \
                 client can reach an in-scope name through them, uncaptured"
            ),
            ignore,
            None,
        )
    } else {
        (
            SWITCHED_CODE,
            SWITCHED_TAG,
            format!(
                "its client rejected teapot's certificate {in_a_row} times in a row (it may \
                 pin the server's certificate, or its clock or this machine's is days off), so teapot passes {shown} through without \
                 interception until the engine stops ({SWITCH_LIMIT}); to keep it so: \
                 `{ignore}`"
            ),
            ignore,
            None,
        )
    };
    Judged {
        code,
        tag,
        message,
        fix,
        then,
    }
}

/// Why a pass-through tunnel on a name-restricted destination was refused
/// before its `ClientHello` could be checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HelloError {
    /// The first bytes are not a TLS handshake, or the hello is malformed.
    #[error(
        "the tunnel does not start with a TLS ClientHello, so its server name cannot be checked \
         against the pass destination's names"
    )]
    NotTls,
    /// No complete hello within the header timeout.
    #[error("no complete TLS ClientHello arrived in time, so its server name cannot be checked")]
    TimedOut,
    /// The client closed first.
    #[error("the client closed the tunnel before its ClientHello was complete")]
    Closed,
    /// Over [`MAX_HELLO`].
    #[error("the ClientHello is larger than {MAX_HELLO} bytes")]
    TooLarge,
    /// The task was cancelled.
    #[error("cancelled")]
    Cancelled,
}

impl HelloError {
    /// Stable code for the route, logs and JSON.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotTls => "passthrough-not-tls",
            Self::TimedOut => "passthrough-no-hello",
            Self::Closed => "passthrough-closed",
            Self::TooLarge => "passthrough-hello-too-large",
            Self::Cancelled => "cancelled",
        }
    }
}

/// A `ClientHello` read without answering it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// Every byte read (`first` included), to replay to the server.
    pub bytes: Vec<u8>,
    /// The server name it asks for.
    pub server_name: Option<String>,
}

/// Reads a TLS `ClientHello` from `first`, then `stream`, within `limit`.
///
/// rustls's `server::Acceptor` parses it and only reads: nothing is written
/// to the client and no TLS state is kept. Hostile input: bounded by
/// [`MAX_HELLO`] and the timeout.
///
/// # Errors
///
/// [`HelloError`].
pub async fn read_hello<S: AsyncRead + Unpin>(
    cx: &Cx,
    limit: Duration,
    stream: &mut S,
    first: Vec<u8>,
) -> Result<Hello, HelloError> {
    let since = cx.now();
    let mut acceptor = rustls::server::Acceptor::default();
    let mut bytes: Vec<u8> = Vec::new();
    let mut pending = first;
    let mut chunk = vec![0_u8; 4096];
    loop {
        if !pending.is_empty() {
            if bytes.is_empty() && pending[0] != 0x16 {
                return Err(HelloError::NotTls);
            }
            if bytes.len() + pending.len() > MAX_HELLO {
                return Err(HelloError::TooLarge);
            }
            let mut rd: &[u8] = &pending;
            while !rd.is_empty() {
                match acceptor.read_tls(&mut rd) {
                    Ok(0) | Err(_) => return Err(HelloError::NotTls),
                    Ok(_) => {}
                }
            }
            bytes.append(&mut pending);
            match acceptor.accept() {
                Ok(Some(accepted)) => {
                    let server_name = accepted.client_hello().server_name().map(str::to_owned);
                    return Ok(Hello { bytes, server_name });
                }
                Ok(None) => {}
                Err(_) => return Err(HelloError::NotTls),
            }
        }
        let elapsed = Duration::from_nanos(cx.now().duration_since(since));
        let Some(remaining) = limit.checked_sub(elapsed).filter(|d| !d.is_zero()) else {
            return Err(HelloError::TimedOut);
        };
        match asupersync::time::timeout(cx.now(), remaining, read_some(stream, &mut chunk)).await {
            Err(_) if cx.is_cancel_requested() => return Err(HelloError::Cancelled),
            Err(_) => return Err(HelloError::TimedOut),
            Ok(Ok(0) | Err(_)) => return Err(HelloError::Closed),
            Ok(Ok(n)) => pending.extend_from_slice(&chunk[..n]),
        }
    }
}

#[cfg(test)]
mod tests {
    use teapot_core::names::canonical::canonicalize_authority;
    use time::macros::datetime;

    use super::*;

    fn host(s: &str) -> WireHost {
        canonicalize_authority(s.as_bytes()).expect("host")
    }

    fn rejected(n: u32) -> Option<HostFailures> {
        Some(HostFailures {
            rejected_in_a_row: n,
            failures: u64::from(n),
            ..HostFailures::default()
        })
    }

    /// Automatic switches on (`proxy.auto-passthrough`); every test of a
    /// switch uses it, the holds included, so a hold is shown to hold even
    /// then.
    fn auto_on() -> Passthrough {
        Passthrough::default().with_auto_passthrough(true)
    }

    const NOW: OffsetDateTime = datetime!(2030-01-01 00:00:00 UTC);

    const OPEN: Hold = Hold {
        restricted: false,
        in_scope: false,
    };
    const RESTRICTED: Hold = Hold {
        restricted: true,
        in_scope: false,
    };
    const IN_SCOPE: Hold = Hold {
        restricted: false,
        in_scope: true,
    };

    #[test]
    fn ignored_hosts_are_chosen_restricted_or_not() {
        let p = Passthrough::from_config(&IgnoreHosts(vec![
            "pinned.example.test".to_owned(),
            "192.0.2.7".to_owned(),
        ]))
        .expect("config");
        assert_eq!(
            p.choose(&host("a.pinned.example.test"), OPEN, NOW),
            Some(Reason::Ignored)
        );
        assert_eq!(
            p.choose(&host("pinned.example.test"), RESTRICTED, NOW),
            Some(Reason::Ignored)
        );
        assert_eq!(
            p.choose(&host("192.0.2.7"), OPEN, NOW),
            Some(Reason::Ignored)
        );
        assert_eq!(p.choose(&host("unpinned.example.test"), OPEN, NOW), None);
        assert!(Passthrough::from_config(&IgnoreHosts(vec!["a:1".to_owned()])).is_err());
    }

    #[test]
    fn the_switch_comes_at_the_threshold_once() {
        let p = auto_on();
        p.note_success(&host("other.example.test"));
        let h = host("app.example.test");
        let kind = FailureKind::CertificateRejected;
        assert_eq!(p.after_failure(&h, kind, rejected(2), OPEN, NOW), None);
        assert_eq!(
            p.after_failure(&h, FailureKind::TimedOut, rejected(3), OPEN, NOW),
            None,
            "only rejections count"
        );
        assert_eq!(p.choose(&h, OPEN, NOW), None);
        let notice = p
            .after_failure(&h, kind, rejected(3), OPEN, NOW)
            .expect("switched");
        assert_eq!(notice.tag, SWITCHED_TAG);
        assert!(
            notice
                .message
                .contains("teapot config set ignore-hosts '[\"app.example.test\"]'"),
            "{}",
            notice.message
        );
        assert_eq!(p.choose(&h, OPEN, NOW), Some(Reason::PinnedClient));
        assert_eq!(
            p.choose(&h, RESTRICTED, NOW),
            None,
            "restricted now: intercepted"
        );
        assert_eq!(p.after_failure(&h, kind, rejected(4), OPEN, NOW), None);
        let status = p.status();
        assert_eq!(status.switched, ["app.example.test"]);
        assert_eq!(status.findings[0].code, "pinned-client-switched");
    }

    #[test]
    fn by_default_a_pinned_client_is_not_switched_and_gets_the_command() {
        for p in [
            Passthrough::default(),
            Passthrough::from_config(&IgnoreHosts(Vec::new())).expect("config"),
        ] {
            assert!(!p.status().auto_passthrough, "off by default");
            p.note_success(&host("other.example.test"));
            let h = host("app.example.test");
            let kind = FailureKind::CertificateRejected;
            let notice = p
                .after_failure(&h, kind, rejected(3), OPEN, NOW)
                .expect("suggested");
            assert_eq!(notice.tag, SUGGESTED_TAG);
            let fix = "teapot config set ignore-hosts '[\"app.example.test\"]'";
            assert!(notice.message.contains(fix), "{}", notice.message);
            assert!(
                notice.message.contains("proxy.auto-passthrough is off"),
                "{}",
                notice.message
            );
            assert_eq!(p.choose(&h, OPEN, NOW), None, "still intercepted");
            let status = p.status();
            assert_eq!(status.switched, Vec::<String>::new());
            let finding = &status.findings[0];
            assert_eq!(finding.code, AUTO_OFF_CODE);
            assert_eq!(finding.fix, fix);
            assert_eq!(finding.allowed_by, None);
            // Every later failure carries it again; still never switched.
            assert!(
                p.after_failure(&h, kind, rejected(4), OPEN, NOW)
                    .is_some_and(|n| n.tag == SUGGESTED_TAG)
            );
            assert_eq!(p.choose(&h, OPEN, NOW), None);
            let advice = p.advice(&[AUTO_OFF_CODE]);
            assert_eq!(advice.len(), 1);
            assert_eq!(advice[0].command.as_deref(), Some(fix));
            assert!(
                advice[0]
                    .message
                    .contains("teapot config set proxy.auto-passthrough true"),
                "{}",
                advice[0].message
            );
        }
    }

    #[test]
    fn a_switch_names_the_setting_that_allowed_it_and_its_limit() {
        let p = auto_on();
        assert!(p.status().auto_passthrough);
        p.note_success(&host("other.example.test"));
        let h = host("app.example.test");
        let notice = p
            .after_failure(&h, FailureKind::CertificateRejected, rejected(3), OPEN, NOW)
            .expect("switched");
        assert_eq!(notice.tag, SWITCHED_TAG);
        assert!(notice.message.contains("clock"), "{}", notice.message);
        assert!(
            notice.message.contains("proxy.auto-passthrough is on")
                && notice.message.contains("in-scope name"),
            "{}",
            notice.message
        );
        let finding = &p.status().findings[0];
        assert_eq!(finding.code, SWITCHED_CODE);
        assert_eq!(finding.allowed_by, Some("proxy.auto-passthrough"));
    }

    #[test]
    fn a_restricted_host_is_suggested_with_the_command() {
        let p = Passthrough::from_config(&IgnoreHosts(vec!["*.cdn.test".to_owned()]))
            .expect("config")
            .with_auto_passthrough(true);
        p.note_success(&host("other.example.test"));
        let h = host("192.0.2.10");
        let notice = p
            .after_failure(
                &h,
                FailureKind::CertificateRejected,
                rejected(5),
                RESTRICTED,
                NOW,
            )
            .expect("suggested");
        assert_eq!(notice.tag, SUGGESTED_TAG);
        let fix = "teapot config set ignore-hosts '[\"*.cdn.test\", \"192.0.2.10\"]'";
        assert!(notice.message.contains(fix), "{}", notice.message);
        assert_eq!(p.choose(&h, OPEN, NOW), None, "never switched");
        let status = p.status();
        assert_eq!(status.switched, Vec::<String>::new());
        assert_eq!(status.findings[0].fix, fix);
        assert_eq!(status.findings[0].at, "2030-01-01T00:00:00Z");
        // Every later failure carries it again.
        assert!(
            p.after_failure(
                &h,
                FailureKind::CertificateRejected,
                rejected(6),
                RESTRICTED,
                NOW
            )
            .is_some()
        );
    }

    #[test]
    fn without_a_trusting_client_elsewhere_nothing_is_switched() {
        let p = auto_on();
        let h = host("app.example.test");
        let kind = FailureKind::CertificateRejected;
        assert!(!p.status().client_trusts_ca);
        // A success for this same host is no evidence for it.
        p.note_success(&h);
        assert!(p.status().client_trusts_ca);
        let notice = p
            .after_failure(&h, kind, rejected(3), OPEN, NOW)
            .expect("suggested");
        assert_eq!(notice.tag, SUGGESTED_TAG);
        let ca = notice.message.find("`teapot ca install`").expect("ca");
        let ignore = notice.message.find("ignore-hosts").expect("ignore");
        assert!(ca < ignore, "the CA first: {}", notice.message);
        assert_eq!(p.choose(&h, OPEN, NOW), None);
        let finding = &p.status().findings[0];
        assert_eq!(finding.code, "client-does-not-trust-ca");
        assert_eq!(finding.fix, "teapot ca install");
        assert_eq!(
            finding.then.as_deref(),
            Some("teapot config set ignore-hosts '[\"app.example.test\"]'")
        );
        // Another host's client trusts the CA: now the run switches it.
        p.note_success(&host("other.example.test"));
        let notice = p
            .after_failure(&h, kind, rejected(4), OPEN, NOW)
            .expect("switched");
        assert_eq!(notice.tag, SWITCHED_TAG);
        assert_eq!(p.choose(&h, OPEN, NOW), Some(Reason::PinnedClient));
    }

    #[test]
    fn an_in_scope_host_is_suggested_never_switched() {
        let p = auto_on();
        p.note_success(&host("other.example.test"));
        let h = host("app.example.test");
        let kind = FailureKind::CertificateRejected;
        let notice = p
            .after_failure(&h, kind, rejected(3), IN_SCOPE, NOW)
            .expect("suggested");
        assert_eq!(notice.tag, SUGGESTED_TAG);
        let fix = "teapot config set ignore-hosts '[\"app.example.test\"]'";
        assert!(notice.message.contains("is in scope"), "{}", notice.message);
        assert!(notice.message.contains(fix), "{}", notice.message);
        assert_eq!(p.choose(&h, IN_SCOPE, NOW), None);
        assert_eq!(p.choose(&h, OPEN, NOW), None, "nothing was switched");
        let status = p.status();
        assert_eq!(status.switched, Vec::<String>::new());
        assert_eq!(status.findings[0].code, IN_SCOPE_CODE);
        assert_eq!(status.findings[0].fix, fix);
        // Every later failure carries it again.
        assert!(
            p.after_failure(&h, kind, rejected(4), IN_SCOPE, NOW)
                .is_some()
        );
    }

    fn scope_of(hosts: &[&str]) -> Scope {
        Scope::from_entries(
            hosts
                .iter()
                .map(|h| teapot_core::scope::ScopeEntry::parse(h).expect("entry"))
                .collect(),
        )
        .expect("scope")
    }

    #[test]
    fn a_switched_host_that_comes_into_scope_is_switched_no_longer() {
        let p = auto_on();
        p.note_success(&host("other.example.test"));
        let kind = FailureKind::CertificateRejected;
        let (app, cdn) = (host("app.example.test"), host("cdn.example.test"));
        for h in [&app, &cdn] {
            let notice = p
                .after_failure(h, kind, rejected(3), OPEN, NOW)
                .expect("switched");
            assert_eq!(notice.tag, SWITCHED_TAG);
        }
        let later = datetime!(2030-01-01 01:00:00 UTC);
        let ended = p.rescope(&scope_of(&["app.example.test"]), later);
        assert_eq!(ended.len(), 1, "{ended:?}");
        let finding = &ended[0];
        assert_eq!(finding.code, IN_SCOPE_CODE);
        assert_eq!(finding.host, "app.example.test");
        assert_eq!(finding.at, "2030-01-01T01:00:00Z");
        assert_eq!(finding.rejected_in_a_row, 3);
        assert!(
            finding.message.contains("intercepts it again"),
            "{}",
            finding.message
        );
        assert_eq!(
            finding.fix,
            "teapot config set ignore-hosts '[\"app.example.test\"]'"
        );
        // Intercepted again, even once out of scope; the other stays.
        assert_eq!(p.choose(&app, OPEN, NOW), None);
        assert_eq!(p.choose(&cdn, OPEN, NOW), Some(Reason::PinnedClient));
        assert_eq!(p.status().switched, ["cdn.example.test"]);
        // A second rescope has nothing left to end.
        assert_eq!(
            p.rescope(&scope_of(&["app.example.test"]), later),
            Vec::new()
        );

        // The scope came to cover cdn some other way: its next CONNECT
        // ends the switch all the same.
        assert_eq!(p.choose(&cdn, IN_SCOPE, later), None);
        let status = p.status();
        assert_eq!(status.switched, Vec::<String>::new());
        assert!(
            status.findings.iter().all(|f| f.code == IN_SCOPE_CODE),
            "{:?}",
            status.findings
        );
    }

    #[test]
    fn a_switch_held_by_a_restricted_destination_is_told_again_when_it_resumes() {
        let p = auto_on();
        p.note_success(&host("other.example.test"));
        let h = host("app.example.test");
        let kind = FailureKind::CertificateRejected;
        p.after_failure(&h, kind, rejected(3), OPEN, NOW)
            .expect("switched");
        // Its addresses moved onto a destination that lists names: held,
        // and a failure there turns the finding to a suggestion.
        assert_eq!(p.choose(&h, RESTRICTED, NOW), None);
        p.after_failure(&h, kind, rejected(4), RESTRICTED, NOW)
            .expect("suggested");
        assert_eq!(p.status().findings[0].code, RESTRICTED_CODE);
        // Off it again: passed through, and the finding says so.
        let later = datetime!(2030-01-01 02:00:00 UTC);
        assert_eq!(p.choose(&h, OPEN, later), Some(Reason::PinnedClient));
        let finding = &p.status().findings[0];
        assert_eq!(finding.code, SWITCHED_CODE);
        assert_eq!(finding.at, "2030-01-01T02:00:00Z");
        assert!(finding.message.contains("again"), "{}", finding.message);
    }

    #[test]
    fn a_switch_the_bound_forgot_is_a_new_generation_when_it_comes_back() {
        let p = auto_on();
        p.note_success(&host("other.example.test"));
        let kind = FailureKind::CertificateRejected;
        let h = host("app.example.test");
        p.after_failure(&h, kind, rejected(3), OPEN, NOW)
            .expect("switched");
        let first = p.status().findings[0].generation;
        // A later failure that only refreshes the state keeps it.
        let held = host("held.example.test");
        p.after_failure(&held, kind, rejected(3), IN_SCOPE, NOW)
            .expect("suggested");
        let held_first = p.status().findings[0].generation;
        p.after_failure(&held, kind, rejected(4), IN_SCOPE, NOW)
            .expect("suggested again");
        assert_eq!(p.status().findings[0].generation, held_first);
        // The bound evicts `h`: more hosts switch than it keeps.
        for n in 0..MAX_REMEMBERED.get() {
            let other = host(&format!("h{n}.example.test"));
            p.after_failure(&other, kind, rejected(3), OPEN, NOW)
                .expect("switched");
        }
        assert!(
            !p.status().switched.contains(&"app.example.test".to_owned()),
            "evicted"
        );
        // Its client rejects again: switched anew, with a new generation.
        let notice = p
            .after_failure(&h, kind, rejected(4), OPEN, NOW)
            .expect("switched again");
        assert_eq!(notice.tag, SWITCHED_TAG);
        let finding = p
            .status()
            .findings
            .into_iter()
            .find(|f| f.host == "app.example.test")
            .expect("finding");
        assert_eq!(finding.code, SWITCHED_CODE);
        assert!(
            finding.generation > first,
            "{} > {first}",
            finding.generation
        );
    }

    /// `shown` is warned about: its finding says it is switched, and the
    /// advice `proxy status` and `flows list` give names it.
    fn warned(p: &Passthrough, shown: &str) -> bool {
        p.status()
            .findings
            .iter()
            .any(|f| f.host == shown && f.code == SWITCHED_CODE)
            && p.advice(&[SWITCHED_CODE])
                .iter()
                .any(|a| a.message.starts_with(&format!("{shown}: ")))
    }

    /// No host is switched without its finding.
    fn assert_every_switch_has_its_finding(p: &Passthrough) {
        let status = p.status();
        for shown in &status.switched {
            assert!(
                status.findings.iter().any(|f| &f.host == shown),
                "{shown} is switched with no finding"
            );
        }
    }

    #[test]
    fn a_switch_in_use_stays_warned_while_held_hosts_fill_the_findings() {
        let p = auto_on();
        p.note_success(&host("other.example.test"));
        let kind = FailureKind::CertificateRejected;
        let h = host("app.example.test");
        p.after_failure(&h, kind, rejected(3), OPEN, NOW)
            .expect("switched");
        // The client keeps the switch in use while more held hosts than the
        // bound keeps cross the threshold: findings with no switch.
        for n in 0..MAX_REMEMBERED.get() + 8 {
            assert_eq!(p.choose(&h, OPEN, NOW), Some(Reason::PinnedClient));
            p.note_hello(&h, Some("app.example.test"), true, NOW);
            let held = host(&format!("held{n}.example.test"));
            p.after_failure(&held, kind, rejected(3), RESTRICTED, NOW)
                .expect("suggested");
            // Between two uses: still switched, so still warned.
            let remembered = p.lock();
            assert!(remembered.switched.contains(&h), "after {n} held hosts");
            assert!(
                remembered
                    .findings
                    .peek(&h)
                    .is_some_and(|f| f.code == SWITCHED_CODE),
                "switched but unwarned after {n} held hosts"
            );
            drop(remembered);
        }
        assert_every_switch_has_its_finding(&p);
        assert_eq!(p.choose(&h, OPEN, NOW), Some(Reason::PinnedClient));
        assert!(warned(&p, "app.example.test"), "still raw, still warned");
    }

    #[test]
    fn a_switch_whose_finding_the_bound_evicts_ends() {
        let p = auto_on();
        p.note_success(&host("other.example.test"));
        let kind = FailureKind::CertificateRejected;
        let h = host("app.example.test");
        p.after_failure(&h, kind, rejected(3), OPEN, NOW)
            .expect("switched");
        let first = p.status().findings[0].generation;
        // Idle while held hosts fill the findings: its finding is evicted,
        // and its switch with it.
        for n in 0..MAX_REMEMBERED.get() {
            let held = host(&format!("held{n}.example.test"));
            p.after_failure(&held, kind, rejected(3), IN_SCOPE, NOW)
                .expect("suggested");
        }
        assert_every_switch_has_its_finding(&p);
        let status = p.status();
        assert!(
            !status.findings.iter().any(|f| f.host == "app.example.test"),
            "evicted"
        );
        assert_eq!(status.switched, Vec::<String>::new(), "never unwarned");
        assert_eq!(p.choose(&h, OPEN, NOW), None, "intercepted again");
        // Its client rejects again: switched anew, told anew.
        let notice = p
            .after_failure(&h, kind, rejected(4), OPEN, NOW)
            .expect("switched again");
        assert_eq!(notice.tag, SWITCHED_TAG);
        assert_eq!(p.choose(&h, OPEN, NOW), Some(Reason::PinnedClient));
        assert!(warned(&p, "app.example.test"));
        let finding = &p.status().findings[0];
        assert!(
            finding.generation > first,
            "{} > {first}",
            finding.generation
        );
        assert_every_switch_has_its_finding(&p);
    }

    #[test]
    fn hello_errors_have_stable_codes() {
        assert_eq!(HelloError::NotTls.code(), "passthrough-not-tls");
        assert_eq!(HelloError::TimedOut.code(), "passthrough-no-hello");
    }
}
