//! Pass-through for `ignore-hosts` and, after repeated client TLS failures, an
//! automatic switch (never for a name-restricted pass destination).
//!
//! Tunnels go through the same gate.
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
//! - **Pinned clients**: when the client of a host has rejected teapot's
//!   certificate [`AUTO_SWITCH_AFTER`] times in a row
//!   (`tls::client_failures`), *and* some client has completed a handshake
//!   with teapot's certificate for another host in this run (the evidence
//!   that the CA is installed, [`Passthrough::note_success`]), the host is
//!   switched to pass-through with a
//!   notice: the failed flow that crossed the line is tagged
//!   [`SWITCHED_TAG`] and its message says so and gives the command that
//!   keeps it, a warning is logged, and [`Passthrough::status`] lists it.
//!   The switch lasts until the engine stops. It never happens for a host
//!   any of whose admitted addresses is on a pass destination that lists
//!   names ([`crate::gate::Gate::names_restricted`]): pass-through ends the
//!   name checks of plan 9.5 (the server name and the `Host` inside the
//!   tunnel are no longer seen). For those the failed flow is tagged
//!   [`SUGGESTED_TAG`] and carries the exact `teapot config set ignore-hosts`
//!   command, and the status has the same as a finding. The restriction is
//!   asked again on every `CONNECT`, so a switched host whose addresses move
//!   onto such a destination is intercepted again. Without that evidence
//!   the rejections more likely mean the CA is not installed: nothing is
//!   switched, the flow is tagged [`SUGGESTED_TAG`] and its message and the
//!   finding (`client-does-not-trust-ca`) say `teapot ca install` (or the
//!   setup page) first, and the `ignore-hosts` command only after it.
//!   [`PassthroughStatus::client_trusts_ca`] shows the state.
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
//! - M2: an in-scope host is never switched automatically either (plan 4);
//!   scope does not exist in M1. The check goes beside the name restriction
//!   in [`Passthrough::after_failure`].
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

use asupersync::Cx;
use asupersync::io::AsyncRead;

use lru::LruCache;
use serde::Serialize;
use teapot_core::names::canonical::WireHost;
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

/// Tag on a failed handshake's flow whose host would have been switched but
/// is on a name-restricted destination: the flow carries the command.
pub const SUGGESTED_TAG: &str = "passthrough-suggested";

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

/// Hosts remembered as switched, and findings kept: bounded, so a client
/// that invents names cannot grow them.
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
    }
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
    /// `pinned-client-switched` or `pinned-client-suggested`.
    pub code: &'static str,
    /// The host.
    pub host: String,
    /// What happened.
    pub message: String,
    /// The command that makes it permanent or does it.
    pub fix: String,
    /// What to do if `fix` does not help: the `ignore-hosts` command after
    /// `teapot ca install` for a client that does not trust the CA yet.
    pub then: Option<String>,
    /// When it was last seen (RFC 3339, engine clock).
    pub at: String,
    /// Certificate rejections in a row when last seen.
    pub rejected_in_a_row: u32,
}

/// What `proxy status` shows about pass-through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PassthroughStatus {
    /// `ignore-hosts` as configured.
    pub ignore_hosts: Vec<String>,
    /// The rejections in a row that switch a host.
    pub auto_switch_after: u32,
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
    /// Switched hosts.
    switched: LruCache<WireHost, ()>,
    /// Findings by host.
    findings: LruCache<WireHost, Finding>,
}

/// The pass-through decisions of one engine (module docs).
pub struct Passthrough {
    entries: Vec<String>,
    patterns: Vec<HostPattern>,
    remembered: Mutex<Remembered>,
}

impl Default for Passthrough {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            patterns: Vec::new(),
            remembered: Mutex::new(Remembered {
                trusted_by: None,
                trusted_by_two: false,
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
    /// passed through, and why. `restricted`: some admitted address is on a
    /// destination that lists names.
    #[must_use]
    pub fn choose(&self, host: &WireHost, restricted: bool) -> Option<Reason> {
        if self.is_ignored(host) {
            return Some(Reason::Ignored);
        }
        if !restricted && self.lock().switched.get(host).is_some() {
            return Some(Reason::PinnedClient);
        }
        None
    }

    /// The command that adds `host` to `ignore-hosts`, keeping the entries
    /// the engine started with.
    #[must_use]
    pub fn ignore_command(&self, host: &WireHost) -> String {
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
        format!("teapot config set ignore-hosts '[{list}]'")
    }

    /// After a failed client handshake for a `CONNECT` to `host` (`counts`:
    /// that host's entry in `tls::client_failures`, this failure included):
    /// switches the host, or records the suggestion, once the client has
    /// rejected the certificate [`AUTO_SWITCH_AFTER`] times in a row. `None`
    /// when nothing changes.
    #[must_use]
    pub fn after_failure(
        &self,
        host: &WireHost,
        kind: FailureKind,
        counts: Option<HostFailures>,
        restricted: bool,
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
        // M2: an in-scope host is suggested, never switched (plan 4).
        let (code, tag, message, fix, then) = if !trusted {
            (
                "client-does-not-trust-ca",
                SUGGESTED_TAG,
                format!(
                    "its client rejected teapot's certificate {in_a_row} times in a row, and no \
                     client has completed a handshake with teapot's certificate in this run, so \
                     the client most likely does not trust the teapot CA: install it with \
                     `{INSTALL_CA}` (or from http://teapot.invalid/ through the proxy); only if \
                     the client pins the server's certificate, pass {shown} through: `{ignore}` \
                     (read at the next engine start)"
                ),
                INSTALL_CA.to_owned(),
                Some(ignore),
            )
        } else if restricted {
            (
                "pinned-client-suggested",
                SUGGESTED_TAG,
                format!(
                    "its client rejected teapot's certificate {in_a_row} times in a row (it may \
                     pin the server's certificate); {shown} is on a pass destination that lists \
                     names, so teapot does not pass it through by itself, because pass-through \
                     ends the name checks; to pass it through: `{ignore}` (read at the next \
                     engine start)"
                ),
                ignore,
                None,
            )
        } else {
            (
                "pinned-client-switched",
                SWITCHED_TAG,
                format!(
                    "its client rejected teapot's certificate {in_a_row} times in a row (it may \
                     pin the server's certificate), so teapot passes {shown} through without \
                     interception until the engine stops; to keep it so: `{ignore}`"
                ),
                ignore,
                None,
            )
        };
        let switch = trusted && !restricted;
        let mut remembered = self.lock();
        let first = if switch {
            remembered.switched.put(host.clone(), ()).is_none()
        } else {
            !remembered.findings.contains(host)
        };
        remembered.findings.put(
            host.clone(),
            Finding {
                code,
                host: shown,
                message: message.clone(),
                fix,
                then,
                at: stamp(now),
                rejected_in_a_row: in_a_row,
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

    const NOW: OffsetDateTime = datetime!(2030-01-01 00:00:00 UTC);

    #[test]
    fn ignored_hosts_are_chosen_restricted_or_not() {
        let p = Passthrough::from_config(&IgnoreHosts(vec![
            "pinned.example.test".to_owned(),
            "192.0.2.7".to_owned(),
        ]))
        .expect("config");
        assert_eq!(
            p.choose(&host("a.pinned.example.test"), false),
            Some(Reason::Ignored)
        );
        assert_eq!(
            p.choose(&host("pinned.example.test"), true),
            Some(Reason::Ignored)
        );
        assert_eq!(p.choose(&host("192.0.2.7"), false), Some(Reason::Ignored));
        assert_eq!(p.choose(&host("unpinned.example.test"), false), None);
        assert!(Passthrough::from_config(&IgnoreHosts(vec!["a:1".to_owned()])).is_err());
    }

    #[test]
    fn the_switch_comes_at_the_threshold_once() {
        let p = Passthrough::default();
        p.note_success(&host("other.example.test"));
        let h = host("app.example.test");
        let kind = FailureKind::CertificateRejected;
        assert_eq!(p.after_failure(&h, kind, rejected(2), false, NOW), None);
        assert_eq!(
            p.after_failure(&h, FailureKind::TimedOut, rejected(3), false, NOW),
            None,
            "only rejections count"
        );
        assert_eq!(p.choose(&h, false), None);
        let notice = p
            .after_failure(&h, kind, rejected(3), false, NOW)
            .expect("switched");
        assert_eq!(notice.tag, SWITCHED_TAG);
        assert!(
            notice
                .message
                .contains("teapot config set ignore-hosts '[\"app.example.test\"]'"),
            "{}",
            notice.message
        );
        assert_eq!(p.choose(&h, false), Some(Reason::PinnedClient));
        assert_eq!(p.choose(&h, true), None, "restricted now: intercepted");
        assert_eq!(p.after_failure(&h, kind, rejected(4), false, NOW), None);
        let status = p.status();
        assert_eq!(status.switched, ["app.example.test"]);
        assert_eq!(status.findings[0].code, "pinned-client-switched");
    }

    #[test]
    fn a_restricted_host_is_suggested_with_the_command() {
        let p =
            Passthrough::from_config(&IgnoreHosts(vec!["*.cdn.test".to_owned()])).expect("config");
        p.note_success(&host("other.example.test"));
        let h = host("192.0.2.10");
        let notice = p
            .after_failure(&h, FailureKind::CertificateRejected, rejected(5), true, NOW)
            .expect("suggested");
        assert_eq!(notice.tag, SUGGESTED_TAG);
        let fix = "teapot config set ignore-hosts '[\"*.cdn.test\", \"192.0.2.10\"]'";
        assert!(notice.message.contains(fix), "{}", notice.message);
        assert_eq!(p.choose(&h, false), None, "never switched");
        let status = p.status();
        assert_eq!(status.switched, Vec::<String>::new());
        assert_eq!(status.findings[0].fix, fix);
        assert_eq!(status.findings[0].at, "2030-01-01T00:00:00Z");
        // Every later failure carries it again.
        assert!(
            p.after_failure(&h, FailureKind::CertificateRejected, rejected(6), true, NOW)
                .is_some()
        );
    }

    #[test]
    fn without_a_trusting_client_elsewhere_nothing_is_switched() {
        let p = Passthrough::default();
        let h = host("app.example.test");
        let kind = FailureKind::CertificateRejected;
        assert!(!p.status().client_trusts_ca);
        // A success for this same host is no evidence for it.
        p.note_success(&h);
        assert!(p.status().client_trusts_ca);
        let notice = p
            .after_failure(&h, kind, rejected(3), false, NOW)
            .expect("suggested");
        assert_eq!(notice.tag, SUGGESTED_TAG);
        let ca = notice.message.find("`teapot ca install`").expect("ca");
        let ignore = notice.message.find("ignore-hosts").expect("ignore");
        assert!(ca < ignore, "the CA first: {}", notice.message);
        assert_eq!(p.choose(&h, false), None);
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
            .after_failure(&h, kind, rejected(4), false, NOW)
            .expect("switched");
        assert_eq!(notice.tag, SWITCHED_TAG);
        assert_eq!(p.choose(&h, false), Some(Reason::PinnedClient));
    }

    #[test]
    fn hello_errors_have_stable_codes() {
        assert_eq!(HelloError::NotTls.code(), "passthrough-not-tls");
        assert_eq!(HelloError::TimedOut.code(), "passthrough-no-hello");
    }
}
