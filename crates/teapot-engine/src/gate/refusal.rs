//! Refusal text naming address, rule and fix, for every refusal code (wildcard
//! arm for codes added later).
//!
//! A [`Refusal`] is a typed value: the proxy loop (bn-2g9,
//! `relay/local_reply.rs`) turns it into the local 403, a job into its stop
//! record, a command into exit 4 with [`Refusal::code`] as the stable
//! `reason`. Nothing here picks an exit code or writes a response.
//!
//! - hallpass's own refusals keep hallpass's code (`RefusalCode::as_str`) and
//!   message verbatim; teapot adds the address, the name asked about and the
//!   fixing step ([`hallpass_fix`]).
//! - teapot's own codes cover what hallpass does not judge: a wire name that
//!   cannot be read (`name-unreadable`), names that disagree
//!   (`host-headers-disagree`, `host-disagrees`), a name written other than
//!   in canonical form on a destination that lists names
//!   (`name-not-canonical`, bn-nto), a request line that cannot
//!   be read, no pass where one is required (`pass-required`), and a pass that
//!   stopped being usable while the engine ran (`pass-unreadable`,
//!   `pass-invalid`, `pass-replaced`).
//!
//! Every text that leaves this module went through `hallpass::display_safe`,
//! so a control character, a line separator or a bidirectional control from
//! a pass file can never reach a terminal or a response unescaped. Wire bytes
//! never reach a message at all: names appear only in canonical form (ASCII
//! letters, digits, `-`, `_`, `.`), and an unreadable name is described by
//! its source and the fixed text of its error.
//!
//! Owner: bn-3e1.

use std::fmt;
use std::net::SocketAddr;

use serde::Serialize;
use teapot_api::registry::{ArgClass, CommandLine};

use crate::upstream::gate_hook::Admission;

/// Why the gate refused, as a stable code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RefusalCode {
    /// hallpass refused (its code, verbatim).
    Pass(hallpass::RefusalCode),
    /// A wire name could not be read, so it cannot be checked.
    NameUnreadable,
    /// Two names the request carries disagree; the code is the finding's
    /// (`teapot_core::names::extract::Finding::code`).
    NamesConflict(&'static str),
    /// On a destination that lists names, a name is written other than in
    /// its canonical form by more than ASCII letter case (a trailing dot, a
    /// full-stop variant, a Unicode spelling). teapot judged the canonical
    /// name but does not rewrite relayed bytes, and a server may route the
    /// spelling as written to another virtual host (bn-nto).
    NameNotCanonical,
    /// The request line could not be read, so its target is unknown.
    RequestUnreadable,
    /// `pass.required` is set and no pass is attached.
    PassRequired,
    /// The pass file could not be read (deleted, unreadable, insecure mode,
    /// symlink, too large).
    PassUnreadable,
    /// The pass file no longer validates.
    PassInvalid,
    /// The pass file now holds another approval (`id` or owner changed).
    PassReplaced,
    /// An originated request (teapot's own, or a relayed one teapot edited)
    /// names a host or path outside the scope (bn-1xl, `super::scope`). Its
    /// fix is the exact `teapot scope add <host>`, set per refusal.
    OutOfScope,
    /// The engine is shutting down and starts no request any more
    /// (bn-1n7ys, `StopController::shutdown_refusal`).
    EngineStopping,
}

impl RefusalCode {
    /// The stable spelling (JSON `reason`, the 403's code).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass(code) => code.as_str(),
            Self::NameUnreadable => "name-unreadable",
            Self::NamesConflict(code) => code,
            Self::NameNotCanonical => "name-not-canonical",
            Self::RequestUnreadable => "request-line-unreadable",
            Self::PassRequired => "pass-required",
            Self::PassUnreadable => "pass-unreadable",
            Self::PassInvalid => "pass-invalid",
            Self::PassReplaced => "pass-replaced",
            Self::OutOfScope => teapot_core::scope::OutOfScope::CODE,
            Self::EngineStopping => "engine-stopping",
        }
    }
}

impl fmt::Display for RefusalCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for RefusalCode {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

/// A refusal from the gate: the code, what happened, and how to fix it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, thiserror::Error)]
#[error("{}", self.line())]
pub struct Refusal {
    /// The stable code.
    pub code: RefusalCode,
    /// What happened, in plain words. For a hallpass refusal this is
    /// hallpass's message; it names the address. Display-safe.
    pub message: String,
    /// The step (usually a command) that fixes it, when there is one.
    /// Display-safe. Fixed text, except for `name-not-canonical`, whose fix
    /// names the canonical spelling.
    pub fix: Option<CommandLine>,
    /// The socket address refused, when the refusal is about one.
    pub address: Option<SocketAddr>,
    /// The canonical name asked about, when there was one.
    pub name: Option<Box<str>>,
}

impl Refusal {
    /// A refusal with teapot's own code.
    #[must_use]
    pub fn new(code: RefusalCode, message: impl AsRef<str>) -> Self {
        Self {
            code,
            message: safe(message.as_ref()),
            fix: teapot_fix(code).map(CommandLine::fixed),
            address: None,
            name: None,
        }
    }

    /// `name-not-canonical` for `name` (canonical, so display-safe), found
    /// in `source` (a fixed description such as `Host header 2`). The wire
    /// spelling itself is never quoted.
    #[must_use]
    pub fn not_canonical(source: &str, name: &str) -> Self {
        Self {
            code: RefusalCode::NameNotCanonical,
            message: safe(&format!(
                "the {source} writes {name} in another spelling (a trailing dot, a full-stop variant or Unicode); this destination lists names and a server may route that spelling to another host, so the request is not sent"
            )),
            fix: Some(CommandLine::with_classed(
                "write the host as `{}` (ASCII, no trailing dot; letter case does not matter); teapot does not rewrite what the client sent",
                &[(ArgClass::Filter, &safe(name))],
            )),
            address: None,
            name: Some(safe(name).into_boxed_str()),
        }
    }

    /// hallpass's refusal for `address` (asked with `name`), code and message
    /// verbatim, with teapot's fix.
    #[must_use]
    pub fn from_hallpass(
        refusal: &hallpass::Refusal,
        address: Option<SocketAddr>,
        name: Option<&str>,
    ) -> Self {
        Self {
            code: RefusalCode::Pass(refusal.code),
            message: safe(&refusal.message),
            fix: hallpass_fix(refusal.code).map(CommandLine::fixed),
            address,
            name: name.map(|n| safe(n).into_boxed_str()),
        }
    }

    /// The same refusal, about `address`.
    #[must_use]
    pub const fn at(mut self, address: SocketAddr) -> Self {
        self.address = Some(address);
        self
    }

    /// The code's stable spelling.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code.as_str()
    }

    /// One line: address, rule (code), message and fix.
    /// `192.0.2.9:443 refused (address-not-listed): ...; fix: ...`.
    #[must_use]
    pub fn line(&self) -> String {
        let mut out = self.line_without_fix();
        if let Some(fix) = &self.fix {
            out.push_str("; fix: ");
            out.push_str(fix.as_str());
        }
        out
    }

    /// The refusal line for output that carries recovery guidance separately.
    #[must_use]
    pub fn line_without_fix(&self) -> String {
        let mut out = String::new();
        if let Some(addr) = self.address {
            out.push_str(&addr.to_string());
            if let Some(name) = &self.name {
                out.push_str(" for ");
                out.push_str(name);
            }
            out.push(' ');
        }
        out.push_str("refused (");
        out.push_str(self.code.as_str());
        out.push_str("); ");
        out.push_str(&self.message);
        out
    }

    /// The connector's form of this refusal ([`Admission::Refuse`]).
    #[must_use]
    pub fn to_admission(&self) -> Admission {
        Admission::Refuse {
            code: self.code.as_str().to_owned(),
            message: self.line(),
        }
    }
}

pub(super) fn safe(text: &str) -> String {
    crate::text::display_safe(text).into_owned()
}

/// The fix for a hallpass refusal code. Every code in `notes/hallpass-api.md`
/// has an arm; a code added to hallpass later gets no fix (the wildcard),
/// and its hallpass message still says what to do.
#[must_use]
pub const fn hallpass_fix(code: hallpass::RefusalCode) -> Option<&'static str> {
    use hallpass::RefusalCode as C;
    match code {
        C::NotYetValid => Some("wait for the approval window to open"),
        C::Expired => Some(
            "the owner gives a new written approval; attach it with `teapot pass attach FILE` and start teapot again",
        ),
        C::Revoked => Some(
            "nothing: the owner withdrew the approval. Only a new approval from the owner allows more",
        ),
        C::WindowTooShort => Some(
            "do less work at once, or the owner extends the window (takes effect at the next start)",
        ),
        C::EmbeddedIpv4 => {
            Some("ask about the IPv4 address itself, or the host's native IPv6 address")
        }
        C::NetworkOrBroadcast => {
            Some("do not send to it; the owner lists the host on its own if it is one")
        }
        C::AddressNotListed | C::PortNotListed => Some(
            "if the owner approved it, they add it to the pass in writing; then start teapot again (`teapot pass check` explains a refusal)",
        ),
        C::NameRequired => {
            Some("address the host by one of the destination's listed names, not by its IP address")
        }
        C::NameNotListed => Some(
            "send only a listed name to this address; if the owner approved this name, they add it to the pass in writing and teapot is started again",
        ),
        C::UnknownCounter => Some("spend only a counter the pass lists under [ceilings]"),
        C::CeilingReached => Some(
            "stop: the owner's ceiling is reached; only the owner can raise it (takes effect at the next start)",
        ),
        C::PassChanged => Some("the pass changed on disk; check the edit, then `teapot resume`"),
        // bn-6e58: the codes hallpass 0.2.0 added, each with its own line.
        C::RequiredCounterMissing => Some(
            "the pass requires a counter teapot does not spend (it spends only `requests`); the owner changes `required_counters_v1` in writing, then start teapot again",
        ),
        C::TargetRequired => Some(
            "the pass requires a target on every debit (`require_target_v1`): a block of units has none, so only `requests send --ref REF` to an IP address the pass lists can be charged; or the owner removes the key in writing",
        ),
        C::DuplicateReference => Some(
            "the ledger already holds this reference (an earlier copy of this project's store used it): nothing was sent; `teapot requests lookup REF` says what is recorded, or send with a new REF",
        ),
        C::ReferenceInconclusive => Some(
            "hallpass cannot tell that the reference is new (an adopted ledger, or no local witness): nothing was sent; check the ledger with the owner (`hallpass ledger receipt`), or send with a new REF",
        ),
        _ => None,
    }
}

/// The fix for one of teapot's own codes.
const fn teapot_fix(code: RefusalCode) -> Option<&'static str> {
    match code {
        RefusalCode::Pass(c) => hallpass_fix(c),
        RefusalCode::NameUnreadable => Some(
            "send each host name plainly: letters, digits, `-` and `_` in dot-separated labels, at most one trailing dot, a numeric port; teapot does not guess what an unreadable name means",
        ),
        RefusalCode::RequestUnreadable => {
            Some("send one well-formed request line: `METHOD TARGET HTTP/1.1`")
        }
        RefusalCode::NamesConflict(_) => {
            Some("send one host name: every Host header, the target and the server name must agree")
        }
        RefusalCode::NameNotCanonical => Some(
            "write each host name in canonical form: ASCII (`xn--` for an internationalized name), no trailing dot",
        ),
        RefusalCode::PassRequired => Some(ATTACH_OR_FLAG),
        RefusalCode::PassUnreadable => Some(
            "restore the pass file (owned by you, mode 0600 or 0644, not a link), then `teapot resume`",
        ),
        RefusalCode::PassInvalid => Some(
            "fix the pass (`hallpass check --pass FILE` lists each problem), then `teapot resume`",
        ),
        RefusalCode::PassReplaced => Some(
            "restore the approval this engine started under and run `teapot resume`, or stop teapot and start it again under the new one",
        ),
        // The fix names the refused host; `super::scope` sets it.
        RefusalCode::OutOfScope => None,
        RefusalCode::EngineStopping => {
            Some("start the engine again (`teapot proxy start`), then send it again")
        }
    }
}

const ATTACH_OR_FLAG: &str =
    "attach a pass: `teapot pass attach FILE`, or start with `--pass FILE`";

#[cfg(test)]
mod tests {
    use super::*;
    use hallpass::RefusalCode as C;

    /// Every code `notes/hallpass-api.md` lists.
    const LISTED: [(C, &str); 17] = [
        (C::NotYetValid, "not-yet-valid"),
        (C::Expired, "expired"),
        (C::Revoked, "revoked"),
        (C::WindowTooShort, "window-too-short"),
        (C::EmbeddedIpv4, "embedded-ipv4"),
        (C::NetworkOrBroadcast, "network-or-broadcast"),
        (C::AddressNotListed, "address-not-listed"),
        (C::PortNotListed, "port-not-listed"),
        (C::NameRequired, "name-required"),
        (C::NameNotListed, "name-not-listed"),
        (C::UnknownCounter, "unknown-counter"),
        (C::CeilingReached, "ceiling-reached"),
        (C::PassChanged, "pass-changed"),
        // bn-6e58: the codes hallpass 0.2.0 added.
        (C::RequiredCounterMissing, "required-counter-missing"),
        (C::TargetRequired, "target-required"),
        (C::DuplicateReference, "duplicate-reference"),
        (C::ReferenceInconclusive, "reference-inconclusive"),
    ];

    #[test]
    fn every_listed_hallpass_code_keeps_its_spelling_and_has_a_fix() {
        let addr: SocketAddr = "192.0.2.9:443".parse().expect("addr");
        for (code, spelling) in LISTED {
            let refusal = Refusal::from_hallpass(
                &hallpass::Refusal {
                    code,
                    message: format!("hallpass says {spelling}"),
                },
                Some(addr),
                Some("app.example.test"),
            );
            assert_eq!(refusal.code(), spelling);
            assert!(refusal.fix.is_some(), "{spelling} has no fix");
            let line = refusal.line();
            assert!(
                line.starts_with("192.0.2.9:443 for app.example.test refused ("),
                "{line}"
            );
            assert!(
                line.contains(&format!("({spelling}); hallpass says {spelling}")),
                "{line}"
            );
            assert!(line.contains("; fix: "), "{line}");
            let Admission::Refuse { code, message } = refusal.to_admission() else {
                panic!("not a refusal");
            };
            assert_eq!(code, spelling);
            assert_eq!(message, line);
        }
    }

    #[test]
    fn teapot_codes_are_stable() {
        for (code, spelling) in [
            (RefusalCode::NameUnreadable, "name-unreadable"),
            (
                RefusalCode::NamesConflict("host-headers-disagree"),
                "host-headers-disagree",
            ),
            (RefusalCode::NameNotCanonical, "name-not-canonical"),
            (RefusalCode::RequestUnreadable, "request-line-unreadable"),
            (RefusalCode::PassRequired, "pass-required"),
            (RefusalCode::PassUnreadable, "pass-unreadable"),
            (RefusalCode::PassInvalid, "pass-invalid"),
            (RefusalCode::PassReplaced, "pass-replaced"),
            (RefusalCode::OutOfScope, "out-of-scope"),
            (RefusalCode::EngineStopping, "engine-stopping"),
        ] {
            assert_eq!(Refusal::new(code, "x").code(), spelling);
        }
        assert!(
            Refusal::new(RefusalCode::PassRequired, "x")
                .fix
                .is_some_and(|f| f.contains("teapot pass attach FILE"))
        );
    }

    #[test]
    fn hostile_text_is_escaped() {
        let refusal = Refusal::from_hallpass(
            &hallpass::Refusal {
                code: C::Revoked,
                message: "revoked (bad\r\nSet-Cookie: x\u{202e})".to_owned(),
            },
            None,
            None,
        );
        assert!(!refusal.line().contains('\r'));
        assert!(!refusal.line().contains('\n'));
        assert!(!refusal.line().contains('\u{202e}'));
        assert!(
            refusal.line().contains("\\u{000d}\\u{000a}"),
            "{}",
            refusal.line()
        );
    }
}
