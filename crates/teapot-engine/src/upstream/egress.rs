//! Error classification: `EHOSTUNREACH`, `ENETUNREACH` and `EPERM` after an
//! allowed check are `egress-blocked`; `EAI_NONAME` is the pin message.
//!
//! Spike 5 measured what playpen does to a connection it does not admit: TCP
//! to an unlisted address or port fails at once with `EHOSTUNREACH` (113), IPv6
//! with no route with `ENETUNREACH` (101), a UDP send with `EPERM` (1). A dead
//! host takes the connect timeout and a closed port gives `ECONNREFUSED`, so
//! the classes do not overlap. Under enforcement, after teapot's own gate
//! allowed the address, these three mean the sandbox was started narrower than
//! the pass: `egress-blocked`, which jobs treat as blocked, not as a result.
//! Without enforcement they are plain "unreachable".
//!
//! An unpinned name under playpen fails at once with `EAI_NONAME`
//! ([`ResolveError::NoSuchName`]); the message says to pin it and never calls
//! the target down.
//!
//! Owner: bn-3as.

use std::io;

use super::dial::DialError;
use super::resolve::ResolveError;

/// Raw `EPERM` on Linux.
const EPERM: i32 = 1;
/// Raw `ENETUNREACH` on Linux.
const ENETUNREACH: i32 = 101;
/// Raw `EHOSTUNREACH` on Linux.
const EHOSTUNREACH: i32 = 113;

/// The refusal code for a connection the sandbox blocked.
pub const EGRESS_BLOCKED: &str = "egress-blocked";

/// What a failed connect means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Egress {
    /// The sandbox refused it (`egress-blocked`): only under enforcement.
    Blocked,
    /// No route (`EHOSTUNREACH`, `ENETUNREACH`) without enforcement.
    Unreachable,
    /// Anything else: refused, timed out, reset.
    Other,
}

/// True for the three errors playpen gives a connection it does not admit.
#[must_use]
pub fn is_sandbox_refusal(error: &io::Error) -> bool {
    match error.raw_os_error() {
        Some(EHOSTUNREACH | ENETUNREACH | EPERM) => true,
        Some(_) => false,
        None => matches!(
            error.kind(),
            io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable
        ),
    }
}

/// Classifies an I/O error from a connect (or a UDP send) to an address the
/// gate allowed. `enforced` is true when the engine runs under playpen.
#[must_use]
pub fn classify_io(error: &io::Error, enforced: bool) -> Egress {
    if !is_sandbox_refusal(error) {
        return Egress::Other;
    }
    if enforced {
        return Egress::Blocked;
    }
    // EPERM outside a sandbox is a local firewall or a permission problem,
    // not a missing route.
    if error.raw_os_error() == Some(EPERM) {
        Egress::Other
    } else {
        Egress::Unreachable
    }
}

/// Classifies a failed dial (see [`classify_io`]).
#[must_use]
pub fn classify_dial(error: &DialError, enforced: bool) -> Egress {
    match error {
        DialError::Io { source, .. } => classify_io(source, enforced),
        DialError::Refused { .. } | DialError::TimedOut { .. } | DialError::Cancelled { .. } => {
            Egress::Other
        }
    }
}

/// The hint for a name that does not resolve.
#[must_use]
pub fn pin_hint(name: &str) -> String {
    // `NAME=ADDR` is one word; quoted whole, so an empty name cannot leave a
    // bare `=ADDR` that zsh reads as a command path.
    format!(
        "pin it: teapot hosts add {}",
        teapot_api::shell::word(&format!("{name}=ADDR"))
    )
}

/// One line for the operator about a failed lookup. A name that does not
/// exist (`EAI_NONAME`, as under playpen for an unpinned name) gets the pin
/// hint, never "target down".
#[must_use]
pub fn resolve_message(error: &ResolveError) -> String {
    match error {
        ResolveError::NoSuchName { name } => {
            format!("{name} does not resolve; {}", pin_hint(name))
        }
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;

    fn addr() -> SocketAddr {
        "192.0.2.50:443".parse().expect("addr")
    }

    fn dial_io(errno: i32) -> DialError {
        DialError::from_io(addr(), io::Error::from_raw_os_error(errno))
    }

    #[test]
    fn the_three_sandbox_errors_are_egress_blocked_under_enforcement() {
        for errno in [EHOSTUNREACH, ENETUNREACH, EPERM] {
            assert_eq!(
                classify_dial(&dial_io(errno), true),
                Egress::Blocked,
                "{errno}"
            );
        }
        // The kinds alone, for an error built without an errno.
        for kind in [
            io::ErrorKind::HostUnreachable,
            io::ErrorKind::NetworkUnreachable,
        ] {
            assert_eq!(classify_io(&io::Error::from(kind), true), Egress::Blocked);
        }
    }

    #[test]
    fn without_enforcement_they_are_unreachable_or_other() {
        assert_eq!(
            classify_dial(&dial_io(EHOSTUNREACH), false),
            Egress::Unreachable
        );
        assert_eq!(
            classify_dial(&dial_io(ENETUNREACH), false),
            Egress::Unreachable
        );
        assert_eq!(classify_dial(&dial_io(EPERM), false), Egress::Other);
    }

    #[test]
    fn refused_timeouts_and_other_errors_are_not_egress_blocked() {
        // ECONNREFUSED (closed port) and ETIMEDOUT (dead host).
        assert_eq!(classify_dial(&dial_io(111), true), Egress::Other);
        assert_eq!(classify_dial(&dial_io(110), true), Egress::Other);
        // EACCES is PermissionDenied like EPERM, but not playpen's answer.
        assert_eq!(classify_dial(&dial_io(13), true), Egress::Other);
        let timed_out = DialError::TimedOut {
            addr: addr(),
            timeout: std::time::Duration::from_secs(1),
        };
        assert_eq!(classify_dial(&timed_out, true), Egress::Other);
    }

    #[test]
    fn eai_noname_gets_the_pin_message() {
        // What glibc's EAI_NONAME looks like from Rust (spike 5).
        let eai =
            io::Error::other("failed to lookup address information: Name or service not known");
        let error = ResolveError::from_io("app.example.test", eai);
        assert_eq!(
            resolve_message(&error),
            "app.example.test does not resolve; pin it: teapot hosts add app.example.test=ADDR"
        );
        let other = ResolveError::from_io("a.test", io::Error::from(io::ErrorKind::TimedOut));
        assert!(!resolve_message(&other).contains("pin it"));
    }
}
