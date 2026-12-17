//! The IPv6 side of a port a test serves at `127.0.0.1` (bn-yi2fj).
//!
//! A test server binds `127.0.0.1:P`. A test that reaches it by the name
//! `localhost` (to test scope, host matching, a certificate name or a
//! clearance host) lets the product resolve that name. On a normal Linux
//! host glibc answers `::1` first, then `127.0.0.1`, and the connector dials
//! the answers in that order, one at a time: a refused `::1` falls through
//! to `127.0.0.1`, but a *listener* on `[::1]:P` is connected to and answers.
//! The kernel counts `[::1]:P` and `127.0.0.1:P` as different ports, so
//! another process (another test, a dev server) can hold `[::1]:P` while the
//! test's server holds `127.0.0.1:P`. The test then reads that process's
//! answer, or, for a test that asserts "nothing reached the peer", passes
//! without having looked at the peer.
//!
//! The rule, by construction:
//!
//! - Every shared helper that starts a server at `127.0.0.1:P` holds the
//!   `[::1]` side of `P` for as long as its handle lives, and the hold drops
//!   with the handle. A test that uses one is safe however it spells
//!   `localhost`, in whatever module. The helpers:
//!   `teapot_testbed::server::Testbed` (`start`, `start_on_port`,
//!   `start_with`: one hold per listener), [`tcp_v4_shadowed`]
//!   ([`ShadowedListener`]), [`crate::refused::refusable_listener`] and
//!   [`RefusedPort`] at `127.0.0.1` (`new`, `try_new`, `on`,
//!   `try_on`, `replacing`).
//! - A test that binds its own `TcpListener` on `127.0.0.1` and dials it by
//!   name uses [`tcp_v4_shadowed`] (or [`shadow_v6`] for a server of its
//!   own type).
//! - A name pinned in `[hosts]` or a connector's `PinTable` never asks the
//!   system and needs nothing.
//!
//! The hold is `[::1]:P` bound and not listening ([`V6Shadow`]). Nobody else
//! can bind it, and a connect to it is refused at once, so a client that
//! tries `::1` first goes on to `127.0.0.1:P`, the test's own server.
//!
//! The shadow is taken after the server, because the kernel chooses the
//! server's port. When `[::1]:P` is already taken, the server is stopped and
//! started again ([`shadow_v6`]); no number is read at one address and bound
//! at the other without that check. On a host with no IPv6 loopback nothing
//! can answer at `::1` and the shadow is empty.

use std::io::{self, ErrorKind};
use std::net::{Ipv6Addr, SocketAddr, TcpListener};
use std::ops::Deref;

use crate::refused::RefusedPort;

/// How many times a server is started again when `[::1]` holds its port.
const TRIES: usize = 64;

/// `[::1]:P` held, bound and not listening, for each port `P` a test serves
/// at `127.0.0.1` (see the module docs). Dropping it frees the ports.
#[derive(Debug)]
pub struct V6Shadow {
    held: Vec<RefusedPort>,
}

impl V6Shadow {
    /// Holds `[::1]:port` for every port.
    ///
    /// On a host with no IPv6 loopback (the bind is refused as
    /// "address not available" or the family is unsupported) nothing can
    /// answer at `::1`, and the shadow is empty.
    ///
    /// # Errors
    ///
    /// "Address in use" when something holds a port at `::1` (the caller
    /// starts its server again), or another OS error of making or binding
    /// the socket.
    pub fn of(ports: &[u16]) -> io::Result<Self> {
        let mut held = Vec::with_capacity(ports.len());
        for &port in ports {
            match RefusedPort::try_at(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port)) {
                Ok(h) => held.push(h),
                Err(e) if no_ipv6_loopback(&e) => return Ok(Self { held: Vec::new() }),
                Err(e) => return Err(e),
            }
        }
        Ok(Self { held })
    }

    /// The ports held at `::1`, in the order asked.
    #[must_use]
    pub fn ports(&self) -> Vec<u16> {
        self.held.iter().map(RefusedPort::port).collect()
    }

    /// True when nothing is held: the host has no IPv6 loopback.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.held.is_empty()
    }
}

/// True for the errors of a host with no IPv6 loopback address.
fn no_ipv6_loopback(e: &io::Error) -> bool {
    e.kind() == ErrorKind::AddrNotAvailable
        || e.raw_os_error() == Some(rustix::io::Errno::AFNOSUPPORT.raw_os_error())
}

/// Starts a server and holds its ports at `[::1]`.
///
/// `start` makes the server, `ports` reads its ports. When `[::1]` already
/// holds one, the server is dropped and `start` runs again (it binds port 0,
/// so the next attempt has other ports). Keep the shadow as long as the
/// server.
///
/// # Panics
///
/// When a socket cannot be made for another reason than the port being taken,
/// or no start works within 64 tries.
pub fn shadow_v6<T>(mut start: impl FnMut() -> T, ports: impl Fn(&T) -> Vec<u16>) -> (T, V6Shadow) {
    for _ in 0..TRIES {
        let served = start();
        match V6Shadow::of(&ports(&served)) {
            Ok(shadow) => return (served, shadow),
            Err(e) if e.kind() == ErrorKind::AddrInUse => drop(served),
            Err(e) => panic!("the IPv6 side of the server's ports: {e}"),
        }
    }
    panic!("no port the server took was free at [::1] after {TRIES} tries");
}

/// A listener at `127.0.0.1:P` that holds `[::1]:P` for as long as it lives.
/// It derefs to the [`TcpListener`]; move the handle to the thread that
/// accepts, and the hold goes with it.
#[derive(Debug)]
pub struct ShadowedListener {
    listener: TcpListener,
    v6: V6Shadow,
}

impl ShadowedListener {
    /// Holds `v6` (the `[::1]` side of the listener's port) for the life of
    /// `listener`.
    pub(crate) const fn new(listener: TcpListener, v6: V6Shadow) -> Self {
        Self { listener, v6 }
    }

    /// The listener and its hold, apart: the caller keeps the hold as long as
    /// the listener's port must stay held.
    #[must_use]
    pub fn into_parts(self) -> (TcpListener, V6Shadow) {
        (self.listener, self.v6)
    }
}

impl Deref for ShadowedListener {
    type Target = TcpListener;

    fn deref(&self) -> &TcpListener {
        &self.listener
    }
}

/// A listener on a free port of `127.0.0.1`, with its `[::1]` side held.
///
/// # Panics
///
/// As [`shadow_v6`], and when the listener cannot bind.
#[must_use]
pub fn tcp_v4_shadowed() -> ShadowedListener {
    let (listener, v6) = shadow_v6(
        || TcpListener::bind("127.0.0.1:0").expect("a listener on 127.0.0.1"),
        |l| vec![l.local_addr().expect("the listener's address").port()],
    );
    ShadowedListener::new(listener, v6)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, TcpStream};
    use std::time::Duration;

    use super::*;
    use crate::facility::{Facility, has};

    /// Dials the addresses in order and stops at the first that connects: the
    /// product's connector, for the answers of one name.
    fn dial_in_order(addrs: &[SocketAddr]) -> TcpStream {
        let mut last = None;
        for addr in addrs {
            match TcpStream::connect_timeout(addr, Duration::from_secs(5)) {
                Ok(stream) => return stream,
                Err(e) => last = Some(e),
            }
        }
        panic!("no address connected: {last:?}");
    }

    /// A server that says `who` to the first client and stops.
    fn says(listener: TcpListener, who: &'static str) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(who.as_bytes());
            }
        })
    }

    fn heard(stream: TcpStream) -> String {
        let mut stream = crate::sock::bounded_within(stream, Duration::from_secs(5));
        let mut text = String::new();
        let _ = stream.read_to_string(&mut text);
        text
    }

    /// Both addresses of `localhost` in the order glibc gives them here:
    /// `::1` first. This is the race, before the fix: another process listens
    /// at `[::1]:P`, the test's own server at `127.0.0.1:P`, and the client
    /// that dials the name reaches the other process.
    #[test]
    fn without_a_shadow_another_process_answers_at_ipv6_localhost() {
        if !has(Facility::Ipv6Loopback) {
            return;
        }
        let ours = TcpListener::bind("127.0.0.1:0").expect("ours");
        let port = ours.local_addr().expect("addr").port();
        // The kernel keeps the two ports apart, so this bind works.
        // skip-guard: a race of the moment, not the host (has(Ipv6Loopback) above)
        let Ok(other) = TcpListener::bind((Ipv6Addr::LOCALHOST, port)) else {
            // Something else holds [::1]:port: that is the race itself, and
            // this run cannot show it.
            return; // skip-guard: a race of the moment, not the host
        };
        let theirs = says(other, "another process");
        let mine = says(ours, "the test's server");
        let name = [
            SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port),
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port),
        ];
        assert_eq!(heard(dial_in_order(&name)), "another process");
        theirs.join().expect("theirs");
        drop(mine);
    }

    /// The same client, the same two addresses, after the fix: nothing can
    /// listen at `[::1]:P`, the connect is refused, and the test's server
    /// answers.
    #[test]
    fn with_a_shadow_the_name_reaches_the_test_server() {
        if !has(Facility::Ipv6Loopback) {
            return;
        }
        let (ours, shadow) = tcp_v4_shadowed().into_parts();
        let port = ours.local_addr().expect("addr").port();
        assert_eq!(shadow.ports(), vec![port]);
        let err = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).expect_err("held");
        assert_eq!(err.kind(), ErrorKind::AddrInUse, "{err}");
        let err = TcpStream::connect((Ipv6Addr::LOCALHOST, port)).expect_err("refused");
        assert_eq!(err.kind(), ErrorKind::ConnectionRefused, "{err}");
        let mine = says(ours, "the test's server");
        let name = [
            SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port),
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port),
        ];
        assert_eq!(heard(dial_in_order(&name)), "the test's server");
        mine.join().expect("mine");
    }

    /// `[::1]` holds the first port the server took: the server is dropped
    /// and started again, and the shadow covers the port it kept.
    #[test]
    fn a_taken_ipv6_port_starts_the_server_again() {
        if !has(Facility::Ipv6Loopback) {
            return;
        }
        let mut starts = 0;
        let mut blocker = None;
        let (ours, shadow) = shadow_v6(
            || {
                starts += 1;
                // The first server's port is taken at `::1` by this test. If
                // another process already holds that number there, this
                // server is dropped and another bound, as the helper does.
                loop {
                    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
                    if blocker.is_some() {
                        return l;
                    }
                    let port = l.local_addr().expect("addr").port();
                    // skip-guard: a race of the moment: another number is tried
                    match TcpListener::bind((Ipv6Addr::LOCALHOST, port)) {
                        Ok(b) => {
                            blocker = Some(b);
                            return l;
                        }
                        Err(e) if e.kind() == ErrorKind::AddrInUse => {}
                        Err(e) => panic!("the blocker at [::1]:{port}: {e}"),
                    }
                }
            },
            |l| vec![l.local_addr().expect("addr").port()],
        );
        assert!(starts >= 2, "{starts}");
        let port = ours.local_addr().expect("addr").port();
        assert_eq!(shadow.ports(), vec![port]);
        let at_v6 = blocker
            .as_ref()
            .expect("blocker")
            .local_addr()
            .expect("addr");
        assert_ne!(at_v6.port(), port);
        assert_eq!(at_v6.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
    }

    /// A server with two ports (a testbed's plain and TLS listeners) is held
    /// at both.
    #[test]
    fn every_port_of_a_server_is_held() {
        if !has(Facility::Ipv6Loopback) {
            return;
        }
        let (pair, shadow) = shadow_v6(
            || {
                [
                    TcpListener::bind("127.0.0.1:0").expect("first"),
                    TcpListener::bind("127.0.0.1:0").expect("second"),
                ]
            },
            |pair| {
                pair.iter()
                    .map(|l| l.local_addr().expect("addr").port())
                    .collect()
            },
        );
        let want: Vec<u16> = pair
            .iter()
            .map(|l| l.local_addr().expect("addr").port())
            .collect();
        assert_eq!(shadow.ports(), want);
        assert!(!shadow.is_empty());
        for port in want {
            let err = TcpStream::connect((Ipv6Addr::LOCALHOST, port)).expect_err("refused");
            assert_eq!(err.kind(), ErrorKind::ConnectionRefused, "{err}");
        }
    }

    /// `make` starts a server and says its `127.0.0.1` ports. While the
    /// handle lives, `[::1]` at each of them cannot be bound by another
    /// socket; after the handle is dropped it can. (A port another process
    /// takes in the gap after the drop is not the helper's: the round is
    /// tried again with a new server.)
    fn holds_for_the_life_of_the_handle<T>(make: impl Fn() -> (T, Vec<u16>)) {
        if !has(Facility::Ipv6Loopback) {
            return;
        }
        for _ in 0..16 {
            let (handle, ports) = make();
            assert_ne!(ports.len(), 0);
            for &port in &ports {
                let err = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).expect_err("held");
                assert_eq!(err.kind(), ErrorKind::AddrInUse, "[::1]:{port}: {err}");
                let err = TcpStream::connect((Ipv6Addr::LOCALHOST, port)).expect_err("refused");
                assert_eq!(
                    err.kind(),
                    ErrorKind::ConnectionRefused,
                    "[::1]:{port}: {err}"
                );
            }
            drop(handle);
            let freed: Vec<_> = ports
                .iter()
                .map(|&port| TcpListener::bind((Ipv6Addr::LOCALHOST, port)))
                .collect();
            if freed.iter().all(Result::is_ok) {
                return; // skip-guard: every port is free again: the test passed
            }
            for e in freed.iter().filter_map(|r| r.as_ref().err()) {
                assert_eq!(e.kind(), ErrorKind::AddrInUse, "{e}");
            }
        }
        panic!("every round lost its port at [::1] to another process after the drop");
    }

    #[test]
    fn the_helpers_hold_ipv6_localhost_for_the_life_of_their_handle() {
        use crate::refused::{RefusedPort, refusable_listener};
        holds_for_the_life_of_the_handle(|| {
            let l = tcp_v4_shadowed();
            let port = l.local_addr().expect("addr").port();
            (l, vec![port])
        });
        holds_for_the_life_of_the_handle(|| {
            let l = refusable_listener().expect("listener");
            let port = l.local_addr().expect("addr").port();
            (l, vec![port])
        });
        holds_for_the_life_of_the_handle(|| {
            let held = RefusedPort::new();
            let port = held.port();
            (held, vec![port])
        });
        holds_for_the_life_of_the_handle(|| {
            let held = RefusedPort::on(Ipv4Addr::LOCALHOST.into());
            let port = held.port();
            (held, vec![port])
        });
        // The refused port a dying peer turns into keeps the hold.
        holds_for_the_life_of_the_handle(|| {
            let l = refusable_listener().expect("listener");
            let port = l.local_addr().expect("addr").port();
            (RefusedPort::replacing(l).expect("replaced"), vec![port])
        });
    }
}
