//! The `Dial` trait: connect to a checked `SocketAddr`, never to a name.
//!
//! The connector (bn-3as) resolves a name through `Resolve`, hands every
//! candidate address to the pass gate, and dials one allowed address here. A
//! dialer takes a `SocketAddr` and nothing that could be resolved again, so
//! the address the gate checked is the address connected to (plan 9.5).
//!
//! [`TcpDialer`] is the production implementation over real TCP. The virtual
//! one is teapot-lab `vnet` (bn-2sl); bn-3as's `tcp_dial.rs` may grow egress
//! classification around [`TcpDialer`].
//!
//! # Client disconnects
//!
//! A dialed stream says nothing when the *client* goes away: the runtime does
//! not notice a client disconnect (spike 1). The proxy loop (bn-2g9) must
//! keep reading the client for the whole upstream wait, the dial included,
//! the response head and every body read, with
//! `crate::stream::poll_client_gone`, and drop the upstream stream when the
//! client has gone. The dial itself is bounded by its timeout and by
//! cancellation of the connection's region.
//!
//! Owner: bn-1kw (stream genericity). Read by bn-3as and bn-2sl.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use asupersync::Cx;
use asupersync::net::{TcpSocket, TcpStream};

use crate::browser::gate::{GateChecked, Permitted};

use crate::stream::ConnStream;

/// Opens outbound connections to checked addresses.
///
/// The future takes the task's [`Cx`], so the timeout runs on its timer
/// (virtual time in the lab) and cancelling the connection stops the dial.
pub trait Dial: Send + Sync + 'static {
    /// The stream a dial returns: anything the generic connection code takes.
    type Stream: ConnStream;

    /// Connects to `addr`, giving up after `timeout`.
    fn dial<'a>(
        &'a self,
        cx: &'a Cx,
        addr: SocketAddr,
        timeout: Duration,
    ) -> impl Future<Output = Result<Self::Stream, DialError>> + Send + 'a;
}

/// A dial that failed.
#[derive(Debug, thiserror::Error)]
pub enum DialError {
    /// Nothing listens there (`ECONNREFUSED`, or no peer in the lab).
    #[error("connection refused by {addr}")]
    Refused {
        /// The address dialed.
        addr: SocketAddr,
    },
    /// No answer within the timeout.
    #[error("no answer from {addr} within {}", humantime(*timeout))]
    TimedOut {
        /// The address dialed.
        addr: SocketAddr,
        /// The timeout.
        timeout: Duration,
    },
    /// The connection's task was cancelled during the dial.
    #[error("dial to {addr} cancelled")]
    Cancelled {
        /// The address dialed.
        addr: SocketAddr,
    },
    /// Any other failure. bn-3as classifies `EHOSTUNREACH` and
    /// `ENETUNREACH` from here as egress-blocked under enforcement.
    #[error("cannot connect to {addr}: {source}")]
    Io {
        /// The address dialed.
        addr: SocketAddr,
        /// The error.
        #[source]
        source: io::Error,
    },
}

impl DialError {
    /// Classifies an `io::Error` from a connect to `addr`.
    #[must_use]
    pub fn from_io(addr: SocketAddr, source: io::Error) -> Self {
        match source.kind() {
            io::ErrorKind::ConnectionRefused => Self::Refused { addr },
            io::ErrorKind::Interrupted => Self::Cancelled { addr },
            _ => Self::Io { addr, source },
        }
    }

    /// The address that was dialed.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        match self {
            Self::Refused { addr }
            | Self::TimedOut { addr, .. }
            | Self::Cancelled { addr }
            | Self::Io { addr, .. } => *addr,
        }
    }
}

fn humantime(d: Duration) -> String {
    if d.subsec_millis() == 0 {
        format!("{} s", d.as_secs())
    } else {
        format!("{} ms", d.as_millis())
    }
}

/// Real TCP.
///
/// Sets `TCP_NODELAY` on every stream (the proxy writes whole heads and
/// chunks, and Nagle only adds latency). Every stream is [`GateChecked`] (bn-3a3c): a write made for a browser listener's
/// connection whose sandbox gate has closed fails before it reaches the
/// socket (`browser::gate`).
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpDialer;

impl Dial for TcpDialer {
    type Stream = GateChecked<TcpStream>;

    async fn dial(
        &self,
        cx: &Cx,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<Self::Stream, DialError> {
        let socket = if addr.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        }
        .map_err(|e| DialError::from_io(addr, e))?;
        socket
            .set_nodelay(true)
            .map_err(|e| DialError::from_io(addr, e))?;
        // `TcpSocket::connect` takes a `SocketAddr`: no lookup can happen here.
        // The connect (its SYN) is a gated effect too (th-2lzhfc).
        let connect = Permitted::new(socket.connect(addr));
        match asupersync::time::timeout(cx.now(), timeout, connect).await {
            Ok(Ok(stream)) => Ok(GateChecked(stream)),
            Ok(Err(e)) => Err(DialError::from_io(addr, e)),
            Err(_elapsed) if cx.is_cancel_requested() => Err(DialError::Cancelled { addr }),
            Err(_elapsed) => Err(DialError::TimedOut { addr, timeout }),
        }
    }
}

#[cfg(test)]
mod tests {
    /// bn-23vf: a gated task whose ticket was revoked runs on for up to
    /// `browser::gate::DRAIN_GRACE` to record its flows' ends. That is safe
    /// only because every byte it could move crosses a gate check: the
    /// client stream (`listener::handle_gated` wraps it in `GateChecked`,
    /// unconditionally, before the handler sees it), every upstream stream
    /// (this dialer's, typed `GateChecked`), and the `impersonate` worker
    /// (bound by `Ticket::on_close`, its stream's polls refused). This test
    /// keeps it so: the dialer's stream type is `GateChecked`, and no other
    /// engine source opens a socket. A new transport must dial through
    /// `Dial` (and so through this check) or be added here with its own
    /// gate check.
    #[test]
    fn every_engine_transport_is_gate_checked() {
        fn gate_checked<S>(_: std::marker::PhantomData<crate::browser::gate::GateChecked<S>>) {}
        // Sites that may open a socket: the dialer (upstream) and the
        // listener (it binds and accepts; `handle_gated` gates its streams).
        const ALLOWED: [&str; 2] = ["upstream/dial.rs", "listener.rs"];
        const OPENERS: [&str; 5] = [
            "TcpSocket::new",
            "TcpStream::connect",
            "std::net::TcpStream",
            "UdpSocket::bind",
            "impl Dial for",
        ];
        gate_checked(std::marker::PhantomData::<<super::TcpDialer as super::Dial>::Stream>);
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stack = vec![root.clone()];
        let mut found = Vec::new();
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("read src") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let rel = path
                    .strip_prefix(&root)
                    .expect("under src")
                    .to_string_lossy()
                    .into_owned();
                if path.extension().is_none_or(|e| e != "rs") || ALLOWED.contains(&rel.as_str()) {
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("read source");
                // Test modules may open sockets of their own.
                let code = text.split("#[cfg(test)]").next().unwrap_or_default();
                for opener in OPENERS {
                    if code.contains(opener) {
                        found.push(format!("{rel}: {opener}"));
                    }
                }
            }
        }
        assert!(
            found.is_empty(),
            "a socket opened outside the gate-checked dialer: {found:?}"
        );
    }

    use super::*;

    fn addr() -> SocketAddr {
        "127.0.0.1:9".parse().expect("addr")
    }

    #[test]
    fn io_errors_are_classified() {
        let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
        assert!(matches!(
            DialError::from_io(addr(), refused),
            DialError::Refused { .. }
        ));
        let cancelled = io::Error::from(io::ErrorKind::Interrupted);
        assert!(matches!(
            DialError::from_io(addr(), cancelled),
            DialError::Cancelled { .. }
        ));
        let other = io::Error::from(io::ErrorKind::PermissionDenied);
        let err = DialError::from_io(addr(), other);
        assert_eq!(err.addr(), addr());
        assert!(matches!(err, DialError::Io { .. }));
    }

    #[test]
    fn timeout_message_names_the_address_and_time() {
        let err = DialError::TimedOut {
            addr: addr(),
            timeout: Duration::from_millis(1500),
        };
        assert_eq!(err.to_string(), "no answer from 127.0.0.1:9 within 1500 ms");
    }
}
