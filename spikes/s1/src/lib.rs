//! Spike 1: TLS interception end to end on asupersync 0.6.2. Throwaway code.

pub mod ca;
pub mod handler;
pub mod prefixed;

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;

use asupersync::net::TcpStream;

/// Real-TCP dialer with optional pinned names (the plan's `hosts`), so a test can point
/// `localhost` at 127.0.0.1 without trying ::1 first.
pub struct TcpDialer {
    pub pins: HashMap<String, IpAddr>,
}

impl handler::Dialer for TcpDialer {
    type Stream = TcpStream;

    async fn dial(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        // Spike 5: with SPIKE_LOG_DIAL set, resolve through the system resolver
        // (`net::lookup_all`, getaddrinfo on the blocking pool) and log each address tried,
        // with the OS error and how long the attempt took.
        if std::env::var_os("SPIKE_LOG_DIAL").is_some() {
            return dial_logged(&self.pins, host, port).await;
        }
        let stream = match self.pins.get(&host.to_ascii_lowercase()) {
            Some(ip) => TcpStream::connect((*ip, port)).await?,
            None => TcpStream::connect((host.to_string(), port)).await?,
        };
        stream.set_nodelay(true)?;
        Ok(stream)
    }
}

async fn dial_logged(
    pins: &HashMap<String, IpAddr>,
    host: &str,
    port: u16,
) -> io::Result<TcpStream> {
    let t0 = std::time::Instant::now();
    let addrs = match pins.get(&host.to_ascii_lowercase()) {
        Some(ip) => vec![std::net::SocketAddr::new(*ip, port)],
        None => match asupersync::net::lookup_all((host.to_string(), port)).await {
            Ok(a) => a,
            Err(e) => {
                eprintln!(
                    "dial {host}:{port} resolve FAILED after {:?}: kind={:?} os={:?} {e}",
                    t0.elapsed(),
                    e.kind(),
                    e.raw_os_error()
                );
                return Err(e);
            }
        },
    };
    eprintln!("dial {host}:{port} resolved to {addrs:?} in {:?}", t0.elapsed());
    let mut last = None;
    for a in addrs {
        let t = std::time::Instant::now();
        match TcpStream::connect(a).await {
            Ok(s) => {
                eprintln!("dial {host}:{port} -> {a} connected in {:?}", t.elapsed());
                s.set_nodelay(true)?;
                return Ok(s);
            }
            Err(e) => {
                eprintln!(
                    "dial {host}:{port} -> {a} FAILED in {:?}: kind={:?} os={:?} {e}",
                    t.elapsed(),
                    e.kind(),
                    e.raw_os_error()
                );
                last = Some(e);
            }
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("no address")))
}

/// Number of open file descriptors of this process.
pub fn open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .map(|d| d.count())
        .unwrap_or(0)
}

/// Resident set size and its peak (VmRSS, VmHWM) in KiB.
pub fn rss_kib() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        status
            .lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    };
    (field("VmRSS:"), field("VmHWM:"))
}
