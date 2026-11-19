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
        let stream = match self.pins.get(&host.to_ascii_lowercase()) {
            Some(ip) => TcpStream::connect((*ip, port)).await?,
            None => TcpStream::connect((host.to_string(), port)).await?,
        };
        stream.set_nodelay(true)?;
        Ok(stream)
    }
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
