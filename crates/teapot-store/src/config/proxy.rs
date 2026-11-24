//! Section `proxy`: listen address and port, worker count, listen backlog,
//! connection cap, header and idle timeouts, shutdown grace.
//!
//! ```toml
//! [proxy]
//! address = "127.0.0.1"      # loopback unless set; anything else is warned about
//! port = 8080                # unset: 8080, or the next free port up to 8099
//! workers = 4                # asupersync worker threads, set explicitly
//! backlog = 1024             # listen(2) backlog
//! max-connections = 512      # client connections served at once
//! header-timeout-secs = 30   # from the first byte of a request to its last head byte
//! idle-timeout-secs = 60     # keep-alive wait for the next request
//! shutdown-grace-secs = 5    # time connections get to stop at shutdown
//! upstream-connect-timeout-secs = 30    # resolve, connect and TLS to the upstream
//! upstream-response-timeout-secs = 120  # from the request written to the response head
//! upstream-idle-timeout-secs = 60       # the longest silence of an upstream mid-message
//! buffer-limit-bytes = 8388608          # most body bytes held for the body stages
//! stream-piece-bytes = 16384            # most bytes read and forwarded at once
//! event-stream-idle-timeout-secs = 3600 # the same for text/event-stream; 0 = none
//! mode = "regular"           # or "reverse:https://host", "upstream:http://host:3128", "socks5"
//! ```
//!
//! `mode` (bn-ouw4, plan 3.1) is the listener mode, parsed once by
//! [`teapot_core::mode::Mode`]; `proxy start --mode` overrides it, and
//! changing it needs a restart.
//!
//! The three body keys are bn-25s's (plan 6.5): a body past the buffer limit
//! is streamed, and a streamed body moves in pieces of at most
//! `stream-piece-bytes`. A body that stalls is ended by the idle timeouts
//! above (`idle-timeout-secs` for the client, `upstream-idle-timeout-secs` for
//! the server). An event stream is the exception: it never ends for being
//! long, only for being quiet longer than its own idle timeout. `0` turns
//! that off, and the stream then lives until either side closes (the client
//! watch still sees a client that leaves).
//!
//! Every key is optional and absent keys take the defaults below, so the
//! defaults can improve without rewriting anyone's file. [`Proxy::settings`]
//! applies them and checks ranges; the engine calls it at start-up and refuses
//! to start on an error.
//!
//! Owner: bn-1kw. bn-2g9 added the upstream timeouts; bn-25s the body keys
//! (buffer limit, stream piece, event-stream idle timeout).

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use teapot_core::mode::{EXPECTED_FORMS, Mode};

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// The default listen address: loopback (plan 13).
pub const DEFAULT_ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// The port tried first when none is configured.
pub const DEFAULT_PORT: u16 = 8080;
/// How many ports from [`DEFAULT_PORT`] are tried when none is configured
/// (8080 to 8099).
pub const DEFAULT_PORT_TRIES: u16 = 20;
/// Default worker threads. asupersync's own default is a fixed 4 whatever the
/// machine; teapot sets it explicitly (spike 1: 4 workers gave 131,611 req/s).
pub const DEFAULT_WORKERS: usize = 4;
/// Most worker threads accepted.
pub const MAX_WORKERS: usize = 256;
/// Default listen backlog. The std default of 128 overflowed at 500
/// concurrent connections in spike 1 (p99 about 1 s); plan 5.4 asks for 1,024
/// or more.
pub const DEFAULT_BACKLOG: u32 = 1024;
/// Default cap on client connections served at once.
pub const DEFAULT_MAX_CONNECTIONS: usize = 512;
/// Most connections the cap may be set to.
pub const MAX_CONNECTIONS: usize = 1_000_000;
/// Default time from the first byte of a request head to its end.
pub const DEFAULT_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// Default time a kept-alive connection may wait for its next request.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Default time connections get to finish when the engine stops.
pub const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
/// Default bound on a whole upstream connect: lookup, every attempt and TLS
/// (bn-2g9).
pub const DEFAULT_UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default time from the request written upstream to the final response
/// head (bn-2g9).
pub const DEFAULT_UPSTREAM_RESPONSE_TIMEOUT: Duration = Duration::from_secs(120);
/// Default longest silence of an upstream in the middle of a message: every
/// body read and every write (bn-2g9).
pub const DEFAULT_UPSTREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Longest timeout accepted for any of the timeouts here (one day).
pub const MAX_TIMEOUT_SECS: u64 = 24 * 60 * 60;
/// Default buffer limit: a body declared or grown past this is streamed
/// (the pipeline's `DEFAULT_BUFFER_LIMIT`).
pub const DEFAULT_BUFFER_LIMIT: u64 = 8 * 1024 * 1024;
/// Smallest buffer limit accepted.
pub const MIN_BUFFER_LIMIT: u64 = 1024;
/// Largest buffer limit accepted (256 MiB): each buffered body is held in
/// memory whole, once per connection.
pub const MAX_BUFFER_LIMIT: u64 = 256 * 1024 * 1024;
/// Default stream piece: the most bytes read from one side and forwarded to
/// the other in one step.
pub const DEFAULT_STREAM_PIECE: usize = 16 * 1024;
/// Smallest stream piece accepted.
pub const MIN_STREAM_PIECE: usize = 512;
/// Largest stream piece accepted (1 MiB).
pub const MAX_STREAM_PIECE: usize = 1024 * 1024;
/// Default longest silence of a `text/event-stream` response.
pub const DEFAULT_EVENT_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(3600);

/// Section `proxy` as written in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Proxy {
    /// Listen address. Unset means [`DEFAULT_ADDRESS`]. A non-loopback
    /// address is only ever used because it was written here, and the engine
    /// says so loudly at start-up.
    pub address: Option<IpAddr>,
    /// Listen port. Unset means [`DEFAULT_PORT`] or the next free one; a set
    /// port that is taken stops start-up. `0` lets the system choose.
    pub port: Option<u16>,
    /// Runtime worker threads.
    pub workers: Option<usize>,
    /// Listen backlog.
    pub backlog: Option<u32>,
    /// Client connections served at once; more are answered 503 and closed.
    pub max_connections: Option<usize>,
    /// Seconds from the first byte of a request head to its end.
    pub header_timeout_secs: Option<u64>,
    /// Seconds a kept-alive connection may wait for its next request.
    pub idle_timeout_secs: Option<u64>,
    /// Seconds connections get to finish when the engine stops.
    pub shutdown_grace_secs: Option<u64>,
    /// Seconds an upstream connect may take: lookup, attempts and TLS
    /// (bn-2g9).
    pub upstream_connect_timeout_secs: Option<u64>,
    /// Seconds from the request written upstream to the response head
    /// (bn-2g9).
    pub upstream_response_timeout_secs: Option<u64>,
    /// Seconds an upstream may stay silent in the middle of a message
    /// (bn-2g9).
    pub upstream_idle_timeout_secs: Option<u64>,
    /// Most body bytes held whole for the body stages; past it the body is
    /// streamed (bn-25s).
    pub buffer_limit_bytes: Option<u64>,
    /// Most bytes read from one side and forwarded in one step (bn-25s).
    pub stream_piece_bytes: Option<usize>,
    /// Seconds a `text/event-stream` response may be quiet; `0` for no limit
    /// (bn-25s).
    pub event_stream_idle_timeout_secs: Option<u64>,
    /// The listener mode: `regular` (the default), `reverse:<url>` or
    /// `upstream:<url>` (bn-ouw4). Kept as written; [`Proxy::settings`]
    /// parses it.
    pub mode: Option<String>,
    // M6 (notes/m6-layout.md): HTTP/2 and listener settings.
    // bn-24ce: Shared SOCKS mode parsing and default.
    // bn-1ym2: HTTP/2 connection resource settings.
    // bn-ksw5: Client-side HTTP/2 negotiation switch.
}

impl Section for Proxy {
    const NAME: &'static str = "proxy";
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "proxy.address",
            "address",
            Some("\"127.0.0.1\""),
            AtStart,
            "Listen address. Loopback unless set; any other address is warned about at start-up",
        ),
        KeyInfo::new(
            "proxy.port",
            "integer",
            None,
            AtStart,
            "Listen port. Unset: 8080, or the next free port up to 8099. A set port that is taken stops start-up; 0 lets the system choose",
        )
        .range(0, 65_535),
        KeyInfo::new(
            "proxy.workers",
            "integer",
            Some("4"),
            AtStart,
            "Runtime worker threads",
        )
        .range(1, 256),
        KeyInfo::new(
            "proxy.backlog",
            "integer",
            Some("1024"),
            AtStart,
            "listen(2) backlog",
        )
        .range(1, 4_294_967_295),
        KeyInfo::new(
            "proxy.max-connections",
            "integer",
            Some("512"),
            AtStart,
            "Client connections served at once; more are answered 503 and closed",
        )
        .range(1, 1_000_000),
        KeyInfo::new(
            "proxy.header-timeout-secs",
            "integer",
            Some("30"),
            AtStart,
            "Seconds from the first byte of a request head to its end",
        )
        .range(1, MAX_TIMEOUT_SECS),
        KeyInfo::new(
            "proxy.idle-timeout-secs",
            "integer",
            Some("60"),
            AtStart,
            "Seconds a kept-alive client connection may wait for its next request",
        )
        .range(1, MAX_TIMEOUT_SECS),
        KeyInfo::new(
            "proxy.shutdown-grace-secs",
            "integer",
            Some("5"),
            AtStart,
            "Seconds connections get to finish when the engine stops",
        )
        .range(1, MAX_TIMEOUT_SECS),
        KeyInfo::new(
            "proxy.upstream-connect-timeout-secs",
            "integer",
            Some("30"),
            AtStart,
            "Seconds an upstream connect may take: lookup, attempts and TLS",
        )
        .range(1, MAX_TIMEOUT_SECS),
        KeyInfo::new(
            "proxy.upstream-response-timeout-secs",
            "integer",
            Some("120"),
            AtStart,
            "Seconds from the request written upstream to the response head",
        )
        .range(1, MAX_TIMEOUT_SECS),
        KeyInfo::new(
            "proxy.upstream-idle-timeout-secs",
            "integer",
            Some("60"),
            AtStart,
            "Seconds an upstream may stay silent in the middle of a message",
        )
        .range(1, MAX_TIMEOUT_SECS),
        KeyInfo::new(
            "proxy.buffer-limit-bytes",
            "integer",
            Some("8388608"),
            AtStart,
            "Most body bytes held whole for the body stages; a larger body is streamed",
        )
        .range(1024, 268_435_456),
        KeyInfo::new(
            "proxy.stream-piece-bytes",
            "integer",
            Some("16384"),
            AtStart,
            "Most bytes read from one side and forwarded in one step",
        )
        .range(512, 1_048_576),
        KeyInfo::new(
            "proxy.event-stream-idle-timeout-secs",
            "integer",
            Some("3600"),
            AtStart,
            "Seconds a text/event-stream response may be quiet; 0 for no limit",
        )
        .range(0, MAX_TIMEOUT_SECS),
        KeyInfo::new(
            "proxy.mode",
            "string",
            Some("\"regular\""),
            AtStart,
            "Listener mode: regular, reverse:<http(s)://host[:port]> or upstream:<http://host[:port]>; teapot proxy start --mode overrides it",
        ),
    ];

    fn check_range(&self) -> Result<(), String> {
        self.settings().map(drop).map_err(|e| e.to_string())
    }
}

/// Which port to listen on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortChoice {
    /// The configured port, and no other: a taken port stops start-up.
    Exact(u16),
    /// Nothing configured: [`DEFAULT_PORT`], else the next free port among
    /// [`DEFAULT_PORT_TRIES`]; the start-up summary says which was taken.
    Default,
}

/// Section `proxy` with defaults applied and ranges checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySettings {
    /// Listen address.
    pub address: IpAddr,
    /// Listen port.
    pub port: PortChoice,
    /// Runtime worker threads, 1 to [`MAX_WORKERS`].
    pub workers: usize,
    /// Listen backlog, at least 1.
    pub backlog: u32,
    /// Connection cap, 1 to [`MAX_CONNECTIONS`].
    pub max_connections: usize,
    /// Request head timeout.
    pub header_timeout: Duration,
    /// Keep-alive idle timeout.
    pub idle_timeout: Duration,
    /// Shutdown grace period.
    pub shutdown_grace: Duration,
    /// Upstream connect timeout (bn-2g9).
    pub upstream_connect_timeout: Duration,
    /// Upstream response head timeout (bn-2g9).
    pub upstream_response_timeout: Duration,
    /// Upstream idle timeout (bn-2g9).
    pub upstream_idle_timeout: Duration,
    /// Buffer limit in bytes, [`MIN_BUFFER_LIMIT`] to [`MAX_BUFFER_LIMIT`].
    pub buffer_limit: u64,
    /// Stream piece in bytes, [`MIN_STREAM_PIECE`] to [`MAX_STREAM_PIECE`].
    pub stream_piece: usize,
    /// Longest silence of an event stream; `None` for no limit.
    pub event_stream_idle_timeout: Option<Duration>,
    /// The listener mode (bn-ouw4), [`Mode::Regular`] when unset.
    pub mode: Mode,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            address: DEFAULT_ADDRESS,
            port: PortChoice::Default,
            workers: DEFAULT_WORKERS,
            backlog: DEFAULT_BACKLOG,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            header_timeout: DEFAULT_HEADER_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            shutdown_grace: DEFAULT_SHUTDOWN_GRACE,
            upstream_connect_timeout: DEFAULT_UPSTREAM_CONNECT_TIMEOUT,
            upstream_response_timeout: DEFAULT_UPSTREAM_RESPONSE_TIMEOUT,
            upstream_idle_timeout: DEFAULT_UPSTREAM_IDLE_TIMEOUT,
            buffer_limit: DEFAULT_BUFFER_LIMIT,
            stream_piece: DEFAULT_STREAM_PIECE,
            event_stream_idle_timeout: Some(DEFAULT_EVENT_STREAM_IDLE_TIMEOUT),
            mode: Mode::Regular,
        }
    }
}

impl ProxySettings {
    /// True when the listen address is loopback (`127.0.0.0/8` or `::1`).
    #[must_use]
    pub const fn is_loopback(&self) -> bool {
        self.address.is_loopback()
    }
}

/// A `proxy` value outside its range. The message names the key and the
/// range, so the fix is in the error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfigError {
    /// The key, as written in `config.toml`.
    pub key: &'static str,
    /// The value found.
    pub value: String,
    /// The accepted range, in words.
    pub range: &'static str,
    /// Why the value was refused, when the range says too little (a
    /// listener mode names the part of the URL that is wrong).
    pub detail: Option<String>,
}

impl std::fmt::Display for ProxyConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.detail {
            Some(detail) => write!(
                f,
                "[proxy] {} = {} is refused: {detail}",
                self.key, self.value
            ),
            None => write!(
                f,
                "[proxy] {} = {} is out of range; use {}",
                self.key, self.value, self.range
            ),
        }
    }
}

impl std::error::Error for ProxyConfigError {}

impl Proxy {
    /// The settings with defaults applied.
    ///
    /// # Errors
    ///
    /// [`ProxyConfigError`] for a value out of range: zero or more than
    /// [`MAX_WORKERS`] workers, a zero backlog, a zero connection cap or one
    /// over [`MAX_CONNECTIONS`], a timeout of zero or over a day (the event
    /// stream idle timeout may be zero), or a buffer limit or stream piece
    /// outside its range.
    pub fn settings(&self) -> Result<ProxySettings, ProxyConfigError> {
        let defaults = ProxySettings::default();
        let workers = self.workers.unwrap_or(defaults.workers);
        if !(1..=MAX_WORKERS).contains(&workers) {
            return Err(out_of_range("workers", workers, "1 to 256"));
        }
        let backlog = self.backlog.unwrap_or(defaults.backlog);
        if backlog == 0 {
            return Err(out_of_range(
                "backlog",
                backlog,
                "1 or more (1024 is the default)",
            ));
        }
        let max_connections = self.max_connections.unwrap_or(defaults.max_connections);
        if !(1..=MAX_CONNECTIONS).contains(&max_connections) {
            return Err(out_of_range(
                "max-connections",
                max_connections,
                "1 to 1000000",
            ));
        }
        let buffer_limit = self.buffer_limit_bytes.unwrap_or(defaults.buffer_limit);
        if !(MIN_BUFFER_LIMIT..=MAX_BUFFER_LIMIT).contains(&buffer_limit) {
            return Err(out_of_range(
                "buffer-limit-bytes",
                buffer_limit,
                "1024 to 268435456 bytes",
            ));
        }
        let stream_piece = self.stream_piece_bytes.unwrap_or(defaults.stream_piece);
        if !(MIN_STREAM_PIECE..=MAX_STREAM_PIECE).contains(&stream_piece) {
            return Err(out_of_range(
                "stream-piece-bytes",
                stream_piece,
                "512 to 1048576 bytes",
            ));
        }
        let event_stream_idle_timeout = match self.event_stream_idle_timeout_secs {
            None => defaults.event_stream_idle_timeout,
            Some(0) => None,
            secs => Some(timeout(
                "event-stream-idle-timeout-secs",
                secs,
                DEFAULT_EVENT_STREAM_IDLE_TIMEOUT,
            )?),
        };
        let mode = match self.mode.as_deref() {
            None => defaults.mode,
            Some(text) => text.parse::<Mode>().map_err(|e| ProxyConfigError {
                key: "mode",
                // bn-24i0: a credential written into the URL is not echoed.
                value: teapot_core::mode::redact_userinfo(text),
                range: EXPECTED_FORMS,
                detail: Some(e.to_string()),
            })?,
        };
        Ok(ProxySettings {
            address: self.address.unwrap_or(defaults.address),
            port: self.port.map_or(PortChoice::Default, PortChoice::Exact),
            workers,
            backlog,
            max_connections,
            header_timeout: timeout(
                "header-timeout-secs",
                self.header_timeout_secs,
                defaults.header_timeout,
            )?,
            idle_timeout: timeout(
                "idle-timeout-secs",
                self.idle_timeout_secs,
                defaults.idle_timeout,
            )?,
            shutdown_grace: timeout(
                "shutdown-grace-secs",
                self.shutdown_grace_secs,
                defaults.shutdown_grace,
            )?,
            upstream_connect_timeout: timeout(
                "upstream-connect-timeout-secs",
                self.upstream_connect_timeout_secs,
                defaults.upstream_connect_timeout,
            )?,
            upstream_response_timeout: timeout(
                "upstream-response-timeout-secs",
                self.upstream_response_timeout_secs,
                defaults.upstream_response_timeout,
            )?,
            upstream_idle_timeout: timeout(
                "upstream-idle-timeout-secs",
                self.upstream_idle_timeout_secs,
                defaults.upstream_idle_timeout,
            )?,
            buffer_limit,
            stream_piece,
            event_stream_idle_timeout,
            mode,
        })
    }
}

fn out_of_range(
    key: &'static str,
    value: impl std::fmt::Display,
    range: &'static str,
) -> ProxyConfigError {
    ProxyConfigError {
        key,
        value: value.to_string(),
        range,
        detail: None,
    }
}

fn timeout(
    key: &'static str,
    secs: Option<u64>,
    default: Duration,
) -> Result<Duration, ProxyConfigError> {
    match secs {
        None => Ok(default),
        Some(secs) if (1..=MAX_TIMEOUT_SECS).contains(&secs) => Ok(Duration::from_secs(secs)),
        Some(secs) => Err(out_of_range(key, secs, "1 to 86400 seconds")),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::config::{Config, ConfigError, SECTIONS};

    #[test]
    fn absent_section_gives_loopback_defaults() {
        let config = Config::parse_with(Path::new("c.toml"), "", SECTIONS).expect("parse");
        let settings = config
            .section::<Proxy>()
            .expect("section")
            .settings()
            .expect("settings");
        assert_eq!(settings, ProxySettings::default());
        assert!(settings.is_loopback());
        assert_eq!(settings.port, PortChoice::Default);
        assert_eq!(settings.workers, 4);
        assert!(settings.backlog >= 1024);
    }

    #[test]
    fn every_key_is_read() {
        let text = "\
[proxy]
address = \"::1\"
port = 18080
workers = 2
backlog = 4096
max-connections = 64
header-timeout-secs = 5
idle-timeout-secs = 7
shutdown-grace-secs = 1
upstream-connect-timeout-secs = 3
upstream-response-timeout-secs = 4
upstream-idle-timeout-secs = 6
buffer-limit-bytes = 65536
stream-piece-bytes = 4096
event-stream-idle-timeout-secs = 0
mode = \"reverse:https://target.example.test\"
";
        let config = Config::parse_with(Path::new("c.toml"), text, SECTIONS).expect("parse");
        let settings = config
            .section::<Proxy>()
            .expect("section")
            .settings()
            .expect("settings");
        assert_eq!(
            settings,
            ProxySettings {
                address: "::1".parse().expect("addr"),
                port: PortChoice::Exact(18080),
                workers: 2,
                backlog: 4096,
                max_connections: 64,
                header_timeout: Duration::from_secs(5),
                idle_timeout: Duration::from_secs(7),
                shutdown_grace: Duration::from_secs(1),
                upstream_connect_timeout: Duration::from_secs(3),
                upstream_response_timeout: Duration::from_secs(4),
                upstream_idle_timeout: Duration::from_secs(6),
                buffer_limit: 65536,
                stream_piece: 4096,
                event_stream_idle_timeout: None,
                mode: "reverse:https://target.example.test".parse().expect("mode"),
            }
        );
    }

    #[test]
    fn mode_defaults_to_regular_and_a_bad_one_is_refused_with_the_form() {
        assert_eq!(Proxy::default().settings().expect("ok").mode, Mode::Regular);
        let socks: Proxy = toml::from_str("mode = 'socks5'").expect("SOCKS5 config");
        assert_eq!(
            socks.settings().expect("valid SOCKS5 mode").mode,
            Mode::Socks5
        );
        let proxy = Proxy {
            mode: Some("sideways".to_owned()),
            ..Proxy::default()
        };
        let err = proxy.settings().expect_err("unknown word");
        assert_eq!(err.key, "mode");
        let text = err.to_string();
        assert!(text.contains("[proxy] mode = sideways"), "{text}");
        assert!(text.contains("regular, reverse:"), "{text}");
        let proxy = Proxy {
            mode: Some("upstream:https://corp:3128".to_owned()),
            ..Proxy::default()
        };
        assert!(
            proxy
                .settings()
                .expect_err("scheme")
                .to_string()
                .contains("http")
        );
        // The loader checks it too, so `config set proxy.mode` cannot save it.
        let err = Config::parse_with(
            Path::new("c.toml"),
            "[proxy]\nmode = \"reverse:ftp://x\"\n",
            SECTIONS,
        )
        .expect_err("bad mode");
        assert!(matches!(err, ConfigError::Section { .. }), "{err}");
    }

    #[test]
    fn non_loopback_is_only_what_was_written() {
        let config = Config::parse_with(
            Path::new("c.toml"),
            "[proxy]\naddress = \"192.0.2.7\"\n",
            SECTIONS,
        )
        .expect("parse");
        let settings = config
            .section::<Proxy>()
            .expect("section")
            .settings()
            .expect("settings");
        assert!(!settings.is_loopback());
    }

    #[test]
    fn bad_body_limits_and_timeouts_are_refused() {
        for (proxy, key) in [
            (
                Proxy {
                    buffer_limit_bytes: Some(MIN_BUFFER_LIMIT - 1),
                    ..Proxy::default()
                },
                "buffer-limit-bytes",
            ),
            (
                Proxy {
                    buffer_limit_bytes: Some(MAX_BUFFER_LIMIT + 1),
                    ..Proxy::default()
                },
                "buffer-limit-bytes",
            ),
            (
                Proxy {
                    stream_piece_bytes: Some(MIN_STREAM_PIECE - 1),
                    ..Proxy::default()
                },
                "stream-piece-bytes",
            ),
            (
                Proxy {
                    stream_piece_bytes: Some(MAX_STREAM_PIECE + 1),
                    ..Proxy::default()
                },
                "stream-piece-bytes",
            ),
            (
                Proxy {
                    event_stream_idle_timeout_secs: Some(MAX_TIMEOUT_SECS + 1),
                    ..Proxy::default()
                },
                "event-stream-idle-timeout-secs",
            ),
        ] {
            let err = proxy.settings().expect_err(key);
            assert_eq!(err.key, key);
            assert!(err.to_string().contains(key), "{err}");
        }
    }

    #[test]
    fn unknown_keys_and_bad_values_are_refused() {
        let err = Config::parse_with(Path::new("c.toml"), "[proxy]\nlisten = 1\n", SECTIONS)
            .expect_err("unknown key");
        assert!(
            matches!(&err, ConfigError::Section { name, .. } if name == "proxy"),
            "{err}"
        );
        let err = Config::parse_with(
            Path::new("c.toml"),
            "[proxy]\naddress = \"localhost\"\n",
            SECTIONS,
        )
        .expect_err("a name is not an address");
        assert!(matches!(err, ConfigError::Section { .. }), "{err}");

        for (proxy, key) in [
            (
                Proxy {
                    workers: Some(0),
                    ..Proxy::default()
                },
                "workers",
            ),
            (
                Proxy {
                    workers: Some(MAX_WORKERS + 1),
                    ..Proxy::default()
                },
                "workers",
            ),
            (
                Proxy {
                    backlog: Some(0),
                    ..Proxy::default()
                },
                "backlog",
            ),
            (
                Proxy {
                    max_connections: Some(0),
                    ..Proxy::default()
                },
                "max-connections",
            ),
            (
                Proxy {
                    idle_timeout_secs: Some(0),
                    ..Proxy::default()
                },
                "idle-timeout-secs",
            ),
            (
                Proxy {
                    header_timeout_secs: Some(MAX_TIMEOUT_SECS + 1),
                    ..Proxy::default()
                },
                "header-timeout-secs",
            ),
            (
                Proxy {
                    upstream_idle_timeout_secs: Some(0),
                    ..Proxy::default()
                },
                "upstream-idle-timeout-secs",
            ),
        ] {
            let err = proxy.settings().expect_err(key);
            assert_eq!(err.key, key);
            assert!(err.to_string().contains(key), "{err}");
        }
    }
}
