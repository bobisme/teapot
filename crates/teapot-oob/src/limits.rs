//! Every bound the server enforces, its value and how often it was reached:
//! the one table `/v1/health` renders (bn-3fzd; notes/oob-layout.md section
//! 14).
//!
//! - A bound is counted only by [`Reached::add`] with its [`Bound`], and
//!   health lists every [`Bound`] of the listeners that run
//!   ([`Bound::active`]), so a bound that is counted always has its health
//!   entry.
//! - [`Bound::value`] takes every field of [`Limits`], [`ReadLimits`] and
//!   [`DnsLimits`] by name, without `..`: a new field fails the build until
//!   it is bound here, and a bound field left out is an unused variable,
//!   which the lints refuse.
//! - A test reads every numeric and `Duration` constant in the crate's
//!   sources and fails on one that is neither a bound's value nor listed with
//!   why it is no bound.
//!
//! Each cause has its own bound: a head cut at its byte limit, at its line
//! limit and at its start-line limit are three entries, and a request that
//! stopped arriving is counted only under the timeout that ended it.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::dns_listener::DnsLimits;
use crate::http::{Cut, ReadLimits};
use crate::server::Limits;

/// Which listeners must run for a bound to apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Always: the interaction and API listeners and the store.
    Always,
    /// With `--https`.
    Https,
    /// With `--dns`.
    Dns,
}

/// Which listener read a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reader {
    /// `--http`, and `--https` after its handshake.
    Interaction,
    /// `--api`.
    Api,
}

macro_rules! bounds {
    ($($(#[doc = $doc:literal])+ $variant:ident = $name:literal, $scope:ident;)+) => {
        /// One bound the server enforces (module docs).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Bound {
            $($(#[doc = $doc])+ $variant,)+
        }

        impl Bound {
            /// Every bound, in the order health lists them.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// Its name in health: the unit is its suffix (`-bytes`, `-ms`),
            /// else it is a count.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }

            /// The listeners it needs.
            #[must_use]
            pub const fn scope(self) -> Scope {
                match self {
                    $(Self::$variant => Scope::$scope,)+
                }
            }
        }
    };
}

bounds! {
    /// Interaction connections at once; one more is closed unread.
    Connections = "connections", Always;
    /// Requests on one interaction connection.
    RequestsPerConnection = "requests-per-connection", Always;
    /// An interaction head cut at its byte limit.
    HeadBytes = "head-bytes", Always;
    /// An interaction head cut at its header-line limit.
    HeaderLines = "header-lines", Always;
    /// An interaction head whose start line is over its limit.
    StartLineBytes = "start-line-bytes", Always;
    /// An interaction body cut at its limit, on the wire.
    BodyBytes = "body-bytes", Always;
    /// An interaction chunk-size line whose extensions are over the limit.
    ChunkExtensionBytes = "chunk-extension-bytes", Always;
    /// An interaction trailer section over its byte limit or the
    /// header-line limit (the codec does not say which). The value is the
    /// byte limit.
    TrailerBytes = "trailer-bytes", Always;
    /// An interaction request not whole within the time from its first
    /// byte.
    ReadTimeout = "read-timeout-ms", Always;
    /// An interaction connection with no next request in time.
    IdleTimeout = "idle-timeout-ms", Always;
    /// API connections at once; one more is closed unread.
    ApiConnections = "api-connections", Always;
    /// An API head cut at its byte limit.
    ApiHeadBytes = "api-head-bytes", Always;
    /// An API head cut at its header-line limit.
    ApiHeaderLines = "api-header-lines", Always;
    /// An API head whose start line is over its limit.
    ApiStartLineBytes = "api-start-line-bytes", Always;
    /// An API body cut at its limit (answered `413` once authenticated).
    ApiBodyBytes = "api-body-bytes", Always;
    /// An API chunk-size line whose extensions are over the limit.
    ApiChunkExtensionBytes = "api-chunk-extension-bytes", Always;
    /// An API trailer section over its limit (as `trailer-bytes`).
    ApiTrailerBytes = "api-trailer-bytes", Always;
    /// An API request not whole in time.
    ApiReadTimeout = "api-read-timeout-ms", Always;
    /// An API connection that sent no request in time.
    ApiIdleTimeout = "api-idle-timeout-ms", Always;
    /// An API TLS handshake that did not finish in time.
    ApiHandshake = "api-handshake-ms", Always;
    /// A mint request whose purpose is too long (answered `400`).
    ApiPurposeBytes = "api-purpose-bytes", Always;
    /// A listing that asked for more than a page holds (answered `400`).
    ApiPageSize = "api-page-size", Always;
    /// An answer, or the close after it, not written in time: every TCP
    /// listener.
    WriteTimeout = "write-timeout-ms", Always;
    /// A close that stopped reading what the peer still sent at its time.
    LingerTime = "linger-ms", Always;
    /// A close that stopped reading what the peer still sent at its bytes.
    LingerBytes = "linger-bytes", Always;
    /// Interactions refused at the per-label cap; counted in the store,
    /// since the data directory was made.
    PerLabel = "per-label", Always;
    /// Writes refused at the store cap (interactions, mints, new unmatched
    /// sources); counted in the store, since the data directory was made.
    StoreBytes = "store-bytes", Always;
    /// New unmatched sources not kept: as many are kept already.
    UnmatchedSources = "unmatched-sources", Always;
    /// A new unmatched source whose first request was kept cut.
    UnmatchedKeepBytes = "unmatched-keep-bytes", Always;
    /// HTTPS connections at once; one more is closed unread.
    HttpsConnections = "https-connections", Https;
    /// An HTTPS `ClientHello` and handshake that did not finish in time.
    HttpsHandshake = "https-handshake-ms", Https;
    /// An HTTPS `ClientHello` longer than the reader takes.
    HttpsHelloBytes = "https-hello-bytes", Https;
    /// DNS queries dropped at the per-source rate.
    DnsPerSource = "dns-per-source", Dns;
    /// DNS queries dropped at the global rate.
    DnsGlobal = "dns-global", Dns;
    /// DNS messages over the query length, dropped.
    DnsQueryBytes = "dns-query-bytes", Dns;
    /// DNS TCP connections at once; one more is closed unread.
    DnsTcpConnections = "dns-tcp-connections", Dns;
    /// DNS TCP connections closed at the message cap.
    DnsTcpQueries = "dns-tcp-queries", Dns;
    /// DNS TCP connections with no next message in time.
    DnsTcpIdle = "dns-tcp-idle-ms", Dns;
    /// DNS TCP messages not whole in time.
    DnsTcpRead = "dns-tcp-read-ms", Dns;
    /// UDP replies sent truncated at the 512-byte bound.
    DnsUdpReplyBytes = "dns-udp-reply-bytes", Dns;
    /// UDP replies sent truncated at twice their query's length.
    DnsUdpReplyRatio = "dns-udp-reply-ratio", Dns;
    /// Delegation checks that used their whole time.
    DnsDelegationBudget = "dns-delegation-budget-ms", Dns;
}

/// Milliseconds, as health shows a time.
fn ms(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn n(v: usize) -> u64 {
    u64::try_from(v).unwrap_or(u64::MAX)
}

impl Bound {
    /// Its value: bytes, milliseconds or a count, as [`Bound::name`] says.
    /// `dns` is the DNS listener's bounds (any, when it does not run).
    #[must_use]
    pub fn value(self, limits: &Limits, dns: &DnsLimits) -> u64 {
        // Every field by name (module docs).
        let Limits {
            max_connections,
            max_api_connections,
            requests_per_connection,
            http,
            api,
            handshake_timeout,
            per_label,
            store_bytes,
        } = *limits;
        let ReadLimits {
            head_bytes,
            header_lines,
            start_line_bytes,
            body_bytes,
            chunk_extension_bytes,
            trailer_bytes,
            read_timeout,
            idle_timeout,
        } = http;
        let ReadLimits {
            head_bytes: api_head_bytes,
            header_lines: api_header_lines,
            start_line_bytes: api_start_line_bytes,
            body_bytes: api_body_bytes,
            chunk_extension_bytes: api_chunk_extension_bytes,
            trailer_bytes: api_trailer_bytes,
            read_timeout: api_read_timeout,
            idle_timeout: api_idle_timeout,
        } = api;
        let DnsLimits {
            per_source,
            global,
            tcp_connections,
            tcp_queries,
            tcp_idle,
            tcp_read,
            delegation_budget,
        } = *dns;
        match self {
            Self::Connections | Self::HttpsConnections => n(max_connections),
            Self::RequestsPerConnection => n(requests_per_connection),
            Self::HeadBytes => n(head_bytes),
            Self::TrailerBytes => n(trailer_bytes),
            Self::HeaderLines => n(header_lines),
            Self::StartLineBytes => n(start_line_bytes),
            Self::BodyBytes => n(body_bytes),
            Self::ChunkExtensionBytes => n(chunk_extension_bytes),
            Self::ReadTimeout => ms(read_timeout),
            Self::IdleTimeout => ms(idle_timeout),
            Self::ApiConnections => n(max_api_connections),
            Self::ApiHeadBytes => n(api_head_bytes),
            Self::ApiTrailerBytes => n(api_trailer_bytes),
            Self::ApiHeaderLines => n(api_header_lines),
            Self::ApiStartLineBytes => n(api_start_line_bytes),
            Self::ApiBodyBytes => n(api_body_bytes),
            Self::ApiChunkExtensionBytes => n(api_chunk_extension_bytes),
            Self::ApiReadTimeout => ms(api_read_timeout),
            Self::ApiIdleTimeout => ms(api_idle_timeout),
            Self::ApiHandshake | Self::HttpsHandshake => ms(handshake_timeout),
            Self::ApiPurposeBytes => n(crate::wire::MAX_PURPOSE),
            Self::ApiPageSize => n(crate::wire::MAX_PAGE),
            Self::WriteTimeout => ms(crate::server::WRITE_TIMEOUT),
            Self::LingerTime => ms(crate::http::LINGER),
            Self::LingerBytes => n(crate::http::LINGER_BYTES),
            Self::PerLabel => per_label,
            Self::StoreBytes => store_bytes,
            Self::UnmatchedSources => crate::store::UNMATCHED_SOURCES,
            Self::UnmatchedKeepBytes => n(crate::store::UNMATCHED_KEEP),
            Self::HttpsHelloBytes => n(crate::client_hello::MAX_HELLO),
            Self::DnsPerSource => u64::from(per_source),
            Self::DnsGlobal => u64::from(global),
            Self::DnsQueryBytes => n(crate::dns::MAX_QUERY),
            Self::DnsTcpConnections => n(tcp_connections),
            Self::DnsTcpQueries => n(tcp_queries),
            Self::DnsTcpIdle => ms(tcp_idle),
            Self::DnsTcpRead => ms(tcp_read),
            Self::DnsUdpReplyBytes => n(crate::dns::MAX_UDP_ANSWER),
            Self::DnsUdpReplyRatio => n(crate::dns::UDP_RATIO),
            Self::DnsDelegationBudget => ms(delegation_budget),
        }
    }

    /// The store's persistent counter of it, for the two the store counts
    /// itself; every other bound is counted in [`Reached`].
    #[must_use]
    pub const fn persistent(self) -> Option<&'static str> {
        match self {
            Self::PerLabel => Some(crate::store::PER_LABEL),
            Self::StoreBytes => Some(crate::store::STORE_BYTES),
            _ => None,
        }
    }

    /// Whether health lists it, given the listeners that run.
    #[must_use]
    pub const fn active(self, https: bool, dns: bool) -> bool {
        match self.scope() {
            Scope::Always => true,
            Scope::Https => https,
            Scope::Dns => dns,
        }
    }

    /// The bound a request read by `reader` reached, by its cut.
    #[must_use]
    pub const fn of_cut(cut: Cut, reader: Reader) -> Self {
        let api = matches!(reader, Reader::Api);
        match cut {
            Cut::HeadBytes if api => Self::ApiHeadBytes,
            Cut::HeadBytes => Self::HeadBytes,
            Cut::HeaderLines if api => Self::ApiHeaderLines,
            Cut::HeaderLines => Self::HeaderLines,
            Cut::StartLineBytes if api => Self::ApiStartLineBytes,
            Cut::StartLineBytes => Self::StartLineBytes,
            Cut::BodyBytes if api => Self::ApiBodyBytes,
            Cut::BodyBytes => Self::BodyBytes,
            Cut::ChunkExtensionBytes if api => Self::ApiChunkExtensionBytes,
            Cut::ChunkExtensionBytes => Self::ChunkExtensionBytes,
            Cut::TrailerBytes if api => Self::ApiTrailerBytes,
            Cut::TrailerBytes => Self::TrailerBytes,
            Cut::ReadTimeout if api => Self::ApiReadTimeout,
            Cut::ReadTimeout => Self::ReadTimeout,
        }
    }
}

const COUNT: usize = Bound::ALL.len();

/// How often each bound was reached since this `serve` started.
#[derive(Debug)]
pub struct Reached([AtomicU64; COUNT]);

impl Default for Reached {
    fn default() -> Self {
        Self([const { AtomicU64::new(0) }; COUNT])
    }
}

impl Reached {
    /// `bound` was reached once more.
    pub fn add(&self, bound: Bound) {
        self.0[bound as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// How often `bound` was reached.
    #[must_use]
    pub fn get(&self, bound: Bound) -> u64 {
        self.0[bound as usize].load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;

    /// What a constant of the sources is: the value of a bound, or why it
    /// is none.
    enum Is {
        Bound(Bound),
        Not(&'static str),
    }

    const LISTED_TEXT: &str = "bn-gg3q: a listed text field's bound; a field past it is cut and named in its row's `cut`, nothing is refused";

    const WIRE: &str = "a wire-format size or code, not a bound the server picks";
    const START: &str = "checked when serve starts or a local command runs: refused with \
                         an error the operator reads, not counted";
    const DELEGATION: &str = "bounds the delegation check's own lookups to the system \
                              resolver; a lookup it stops fails the check, and the reason is \
                              in health's dns.delegation";

    use Is::{Bound as B, Not};

    /// Every numeric and `Duration` constant in `src/`, by `file::NAME`.
    const CONSTANTS: &[(&str, Is)] = &[
        ("cert.rs::MAX_PEM", Not(START)),
        ("client_hello.rs::MAX_HELLO", B(Bound::HttpsHelloBytes)),
        ("client_hello.rs::RECORD_HEADER", Not(WIRE)),
        ("client_hello.rs::HANDSHAKE", Not(WIRE)),
        (
            "client_hello.rs::MAX_FRAGMENT",
            Not(
                "TLS's own record limit (RFC 8446): a longer record is no hello, \
                     and rustls refuses it",
            ),
        ),
        ("client_hello.rs::MESSAGE_HEADER", Not(WIRE)),
        ("client_hello.rs::CLIENT_HELLO", Not(WIRE)),
        ("client_hello.rs::SERVER_NAME", Not(WIRE)),
        ("client_hello.rs::HOST_NAME", Not(WIRE)),
        (
            "delegation.rs::CHECK_INTERVAL",
            Not("how long a check's result is used: no request is refused"),
        ),
        ("delegation.rs::CHECK_BUDGET", B(Bound::DnsDelegationBudget)),
        ("delegation.rs::MAX_TCP_ANSWER", Not(DELEGATION)),
        ("delegation.rs::QUERY_TIMEOUT", Not(DELEGATION)),
        ("delegation.rs::MAX_SERVERS", Not(DELEGATION)),
        ("dns.rs::HEADER", Not(WIRE)),
        ("dns.rs::MAX_QUERY", B(Bound::DnsQueryBytes)),
        ("dns.rs::MAX_UDP_ANSWER", B(Bound::DnsUdpReplyBytes)),
        (
            "dns.rs::ANSWER_EXTRA",
            Not("bounds the zone built from the flags: refused when serve starts"),
        ),
        ("dns.rs::UDP_RATIO", B(Bound::DnsUdpReplyRatio)),
        (
            "dns.rs::MAX_NAME",
            Not(
                "RFC 1035's name length: a longer name is malformed, counted in \
                     dns.queries.malformed",
            ),
        ),
        (
            "dns.rs::MAX_LABEL",
            Not(
                "RFC 1035's label length: a longer label is malformed, counted in \
                     dns.queries.malformed",
            ),
        ),
        (
            "dns.rs::MAX_JUMPS",
            Not(
                "a query needs no compression pointer: a name with more is malformed, \
                     counted in dns.queries.malformed",
            ),
        ),
        ("dns.rs::LABEL_TTL", Not("a TTL the answers carry")),
        ("dns.rs::APEX_TTL", Not("a TTL the answers carry")),
        ("dns.rs::A", Not(WIRE)),
        ("dns.rs::NS", Not(WIRE)),
        ("dns.rs::CNAME", Not(WIRE)),
        ("dns.rs::SOA", Not(WIRE)),
        ("dns.rs::MX", Not(WIRE)),
        ("dns.rs::TXT", Not(WIRE)),
        ("dns.rs::AAAA", Not(WIRE)),
        ("dns.rs::ANY", Not(WIRE)),
        ("dns.rs::CLASS_IN", Not(WIRE)),
        ("dns.rs::NOERROR", Not(WIRE)),
        ("dns.rs::FORMERR", Not(WIRE)),
        ("dns.rs::NXDOMAIN", Not(WIRE)),
        ("dns.rs::NOTIMP", Not(WIRE)),
        ("dns.rs::REFUSED", Not(WIRE)),
        ("dns.rs::FLAG_QR", Not(WIRE)),
        ("dns.rs::FLAG_AA", Not(WIRE)),
        ("dns.rs::FLAG_TC", Not(WIRE)),
        ("dns.rs::FLAG_RD", Not(WIRE)),
        ("dns.rs::QNAME_AT", Not(WIRE)),
        (
            "http.rs::READ_CHUNK",
            Not("the size of one socket read, not a bound on what is read"),
        ),
        ("http.rs::LINGER", B(Bound::LingerTime)),
        ("http.rs::LINGER_BYTES", B(Bound::LingerBytes)),
        ("label.rs::LEN", Not(WIRE)),
        ("limits.rs::COUNT", Not("the number of bounds")),
        ("secret.rs::BYTES", Not(WIRE)),
        ("server.rs::WRITE_TIMEOUT", B(Bound::WriteTimeout)),
        (
            "server.rs::BACKLOG",
            Not(
                "the kernel's accept queue: the kernel enforces it and does not say \
                     when it is full",
            ),
        ),
        ("server.rs::DEFAULT_MAX_STORE", B(Bound::StoreBytes)),
        ("server.rs::MAX_DOMAIN", Not(START)),
        ("store.rs::UNMATCHED_KEEP", B(Bound::UnmatchedKeepBytes)),
        ("store.rs::UNMATCHED_SOURCES", B(Bound::UnmatchedSources)),
        ("store.rs::MAX_CLIENT_NAME", Not(START)),
        (
            "store.rs::SCHEMA_VERSION",
            Not("the version of the database schema, not a limit"),
        ),
        (
            "store.rs::ROW_OVERHEAD",
            Not("what a row is charged beside its bytes, part of store-bytes"),
        ),
        (
            "store.rs::BUSY_TIMEOUT",
            Not(
                "SQLite's wait for its own lock: past it the write fails, counted in \
                     health's store.errors",
            ),
        ),
        ("ulid.rs::LEN", Not(WIRE)),
        ("wire.rs::MAX_PURPOSE", B(Bound::ApiPurposeBytes)),
        (
            "wire.rs::DEFAULT_PAGE",
            Not("the page size when none is asked, not a bound"),
        ),
        ("wire.rs::MAX_PAGE", B(Bound::ApiPageSize)),
        ("wire.rs::MAX_HEAD", B(Bound::HeadBytes)),
        ("wire.rs::MAX_BODY", B(Bound::BodyBytes)),
        ("wire.rs::MAX_RAW", Not("MAX_HEAD + MAX_BODY, for clients")),
        ("wire.rs::MAX_REQUEST_TEXT", Not(LISTED_TEXT)),
        ("wire.rs::MAX_METHOD_TEXT", Not(LISTED_TEXT)),
        ("wire.rs::MAX_HOST_TEXT", Not(LISTED_TEXT)),
        ("wire.rs::MAX_TARGET_TEXT", Not(LISTED_TEXT)),
        ("wire.rs::MAX_SNI_TEXT", Not(LISTED_TEXT)),
        ("wire.rs::MAX_DNS_NAME_TEXT", Not(LISTED_TEXT)),
        ("wire.rs::MAX_NOTE_TEXT", Not(LISTED_TEXT)),
        ("wire.rs::MAX_SHORT_TEXT", Not(LISTED_TEXT)),
        (
            "wire.rs::MAX_INTERACTION_JSON",
            Not("the sum of the listed text bounds, for clients"),
        ),
        ("wire.rs::STORE_FULL_STATUS", Not(WIRE)),
    ];

    /// The types a bound can have.
    const NUMERIC: &[&str] = &["usize", "u64", "u32", "u16", "u8", "i64", "i32", "Duration"];

    /// `file::NAME` of every numeric or `Duration` constant in `src/`,
    /// tests left out.
    fn scanned() -> BTreeSet<String> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = BTreeSet::new();
        for entry in std::fs::read_dir(&dir).expect("src") {
            let path = entry.expect("entry").path();
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let file = path
                .file_name()
                .expect("name")
                .to_string_lossy()
                .into_owned();
            let text = std::fs::read_to_string(&path).expect("read");
            for line in text.lines() {
                let line = line.trim();
                if line == "#[cfg(test)]" {
                    break;
                }
                let line = line
                    .strip_prefix("pub(crate) ")
                    .or_else(|| line.strip_prefix("pub "))
                    .unwrap_or(line);
                let Some(rest) = line.strip_prefix("const ") else {
                    continue;
                };
                let Some((name, rest)) = rest.split_once(':') else {
                    continue;
                };
                let ty = rest.split('=').next().unwrap_or("").trim();
                if NUMERIC.contains(&ty) {
                    found.insert(format!("{file}::{}", name.trim()));
                }
            }
        }
        found
    }

    #[test]
    fn every_constant_is_a_bound_or_says_why_not() {
        let listed: BTreeMap<&str, &Is> = CONSTANTS.iter().map(|(c, is)| (*c, is)).collect();
        let scanned = scanned();
        let missing: Vec<&String> = scanned
            .iter()
            .filter(|c| !listed.contains_key(c.as_str()))
            .collect();
        assert!(
            missing.is_empty(),
            "constants with no health entry and no reason they need none: {missing:?}; \
             add a Bound (with its value in Bound::value) or a reason in constants()"
        );
        let stale: Vec<&&str> = listed.keys().filter(|c| !scanned.contains(**c)).collect();
        assert!(stale.is_empty(), "listed but not in src: {stale:?}");
        for (name, is) in &listed {
            if let Is::Not(why) = is {
                assert!(!why.is_empty(), "{name}");
            }
        }
    }

    #[test]
    fn a_constant_bound_has_the_constant_as_its_value() {
        let limits = Limits::default();
        let dns = DnsLimits::default();
        let ms = |d: std::time::Duration| u64::try_from(d.as_millis()).expect("ms");
        let n = |v: usize| u64::try_from(v).expect("n");
        let want: BTreeMap<&str, u64> = [
            (
                "client_hello.rs::MAX_HELLO",
                n(crate::client_hello::MAX_HELLO),
            ),
            (
                "delegation.rs::CHECK_BUDGET",
                ms(crate::delegation::CHECK_BUDGET),
            ),
            ("dns.rs::MAX_QUERY", n(crate::dns::MAX_QUERY)),
            ("dns.rs::MAX_UDP_ANSWER", n(crate::dns::MAX_UDP_ANSWER)),
            ("dns.rs::UDP_RATIO", n(crate::dns::UDP_RATIO)),
            ("http.rs::LINGER", ms(crate::http::LINGER)),
            ("http.rs::LINGER_BYTES", n(crate::http::LINGER_BYTES)),
            ("server.rs::WRITE_TIMEOUT", ms(crate::server::WRITE_TIMEOUT)),
            (
                "server.rs::DEFAULT_MAX_STORE",
                crate::server::DEFAULT_MAX_STORE,
            ),
            ("store.rs::UNMATCHED_KEEP", n(crate::store::UNMATCHED_KEEP)),
            (
                "store.rs::UNMATCHED_SOURCES",
                crate::store::UNMATCHED_SOURCES,
            ),
            ("wire.rs::MAX_PURPOSE", n(crate::wire::MAX_PURPOSE)),
            ("wire.rs::MAX_PAGE", n(crate::wire::MAX_PAGE)),
            ("wire.rs::MAX_HEAD", n(crate::wire::MAX_HEAD)),
            ("wire.rs::MAX_BODY", n(crate::wire::MAX_BODY)),
        ]
        .into_iter()
        .collect();
        let mut seen = BTreeSet::new();
        for (name, is) in CONSTANTS {
            let Is::Bound(bound) = is else {
                continue;
            };
            let Some(&value) = want.get(*name) else {
                panic!("{name} is listed as a bound: check its value here");
            };
            assert_eq!(bound.value(&limits, &dns), value, "{name}");
            seen.insert(*name);
        }
        assert_eq!(
            seen.len(),
            want.len(),
            "a checked constant is no longer a bound"
        );
    }

    #[test]
    fn names_are_distinct_and_the_index_is_the_order() {
        let names: BTreeSet<&str> = Bound::ALL.iter().map(|b| b.name()).collect();
        assert_eq!(names.len(), Bound::ALL.len());
        for (i, b) in Bound::ALL.iter().enumerate() {
            assert_eq!(*b as usize, i, "{}", b.name());
        }
        let reached = Reached::default();
        reached.add(Bound::ApiBodyBytes);
        assert_eq!(reached.get(Bound::ApiBodyBytes), 1);
        assert_eq!(reached.get(Bound::BodyBytes), 0);
    }

    /// bn-20gbn (review cr-1u6ubd th-zsr20x): a limit inside another one
    /// must be smaller than it, or input stopped by the outer one is
    /// never counted under the inner. The defaults of both listeners.
    #[test]
    fn every_default_limit_can_be_reached_before_the_one_around_it() {
        let limits = Limits::default();
        assert_eq!(limits.http.unreachable(), None);
        assert_eq!(limits.api.unreachable(), None);
        // The check itself: the values before the fix are named.
        let before = crate::http::ReadLimits {
            chunk_extension_bytes: 4 * 1024,
            trailer_bytes: 16 * 1024,
            ..limits.api
        };
        assert_eq!(before.unreachable(), Some("chunk_extension_bytes"));
        let before = crate::http::ReadLimits {
            trailer_bytes: 16 * 1024,
            ..limits.api
        };
        assert_eq!(before.unreachable(), Some("trailer_bytes"));
    }
}
