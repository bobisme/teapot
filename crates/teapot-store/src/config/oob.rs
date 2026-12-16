//! The `[oob]` config section: the project's one out-of-band interaction
//! server (bn-a4rr, notes/oob-layout.md section 5, docs/oob.md).
//!
//! ```toml
//! [oob]
//! server = "https://203.0.113.5:8443"
//! pin = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
//! client = "oob.client"
//! excluded-sources = ["198.51.100.0/24", "2001:db8::/32"]
//! ```
//!
//! - `server` is the API listener (`teapot oob serve --api`): `https`, a
//!   host and an optional port (443 when left out), no path.
//! - `pin` is the API certificate's `sha256:` fingerprint, as `serve` and
//!   `client add` print it. There is no other trust: no system roots.
//! - `client` is NOT the client secret. Like every credential, the value
//!   lives in `project.db`: it names a session secret,
//!   `SESSION.NAME` (`teapot sessions create SESSION --origin SERVER
//!   --secret NAME=@FILE`). The session's origins must admit `server`, as
//!   for every session secret.
//! - `excluded-sources` (bn-9ys7f, scourge ADR SSRF-04): networks whose
//!   callbacks are never a blind check's finding, judged exactly as
//!   teapot's own egress is (`source-excluded`). At most
//!   [`MAX_EXCLUDED_SOURCES`] entries, each an address or `ADDRESS/PREFIX`
//!   with no host bits set ([`SourceNet`]). A bad entry is a config error,
//!   never skipped.
//!
//! Only the shapes are checked here; the engine checks the rest (the
//! session, its secret and its origins) when a command uses the server.
//!
//! Owner: bn-a4rr.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// Section `oob` as written in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Oob {
    /// The API, `https://HOST[:PORT]`.
    pub server: Option<String>,
    /// The API certificate pin, `sha256:<64 hex>`.
    pub pin: Option<String>,
    /// The session secret that holds the client secret, `SESSION.NAME`.
    pub client: Option<String>,
    /// bn-9ys7f: networks whose callbacks are excluded like teapot's own
    /// egress ([`SourceNet`]).
    pub excluded_sources: Option<Vec<String>>,
}

/// bn-9ys7f: the most entries `oob.excluded-sources` holds.
pub const MAX_EXCLUDED_SOURCES: usize = 64;

/// bn-9ys7f: one network of `oob.excluded-sources`.
///
/// An address and a prefix length, with no host bits set. A bare address
/// is the network of that one address (`/32`, `/128`). An IPv4-mapped IPv6
/// network is refused: write the IPv4 form, which is how a source is
/// compared ([`IpAddr::to_canonical`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SourceNet {
    addr: IpAddr,
    prefix: u8,
}

impl SourceNet {
    /// Whether `ip` (canonical: an IPv4-mapped IPv6 address is read as the
    /// IPv4 one) is in this network.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(ip) & mask == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(ip) & mask == u128::from(net)
            }
            _ => false,
        }
    }
}

impl FromStr for SourceNet {
    type Err = String;

    /// Reads `ADDRESS` or `ADDRESS/PREFIX`.
    ///
    /// # Errors
    ///
    /// What is wrong, never the text itself.
    fn from_str(text: &str) -> Result<Self, String> {
        const SHAPE: &str = "oob.excluded-sources holds addresses or networks, ADDRESS or ADDRESS/PREFIX (198.51.100.0/24, 2001:db8::/32)";
        let (addr, prefix) = match text.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (text, None),
        };
        let addr: IpAddr = addr.parse().map_err(|_| SHAPE.to_owned())?;
        if let IpAddr::V6(v6) = addr
            && v6.to_ipv4_mapped().is_some()
        {
            return Err(
                "oob.excluded-sources holds an IPv4-mapped IPv6 network: write its IPv4 form"
                    .to_owned(),
            );
        }
        let most: u8 = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => most,
            Some(p) => p
                .bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| p.parse::<u8>().ok())
                .flatten()
                .filter(|p| *p <= most)
                .ok_or_else(|| format!("oob.excluded-sources: a prefix length is 0 to {most}"))?,
        };
        let net = Self { addr, prefix };
        if net.host_bits(addr) {
            return Err("oob.excluded-sources holds a network with host bits set: write the network's first address (198.51.100.0/24, not 198.51.100.7/24)".to_owned());
        }
        Ok(net)
    }
}

impl SourceNet {
    /// Whether `addr` has bits set past the prefix.
    fn host_bits(&self, addr: IpAddr) -> bool {
        match addr {
            IpAddr::V4(a) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(a) & !mask != 0
            }
            IpAddr::V6(a) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(a) & !mask != 0
            }
        }
    }
}

impl fmt::Display for SourceNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl TryFrom<String> for SourceNet {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        text.parse()
    }
}

impl From<SourceNet> for String {
    fn from(net: SourceNet) -> Self {
        net.to_string()
    }
}

/// bn-9ys7f: reads `oob.excluded-sources`: at most
/// [`MAX_EXCLUDED_SOURCES`] networks, each one [`SourceNet`].
///
/// # Errors
///
/// The first bad entry or a list that is too long; never the text.
pub fn parse_excluded(list: &[String]) -> Result<Vec<SourceNet>, String> {
    if list.len() > MAX_EXCLUDED_SOURCES {
        return Err(format!(
            "oob.excluded-sources holds {} entries; at most {MAX_EXCLUDED_SOURCES}",
            list.len()
        ));
    }
    list.iter().map(|t| t.parse()).collect()
}

/// The API's address as configured: the host as written (an IPv6 address
/// without its brackets) and the port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// The host: a name, an IPv4 address or an IPv6 address.
    pub host: String,
    /// The port.
    pub port: u16,
}

impl Server {
    /// `https://host:port`, the origin a session's origins must admit.
    #[must_use]
    pub fn origin(&self) -> String {
        if self.host.contains(':') {
            format!("https://[{}]:{}", self.host, self.port)
        } else {
            format!("https://{}:{}", self.host, self.port)
        }
    }
}

impl Section for Oob {
    const NAME: &'static str = "oob";
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "oob.server",
            "string",
            None,
            AtStart,
            "The out-of-band interaction server's API, https://HOST[:PORT] (no path)",
        ),
        KeyInfo::new(
            "oob.pin",
            "string",
            None,
            AtStart,
            "The API certificate's pin, sha256:<64 hex>, as `teapot oob serve` and `teapot oob client add` print it; nothing else is trusted",
        ),
        KeyInfo::new(
            "oob.client",
            "string",
            None,
            AtStart,
            "The session secret that holds the client secret, SESSION.NAME (never the secret itself); the session's origins must admit oob.server",
        ),
        KeyInfo::new(
            "oob.excluded-sources",
            "string-list",
            Some("[]"),
            AtStart,
            "Addresses or networks (ADDRESS/PREFIX, at most 64) whose callbacks are never a blind check's finding, judged as teapot's own egress is (source-excluded); kept with each label when it is minted",
        ),
    ];

    fn check_range(&self) -> Result<(), String> {
        if let Some(text) = &self.server {
            parse_server(text)?;
        }
        if let Some(text) = &self.pin {
            check_pin(text)?;
        }
        if let Some(text) = &self.client {
            parse_secret(text)?;
        }
        if let Some(list) = &self.excluded_sources {
            parse_excluded(list)?;
        }
        Ok(())
    }
}

/// Reads `https://HOST[:PORT]` (one trailing `/` allowed).
///
/// # Errors
///
/// What is wrong, never the text itself (a mistyped value could be a
/// secret pasted into the wrong key).
pub fn parse_server(text: &str) -> Result<Server, String> {
    const SHAPE: &str = "oob.server is https://HOST[:PORT], with no path, user or query";
    if text.starts_with("http://") {
        return Err(
            "oob.server must be https://: the API is served over pinned TLS only".to_owned(),
        );
    }
    let Some(rest) = text.strip_prefix("https://") else {
        return Err(SHAPE.to_owned());
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\') || !b.is_ascii_graphic())
    {
        return Err(SHAPE.to_owned());
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6.split_once(']').ok_or_else(|| SHAPE.to_owned())?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or_else(|| SHAPE.to_owned())?),
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(
                "oob.server holds an IPv6 address in brackets that does not read".to_owned(),
            );
        }
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if host.is_empty() || host.len() > 253 || host.contains(['[', ']']) {
        return Err(SHAPE.to_owned());
    }
    let port = match port {
        None => 443,
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| "oob.server's port is a number from 1 to 65535".to_owned())?,
    };
    Ok(Server {
        host: host.to_owned(),
        port,
    })
}

/// Checks `sha256:` and 64 hex digits.
///
/// # Errors
///
/// The shape, never the text.
pub fn check_pin(text: &str) -> Result<(), String> {
    let ok = text
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    if ok {
        Ok(())
    } else {
        Err("oob.pin is sha256: and 64 hex digits, as `teapot oob serve` prints it".to_owned())
    }
}

/// Reads `SESSION.NAME`: a session name and a secret name.
///
/// # Errors
///
/// The shape, never the text: a client secret pasted here by mistake must
/// not be printed back.
pub fn parse_secret(
    text: &str,
) -> Result<
    (
        teapot_core::session::SessionName,
        teapot_core::session::SecretName,
    ),
    String,
> {
    const SHAPE: &str = "oob.client names a session secret, SESSION.NAME (`teapot sessions create SESSION --origin SERVER --secret NAME=@FILE`); it never holds the secret itself";
    let (session, name) = text.split_once('.').ok_or_else(|| SHAPE.to_owned())?;
    let session = teapot_core::session::SessionName::new(session).map_err(|_| SHAPE.to_owned())?;
    let name = teapot_core::session::SecretName::new(name).map_err(|_| SHAPE.to_owned())?;
    Ok((session, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servers_read_as_host_and_port() {
        let s = |t: &str| parse_server(t).map(|s| (s.host, s.port));
        assert_eq!(
            s("https://oob.example.test"),
            Ok(("oob.example.test".into(), 443))
        );
        assert_eq!(s("https://127.0.0.1:8443/"), Ok(("127.0.0.1".into(), 8443)));
        assert_eq!(s("https://[::1]:9"), Ok(("::1".into(), 9)));
        assert_eq!(
            parse_server("https://[::1]:9").expect("v6").origin(),
            "https://[::1]:9"
        );
        for bad in [
            "",
            "oob.example.test",
            "http://oob.example.test",
            "https://",
            "https://a/b",
            "https://u@a",
            "https://a:0",
            "https://a:70000",
            "https://a:x",
            "https://a?q",
            "https://[::1",
            "https://[nope]:1",
            "https://a b",
        ] {
            assert!(parse_server(bad).is_err(), "{bad}");
        }
        // The value is never quoted back.
        let err = parse_server("https://s3cr3t-value/x").expect_err("path");
        assert!(!err.contains("s3cr3t"), "{err}");
    }

    #[test]
    fn excluded_sources_are_networks_with_no_host_bits() {
        let net = |t: &str| t.parse::<SourceNet>();
        let v4 = net("198.51.100.0/24").expect("v4");
        assert!(v4.contains("198.51.100.7".parse().expect("ip")));
        assert!(v4.contains("::ffff:198.51.100.7".parse().expect("mapped")));
        assert!(!v4.contains("198.51.101.7".parse().expect("ip")));
        assert!(!v4.contains("2001:db8::1".parse().expect("ip")));
        assert_eq!(v4.to_string(), "198.51.100.0/24");
        let one = net("127.0.0.2").expect("one");
        assert_eq!(one.to_string(), "127.0.0.2/32");
        assert!(one.contains("127.0.0.2".parse().expect("ip")));
        assert!(!one.contains("127.0.0.3".parse().expect("ip")));
        let all = net("0.0.0.0/0").expect("all");
        assert!(all.contains("203.0.113.9".parse().expect("ip")));
        let v6 = net("2001:db8::/32").expect("v6");
        assert!(v6.contains("2001:db8:ffff::1".parse().expect("ip")));
        assert!(!v6.contains("2001:db9::1".parse().expect("ip")));
        assert!(
            net("::/0")
                .expect("all v6")
                .contains("::1".parse().expect("ip"))
        );
        for bad in [
            "",
            "x",
            "198.51.100.7/24",
            "198.51.100.0/33",
            "198.51.100.0/",
            "198.51.100.0/+8",
            "198.51.100.0/24/1",
            "2001:db8::1/32",
            "2001:db8::/129",
            "::ffff:198.51.100.0/120",
            "example.test",
            " 198.51.100.0/24",
        ] {
            assert!(net(bad).is_err(), "{bad}");
        }
        let err = net("s3cr3t/8").expect_err("bad");
        assert!(!err.contains("s3cr3t"), "{err}");
        let many: Vec<String> = (0..=MAX_EXCLUDED_SOURCES)
            .map(|i| format!("10.0.{i}.0/24"))
            .collect();
        assert!(parse_excluded(&many[..MAX_EXCLUDED_SOURCES]).is_ok());
        assert!(parse_excluded(&many).is_err());
    }

    #[test]
    fn a_bad_excluded_source_fails_the_config_load() {
        use crate::config::{Config, SectionEntry, entry};
        static REGISTRY: &[SectionEntry] = &[entry::<Oob>()];
        let load = |text: &str| {
            let tmp = tempfile::tempdir().expect("tempdir");
            let path = tmp.path().join("config.toml");
            std::fs::write(&path, text).expect("write");
            Config::load_with(&path, REGISTRY).and_then(|c| c.section::<Oob>())
        };
        let ok = load("[oob]\nexcluded-sources = [\"198.51.100.0/24\", \"2001:db8::1\"]\n")
            .expect("loads");
        assert_eq!(ok.excluded_sources.map(|l| l.len()), Some(2));
        for bad in [
            "[oob]\nexcluded-sources = [\"198.51.100.0/24\", \"nope\"]\n",
            "[oob]\nexcluded-sources = [\"198.51.100.7/24\"]\n",
            "[oob]\nexcluded-sources = \"198.51.100.0/24\"\n",
            "[oob]\nexcluded_sources = [\"198.51.100.0/24\"]\n",
        ] {
            assert!(load(bad).is_err(), "accepted: {bad}");
        }
        let many: Vec<String> = (0..=MAX_EXCLUDED_SOURCES)
            .map(|i| format!("\"10.0.{i}.0/24\""))
            .collect();
        let text = format!("[oob]\nexcluded-sources = [{}]\n", many.join(", "));
        assert!(load(&text).is_err());
    }

    #[test]
    fn pins_and_secret_names_are_shapes() {
        let pin = format!("sha256:{}", "ab".repeat(32));
        check_pin(&pin).expect("pin");
        for bad in ["", "sha256:", "sha1:00", &pin[..70], &format!("{pin}0")] {
            assert!(check_pin(bad).is_err(), "{bad}");
        }
        let (session, name) = parse_secret("oob.client").expect("ref");
        assert_eq!((session.as_str(), name.as_str()), ("oob", "client"));
        for bad in [
            "",
            "oob",
            ".x",
            "oob.",
            "anon.x",
            "a.b.c",
            "Zm9vYmFyYmF6cXV4",
        ] {
            assert!(parse_secret(bad).is_err(), "{bad}");
        }
        let err = parse_secret("Zm9vYmFyYmF6cXV4").expect_err("no dot");
        assert!(!err.contains("Zm9v"), "{err}");
    }
}
