//! The `[oob]` config section: the project's one out-of-band interaction
//! server (bn-a4rr, notes/oob-layout.md section 5, docs/oob.md).
//!
//! ```toml
//! [oob]
//! server = "https://203.0.113.5:8443"
//! pin = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
//! client = "oob.client"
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
//!
//! Only the shapes are checked here; the engine checks the rest (the
//! session, its secret and its origins) when a command uses the server.
//!
//! Owner: bn-a4rr.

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
