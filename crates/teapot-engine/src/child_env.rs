//! `teapot run`: proxy and CA variables for curl,
//! Python, Node and Go.
//!
//! The variables are set for the child alone (the CLI sets them on the
//! `Command`, never in its own environment):
//!
//! | Variable | Value | Read by |
//! |---|---|---|
//! | `http_proxy`, `HTTP_PROXY` | the listener | plain-HTTP requests. curl reads only the lowercase form (the uppercase one is ignored because of CGI's `HTTP_*` headers); Python, Node libraries and Go read either |
//! | `https_proxy`, `HTTPS_PROXY` | the listener | HTTPS through `CONNECT`: curl, Python (`urllib`, `requests`, `httpx`), Go's `net/http`, Node clients that honour the variables |
//! | `all_proxy`, `ALL_PROXY` | the SOCKS5 listener as `socks5h://` | curl and other SOCKS-aware tools that use a fallback proxy |
//! | `SSL_CERT_FILE` | the CA PEM | OpenSSL's default trust file: curl built with OpenSSL, Python's `ssl` (`urllib`, `httpx`), Go's `crypto/x509` on Linux, Ruby |
//! | `CURL_CA_BUNDLE` | the CA PEM | the curl tool, whatever TLS library it is built with |
//! | `REQUESTS_CA_BUNDLE` | the CA PEM | Python `requests` and pip, which use certifi and ignore `SSL_CERT_FILE` |
//! | `NODE_EXTRA_CA_CERTS` | the CA PEM | Node, added to its bundled roots (Node ignores `SSL_CERT_FILE`) |
//! | `NODE_USE_ENV_PROXY` | `1` | Node 24.5 and later: without it Node's own `fetch`, `http` and `https` ignore the proxy variables and connect directly (bn-3mn, checked with Node 24.21); older Node ignores it |
//!
//! ASCII case variants of supported proxy names are cleared in the invoking CLI
//! before these values are set on the child. `NO_PROXY` variants are removed,
//! so a list the user keeps for other
//! work does not send this command's traffic around the proxy; loopback
//! targets go through it too, as for the browser. (Go's `net/http` never
//! proxies `localhost` and loopback addresses whatever the variables say.)
//!
//! Trusting only teapot's CA through `SSL_CERT_FILE` is enough: every
//! request goes through the proxy, which verifies the real server's
//! certificate against the system roots itself.
//!
//! Owner: bn-1a5.

use std::path::Path;

use teapot_api::commands::run::EnvVar;

/// The proxy variables and who reads them.
pub const PROXY_VARS: &[(&str, &str)] = &[
    ("http_proxy", "curl (lowercase only), Python, Go"),
    ("HTTP_PROXY", "Python, Go, Node libraries"),
    ("https_proxy", "curl, Python, Go"),
    ("HTTPS_PROXY", "Python, Go, Node libraries"),
];

/// The SOCKS fallback variables and who reads them.
const SOCKS_VARS: &[(&str, &str)] = &[
    ("all_proxy", "curl and SOCKS-aware clients"),
    ("ALL_PROXY", "curl and SOCKS-aware clients"),
];

/// The CA variables and who reads them.
pub const CA_VARS: &[(&str, &str)] = &[
    (
        "SSL_CERT_FILE",
        "OpenSSL: curl, Python ssl, Go crypto/x509, Ruby",
    ),
    ("CURL_CA_BUNDLE", "the curl tool"),
    ("REQUESTS_CA_BUNDLE", "Python requests and pip"),
    ("NODE_EXTRA_CA_CERTS", "Node"),
];

/// Variables with a fixed value, and who reads them.
pub const FIXED_VARS: &[(&str, &str, &str)] = &[(
    "NODE_USE_ENV_PROXY",
    "1",
    "Node 24.5+: its fetch, http and https use the proxy variables",
)];

/// Removed for the child: an exclusion list would bypass the proxy.
pub const REMOVED: &[&str] = &["NO_PROXY", "no_proxy"];

/// Variables to set and remove for the child. Protocols without an endpoint
/// have their inherited proxy variables removed, and the child trusts the
/// CA certificate at `ca_file`.
#[must_use]
pub fn environment(
    ca_file: &Path,
    http: Option<&str>,
    socks: Option<&str>,
) -> (Vec<EnvVar>, Vec<String>) {
    let ca = ca_file.display().to_string();
    let mut set = Vec::new();
    let mut unset = REMOVED.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    for (vars, endpoint) in [(PROXY_VARS, http), (SOCKS_VARS, socks)] {
        for &(name, why) in vars {
            match endpoint {
                Some(url) => set.push(EnvVar {
                    name: name.to_owned(),
                    value: url.to_owned(),
                    why: why.to_owned(),
                }),
                None => unset.push(name.to_owned()),
            }
        }
    }
    set.extend(
        CA_VARS
            .iter()
            .map(|(name, why)| (name, ca.as_str(), why))
            .chain(
                FIXED_VARS
                    .iter()
                    .map(|(name, value, why)| (name, *value, why)),
            )
            .map(|(name, value, why)| EnvVar {
                name: (*name).to_owned(),
                value: value.to_owned(),
                why: (*why).to_owned(),
            }),
    );
    (set, unset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_and_ca_variables_for_curl_python_node_and_go() {
        let (vars, unset) = environment(
            Path::new("/data/teapot/ca/teapot-ca.pem"),
            Some("http://127.0.0.1:8080"),
            Some("socks5h://127.0.0.1:8080"),
        );
        let pairs: Vec<(&str, &str)> = vars
            .iter()
            .map(|v| (v.name.as_str(), v.value.as_str()))
            .collect();
        assert_eq!(
            pairs,
            [
                ("http_proxy", "http://127.0.0.1:8080"),
                ("HTTP_PROXY", "http://127.0.0.1:8080"),
                ("https_proxy", "http://127.0.0.1:8080"),
                ("HTTPS_PROXY", "http://127.0.0.1:8080"),
                ("all_proxy", "socks5h://127.0.0.1:8080"),
                ("ALL_PROXY", "socks5h://127.0.0.1:8080"),
                ("SSL_CERT_FILE", "/data/teapot/ca/teapot-ca.pem"),
                ("CURL_CA_BUNDLE", "/data/teapot/ca/teapot-ca.pem"),
                ("REQUESTS_CA_BUNDLE", "/data/teapot/ca/teapot-ca.pem"),
                ("NODE_EXTRA_CA_CERTS", "/data/teapot/ca/teapot-ca.pem"),
                ("NODE_USE_ENV_PROXY", "1"),
            ]
        );
        assert!(vars.iter().all(|v| !v.why.is_empty()));
        assert_eq!(unset, ["NO_PROXY", "no_proxy"]);
    }

    #[test]
    fn inherited_variables_for_unavailable_protocols_are_removed() {
        let (_, unset) = environment(Path::new("/c"), Some("http://[::1]:9"), None);
        assert_eq!(unset, ["NO_PROXY", "no_proxy", "all_proxy", "ALL_PROXY"]);
        let (_, unset) = environment(Path::new("/c"), None, Some("socks5h://[::1]:9"));
        assert_eq!(
            unset,
            [
                "NO_PROXY",
                "no_proxy",
                "http_proxy",
                "HTTP_PROXY",
                "https_proxy",
                "HTTPS_PROXY"
            ]
        );
    }
}
