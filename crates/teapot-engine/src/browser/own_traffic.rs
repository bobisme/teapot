//! The browser's own service calls, refused on a `teapot browser` session's
//! listener (bn-2bfz).
//!
//! Chromium talks to its vendor on its own: time checks, preconnects,
//! account checks, updates. The launch flags ([`super::flags`]) switch most
//! of it off, but not in every build and every mode, and what is left
//! arrives at the proxy. It never goes around the proxy, but without a pass
//! teapot would relay it to the internet: traffic the user did not ask for,
//! sent from the tester's machine, polluting the capture.
//!
//! So every `teapot browser` session gets a listener of its own
//! ([`super::listener`]), and on that listener only a request that matches
//! [`TABLE`] is answered by teapot itself: `403`, code
//! [`BROWSER_OWN_TRAFFIC`], with the fix; the flow is recorded in state
//! `error`, tagged [`BROWSER_OWN_TAG`], counted, and nothing is resolved or
//! dialled. Everything else on the listener is the user's browsing: relayed,
//! with the pass rules unchanged.
//!
//! # Two kinds of entry
//!
//! - **Host** ([`Entry::paths`] empty): a host no person browses to. Refused
//!   at the `CONNECT` (before the `200`) and as a plain-HTTP request.
//! - **Host and paths**: a host people do browse to (`accounts.google.com`,
//!   `www.google.com`). Only the listed paths (the path without the query,
//!   compared exactly) are refused, inside interception or as a plain
//!   request, so the site itself still loads.
//!
//! Hosts are compared whole (no subdomains), on any port.
//!
//! # A host the pass lists is a target
//!
//! A table host that the attached pass lists (a destination names it, or
//! holds an address it resolves to) is never refused by the table: the owner
//! approved it as a target, so the request is the tester's. Only then is the
//! name resolved, and only with a pass attached; with no pass nothing in the
//! table is ever looked up.
//!
//! # How the table was made
//!
//! Measured in the private-network lab of `tests/cli/interop_lab.rs`
//! (`scripts/interop/chromium.sh`) on 2026-11-20, headless, with Chrome for
//! Testing 147.0.7727.15 and Playwright's Chromium 139.0.7258.5: eight page
//! loads (HTTPS, HTTP by name, WebSocket, a large download, a service worker,
//! `Alt-Svc`, WebRTC), one minute idle on a page that does nothing, and a
//! poll page, each in a fresh profile. Every request to a host the test did
//! not navigate to, with the flags of bn-1a5, was one of two, once per
//! launch, in both builds:
//!
//! - `GET http://clients2.google.com/time/1/current?cup2key=...` (plain HTTP):
//!   the network time tracker's secure time query;
//! - `CONNECT www.google.com:443`, then the browser closing the TLS
//!   handshake: the preconnect to the default search engine. No request is
//!   ever sent in it.
//!
//! The idle minute added none. Two flags silence both
//! (`NetworkTimeServiceQuerying` and `PreconnectToSearch` in
//! `--disable-features`, now in [`super::flags::DISABLED_FEATURES`]); with
//! them the same run showed no request to any other host at all. The table
//! is the defence behind the flags: it holds what was observed, what spike 5
//! saw with an earlier flag set (plan 9.1: `accounts.google.com`,
//! `android.clients.google.com`), and the service endpoints the flags are
//! meant to silence, for builds and modes (headed, other vendors) where they
//! do not. Each entry says which.
//!
//! Owner: bn-2bfz.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use asupersync::Cx;
use teapot_core::names::canonical::{CanonicalName, WireHost, canonicalize_server_name};

use crate::dispatch::ConnContext;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// The refusal code.
pub const BROWSER_OWN_TRAFFIC: &str = "browser-own-traffic";

/// The tag on a refused flow.
pub const BROWSER_OWN_TAG: &str = "browser-own";

/// The fix named in a refusal.
pub const OWN_TRAFFIC_FIX: &str = "expected, nothing is broken: this is the browser's own call, not your browsing. To allow it anyway, list the host in the pass";

/// One of the browser's own service calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// The host, canonical (lower case, no trailing dot).
    pub host: &'static str,
    /// The paths refused; empty: every request to the host, and its
    /// `CONNECT`.
    pub paths: &'static [&'static str],
    /// The Chromium feature that makes the call.
    pub feature: &'static str,
    /// How it was observed.
    pub observed: &'static str,
}

/// The browser's own service calls (module docs). Data only: one entry per
/// host.
pub const TABLE: &[Entry] = &[
    Entry {
        host: "clients2.google.com",
        paths: &[],
        feature: "the network time tracker (secure time, `/time/1/current`) and the component updater (`/service/update2`)",
        observed: "bn-2bfz lab: `GET http://clients2.google.com/time/1/current?cup2key=...` once per launch (Chrome for Testing 147, Chromium 139) until `NetworkTimeServiceQuerying` was disabled",
    },
    Entry {
        host: "android.clients.google.com",
        paths: &[],
        feature: "GCM and device check-in (`/checkin`, `/c2dm/register3`)",
        observed: "spike 5 (plan 9.1): a CONNECT with an earlier flag set; not seen in the bn-2bfz lab",
    },
    Entry {
        host: "update.googleapis.com",
        paths: &[],
        feature: "the component updater (`--disable-component-update` silences it)",
        observed: "not seen in the bn-2bfz lab; the updater's endpoint",
    },
    Entry {
        host: "safebrowsing.googleapis.com",
        paths: &[],
        feature: "Safe Browsing list updates and lookups",
        observed: "not seen in the bn-2bfz lab; the Safe Browsing endpoint",
    },
    Entry {
        host: "optimizationguide-pa.googleapis.com",
        paths: &[],
        feature: "the optimisation guide's hints (`OptimizationHints` is disabled)",
        observed: "not seen in the bn-2bfz lab; the optimisation guide's endpoint",
    },
    Entry {
        host: "clientservices.googleapis.com",
        paths: &[],
        feature: "the variations (field trial) seed fetch (`--disable-background-networking` silences it)",
        observed: "not seen in the bn-2bfz lab; the variations service's endpoint",
    },
    Entry {
        host: "content-autofill.googleapis.com",
        paths: &[],
        feature: "the autofill server's form-filling hints (`AutofillServerCommunication` is disabled)",
        observed: "bn-11yf: 26 `CONNECT content-autofill.googleapis.com:443` in one headless crawl of the testbed SPA (Playwright's Chromium 1217), before `AutofillServerCommunication` was disabled (bn-1cnz)",
    },
    Entry {
        host: "accounts.google.com",
        paths: &["/ListAccounts", "/ListAccountsNoDict"],
        feature: "the Google account cookie manager (sign-in), listing the accounts signed in",
        observed: "spike 5 (plan 9.1): a CONNECT to accounts.google.com; the paths are the cookie manager's; not seen in the bn-2bfz lab",
    },
    Entry {
        host: "www.google.com",
        paths: &["/async/newtab_ogb", "/async/newtab_promos"],
        feature: "the preconnect to the default search engine (`PreconnectToSearch`, a CONNECT with no request), and the new tab page's bar and promotions",
        observed: "bn-2bfz lab: `CONNECT www.google.com:443` once per launch, the handshake abandoned, until `PreconnectToSearch` was disabled; the paths are the new tab page's (headed only), not seen",
    },
];

/// The host entry (every request) for `host`, if any.
#[must_use]
pub fn host_entry(host: &str) -> Option<&'static Entry> {
    TABLE
        .iter()
        .find(|e| e.paths.is_empty() && e.host.eq_ignore_ascii_case(host))
}

/// The entry that refuses a request for `target` (the request target: origin
/// or absolute form) to `host`, if any.
#[must_use]
pub fn request_entry(host: &str, target: &[u8]) -> Option<&'static Entry> {
    let path = path_of(target);
    TABLE.iter().find(|e| {
        e.host.eq_ignore_ascii_case(host)
            && (e.paths.is_empty() || e.paths.iter().any(|p| p.as_bytes() == path))
    })
}

/// The path of a request target, without query or fragment: `/a` of `/a?b`
/// and of `http://h:1/a?b`; `/` for `http://h`; the target itself for any
/// other form (it then matches no listed path).
fn path_of(target: &[u8]) -> &[u8] {
    let rest = if target.first() == Some(&b'/') {
        target
    } else if let Some(at) = target.windows(3).position(|w| w == b"://") {
        let after = &target[at + 3..];
        let end = after
            .iter()
            .position(|b| matches!(b, b'/' | b'?' | b'#'))
            .unwrap_or(after.len());
        match &after[end..] {
            [] | [b'?' | b'#', ..] => return b"/",
            path => path,
        }
    } else {
        return target;
    };
    let end = rest
        .iter()
        .position(|b| matches!(b, b'?' | b'#'))
        .unwrap_or(rest.len());
    &rest[..end]
}

/// The canonical name of `host`, when it is a name (not an IP literal).
#[must_use]
pub fn name_of(host: &str) -> Option<CanonicalName> {
    match canonicalize_server_name(host.as_bytes()) {
        Ok(WireHost::Name(name)) => Some(name),
        _ => None,
    }
}

/// A session listener's table switch and refusal count.
#[derive(Debug, Default)]
pub struct OwnTraffic {
    refused: AtomicU64,
}

impl OwnTraffic {
    /// A fresh count.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests refused so far.
    #[must_use]
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    fn count(&self) {
        self.refused.fetch_add(1, Ordering::Relaxed);
    }
}

/// The refusal message for `entry` and `name`, ending in `; fix: ...`.
fn message(entry: &Entry, name: &CanonicalName) -> String {
    format!(
        "{name} is the browser's own service call ({}), not a page you asked for; teapot browser answers it itself and sends nothing; fix: {OWN_TRAFFIC_FIX}",
        entry.feature
    )
}

/// Decides one request (or `CONNECT`) on a session listener: `Some` is the
/// refusal message (counted) when `entry` matched and the pass does not list
/// `name`; `None` sends it on as usual.
pub async fn refuse<R, D>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    own: &OwnTraffic,
    entry: &Entry,
    name: &CanonicalName,
) -> Option<String>
where
    R: Resolve + 'static,
    D: Dial,
{
    if listed(cx, ctx, name).await {
        tracing::debug!(
            host = name.as_str(),
            "browser's own call to a host the pass lists: sent"
        );
        return None;
    }
    own.count();
    tracing::info!(host = name.as_str(), "browser's own call refused");
    Some(message(entry, name))
}

/// True when the attached pass lists `name` (module docs). Resolves only
/// with a pass attached, and only when no destination names it.
async fn listed<R, D>(cx: &Cx, ctx: &ConnContext<R, D>, name: &CanonicalName) -> bool
where
    R: Resolve + 'static,
    D: Dial,
{
    let gate = &ctx.gate;
    if !gate.is_bound() {
        return false;
    }
    if gate.lists_host(Some(name), &[]) {
        return true;
    }
    let lookup = ctx.resolver.resolve(cx, name.as_str());
    let addrs: Vec<IpAddr> =
        match asupersync::time::timeout(cx.now(), ctx.settings.upstream_timeout, lookup).await {
            Ok(Ok(resolved)) => resolved.addrs,
            // Not known to be listed: refused, and nothing was sent.
            Ok(Err(_)) | Err(_) => return false,
        };
    gate.lists_host(None, &addrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_and_paths_match_as_documented() {
        assert!(host_entry("clients2.google.com").is_some());
        assert!(host_entry("CLIENTS2.google.com").is_some());
        assert!(host_entry("android.clients.google.com").is_some());
        assert!(host_entry("content-autofill.googleapis.com").is_some());
        assert!(request_entry("content-autofill.googleapis.com", b"/v1/pages:get").is_some());
        // Whole names only.
        assert!(host_entry("x.clients2.google.com").is_none());
        assert!(host_entry("google.com").is_none());
        // User-facing hosts are never refused at the CONNECT.
        assert!(host_entry("accounts.google.com").is_none());
        assert!(host_entry("www.google.com").is_none());

        let hit = |h: &str, t: &str| request_entry(h, t.as_bytes()).is_some();
        assert!(hit("clients2.google.com", "/time/1/current?cup2key=1"));
        assert!(hit(
            "clients2.google.com",
            "http://clients2.google.com/time/1/current?cup2key=1"
        ));
        assert!(hit(
            "accounts.google.com",
            "/ListAccounts?gpsia=1&source=ChromiumBrowser"
        ));
        assert!(hit(
            "accounts.google.com",
            "https://accounts.google.com:443/ListAccounts"
        ));
        assert!(!hit("accounts.google.com", "/"));
        assert!(!hit("accounts.google.com", "/signin"));
        assert!(!hit("accounts.google.com", "/ListAccountsX"));
        assert!(!hit("accounts.google.com", "/listaccounts"));
        assert!(hit("www.google.com", "/async/newtab_ogb?hl=en"));
        assert!(!hit("www.google.com", "/search?q=teapot"));
        assert!(!hit("www.google.com", "http://www.google.com"));
        assert!(!hit("example.com", "/ListAccounts"));
    }

    #[test]
    fn paths_of_every_target_form() {
        assert_eq!(path_of(b"/a/b?c#d"), b"/a/b");
        assert_eq!(path_of(b"http://h:1/a?b"), b"/a");
        assert_eq!(path_of(b"http://h"), b"/");
        assert_eq!(path_of(b"http://h?x"), b"/");
        assert_eq!(path_of(b"h:443"), b"h:443");
        assert_eq!(path_of(b"*"), b"*");
        assert_eq!(path_of(b""), b"");
    }

    #[test]
    fn every_entry_is_canonical_documented_and_once() {
        let mut hosts: Vec<&str> = TABLE.iter().map(|e| e.host).collect();
        hosts.sort_unstable();
        hosts.dedup();
        assert_eq!(hosts.len(), TABLE.len(), "one entry per host");
        for e in TABLE {
            assert_eq!(
                name_of(e.host).as_ref().map(CanonicalName::as_str),
                Some(e.host),
                "{e:?}"
            );
            assert!(!e.feature.is_empty() && !e.observed.is_empty(), "{e:?}");
            assert!(
                e.paths
                    .iter()
                    .all(|p| p.starts_with('/') && !p.contains('?')),
                "{e:?}"
            );
        }
        let msg = message(&TABLE[0], &name_of("clients2.google.com").expect("name"));
        assert!(msg.contains("; fix: "), "{msg}");
    }
}
