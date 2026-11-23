//! The browser's own calls, refused on a `teapot browser` session's listener
//! (bn-2bfz; default-deny bn-1hox).
//!
//! Chromium talks to its vendor on its own: time checks, preconnects,
//! account checks, updates, dictionaries. The launch flags
//! ([`super::flags`]) switch most of it off, but not in every build and
//! every mode, and what is left arrives at the proxy. It never goes around
//! the proxy, but without a pass teapot would relay it to the internet:
//! traffic the user did not ask for, sent from the tester's machine,
//! polluting the capture.
//!
//! So every `teapot browser` session gets a listener of its own
//! ([`super::listener`]), and there a request is relayed as browsing only
//! when it shows that it comes from a page the person is using. Everything
//! else is presumed the browser's own and answered by teapot itself.
//!
//! # The policy (bn-1hox)
//!
//! Until bn-1hox only a request matching [`TABLE`] was refused, and any
//! other request was relayed: a background call the table had never seen
//! (a new Chromium's endpoint, an extension's) went out like browsing, so
//! containment held only while the table was complete. Now the decision
//! defaults to deny. On a session listener, each request is relayed as the
//! person's browsing (with the pass rules unchanged) when at least one of
//! these holds:
//!
//! 1. **A navigation**: `Sec-Fetch-Mode: navigate`, or, when the request has
//!    no `Sec-Fetch-Mode` (plain HTTP to a host that is not loopback),
//!    `Upgrade-Insecure-Requests: 1`. Top-level and frame navigations both;
//!    `teapot browser`'s own start-up navigation (CDP `Page.navigate`, or
//!    the URL on the command line) is one.
//! 2. **Page-linked**: the request's host, or the host of its `Referer` or of
//!    its `Origin` (`http` or `https` only), is a **page host** of this
//!    listener: a host that was navigated to, or that page-linked traffic
//!    reached, on this listener since it opened. So a page's favicon,
//!    images, scripts, stylesheets, `fetch` and XHR, beacons and workers are
//!    relayed, and so is a chain through them (a font a stylesheet on
//!    another host asks for names that host as its `Referer`).
//! 3. **A declared target**: scope covers the host (`teapot scope add`), or
//!    the attached pass lists it (a destination names it or holds an address
//!    it resolves to).
//!
//! A navigated or page-linked request's host becomes a page host. The set is
//! per listener and bounded ([`MAX_PAGE_HOSTS`]); once full, a new host
//! needs evidence of its own.
//!
//! Anything else is presumed the browser's own call, a call [`TABLE`] does
//! not know: `403`, code [`BROWSER_OWN_TRAFFIC`], message "unknown browser
//! call to HOST refused ...", with the exact `teapot scope add HOST` as the
//! fix; the flow is recorded in state `error`, tagged [`BROWSER_OWN_TAG`]
//! and [`BROWSER_OWN_UNKNOWN_TAG`], counted with the listener's refusals,
//! and nothing is resolved (unless a pass must be asked, rule 3) or
//! dialled. The `teapot browser` result lists the distinct hosts
//! (`refused_unknown_hosts`) and warns with the fix, so a refused call that
//! was the person's browsing is seen at once.
//!
//! [`TABLE`] stays, checked first: it names the calls it knows (the
//! refusal says which feature makes them), and it refuses its paths on
//! hosts people do browse (`/ListAccounts` on `accounts.google.com`), where
//! the host alone is page-linked. A navigation records its host even when
//! the table refuses its path: a person who opened that page also gets its
//! favicon. The containment guarantee no longer rests on the table.
//!
//! # Where it is decided, and with what
//!
//! - **Plain HTTP** (`relay::http1`, before the gate, the resolver and the
//!   dial): the request's own headers.
//! - **`CONNECT`** (`crate::connect`): the host alone. A host entry of the
//!   table is refused before the `200`. Any other host gets its `200` and
//!   interception (TLS to teapot's leaf, ALPN `http/1.1` only), and each
//!   request inside is decided as plain HTTP is, with its headers, before
//!   anything is dialled; a `CONNECT` with no request inside (a preconnect)
//!   dials nothing. With a pass attached, the gate resolves the `CONNECT`
//!   host for its address check as on every listener; nothing is dialled.
//! - **A tunnel teapot would not read** (an `ignore-hosts` or pinned host,
//!   no CA, a protocol that is neither TLS nor HTTP): no request inside can
//!   show where it comes from, so the host must be a page host or a
//!   declared target; else it is refused the same way after the `200` and
//!   closed, and nothing is dialled.
//!
//! What is trusted: fetch metadata (`Sec-Fetch-*`) and `Referer` and
//! `Origin` are set by the browser's network stack, and a page cannot forge
//! them for another origin. The guard is against the browser's own
//! machinery, whose calls carry no page as initiator (measured below), not
//! against a hostile browser binary.
//!
//! # What stays allowed, what it costs
//!
//! Everything a page does: its subresources on the navigated host and on
//! any other host it references. An asset on another host B is page-linked
//! whether B is in scope or not; then ordinary policy applies: relayed
//! traffic is not scope-bound, so with no pass it is relayed, and with a
//! pass the gate refuses it unless the pass lists B (unchanged). With a pass
//! attached nothing a page does is refused here that the gate would have
//! sent: a host the pass lists is a declared target.
//!
//! The cost, with no pass: a page whose referrer policy is `no-referrer`
//! sends no `Referer` (and no `Origin` on `no-cors` requests), so its
//! image, script or stylesheet on a host that is not in scope and no other
//! page request reached is refused (`teapot scope add` it). `fetch` and XHR
//! keep their `Origin`.
//!
//! `[browser] refuse-own-traffic = false` turns the table and the default
//! deny off together: the listener then relays like the main one. The main
//! listener and a job's listener (the crawl's, `crate::jobs::listener`,
//! scope-bound already) never use this module's policy.
//!
//! # What a real Chromium sends (bn-1hox measurement)
//!
//! Measured 2026-11-22 with Chrome for Testing 147.0.7727.15, headless, in a
//! private user and network namespace with only loopback (nothing could
//! leave), through teapot's main listener (which records everything): once
//! with Chromium's own defaults (no teapot flags, so its background
//! machinery runs) and once through `teapot browser` (teapot's flags).
//! Pages on `page.test` used `cdn.test` (a stylesheet asking `font.test` for
//! a font and `cdn2.test` for an image, a script, an image), `api.test`
//! (CORS `fetch` from the page, a script and a worker, a beacon), a frame on
//! `frame.test` with an image on `cdn2.test`, and a `no-referrer` page; over
//! HTTPS and plain HTTP.
//!
//! - **Background calls** (only with Chromium's defaults; teapot's flags left
//!   none during the page loads): `GET http://clients2.google.com/time/1/current`
//!   with no fetch metadata, `Referer` or `Origin` at all;
//!   `GET https://redirector.gvt1.com/edgedl/chrome/dict/en-us-10-1.bdic`
//!   (the spell-check dictionary, a host the table did not know) and
//!   `POST https://android.clients.google.com/checkin` with
//!   `Sec-Fetch-Site: none`, `Sec-Fetch-Mode: no-cors`,
//!   `Sec-Fetch-Dest: empty`, and no `Referer` or `Origin`.
//! - **Navigations**: `Sec-Fetch-Mode: navigate` (`Sec-Fetch-Dest: document`
//!   or `iframe`) and `Upgrade-Insecure-Requests: 1`; over plain HTTP only
//!   `Upgrade-Insecure-Requests: 1`. `teapot browser`'s CDP navigation sent
//!   exactly what a typed one does, `Sec-Fetch-User: ?1` included.
//! - **Subresources**: every image, script, stylesheet, favicon, `fetch`,
//!   beacon and worker request had a `Referer` naming the page (or, from a
//!   stylesheet or a frame, that resource's host); CORS requests also an
//!   `Origin` naming the page.
//! - **`no-referrer` page**: its cross-site image had only
//!   `Sec-Fetch-Site: cross-site` (HTTPS) or nothing (HTTP); its `fetch` had
//!   `Origin`.
//!
//! With this policy, the same pages through `teapot browser` (same build,
//! same namespace) loaded with nothing refused, every request at the origin;
//! each `no-referrer` page lost exactly its `cdn.test` image (refused as an
//! unknown call, never at the origin), and with `cdn.test` in scope nothing
//! was refused.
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
//! Hosts are compared whole (no subdomains), on any port; so are page hosts.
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
//! do not. Each entry says which. Since bn-1hox a call missing from the
//! table is refused all the same (module docs, "The policy"); the table
//! names it.
//!
//! Owner: bn-2bfz; the default-deny policy bn-1hox.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use asupersync::Cx;
use teapot_core::flow::{Destination, Headers, Request, Scheme};
use teapot_core::names::canonical::{CanonicalName, WireHost, canonicalize_server_name};
use teapot_core::scope::ScopeEntry;
use teapot_core::scope::entry::host_text;

use crate::dispatch::ConnContext;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// The refusal code.
pub const BROWSER_OWN_TRAFFIC: &str = "browser-own-traffic";

/// The tag on a refused flow.
pub const BROWSER_OWN_TAG: &str = "browser-own";

/// The second tag on a refused call that [`TABLE`] does not know (bn-1hox):
/// no evidence that a page asked for it.
pub const BROWSER_OWN_UNKNOWN_TAG: &str = "browser-own-unknown";

/// Most page hosts one listener remembers (module docs, "The policy").
pub const MAX_PAGE_HOSTS: usize = 4096;

/// Most distinct hosts of unknown calls one listener lists.
pub const MAX_UNKNOWN_HOSTS: usize = 64;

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

/// True when the request is a navigation (module docs, "The policy", 1):
/// `Sec-Fetch-Mode: navigate`, or no `Sec-Fetch-Mode` and
/// `Upgrade-Insecure-Requests: 1`.
#[must_use]
pub fn is_navigation(headers: &Headers) -> bool {
    headers.get(b"sec-fetch-mode").map_or_else(
        || {
            headers
                .get(b"upgrade-insecure-requests")
                .is_some_and(|v| v.trim_ascii() == b"1")
        },
        |mode| mode.trim_ascii().eq_ignore_ascii_case(b"navigate"),
    )
}

/// The canonical host of a `Referer` or `Origin` value: an absolute `http`
/// or `https` URL. `None` for anything else (`null`, another scheme, a
/// user-info part, an unreadable authority).
#[must_use]
pub fn initiator_host(value: &[u8]) -> Option<String> {
    let value = value.trim_ascii();
    let (scheme, rest) = strip_prefix_ignore_case(value, b"https://")
        .map(|rest| (Scheme::Https, rest))
        .or_else(|| strip_prefix_ignore_case(value, b"http://").map(|rest| (Scheme::Http, rest)))?;
    let end = rest
        .iter()
        .position(|b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.contains(&b'@') {
        return None;
    }
    Destination::of_authority(authority, scheme).map(|d| d.host)
}

fn strip_prefix_ignore_case<'a>(value: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    (value.len() >= prefix.len() && value[..prefix.len()].eq_ignore_ascii_case(prefix))
        .then(|| &value[prefix.len()..])
}

/// A session listener's state: the refusal count, its page hosts and the
/// hosts of the unknown calls it refused (module docs).
#[derive(Debug, Default)]
pub struct OwnTraffic {
    refused: AtomicU64,
    pages: Mutex<HashSet<String>>,
    pages_full: AtomicBool,
    unknown: Mutex<Vec<String>>,
}

impl OwnTraffic {
    /// A fresh count, no page host yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests refused so far: the table's and the unknown ones.
    #[must_use]
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// The distinct hosts of the unknown calls refused so far, in the order
    /// first refused (at most [`MAX_UNKNOWN_HOSTS`]).
    #[must_use]
    pub fn unknown_hosts(&self) -> Vec<String> {
        lock(&self.unknown).clone()
    }

    fn count(&self) {
        self.refused.fetch_add(1, Ordering::Relaxed);
    }

    /// True when `host` (canonical) is a page host.
    #[must_use]
    pub fn is_page_host(&self, host: &str) -> bool {
        lock(&self.pages).contains(host)
    }

    /// Makes `host` (canonical) a page host, while the set has room.
    pub fn note_page(&self, host: &str) {
        let mut pages = lock(&self.pages);
        if pages.contains(host) {
            return;
        }
        if pages.len() >= MAX_PAGE_HOSTS {
            if !self.pages_full.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    max = MAX_PAGE_HOSTS,
                    "the browser listener remembers no more page hosts; a new host needs a navigation, scope or the pass"
                );
            }
            return;
        }
        pages.insert(host.to_owned());
    }

    /// True when the request to `host` is page-linked: `host`, or the host
    /// of a `Referer` or `Origin` in `headers`, is a page host.
    #[must_use]
    pub fn page_linked(&self, host: &str, headers: &Headers) -> bool {
        let pages = lock(&self.pages);
        pages.contains(host)
            || headers
                .get_all(b"referer")
                .chain(headers.get_all(b"origin"))
                .filter_map(initiator_host)
                .any(|h| pages.contains(&h))
    }

    /// Counts an unknown call to `host` and returns its refusal message.
    fn refuse_unknown(&self, host: &WireHost, why: &str) -> String {
        self.count();
        let text = host_text(host);
        {
            let mut unknown = lock(&self.unknown);
            if unknown.len() < MAX_UNKNOWN_HOSTS && !unknown.contains(&text) {
                unknown.push(text.clone());
            }
        }
        tracing::warn!(
            host = %text,
            "unknown browser call refused: no page browsed on this session led to it"
        );
        let add = ScopeEntry::exact(host).add_command();
        format!(
            "unknown browser call to {text} refused: {why}, and {text} is not in scope or on the pass; teapot browser answers it itself and sends nothing; fix: if this is your browsing, add it to scope: {add}"
        )
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A request a session listener refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The message, ending in `; fix: ...`.
    pub message: String,
    /// True for a call [`TABLE`] does not know (tag
    /// [`BROWSER_OWN_UNKNOWN_TAG`]).
    pub unknown: bool,
}

/// Decides one request to `host` (the canonical destination host) on a
/// session listener (module docs, "The policy").
///
/// Taken before anything is resolved or dialled: `Some` is the refusal
/// (counted), `None` sends it on as browsing, with the pass rules unchanged.
pub async fn judge_request<R, D>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    own: &OwnTraffic,
    host: &str,
    request: &Request,
) -> Option<Refused>
where
    R: Resolve + 'static,
    D: Dial,
{
    let headers = &request.headers;
    let navigation = is_navigation(headers);
    if navigation {
        own.note_page(host);
    }
    if let Some(line) = request.line.as_ref()
        && let Some(entry) = request_entry(host, line.target.as_bytes())
        && let Some(name) = name_of(host)
    {
        return refuse(cx, ctx, own, entry, &name)
            .await
            .map(|message| Refused {
                message,
                unknown: false,
            });
    }
    if navigation || own.page_linked(host, headers) {
        own.note_page(host);
        return None;
    }
    let Ok(wire) = canonicalize_server_name(host.as_bytes()) else {
        // Not a host scope or the pass can name (never seen: the
        // destination is canonical): no evidence, so refused.
        own.count();
        return Some(Refused {
            message: format!(
                "unknown browser call to {host} refused: no page you browsed with this browser led to it; teapot browser answers it itself and sends nothing; fix: {OWN_TRAFFIC_FIX}"
            ),
            unknown: true,
        });
    };
    if declared(cx, ctx, &wire).await {
        return None;
    }
    Some(Refused {
        message: own.refuse_unknown(
            &wire,
            "it is not a navigation, and no page you browsed with this browser led to it (no Referer or Origin names one)",
        ),
        unknown: true,
    })
}

/// Decides a tunnel to `host` that teapot would not read (module docs,
/// "Where it is decided"): `Some` is the refusal message (counted) unless
/// `host` is a page host or a declared target.
pub async fn judge_blind_tunnel<R, D>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    own: &OwnTraffic,
    host: &WireHost,
) -> Option<String>
where
    R: Resolve + 'static,
    D: Dial,
{
    if own.is_page_host(&host_text(host)) || declared(cx, ctx, host).await {
        return None;
    }
    Some(own.refuse_unknown(
        host,
        "the tunnel would not be intercepted (pass-through, or neither TLS nor HTTP inside), so no request in it can show it comes from a page you browsed, and no page you browsed with this browser used the host",
    ))
}

/// True when scope covers `host` or the attached pass lists it (module
/// docs, "The policy", 3).
async fn declared<R, D>(cx: &Cx, ctx: &ConnContext<R, D>, host: &WireHost) -> bool
where
    R: Resolve + 'static,
    D: Dial,
{
    if ctx.gate.scope().current().covers_host(host) {
        return true;
    }
    match host {
        WireHost::Name(name) => listed(cx, ctx, name).await,
        WireHost::Address(ip) => ctx.gate.is_bound() && ctx.gate.lists_host(None, &[*ip]),
        _ => false,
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

    fn headers(pairs: &[(&str, &str)]) -> Headers {
        let mut h = Headers::default();
        for (k, v) in pairs {
            h.push(*k, *v);
        }
        h
    }

    /// bn-1hox: the navigation rule, on the headers a real Chromium sent
    /// (module docs, "What a real Chromium sends").
    #[test]
    fn navigations_are_told_from_background_calls() {
        // Top level over HTTPS, a frame, plain HTTP.
        assert!(is_navigation(&headers(&[
            ("Sec-Fetch-Site", "none"),
            ("Sec-Fetch-Mode", "navigate"),
            ("Sec-Fetch-Dest", "document"),
            ("Upgrade-Insecure-Requests", "1"),
        ])));
        assert!(is_navigation(&headers(&[("sec-fetch-mode", "Navigate")])));
        assert!(is_navigation(&headers(&[(
            "Upgrade-Insecure-Requests",
            "1"
        )])));
        // The background calls measured: no header, or fetch metadata with
        // site none and mode no-cors.
        assert!(!is_navigation(&headers(&[])));
        assert!(!is_navigation(&headers(&[
            ("Sec-Fetch-Site", "none"),
            ("Sec-Fetch-Mode", "no-cors"),
            ("Sec-Fetch-Dest", "empty"),
        ])));
        // Fetch metadata decides when present.
        assert!(!is_navigation(&headers(&[
            ("Sec-Fetch-Mode", "no-cors"),
            ("Upgrade-Insecure-Requests", "1"),
        ])));
        assert!(!is_navigation(&headers(&[(
            "Upgrade-Insecure-Requests",
            "0"
        )])));
    }

    #[test]
    fn initiator_hosts_are_canonical_http_hosts_only() {
        let h = |v: &str| initiator_host(v.as_bytes());
        assert_eq!(
            h("https://Page.Test:8443/index.html").as_deref(),
            Some("page.test")
        );
        assert_eq!(h("http://page.test/").as_deref(), Some("page.test"));
        assert_eq!(h("https://page.test").as_deref(), Some("page.test"));
        assert_eq!(h("HTTPS://page.test?x#y").as_deref(), Some("page.test"));
        assert_eq!(h("http://127.0.0.1:8081/a").as_deref(), Some("127.0.0.1"));
        assert_eq!(h("http://[::1]:8081/a").as_deref(), Some("::1"));
        for no in [
            "null",
            "",
            "chrome-extension://abcdef/",
            "chrome://new-tab-page",
            "/relative",
            "https://user@page.test/",
            "https:///nohost",
        ] {
            assert_eq!(h(no), None, "{no}");
        }
    }

    /// Page hosts: a navigation's host, then a chain through a stylesheet
    /// on another host; a background call's host never joins.
    #[test]
    fn page_links_follow_referer_and_origin() {
        let own = OwnTraffic::new();
        let bare = headers(&[]);
        assert!(!own.page_linked("page.test", &bare));
        own.note_page("page.test");
        assert!(own.page_linked("page.test", &bare), "the favicon");
        let from_page = headers(&[("Referer", "https://page.test:8443/")]);
        assert!(own.page_linked("cdn.test", &from_page));
        own.note_page("cdn.test");
        // A font the stylesheet on cdn.test asks for: Referer cdn.test.
        let from_css = headers(&[("Referer", "https://cdn.test/style.css")]);
        assert!(own.page_linked("font.test", &from_css));
        // A no-referrer page's fetch keeps its Origin.
        let cors = headers(&[("Origin", "https://page.test:8443")]);
        assert!(own.page_linked("api.test", &cors));
        // The background calls measured, and an extension's.
        for h in [
            headers(&[("Sec-Fetch-Site", "none"), ("Sec-Fetch-Mode", "no-cors")]),
            headers(&[("Origin", "chrome-extension://abcdef")]),
            headers(&[("Referer", "https://elsewhere.test/")]),
            headers(&[("Sec-Fetch-Site", "cross-site")]),
        ] {
            assert!(!own.page_linked("redirector.gvt1.com", &h), "{h:?}");
        }
    }

    #[test]
    fn page_hosts_are_bounded() {
        let own = OwnTraffic::new();
        for i in 0..MAX_PAGE_HOSTS {
            own.note_page(&format!("h{i}.test"));
        }
        own.note_page("one-more.test");
        assert!(!own.is_page_host("one-more.test"));
        assert!(own.is_page_host("h0.test"));
    }

    /// An unknown call is counted, its host listed once, and the message
    /// names the host and the exact scope command.
    #[test]
    fn unknown_calls_are_counted_listed_and_say_the_fix() {
        let own = OwnTraffic::new();
        let host = canonicalize_server_name(b"redirector.gvt1.com").expect("name");
        let msg = own.refuse_unknown(&host, "why");
        let _ = own.refuse_unknown(&host, "why");
        assert_eq!(own.refused(), 2);
        assert_eq!(own.unknown_hosts(), ["redirector.gvt1.com"]);
        assert!(
            msg.starts_with("unknown browser call to redirector.gvt1.com refused: why, "),
            "{msg}"
        );
        assert!(
            msg.ends_with("; fix: if this is your browsing, add it to scope: teapot scope add redirector.gvt1.com"),
            "{msg}"
        );
        for i in 0..2 * MAX_UNKNOWN_HOSTS {
            let h = canonicalize_server_name(format!("u{i}.test").as_bytes()).expect("name");
            let _ = own.refuse_unknown(&h, "why");
        }
        assert_eq!(own.unknown_hosts().len(), MAX_UNKNOWN_HOSTS);
    }
}
