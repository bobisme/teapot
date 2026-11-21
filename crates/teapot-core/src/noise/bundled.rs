//! The bundled noise list: data only (plan 4; bn-272e).
//!
//! Rust data and not a TOML file: `teapot-core` has no `toml` dependency, and
//! a table of string literals needs no parser. [`super::NoiseRules`] reads
//! these tables once, into a hash map keyed by host.
//!
//! # What is on the list, and what is not
//!
//! The list holds hosts and paths whose traffic a tester almost never wants
//! to read while testing a target: analytics and advertising beacons
//! (`telemetry`), and the browser's own background services (`browser`:
//! updates, Safe Browsing, connectivity checks, captive-portal probes, OCSP,
//! account polling). It does not hold a host a person browses to for its
//! content (`www.google.com` appears only with its background paths). The
//! Chromium entries include the hosts that `browser/flags.rs` does not
//! silence in every build and mode (`browser/own_traffic.rs` lists what the
//! lab measured; the list here is a superset, because it only hides and never
//! refuses).
//!
//! A host entry covers the host and every name under it. A path is a glob
//! (`*` the only wildcard) over the path without its query; no paths means
//! every request to the host, and its `CONNECT`.
//!
//! In-scope traffic is never classed from this list ([`super::NoiseRules::classify`]),
//! so an entry cannot hide a target.

use super::NoiseClass;

/// One bundled entry.
#[derive(Debug, Clone, Copy)]
pub struct Entry {
    /// The host, lower case, no trailing dot. Covers its subdomains.
    pub host: &'static str,
    /// Path globs; empty: every request to the host.
    pub paths: &'static [&'static str],
    /// The class the entry gives.
    pub class: NoiseClass,
}

const fn t(host: &'static str) -> Entry {
    Entry {
        host,
        paths: &[],
        class: NoiseClass::Telemetry,
    }
}

const fn tp(host: &'static str, paths: &'static [&'static str]) -> Entry {
    Entry {
        host,
        paths,
        class: NoiseClass::Telemetry,
    }
}

const fn b(host: &'static str) -> Entry {
    Entry {
        host,
        paths: &[],
        class: NoiseClass::Browser,
    }
}

const fn bp(host: &'static str, paths: &'static [&'static str]) -> Entry {
    Entry {
        host,
        paths,
        class: NoiseClass::Browser,
    }
}

/// The bundled host entries.
pub const HOSTS: &[Entry] = &[
    // --- Analytics, advertising and error-reporting beacons.
    t("google-analytics.com"),
    t("analytics.google.com"),
    t("googletagmanager.com"),
    t("googletagservices.com"),
    t("googlesyndication.com"),
    t("googleadservices.com"),
    t("doubleclick.net"),
    t("adservice.google.com"),
    tp(
        "www.google.com",
        &["/gen_204", "/client_204", "/ccm/collect"],
    ),
    tp("play.google.com", &["/log"]),
    tp("www.facebook.com", &["/tr", "/tr/*"]),
    t("connect.facebook.net"),
    t("segment.io"),
    t("segment.com"),
    t("mixpanel.com"),
    t("mxpnl.com"),
    t("amplitude.com"),
    t("hotjar.com"),
    t("hotjar.io"),
    t("fullstory.com"),
    t("clarity.ms"),
    t("sentry.io"),
    t("bugsnag.com"),
    t("newrelic.com"),
    t("nr-data.net"),
    t("browser-intake-datadoghq.com"),
    t("logrocket.com"),
    t("lr-ingest.io"),
    t("heapanalytics.com"),
    t("posthog.com"),
    t("plausible.io"),
    t("scorecardresearch.com"),
    t("quantserve.com"),
    t("optimizely.com"),
    t("cloudflareinsights.com"),
    t("bat.bing.com"),
    t("ct.pinterest.com"),
    t("analytics.twitter.com"),
    t("px.ads.linkedin.com"),
    t("analytics.tiktok.com"),
    t("adsrvr.org"),
    t("criteo.com"),
    t("criteo.net"),
    t("taboola.com"),
    t("outbrain.com"),
    t("adnxs.com"),
    t("rubiconproject.com"),
    t("pubmatic.com"),
    t("amazon-adsystem.com"),
    t("appsflyer.com"),
    t("adjust.com"),
    t("incoming.telemetry.mozilla.org"),
    t("browser.events.data.microsoft.com"),
    t("mobile.events.data.microsoft.com"),
    t("vortex.data.microsoft.com"),
    // --- The browser's own background services.
    // Chromium: component updates, extension updates, time, GCM, Safe
    // Browsing, hints, field trials, translate, sync, account polling.
    b("clients1.google.com"),
    b("clients2.google.com"),
    b("clients3.google.com"),
    b("clients4.google.com"),
    b("android.clients.google.com"),
    b("update.googleapis.com"),
    b("safebrowsing.googleapis.com"),
    b("safebrowsing.google.com"),
    b("sb-ssl.google.com"),
    b("optimizationguide-pa.googleapis.com"),
    b("clientservices.googleapis.com"),
    b("content-autofill.googleapis.com"),
    b("chromereporter.googleapis.com"),
    b("tools.google.com"),
    b("redirector.gvt1.com"),
    b("gvt1.com"),
    b("chrome-devtools-frontend.appspot.com"),
    bp(
        "accounts.google.com",
        &["/ListAccounts", "/ListAccountsNoDict", "/RotateCookiesPage"],
    ),
    bp("accounts.youtube.com", &["/accounts/CheckConnection"]),
    bp(
        "www.google.com",
        &[
            "/generate_204",
            "/complete/search",
            "/async/newtab_ogb",
            "/async/newtab_promos",
        ],
    ),
    bp("www.googleapis.com", &["/chromewebstore/*"]),
    // Connectivity checks and captive-portal probes.
    b("connectivitycheck.gstatic.com"),
    b("connectivitycheck.android.com"),
    b("detectportal.firefox.com"),
    b("captive.apple.com"),
    b("www.msftconnecttest.com"),
    b("www.msftncsi.com"),
    b("nmcheck.gnome.org"),
    b("connectivity-check.ubuntu.com"),
    b("network-test.debian.org"),
    // Certificate revocation.
    b("ocsp.digicert.com"),
    b("ocsp.pki.goog"),
    b("ocsp.sectigo.com"),
    b("ocsp.comodoca.com"),
    b("ocsp.godaddy.com"),
    b("r3.o.lencr.org"),
    b("r10.o.lencr.org"),
    b("r11.o.lencr.org"),
    // Firefox.
    b("firefox.settings.services.mozilla.com"),
    b("content-signature-2.cdn.mozilla.net"),
    b("push.services.mozilla.com"),
    b("shavar.services.mozilla.com"),
    b("tracking-protection.cdn.mozilla.net"),
    b("location.services.mozilla.com"),
    b("normandy.cdn.mozilla.net"),
    b("aus5.mozilla.org"),
    b("versioncheck.addons.mozilla.org"),
    b("detectportal.prod.cloudops.mozgcp.net"),
    // Edge.
    b("edge.microsoft.com"),
    b("config.edge.skype.com"),
    b("msedge.api.cdp.microsoft.com"),
    b("edgeservices.bing.com"),
    b("smartscreen.microsoft.com"),
];

/// Path globs that mark a beacon or an analytics script on any host that is
/// not in scope.
pub const PATHS: &[(&str, NoiseClass)] = &[
    ("/gtag/js", NoiseClass::Telemetry),
    ("/gtm.js", NoiseClass::Telemetry),
    ("/analytics.js", NoiseClass::Telemetry),
    ("/ga.js", NoiseClass::Telemetry),
    ("/__utm.gif", NoiseClass::Telemetry),
    ("/g/collect", NoiseClass::Telemetry),
    ("/j/collect", NoiseClass::Telemetry),
    ("/generate_204", NoiseClass::Browser),
];

/// Content types of static assets: a prefix (`image/`) or an exact type.
pub const STATIC_TYPE_PREFIXES: &[&str] = &["image/", "font/", "audio/", "video/"];

/// Exact content types of static assets that no prefix covers.
pub const STATIC_TYPES: &[&str] = &[
    "text/css",
    "application/font-woff",
    "application/font-woff2",
    "application/x-font-woff",
    "application/x-font-ttf",
    "application/x-font-otf",
    "application/x-font-truetype",
    "application/x-font-opentype",
    "application/vnd.ms-fontobject",
    "application/font-sfnt",
    "application/vnd.apple.mpegurl",
    "application/x-mpegurl",
    "application/dash+xml",
    "application/ogg",
];

/// File extensions (lower case, no dot) of static assets, used when the
/// response has no content type.
pub const STATIC_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "avif", "ico", "svg", "bmp", "apng", "cur", "woff",
    "woff2", "ttf", "otf", "eot", "css", "mp3", "mp4", "m4a", "m4v", "webm", "ogg", "oga", "ogv",
    "wav", "flac", "aac", "m3u8", "mpd",
];
