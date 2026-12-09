//! The flag set from spike 5; `browser.args` merged into the one
//! `--disable-features` switch.
//!
//! Confirmed against Chrome for Testing 147 (plan 9.1; re-check when the
//! minimum Chromium version moves, WebRTC switches get renamed):
//!
//! - Always: `--remote-debugging-pipe`, `--user-data-dir`, `--proxy-server`
//!   (the engine's listener), `--proxy-bypass-list=<-loopback>` (loopback
//!   targets go through the proxy too), `--ignore-certificate-errors-spki-list`
//!   (the CA's key pin; nothing else is trusted beyond the normal roots).
//! - Zero drops: `--webrtc-ip-handling-policy=disable_non_proxied_udp` and
//!   `WebRtcHideLocalIpsWithMdns` in `--disable-features`.
//! - Background noise off ([`BACKGROUND`]), and the two features that still
//!   called Google in the bn-2bfz lab (`PreconnectToSearch`,
//!   `NetworkTimeServiceQuerying`; see `super::own_traffic` for the
//!   measurement).
//! - Defence in depth: `--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE
//!   127.0.0.1` and `--disable-quic`.
//! - Every disabled feature in ONE `--disable-features` switch: Chromium
//!   keeps only the last value of a repeated switch, so a `--disable-features`
//!   from `browser.args` is merged into it, never appended.
//! - Headless: `--headless=new --disable-gpu`.
//!
//! Never passed, and refused from `browser.args`: any switch that turns the
//! sandbox off (`teapot_store::config::browser::SANDBOX_OFF`), and the
//! switches above (`RESERVED`), whose second value would replace teapot's.
//! `--force-webrtc-ip-handling-policy` has no effect on 147 and is not used.
//!
//! Owner: bn-1a5.

use std::net::SocketAddr;
use std::path::Path;

use teapot_store::config::browser::{RESERVED, SANDBOX_OFF, switch_name};

/// Background requests and processes Chromium starts on its own, switched
/// off.
///
/// `--disable-component-extensions-with-background-pages` (bn-32r3): Chrome
/// for Testing 159 (Playwright's Chromium 1255) loads two built-in
/// extensions with a service worker (`admccjkmockfdflocgggjfgdacdodkdf`,
/// `glbjnfimcajjenihimblfaponejbkoph`; 147 has neither) a few hundred
/// milliseconds after launch. Each runs in a new renderer
/// (`--extension-process`), and while it starts it has no seccomp filter
/// yet, so the sandbox census (`super::census`) closed the gate during the
/// crawl's first page: 12 real-Chromium crawl tests failed on the nightly
/// runner, and on 4 CPUs here the census caught that renderer in 2 of 18
/// crawls. The switch only stops Chromium's own extensions that have a
/// background page or worker from loading; the sandbox, site isolation
/// and the pages' renderers are unchanged, and teapot loads no extension.
pub const BACKGROUND: &[&str] = &[
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-default-apps",
    "--disable-domain-reliability",
    "--disable-client-side-phishing-detection",
    "--metrics-recording-only",
    "--disable-component-extensions-with-background-pages",
];

/// Features switched off.
///
/// DNS over HTTPS, optimisation hints, the media router and translation
/// (background traffic), mDNS hiding of local addresses (with the WebRTC
/// policy: no UDP around the proxy), and (bn-2bfz, measured with Chrome for
/// Testing 147 and Chromium 139) the preconnect to the default search engine (`CONNECT www.google.com:443` at
/// every launch) and the network time query (`GET
/// http://clients2.google.com/time/1/current` at every launch), and
/// (bn-1cnz, seen in bn-11yf's crawl of the testbed SPA with Playwright's
/// Chromium 1217: 26 `CONNECT content-autofill.googleapis.com:443`) the
/// autofill server's form-filling hints, and (bn-3v94) the spare renderer:
/// Chromium starts a new one each time a navigation takes the spare, so a
/// renderer without its filter yet appeared while the page's bytes flowed,
/// and the sandbox census closed the gate on it (`super::census`). Measured
/// with Playwright's Chromium 1217 on the real-Chromium crawl tests under
/// load: crawls whose gate closed fell from 11 of 30 to 1 of 34, and pages
/// cut from 8 to 0. The spare only saves a process start on a navigation;
/// the sandbox and site isolation are unchanged.
pub const DISABLED_FEATURES: &[&str] = &[
    "DnsOverHttps",
    "OptimizationHints",
    "MediaRouter",
    "Translate",
    "WebRtcHideLocalIpsWithMdns",
    "PreconnectToSearch",
    "NetworkTimeServiceQuerying",
    "AutofillServerCommunication",
    "SpareRendererForSitePerProcess",
];

/// The WebRTC policy that keeps UDP off the network unless proxied.
pub const WEBRTC_POLICY: &str = "--webrtc-ip-handling-policy=disable_non_proxied_udp";

/// Names nothing resolves except loopback: every name goes through the
/// proxy, which resolves it.
pub const RESOLVER_RULES: &str = "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1";

/// A switch teapot will not pass.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FlagError {
    /// It turns the browser's sandbox off.
    #[error("{0} turns the browser's sandbox off; teapot never runs a browser without it")]
    SandboxOff(String),
    /// teapot sets it itself.
    #[error("{0} is set by teapot itself and cannot be given in browser.args")]
    Reserved(String),
    /// Not a `--switch`.
    #[error("{0:?} is not a switch (`--name` or `--name=value`)")]
    NotASwitch(String),
}

/// What the flags are built from.
#[derive(Debug, Clone, Copy)]
pub struct FlagInput<'a> {
    /// The throwaway profile (`--user-data-dir`).
    pub profile: &'a Path,
    /// The engine's proxy listener.
    pub proxy: SocketAddr,
    /// The base64 SHA-256 of the CA's `SubjectPublicKeyInfo`.
    pub spki_pin: &'a str,
    /// Headless.
    pub headless: bool,
    /// `browser.args`, approved.
    pub extra: &'a [String],
    /// The page to open at start; `about:blank` when `None`.
    pub url: Option<&'a str>,
}

/// Checks one `browser.args` entry.
///
/// # Errors
///
/// [`FlagError`] for a sandbox switch, a reserved one or a non-switch.
pub fn check_extra(arg: &str) -> Result<(), FlagError> {
    if !arg.starts_with("--") || arg.len() == 2 {
        return Err(FlagError::NotASwitch(arg.to_owned()));
    }
    let name = switch_name(arg);
    if SANDBOX_OFF.contains(&name) {
        return Err(FlagError::SandboxOff(name.to_owned()));
    }
    if RESERVED.contains(&name) {
        return Err(FlagError::Reserved(name.to_owned()));
    }
    Ok(())
}

/// The one `--disable-features` switch: teapot's features, then those of
/// every `--disable-features=` in `extra`, each once, in order.
#[must_use]
pub fn merged_disable_features(extra: &[String]) -> String {
    let mut features: Vec<&str> = DISABLED_FEATURES.to_vec();
    for arg in extra {
        if let Some(value) = arg.strip_prefix("--disable-features=") {
            for feature in value.split(',').map(str::trim).filter(|f| !f.is_empty()) {
                if !features.contains(&feature) {
                    features.push(feature);
                }
            }
        }
    }
    format!("--disable-features={}", features.join(","))
}

/// The proxy URL for `addr`: `http://127.0.0.1:8080`, `http://[::1]:8080`.
#[must_use]
pub fn proxy_url(addr: SocketAddr) -> String {
    format!("http://{addr}")
}

/// Every argument after the executable.
///
/// # Errors
///
/// [`FlagError`] when an `extra` entry is refused.
pub fn chromium_args(input: &FlagInput<'_>) -> Result<Vec<String>, FlagError> {
    for arg in input.extra {
        check_extra(arg)?;
    }
    let mut args = vec![
        "--remote-debugging-pipe".to_owned(),
        format!("--user-data-dir={}", input.profile.display()),
        format!("--proxy-server={}", proxy_url(input.proxy)),
        "--proxy-bypass-list=<-loopback>".to_owned(),
        format!("--ignore-certificate-errors-spki-list={}", input.spki_pin),
        WEBRTC_POLICY.to_owned(),
    ];
    args.extend(BACKGROUND.iter().map(|s| (*s).to_owned()));
    args.push(RESOLVER_RULES.to_owned());
    args.push("--disable-quic".to_owned());
    args.push(merged_disable_features(input.extra));
    args.extend(
        input
            .extra
            .iter()
            .filter(|a| switch_name(a) != "--disable-features")
            .cloned(),
    );
    if input.headless {
        args.push("--headless=new".to_owned());
        args.push("--disable-gpu".to_owned());
    }
    args.push(input.url.unwrap_or("about:blank").to_owned());
    Ok(args)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    fn input(extra: &[String], headless: bool) -> FlagInput<'_> {
        FlagInput {
            profile: Path::new("/cache/teapot/browser-profiles/p1/profile"),
            proxy: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
            spki_pin: "AAAA",
            headless,
            extra,
            url: Some("https://example.com/"),
        }
    }

    #[test]
    fn the_spike_5_flag_set_exactly() {
        let args = chromium_args(&input(&[], false)).expect("args");
        assert_eq!(
            args,
            [
                "--remote-debugging-pipe",
                "--user-data-dir=/cache/teapot/browser-profiles/p1/profile",
                "--proxy-server=http://127.0.0.1:8080",
                "--proxy-bypass-list=<-loopback>",
                "--ignore-certificate-errors-spki-list=AAAA",
                "--webrtc-ip-handling-policy=disable_non_proxied_udp",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-sync",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-default-apps",
                "--disable-domain-reliability",
                "--disable-client-side-phishing-detection",
                "--metrics-recording-only",
                "--disable-component-extensions-with-background-pages",
                "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
                "--disable-quic",
                "--disable-features=DnsOverHttps,OptimizationHints,MediaRouter,Translate,WebRtcHideLocalIpsWithMdns,PreconnectToSearch,NetworkTimeServiceQuerying,AutofillServerCommunication,SpareRendererForSitePerProcess",
                "https://example.com/",
            ]
        );
        let headless = chromium_args(&input(&[], true)).expect("args");
        let n = headless.len();
        assert_eq!(headless[n - 3..n - 1], ["--headless=new", "--disable-gpu"]);
    }

    #[test]
    fn browser_args_disable_features_is_merged_into_the_one_switch() {
        let extra = vec![
            "--lang=de".to_owned(),
            "--disable-features=MediaRouter,Translate".to_owned(),
            "--disable-features=InterestFeedContentSuggestions".to_owned(),
        ];
        let args = chromium_args(&input(&extra, false)).expect("args");
        let switches: Vec<&String> = args
            .iter()
            .filter(|a| a.starts_with("--disable-features"))
            .collect();
        assert_eq!(
            switches,
            [
                "--disable-features=DnsOverHttps,OptimizationHints,MediaRouter,Translate,WebRtcHideLocalIpsWithMdns,PreconnectToSearch,NetworkTimeServiceQuerying,AutofillServerCommunication,SpareRendererForSitePerProcess,InterestFeedContentSuggestions"
            ]
        );
        assert!(args.contains(&"--lang=de".to_owned()));
    }

    #[test]
    fn nothing_turns_the_sandbox_off_and_reserved_switches_are_refused() {
        let args = chromium_args(&input(&[], true)).expect("args");
        for arg in &args {
            assert!(
                !SANDBOX_OFF.contains(&switch_name(arg)),
                "{arg} disables the sandbox"
            );
        }
        for bad in SANDBOX_OFF {
            assert!(matches!(
                chromium_args(&input(&[(*bad).to_owned()], false)),
                Err(FlagError::SandboxOff(_))
            ));
        }
        for bad in [
            "--proxy-server=http://x:1",
            "--user-data-dir=/home/me",
            "--enable-features=X",
        ] {
            assert!(matches!(
                chromium_args(&input(&[bad.to_owned()], false)),
                Err(FlagError::Reserved(_))
            ));
        }
        assert!(matches!(
            check_extra("lang=de"),
            Err(FlagError::NotASwitch(_))
        ));
    }

    #[test]
    fn ipv6_listener_is_bracketed() {
        let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9);
        assert_eq!(proxy_url(addr), "http://[::1]:9");
    }
}
