use super::*;

use NoiseClass::{Browser, None as Plain, Static, Telemetry};

/// method, host, path, response content type, in scope, expected class.
type Case = (
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
    Option<&'static str>,
    bool,
    NoiseClass,
);

/// Real-world traffic. The Chromium rows are the browser's own calls that the
/// engine's launch flags (`browser/flags.rs`) do not silence in every build and
/// mode, and what `browser/own_traffic.rs` measured.
const CASES: &[Case] = &[
    // Chromium background services.
    (
        "GET",
        Some("clients2.google.com"),
        Some("/time/1/current"),
        None,
        false,
        Browser,
    ),
    (
        "POST",
        Some("clients2.google.com"),
        Some("/service/update2/crx"),
        Some("application/xml"),
        false,
        Browser,
    ),
    (
        "CONNECT",
        Some("clients2.google.com"),
        None,
        None,
        false,
        Browser,
    ),
    (
        "GET",
        Some("android.clients.google.com"),
        Some("/checkin"),
        None,
        false,
        Browser,
    ),
    (
        "POST",
        Some("update.googleapis.com"),
        Some("/service/update2/json"),
        Some("application/json"),
        false,
        Browser,
    ),
    (
        "POST",
        Some("safebrowsing.googleapis.com"),
        Some("/v4/threatListUpdates:fetch"),
        Some("application/x-protobuf"),
        false,
        Browser,
    ),
    (
        "POST",
        Some("optimizationguide-pa.googleapis.com"),
        Some("/v1:GetHints"),
        Some("application/x-protobuf"),
        false,
        Browser,
    ),
    (
        "POST",
        Some("clientservices.googleapis.com"),
        Some("/chrome-variations/seed"),
        None,
        false,
        Browser,
    ),
    (
        "GET",
        Some("accounts.google.com"),
        Some("/ListAccounts"),
        Some("text/html"),
        false,
        Browser,
    ),
    (
        "GET",
        Some("www.google.com"),
        Some("/complete/search"),
        Some("application/json"),
        false,
        Browser,
    ),
    (
        "GET",
        Some("www.google.com"),
        Some("/async/newtab_ogb"),
        Some("text/html"),
        false,
        Browser,
    ),
    (
        "GET",
        Some("edgedl.me.gvt1.com"),
        Some("/edgedl/release2/chrome_component/x"),
        Some("application/octet-stream"),
        false,
        Browser,
    ),
    (
        "GET",
        Some("CLIENTS2.Google.COM"),
        Some("/time/1/current"),
        None,
        false,
        Browser,
    ),
    (
        "GET",
        Some("clients2.google.com."),
        Some("/time/1/current"),
        None,
        false,
        Browser,
    ),
    // Connectivity checks and captive-portal probes.
    (
        "GET",
        Some("connectivitycheck.gstatic.com"),
        Some("/generate_204"),
        None,
        false,
        Browser,
    ),
    (
        "GET",
        Some("detectportal.firefox.com"),
        Some("/canonical.html"),
        Some("text/html"),
        false,
        Browser,
    ),
    (
        "GET",
        Some("captive.apple.com"),
        Some("/hotspot-detect.html"),
        Some("text/html"),
        false,
        Browser,
    ),
    (
        "GET",
        Some("www.msftconnecttest.com"),
        Some("/connecttest.txt"),
        Some("text/plain"),
        false,
        Browser,
    ),
    (
        "GET",
        Some("nmcheck.gnome.org"),
        Some("/check_network_status.txt"),
        Some("text/plain"),
        false,
        Browser,
    ),
    (
        "GET",
        Some("www.google.com"),
        Some("/generate_204"),
        None,
        false,
        Browser,
    ),
    (
        "GET",
        Some("unlisted.example.net"),
        Some("/generate_204"),
        None,
        false,
        Browser,
    ),
    // Firefox and Edge.
    (
        "GET",
        Some("firefox.settings.services.mozilla.com"),
        Some("/v1/"),
        Some("application/json"),
        false,
        Browser,
    ),
    (
        "POST",
        Some("push.services.mozilla.com"),
        Some("/"),
        None,
        false,
        Browser,
    ),
    (
        "GET",
        Some("config.edge.skype.com"),
        Some("/config/v1/Edge/1"),
        Some("application/json"),
        false,
        Browser,
    ),
    (
        "GET",
        Some("ocsp.digicert.com"),
        Some("/MFEw"),
        Some("application/ocsp-response"),
        false,
        Browser,
    ),
    // Telemetry.
    (
        "GET",
        Some("www.google-analytics.com"),
        Some("/collect"),
        Some("image/gif"),
        false,
        Static,
    ),
    (
        "POST",
        Some("www.google-analytics.com"),
        Some("/g/collect"),
        None,
        false,
        Telemetry,
    ),
    (
        "GET",
        Some("www.googletagmanager.com"),
        Some("/gtag/js"),
        Some("application/javascript"),
        false,
        Telemetry,
    ),
    (
        "POST",
        Some("stats.g.doubleclick.net"),
        Some("/j/collect"),
        None,
        false,
        Telemetry,
    ),
    (
        "POST",
        Some("api.segment.io"),
        Some("/v1/t"),
        Some("application/json"),
        false,
        Telemetry,
    ),
    (
        "POST",
        Some("api-js.mixpanel.com"),
        Some("/track"),
        Some("application/json"),
        false,
        Telemetry,
    ),
    (
        "POST",
        Some("api2.amplitude.com"),
        Some("/2/httpapi"),
        Some("application/json"),
        false,
        Telemetry,
    ),
    (
        "POST",
        Some("o123.ingest.sentry.io"),
        Some("/api/1/envelope/"),
        Some("text/plain"),
        false,
        Telemetry,
    ),
    (
        "POST",
        Some("bat.bing.com"),
        Some("/action/0"),
        None,
        false,
        Telemetry,
    ),
    (
        "POST",
        Some("rum.browser-intake-datadoghq.com"),
        Some("/api/v2/rum"),
        None,
        false,
        Telemetry,
    ),
    (
        "GET",
        Some("www.facebook.com"),
        Some("/tr"),
        Some("text/plain"),
        false,
        Telemetry,
    ),
    (
        "POST",
        Some("incoming.telemetry.mozilla.org"),
        Some("/submit/telemetry/x"),
        None,
        false,
        Telemetry,
    ),
    (
        "POST",
        Some("play.google.com"),
        Some("/log"),
        Some("application/json"),
        false,
        Telemetry,
    ),
    (
        "GET",
        Some("www.google.com"),
        Some("/gen_204"),
        None,
        false,
        Telemetry,
    ),
    (
        "POST",
        Some("unlisted.example.net"),
        Some("/g/collect"),
        None,
        false,
        Telemetry,
    ),
    (
        "CONNECT",
        Some("api.segment.io"),
        None,
        None,
        false,
        Telemetry,
    ),
    // Static assets, by content type and by extension.
    (
        "GET",
        Some("app.example.com"),
        Some("/logo.png"),
        Some("image/png"),
        false,
        Static,
    ),
    (
        "GET",
        Some("app.example.com"),
        Some("/api/avatar/17"),
        Some("image/webp"),
        false,
        Static,
    ),
    (
        "GET",
        Some("app.example.com"),
        Some("/icon.svg"),
        Some("image/svg+xml"),
        false,
        Static,
    ),
    (
        "GET",
        Some("fonts.gstatic.com"),
        Some("/s/roboto/v30/x.woff2"),
        Some("font/woff2"),
        false,
        Static,
    ),
    (
        "GET",
        Some("app.example.com"),
        Some("/f.woff"),
        Some("application/font-woff"),
        false,
        Static,
    ),
    (
        "GET",
        Some("app.example.com"),
        Some("/app.css"),
        Some("text/css"),
        false,
        Static,
    ),
    (
        "GET",
        Some("cdn.example.com"),
        Some("/v.mp4"),
        Some("video/mp4"),
        false,
        Static,
    ),
    (
        "GET",
        Some("cdn.example.com"),
        Some("/a.mp3"),
        Some("audio/mpeg"),
        false,
        Static,
    ),
    (
        "GET",
        Some("cdn.example.com"),
        Some("/pic.JPG"),
        None,
        false,
        Static,
    ),
    (
        "GET",
        Some("cdn.example.com"),
        Some("/a/b/font.woff2"),
        None,
        false,
        Static,
    ),
    (
        "HEAD",
        Some("cdn.example.com"),
        Some("/pic.png"),
        Some("image/png"),
        false,
        Static,
    ),
    (
        "GET",
        Some("app.example.com"),
        Some("/logo.png"),
        Some("image/png; charset=binary"),
        false,
        Static,
    ),
    // Static wins in scope; the rest of in-scope traffic is never noise.
    (
        "GET",
        Some("target.test"),
        Some("/assets/app.css"),
        Some("text/css"),
        true,
        Static,
    ),
    (
        "GET",
        Some("target.test"),
        Some("/img/hero.png"),
        None,
        true,
        Static,
    ),
    (
        "POST",
        Some("target.test"),
        Some("/v1/track"),
        Some("application/json"),
        true,
        Plain,
    ),
    (
        "POST",
        Some("target.test"),
        Some("/g/collect"),
        Some("application/json"),
        true,
        Plain,
    ),
    (
        "GET",
        Some("www.google-analytics.com"),
        Some("/analytics.js"),
        Some("application/javascript"),
        true,
        Plain,
    ),
    (
        "GET",
        Some("clients2.google.com"),
        Some("/time/1/current"),
        None,
        true,
        Plain,
    ),
    // Not noise.
    (
        "GET",
        Some("target.test"),
        Some("/"),
        Some("text/html"),
        false,
        Plain,
    ),
    (
        "POST",
        Some("target.test"),
        Some("/api/login"),
        Some("application/json"),
        false,
        Plain,
    ),
    (
        "GET",
        Some("target.test"),
        Some("/static/app.js"),
        Some("application/javascript"),
        false,
        Plain,
    ),
    (
        "GET",
        Some("target.test"),
        Some("/static/app.js.map"),
        Some("application/json"),
        false,
        Plain,
    ),
    (
        "GET",
        Some("www.google.com"),
        Some("/search"),
        Some("text/html"),
        false,
        Plain,
    ),
    (
        "GET",
        Some("accounts.google.com"),
        Some("/signin/v2/identifier"),
        Some("text/html"),
        false,
        Plain,
    ),
    // The body decides, not the name: an error page at an image path.
    (
        "GET",
        Some("target.test"),
        Some("/missing.png"),
        Some("text/html"),
        false,
        Plain,
    ),
    // A POST is an upload, not an asset.
    (
        "POST",
        Some("target.test"),
        Some("/upload/pic.png"),
        Some("image/png"),
        false,
        Plain,
    ),
    (
        "PUT",
        Some("target.test"),
        Some("/x.css"),
        None,
        false,
        Plain,
    ),
    // Hosts that merely end alike are not subdomains.
    (
        "GET",
        Some("notgoogle-analytics.com"),
        Some("/collect"),
        Some("text/plain"),
        false,
        Plain,
    ),
    (
        "GET",
        Some("evilsegment.io"),
        Some("/"),
        Some("text/html"),
        false,
        Plain,
    ),
    // Nothing known.
    ("GET", None, None, None, false, Plain),
    ("CONNECT", Some("target.test"), None, None, false, Plain),
];

fn input(case: &Case) -> NoiseInput<'_> {
    NoiseInput {
        method: Some(case.0),
        host: case.1,
        path: case.2,
        content_type: case.3,
        in_scope: case.4,
    }
}

#[test]
fn table_of_real_world_traffic() {
    assert!(CASES.len() >= 40, "{} cases", CASES.len());
    let rules = NoiseRules::default();
    for case in CASES {
        assert_eq!(rules.classify(&input(case)), case.5, "{case:?}");
    }
}

#[test]
fn every_bundled_entry_is_well_formed_and_reachable() {
    let rules = NoiseRules::default();
    for entry in bundled::HOSTS {
        assert_eq!(
            entry.host,
            entry.host.to_ascii_lowercase(),
            "{}",
            entry.host
        );
        assert!(!entry.host.ends_with('.') && !entry.host.contains('/'));
        assert!(entry.class.is_noise());
        // A request that is not static reaches the entry (a path is one of its
        // own, with `*` read as `x`).
        let path = entry.paths.first().map(|p| p.replace('*', "x"));
        let got = rules.classify(&NoiseInput {
            method: Some("POST"),
            host: Some(entry.host),
            path: path.as_deref(),
            ..NoiseInput::default()
        });
        assert!(got.is_noise(), "{} {path:?} is not noise", entry.host);
    }
}

#[test]
fn never_wins_over_everything() {
    let rules = NoiseRules::new(
        &[],
        &[
            "www.google-analytics.com".to_owned(),
            "*.cdn.test".to_owned(),
        ],
    )
    .expect("rules");
    let ask = |host, path, ct| {
        rules.classify(&NoiseInput {
            method: Some("GET"),
            host: Some(host),
            path: Some(path),
            content_type: ct,
            in_scope: false,
        })
    };
    assert_eq!(ask("www.google-analytics.com", "/collect", None), Plain);
    // Static too: the person said never.
    assert_eq!(ask("a.cdn.test", "/x.png", Some("image/png")), Plain);
    // `*.cdn.test` is the subdomains only.
    assert_eq!(ask("cdn.test", "/x.png", Some("image/png")), Static);
    // Other analytics hosts are still noise.
    assert_eq!(ask("api.segment.io", "/v1/t", None), Telemetry);
}

#[test]
fn extra_adds_hosts_and_paths_and_applies_in_scope() {
    let rules = NoiseRules::new(
        &[
            ExtraSpec {
                host: Some("metrics.corp.test".to_owned()),
                path: None,
                class: Telemetry,
            },
            ExtraSpec {
                host: Some("app.corp.test".to_owned()),
                path: Some("/rum/*".to_owned()),
                class: Telemetry,
            },
            ExtraSpec {
                host: None,
                path: Some("*/heartbeat".to_owned()),
                class: Browser,
            },
        ],
        &[],
    )
    .expect("rules");
    let ask = |host, path, in_scope| {
        rules.classify(&NoiseInput {
            method: Some("POST"),
            host: Some(host),
            path: Some(path),
            content_type: None,
            in_scope,
        })
    };
    assert_eq!(ask("x.metrics.corp.test", "/anything", false), Telemetry);
    assert_eq!(ask("app.corp.test", "/rum/v1", false), Telemetry);
    assert_eq!(ask("app.corp.test", "/api", false), Plain);
    assert_eq!(ask("app.corp.test", "/v2/heartbeat", false), Browser);
    // The person wrote it, so scope does not override it.
    assert_eq!(ask("app.corp.test", "/rum/v1", true), Telemetry);
}

#[test]
fn bad_entries_are_refused_with_a_reason() {
    let extra = |host: Option<&str>, path: Option<&str>, class| ExtraSpec {
        host: host.map(str::to_owned),
        path: path.map(str::to_owned),
        class,
    };
    assert_eq!(
        NoiseRules::new(&[extra(None, None, Telemetry)], &[]).err(),
        Some(NoiseError::EmptyExtra)
    );
    assert_eq!(
        NoiseRules::new(&[extra(Some("a.test"), None, Plain)], &[]).err(),
        Some(NoiseError::NoneClass)
    );
    assert!(matches!(
        NoiseRules::new(&[extra(None, Some("rum"), Telemetry)], &[]).err(),
        Some(NoiseError::BadPath(_))
    ));
    for bad in ["", "a b", "a/b", "a..b", ".a", "http://x", "x:80", "*"] {
        assert!(
            matches!(
                NoiseRules::new(&[], &[bad.to_owned()]).err(),
                Some(NoiseError::BadHost { .. })
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn class_names_round_trip() {
    for &class in NoiseClass::ALL {
        assert_eq!(class.as_str().parse::<NoiseClass>(), Ok(class));
        let json = serde_json::to_value(class).expect("json");
        assert_eq!(json, class.as_str());
        assert_eq!(serde_json::from_value::<NoiseClass>(json).ok(), Some(class));
    }
    assert!("loud".parse::<NoiseClass>().is_err());
    assert_eq!(NoiseClass::default(), Plain);
}

#[test]
fn the_same_input_gives_the_same_class() {
    let rules = NoiseRules::default();
    for case in CASES {
        let first = rules.classify(&input(case));
        for _ in 0..3 {
            assert_eq!(rules.classify(&input(case)), first);
        }
    }
}

#[test]
fn hostile_text_never_panics() {
    let rules = NoiseRules::default();
    let long = "a.".repeat(5000);
    for host in [
        "",
        ".",
        "..",
        "é.é",
        "\u{0}",
        long.as_str(),
        "[::1]",
        "1.2.3.4",
    ] {
        for path in ["", "/", "?", "/.", "/é.PNG", "/a.", &long] {
            let _ = rules.classify(&NoiseInput {
                method: Some(""),
                host: Some(host),
                path: Some(path),
                content_type: Some(";;;"),
                in_scope: false,
            });
        }
    }
}

#[test]
fn targets_give_their_path() {
    for (target, want) in [
        ("/a/b?x=1", Some("/a/b")),
        ("/a#frag", Some("/a")),
        ("http://h.test/a.png?q", Some("/a.png")),
        ("http://h.test?q", Some("")),
        ("*", Some("*")),
        ("h.test:443", None),
        ("", None),
        ("://x/y", None),
    ] {
        assert_eq!(path_of_target(target), want, "{target:?}");
    }
}
