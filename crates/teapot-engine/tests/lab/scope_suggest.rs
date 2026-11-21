//! Lab tests of bn-1wd5 (M3, notes/m3-layout.md).
//!
//! The suggestion after browsing a lab site with a CDN and a telemetry host;
//! a send to a suggested host is refused as before.
//!
//! The first half builds the ranking from stored-looking traffic (a site, its
//! API, a CDN that serves only images, a telemetry host that serves an HTML
//! frame first). The second half is the security claim: the suggestion is a
//! hint for views, and the gate that judges every originated request reads
//! only the confirmed scope, so a request to a suggested host is refused with
//! the same refusal before and after the suggestion exists, and is allowed
//! only once `scope add` confirmed it.

use teapot_core::flow::{
    ConnectionFacts, Destination, Headers, HttpVersion, Request, RequestLine, Scheme, Timing,
    WireBytes,
};
use teapot_core::names::canonical::canonicalize_server_name;
use teapot_core::scope::suggest::{Source, rank};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::gate::scope::{ScopeSnapshot, check_originated};
use teapot_engine::scope_suggest::{SuggestedHosts, seen};
use teapot_store::query::{OriginTraffic, Traffic};

fn row(scheme: &str, host: &str, port: u16, flows: u64) -> OriginTraffic {
    OriginTraffic {
        scheme: scheme.to_owned(),
        host: host.to_owned(),
        port,
        flows,
    }
}

/// What the store reads after browsing: the noise classes stored with each
/// flow already left the CDN's images and the beacons out, so they are not in
/// the rows at all.
fn browsed() -> Traffic {
    Traffic {
        first_site: Some(row("https", "app.example.test", 443, 1)),
        origins: vec![
            row("https", "api.example.test", 443, 30),
            row("https", "app.example.test", 443, 12),
            // The CDN also served a script, so it counts as traffic.
            row("https", "cdn.example.test", 443, 2),
        ],
    }
}

fn host(text: &str) -> teapot_core::names::canonical::WireHost {
    canonicalize_server_name(text.as_bytes()).expect("host")
}

fn originated(host: &str) -> (Request, ConnectionFacts, Destination) {
    let mut headers = Headers::default();
    headers.push("Host", host);
    let request = Request {
        line: Some(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from("/"),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes::from(""),
        anomalies: Vec::new(),
        timing: Timing::starting(time::OffsetDateTime::UNIX_EPOCH),
    };
    let destination = Destination {
        scheme: Scheme::Https,
        host: host.to_owned(),
        port: 443,
    };
    (request, ConnectionFacts::default(), destination)
}

#[test]
fn the_sites_origin_is_first_and_nothing_noisy_is_offered() {
    let ranking = rank(&seen(&browsed(), Vec::new()), &Scope::default());
    let commands: Vec<String> = ranking
        .candidates
        .iter()
        .map(|c| c.entry.add_command())
        .collect();
    assert_eq!(
        commands,
        [
            "teapot scope add https://app.example.test",
            "teapot scope add https://api.example.test",
            "teapot scope add https://cdn.example.test",
        ]
    );
    assert_eq!(
        ranking.candidates[0].sources,
        [Source::FirstSite, Source::Traffic]
    );
    assert!(
        commands.iter().all(|c| !c.contains("segment")),
        "no telemetry host: {commands:?}"
    );
}

#[test]
fn a_suggested_host_is_refused_exactly_as_before() {
    let scope = ScopeSnapshot::default();
    let suggested = SuggestedHosts::default();
    let judge = |name: &str| {
        let (request, facts, destination) = originated(name);
        check_originated(&scope.current(), &request, &facts, &destination)
    };

    let before = judge("app.example.test").expect_err("empty scope refuses");
    assert_eq!(before.code.as_str(), "out-of-scope");
    assert_eq!(
        before.fix.as_deref(),
        Some("teapot scope add app.example.test")
    );

    // The suggestion now names the host, and views may colour it.
    let ranking = rank(&seen(&browsed(), Vec::new()), &scope.current());
    suggested.replace(ranking.candidates.iter().map(|c| c.host.clone()).collect());
    assert!(suggested.covers(&host("app.example.test")));
    assert!(suggested.covers(&host("api.example.test")));

    // Nothing about the gate changed: same refusal, same fix, empty scope.
    for name in ["app.example.test", "api.example.test", "cdn.example.test"] {
        let after = judge(name).expect_err("a suggestion authorizes nothing");
        assert_eq!(after.code.as_str(), "out-of-scope", "{name}");
        assert!(after.message.contains(name), "{after:?}");
    }
    let after = judge("app.example.test").expect_err("refused");
    assert_eq!(after.code, before.code);
    assert_eq!(after.message, before.message);
    assert_eq!(after.fix, before.fix);
    assert!(scope.current().is_empty(), "suggesting never fills scope");

    // Only the confirmed entry lets the host through, and only that host.
    let mut confirmed = Scope::default();
    confirmed
        .add(ScopeEntry::parse("https://app.example.test").expect("entry"))
        .expect("add");
    scope.replace(confirmed);
    judge("app.example.test").expect("confirmed");
    judge("api.example.test").expect_err("still only suggested");

    // And the next suggestion no longer offers what is confirmed.
    let ranking = rank(&seen(&browsed(), Vec::new()), &scope.current());
    assert_eq!(ranking.in_scope, 1);
    assert_eq!(ranking.candidates.len(), 2);
}
