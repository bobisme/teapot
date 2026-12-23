use proptest::prelude::*;
use time::OffsetDateTime;

use super::*;
use crate::codec::serialize::{
    Forwarding, Message, NextHop, OutFraming, Persistence, Start, write_head,
};
use crate::filter::eval::{DefaultContext, Matcher, ScopedContext};
use crate::flow::{
    Annotations, FlowId, FlowState, Headers, HttpVersion, Origin, Provenance, RequestLine, Timing,
    TlsFacts, WireBytes,
};
use crate::names::canonical::canonicalize_authority;
use crate::scope::ScopeEntry;

fn request(method: &str, target: &str, hosts: &[&str]) -> Request {
    let mut headers = Headers::default();
    for host in hosts {
        headers.push("Host", *host);
    }
    Request {
        line: Some(RequestLine {
            method: WireBytes::from(method),
            target: WireBytes::from(target),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes::from(""),
        anomalies: Vec::new(),
        timing: Timing::starting(OffsetDateTime::UNIX_EPOCH),
    }
}

fn get(path: &str, host: &str) -> Request {
    request("GET", path, &[host])
}

fn dest(scheme: Scheme, host: &str, port: u16) -> Destination {
    Destination {
        scheme,
        host: host.to_owned(),
        port,
    }
}

fn https(host: &str) -> Destination {
    dest(Scheme::Https, host, 443)
}

fn scope(entries: &[&str]) -> Scope {
    let mut s = Scope::default();
    for text in entries {
        let e = text.strip_suffix(" +subs").map_or_else(
            || ScopeEntry::parse(text),
            |t| ScopeEntry::parse(t).and_then(ScopeEntry::with_subdomains),
        );
        let e = match e {
            Ok(e) => e,
            Err(err) => panic!("{text}: {err}"),
        };
        if let Err(err) = s.add(e) {
            panic!("{text}: {err}");
        }
    }
    s
}

fn scope_with_path(entry: &str, path: &str) -> Scope {
    let mut s = Scope::default();
    let e = ScopeEntry::parse(entry).and_then(|e| e.with_path(path));
    match e {
        Ok(e) => {
            let _ = s.add(e);
        }
        Err(err) => panic!("{entry} {path}: {err}"),
    }
    s
}

/// A plain request to `host` (as destination and `Host`), port 443.
fn host_in(s: &Scope, host: &str) -> bool {
    let d = match canonicalize_authority(host.as_bytes()) {
        Ok(WireHost::Name(n)) => n.as_str().to_owned(),
        Ok(WireHost::Address(ip)) => ip.to_string(),
        Err(_) => host.to_owned(),
    };
    s.check(
        &get("/", host),
        &ConnectionFacts::default(),
        Some(&https(&d)),
    )
    .is_ok()
}

fn sni(name: &str) -> ConnectionFacts {
    ConnectionFacts {
        client_tls: Some(TlsFacts {
            version: "TLSv1_3".to_owned(),
            cipher: "TLS13_AES_128_GCM_SHA256".to_owned(),
            sni: Some(name.to_owned()),
            alpn: None,
        }),
        ..ConnectionFacts::default()
    }
}

#[test]
fn subdomain_entries_never_match_lookalikes() {
    let s = scope(&["example.com +subs"]);
    for yes in ["example.com", "app.example.com", "a.b.example.com"] {
        assert!(host_in(&s, yes), "{yes}");
    }
    for no in [
        "badexample.com",
        "evilexample.com",
        "example.com.evil.test",
        "example.co",
        "xample.com",
        "com",
        "example.com-evil.test",
        "app.example.com.evil.test",
        "example.org",
    ] {
        assert!(!host_in(&s, no), "{no}");
    }
}

#[test]
fn wildcard_entries_cover_subdomains_only() {
    let s = scope(&["*.example.com"]);
    assert!(host_in(&s, "a.example.com"));
    assert!(host_in(&s, "a.b.example.com"));
    for no in [
        "example.com",
        "evilexample.com",
        "example.com.evil.test",
        "a.example.co",
    ] {
        assert!(!host_in(&s, no), "{no}");
    }
}

#[test]
fn exact_entries_cover_that_host_only() {
    let s = scope(&["example.com"]);
    assert!(host_in(&s, "example.com"));
    assert!(!host_in(&s, "app.example.com"));
    assert!(!host_in(&s, "badexample.com"));
}

#[test]
fn spellings_give_the_canonical_answer() {
    for entries in [
        &["bücher.example"][..],
        &["xn--bcher-kva.example +subs"],
        &["*.example.com", "BÜCHER.example."],
    ] {
        let s = scope(entries);
        let canonical = host_in(&s, "xn--bcher-kva.example");
        for spelling in [
            "Bücher.Example",
            "BÜCHER.EXAMPLE.",
            "bücher.example",
            "XN--BCHER-KVA.example",
            "xn--bcher-kva.example.",
            "bücher。example",
            "bu\u{308}cher.example",
            "bücher.example:443",
        ] {
            assert_eq!(host_in(&s, spelling), canonical, "{entries:?} {spelling}");
        }
        assert!(canonical, "{entries:?}");
    }
    // The same in the destination column and the server name.
    let s = scope(&["app.example.com"]);
    let r = get("/", "APP.example.com.");
    assert!(
        s.check(
            &r,
            &sni("App.Example.Com."),
            Some(&https("app.example.com."))
        )
        .is_ok()
    );
}

#[test]
fn exact_origin_needs_its_port_and_scheme() {
    let s = scope(&["https://example.com"]);
    let ok = get("/", "example.com");
    let facts = ConnectionFacts::default();
    assert!(s.check(&ok, &facts, Some(&https("example.com"))).is_ok());
    // Another port on the destination.
    let r = get("/", "example.com:8443");
    let e = s
        .check(&r, &facts, Some(&dest(Scheme::Https, "example.com", 8443)))
        .expect_err("8443");
    assert_eq!(e.reason, Reason::NotCovered);
    // Port 443 on the connection, 8443 in the Host.
    assert!(s.check(&r, &facts, Some(&https("example.com"))).is_err());
    // An absolute-form target with another port.
    let r = request("GET", "https://example.com:8443/x", &["example.com"]);
    assert!(s.check(&r, &facts, Some(&https("example.com"))).is_err());
    // Plain HTTP on 443 is another origin.
    assert!(
        s.check(&ok, &facts, Some(&dest(Scheme::Http, "example.com", 443)))
            .is_err()
    );
    // `Host: example.com:443` is the same origin.
    assert!(
        s.check(
            &get("/", "example.com:443"),
            &facts,
            Some(&https("example.com"))
        )
        .is_ok()
    );
    // A host entry with a port and no scheme.
    let s = scope(&["example.com:8443"]);
    let r = get("/", "example.com:8443");
    assert!(
        s.check(&r, &facts, Some(&dest(Scheme::Http, "example.com", 8443)))
            .is_ok()
    );
    assert!(s.check(&ok, &facts, Some(&https("example.com"))).is_err());
}

#[test]
fn two_host_headers_are_out_unless_both_match() {
    let facts = ConnectionFacts::default();
    let d = https("good.example");
    let r = request("GET", "/", &["good.example", "evil.example"]);
    let s = scope(&["good.example"]);
    let e = s.check(&r, &facts, Some(&d)).expect_err("disagree");
    assert_eq!(e.source, Some(ScopeSource::Wire(NameSource::HostHeader(1))));
    assert_eq!(e.reason, Reason::HostNotCovered);
    assert_eq!(e.advice().as_deref(), Some("teapot scope add evil.example"));
    // The order does not matter.
    let r2 = request("GET", "/", &["evil.example", "good.example"]);
    assert!(s.check(&r2, &facts, Some(&d)).is_err());
    // Both covered: in.
    let both = scope(&["good.example", "evil.example"]);
    assert!(both.check(&r, &facts, Some(&d)).is_ok());
    // A subdomain entry under one of them does not cover the other.
    assert!(
        scope(&["x.good.example +subs", "good.example"])
            .check(&r, &facts, Some(&d))
            .is_err()
    );
    // Two spellings of one name agree.
    let r = request("GET", "/", &["good.example", "GOOD.example.:443"]);
    assert!(s.check(&r, &facts, Some(&d)).is_ok());
}

#[test]
fn every_wire_name_and_the_destination_are_checked() {
    let s = scope(&["good.example"]);
    let r = get("/", "good.example");
    // Server name elsewhere.
    assert!(
        s.check(&r, &sni("evil.example"), Some(&https("good.example")))
            .is_err()
    );
    // Destination elsewhere: the Host is in scope, the bytes go to evil.
    let e = s
        .check(
            &r,
            &ConnectionFacts::default(),
            Some(&https("evil.example")),
        )
        .expect_err("destination");
    assert_eq!(e.source, Some(ScopeSource::Destination));
    // CONNECT authority elsewhere.
    let tunnel = ConnectionFacts {
        connect_authority: Some(WireBytes::from("evil.example:443")),
        ..ConnectionFacts::default()
    };
    assert!(s.check(&r, &tunnel, Some(&https("good.example"))).is_err());
    // Absolute-form authority elsewhere.
    let r = request("GET", "https://evil.example/x", &["good.example"]);
    assert!(
        s.check(
            &r,
            &ConnectionFacts::default(),
            Some(&https("good.example"))
        )
        .is_err()
    );
    // No destination: nothing to judge.
    let e = s
        .check(&get("/", "good.example"), &ConnectionFacts::default(), None)
        .expect_err("no destination");
    assert_eq!(e.reason, Reason::NoDestination);
}

#[test]
fn unreadable_names_are_out_never_no_name() {
    let s = scope(&["good.example +subs"]);
    let d = https("good.example");
    for host in [
        "user@good.example",
        "good.example@evil.example",
        "evil.example%2egood.example",
        "good.example..",
        "good.example:99999",
        "good.example:443:443",
        "",
        "good .example",
        "*.good.example",
    ] {
        let r = get("/", host);
        let e = s
            .check(&r, &ConnectionFacts::default(), Some(&d))
            .expect_err(host);
        assert!(matches!(e.reason, Reason::Unreadable(_)), "{host}: {e:?}");
        assert_eq!(e.advice(), None);
    }
    // In the absolute form too.
    for target in [
        "http://user@good.example/",
        "http://good.example@evil.example/",
        "good.example/x",
    ] {
        let r = request("GET", target, &["good.example"]);
        assert!(
            s.check(&r, &ConnectionFacts::default(), Some(&d)).is_err(),
            "{target}"
        );
    }
}

#[test]
fn addresses_match_only_entries_naming_them() {
    let facts = ConnectionFacts::default();
    let s = scope(&["127.0.0.1", "[2001:db8::1]"]);
    for spelling in [
        "127.0.0.1",
        "127.1",
        "2130706433",
        "0x7f.0.0.1",
        "0177.0.0.1",
    ] {
        let r = get("/", spelling);
        assert!(
            s.check(&r, &facts, Some(&https("127.0.0.1"))).is_ok(),
            "{spelling}"
        );
    }
    assert!(host_in(&s, "[2001:DB8:0::1]"));
    assert!(!host_in(&s, "[2001:db8::2]"));
    assert!(!host_in(&s, "127.0.0.2"));
    // IPv4-mapped IPv6 is that IPv4 address (the gate unmaps it too).
    let r = get("/", "[::ffff:127.0.0.1]");
    assert!(
        s.check(&r, &facts, Some(&https("::ffff:127.0.0.1")))
            .is_ok()
    );
    // A name never matches an address entry, and an address never matches a
    // name entry, whatever it resolves to.
    assert!(!host_in(&s, "localhost"));
    let names = scope(&["localhost", "example.com +subs", "*.example.com"]);
    assert!(!host_in(&names, "127.0.0.1"));
    assert!(!host_in(&names, "[::1]"));
    // An entry with the mapped form is held as IPv4.
    let mapped = scope(&["[::ffff:192.0.2.1]"]);
    assert!(host_in(&mapped, "192.0.2.1"));
}

#[test]
fn empty_scope_matches_nothing_and_names_the_fix() {
    let s = Scope::default();
    for host in ["example.com", "127.0.0.1", "[::1]", "a.b.c.d.example"] {
        assert!(!host_in(&s, host), "{host}");
    }
    let e = s
        .check(
            &get("/", "app.example.com"),
            &ConnectionFacts::default(),
            Some(&https("app.example.com")),
        )
        .expect_err("empty");
    assert_eq!(e.reason, Reason::EmptyScope);
    assert_eq!(
        e.advice().as_deref(),
        Some("teapot scope add app.example.com")
    );
    assert!(e.to_string().contains("the scope is empty"), "{e}");
    assert!(!s.covers_host(&WireHost::Address(std::net::Ipv4Addr::LOCALHOST.into())));
}

#[test]
fn paths_are_matched_decoded_and_normalised() {
    let s = scope_with_path("example.com", "/api/*");
    let facts = ConnectionFacts::default();
    let d = https("example.com");
    let at = |target: &str| {
        s.check(&get(target, "example.com"), &facts, Some(&d))
            .is_ok()
    };
    for yes in [
        "/api/x",
        "/api/",
        "/api/a/b?q=1",
        "/api/a%20b",
        "/x/../api/y",
        "/api/./x",
    ] {
        assert!(at(yes), "{yes}");
    }
    for no in [
        "/api",
        "/apix",
        "/API/x",
        "/api/../admin",
        "/api/%2e%2e/admin",
        "/api%2f..%2fadmin",
        "/api/x/../../admin",
        "/admin/x",
        "*",
    ] {
        assert!(!at(no), "{no}");
    }
    // `%2f` read as a separator or not: both readings must be under the glob.
    assert!(!at("/admin%2f..%2fapi/x"));
    // Absolute form: the path after the authority, empty is `/`.
    let r = request("GET", "https://example.com/api/x?y", &["example.com"]);
    assert!(s.check(&r, &facts, Some(&d)).is_ok());
    let r = request("GET", "https://example.com", &["example.com"]);
    assert!(s.check(&r, &facts, Some(&d)).is_err());
    let root = scope_with_path("example.com", "/");
    assert!(root.check(&r, &facts, Some(&d)).is_ok());
    // th-27kz8k: an OPTIONS with nothing after the authority is sent as
    // `OPTIONS *`, so it has no path either; any other one keeps its path.
    let every = scope(&["example.com"]);
    for (method, target, path) in [
        ("OPTIONS", "https://example.com", false),
        ("OPTIONS", "*", false),
        ("OPTIONS", "https://example.com/", true),
        ("OPTIONS", "https://example.com?x", true),
        ("OPTIONS", "/", true),
        ("GET", "https://example.com", true),
        ("GET", "https://example.com?x", true),
        // Methods are case-sensitive: this one is sent with `/`.
        ("options", "https://example.com", true),
    ] {
        let r = request(method, target, &["example.com"]);
        assert_eq!(
            root.check(&r, &facts, Some(&d)).is_ok(),
            path,
            "{method} {target}"
        );
        assert!(
            every.check(&r, &facts, Some(&d)).is_ok(),
            "{method} {target}"
        );
    }
    // CONNECT has no path: only an every-path entry covers it.
    let c = request("CONNECT", "example.com:443", &["example.com:443"]);
    assert!(s.check(&c, &facts, Some(&d)).is_err());
    assert!(scope(&["example.com"]).check(&c, &facts, Some(&d)).is_ok());
}

#[test]
fn dot_segments() {
    for (path, want) in [
        ("/", "/"),
        ("/a/b/../c", "/a/c"),
        ("/a/..", "/"),
        ("/a/.", "/a/"),
        ("/a/./b/", "/a/b/"),
        ("/../x", "/x"),
        ("/a//b", "/a//b"),
        ("/a/b/..", "/a/"),
        ("/..", "/"),
    ] {
        assert_eq!(remove_dot_segments(path), want, "{path}");
    }
    assert_eq!(percent_decode("/a%2Fb%zz%4"), "/a/b%zz%4");
    assert_eq!(percent_decode("/%ff"), "/\u{fffd}");
}

#[test]
fn flows_use_the_request_as_received() {
    let s = scope(&["good.example"]);
    let mut flow = Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(1),
        state: FlowState::Complete,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Relayed,
        destination: Some(https("good.example")),
        connection: ConnectionFacts::default(),
        request: get("/", "good.example"),
        request_sent: None,
        response: None,
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    };
    assert!(s.contains_flow(&flow));
    // The filter term reads the same answer through the scoped context.
    let in_scope = |src: &str, flow: &Flow, scope: &Scope| {
        let filter = crate::filter::parse(src).unwrap_or_else(|e| panic!("{src}: {e:?}"));
        Matcher::new(&filter).matches(flow, &ScopedContext::new(scope, &DefaultContext))
    };
    assert!(in_scope("in:scope", &flow, &s));
    assert!(!in_scope("not in:scope", &flow, &s));
    assert!(in_scope("in:scope path:/", &flow, &s));
    assert!(!in_scope("in:scope", &flow, &Scope::default()));
    let plain = crate::filter::parse("in:scope").unwrap_or_else(|e| panic!("{e:?}"));
    assert!(
        !Matcher::new(&plain).matches_default(&flow),
        "the default context knows no scope"
    );
    // The request as received decides, not the copy sent upstream.
    flow.request_sent = Some(get("/", "evil.example"));
    assert!(in_scope("in:scope", &flow, &s));
    flow.request = get("/", "evil.example");
    assert!(!in_scope("in:scope", &flow, &s));
    flow.request = get("/", "good.example");
    flow.destination = None;
    assert!(!s.contains_flow(&flow));
    assert!(!in_scope("in:scope", &flow, &s));
}

// ---------------------------------------------------------------------------
// Property tests.

fn name(text: &str) -> Option<WireHost> {
    canonicalize_authority(text.as_bytes()).ok()
}

/// Labels over a small alphabet, so generated names often share suffixes.
fn labels() -> impl Strategy<Value = Vec<String>> {
    proptest::collection::vec("[ab]{1,2}|x[ab-]{0,2}[ab]", 1..5)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    /// Criterion 1: a name matches a with-subdomains entry iff it equals the
    /// entry or ends with `.` + entry.
    #[test]
    fn with_subdomains_iff_equal_or_dot_suffix(base in labels(), host in labels()) {
        let base = format!("{}.z", base.join("."));
        let host = format!("{}.z", host.join("."));
        let Ok(entry) = ScopeEntry::parse(&base).and_then(ScopeEntry::with_subdomains) else {
            return Err(TestCaseError::fail(format!("entry {base}")));
        };
        let Some(h) = name(&host) else {
            return Err(TestCaseError::fail(format!("name {host}")));
        };
        let want = host == base || host.ends_with(&format!(".{base}"));
        prop_assert_eq!(entry.host().matches(&h), want, "{} under {}", host, base);
        // `*.` is the same without the base itself.
        let wild = ScopeEntry::parse(&format!("*.{base}")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(wild.host().matches(&h), want && host != base);
        // Exact is equality.
        let exact = ScopeEntry::parse(&base).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(exact.host().matches(&h), host == base);
        // A whole request gives the same answer.
        let mut s = Scope::default();
        let _ = s.add(entry);
        let r = get("/", &host);
        prop_assert_eq!(
            s.check(&r, &ConnectionFacts::default(), Some(&https(&host))).is_ok(),
            want
        );
    }

    /// Criterion 2: upper case, a trailing dot, a port and the Unicode
    /// spelling of a name give the canonical form's answer.
    #[test]
    fn spelling_does_not_change_the_answer(
        base in labels(),
        host in labels(),
        unicode in proptest::sample::select(vec!["", "ü", "中"]),
        upper in any::<bool>(),
        dot in any::<bool>(),
        port in proptest::option::of(prop_oneof![Just(443_u16), Just(8443)]),
        form in 0..3_u8,
    ) {
        let base = format!("{}.z", base.join("."));
        let unicode_host = format!("{}{unicode}.z", host.join("."));
        let Some(canonical) = name(&unicode_host) else { return Ok(()); };
        let canonical_text = match &canonical {
            WireHost::Name(n) => n.as_str().to_owned(),
            WireHost::Address(_) => return Ok(()),
        };
        let mut spelled = if upper { unicode_host.to_uppercase() } else { unicode_host };
        if dot { spelled.push('.'); }
        if let Some(p) = port { spelled = format!("{spelled}:{p}"); }
        let entry = match form {
            0 => ScopeEntry::parse(&base),
            1 => ScopeEntry::parse(&base).and_then(ScopeEntry::with_subdomains),
            _ => ScopeEntry::parse(&format!("*.{base}")),
        };
        let Ok(entry) = entry else { return Err(TestCaseError::fail(base)); };
        prop_assert_eq!(name(&spelled).map(|h| entry.host().matches(&h)), Some(entry.host().matches(&canonical)));
        let mut s = Scope::default();
        let _ = s.add(entry);
        let d = https(&canonical_text);
        let want = s.check(&get("/", &canonical_text), &ConnectionFacts::default(), Some(&d)).is_ok();
        let got = s.check(&get("/", &spelled), &ConnectionFacts::default(), Some(&d)).is_ok();
        prop_assert_eq!(got, want, "{} vs {}", spelled, canonical_text);
    }

    /// Every Host header must be covered: with two, the answer is the AND of
    /// each alone.
    #[test]
    fn two_hosts_are_the_and_of_each(a in labels(), b in labels(), base in labels()) {
        let base = format!("{}.z", base.join("."));
        let a = format!("{}.z", a.join("."));
        let b = format!("{}.z", b.join("."));
        let s = scope(&[&format!("{base} +subs")]);
        let facts = ConnectionFacts::default();
        let d = https(&base);
        let one = |h: &str| s.check(&get("/", h), &facts, Some(&d)).is_ok();
        let both = s.check(&request("GET", "/", &[&a, &b]), &facts, Some(&d)).is_ok();
        prop_assert_eq!(both, one(&a) && one(&b));
    }

    /// bn-19hu: the fix of a refusal is never an entry the scope already
    /// has, and once added it lets that name through (the next check passes
    /// or refuses a later name).
    #[test]
    fn the_fix_is_new_and_covers_the_refused_name(
        entry in prop_oneof![
            Just("127.0.0.1"), Just("http://127.0.0.1:18481"), Just("https://127.0.0.1"),
            Just("127.0.0.1:18483"), Just("http://127.0.0.1:18481 /api/*"), Just("127.0.0.2"),
        ],
        scheme in prop_oneof![Just(Scheme::Http), Just(Scheme::Https)],
        port in prop_oneof![Just(80_u16), Just(443), Just(18481), Just(18483)],
        host_port in proptest::option::of(prop_oneof![Just(18481_u16), Just(18483), Just(443)]),
        host in prop_oneof![Just("127.0.0.1"), Just("127.0.0.2")],
        path in prop_oneof![Just("/"), Just("/api/x"), Just("/other")],
    ) {
        let s = match entry.split_once(' ') {
            Some((e, p)) => scope_with_path(e, p),
            None => scope(&[entry]),
        };
        let header = host_port.map_or_else(|| "127.0.0.1".to_owned(), |p| format!("{host}:{p}"));
        let r = get(path, &header);
        let d = dest(scheme, "127.0.0.1", port);
        let facts = ConnectionFacts::default();
        let Err(first) = s.check(&r, &facts, Some(&d)) else { return Ok(()); };
        let fix = first.fix().ok_or_else(|| TestCaseError::fail("no fix"))?;
        prop_assert!(!s.entries().contains(&fix), "{} already in scope", fix);
        let mut fixed = s;
        prop_assert!(fixed.add(fix.clone()).is_ok());
        if let Err(next) = fixed.check(&r, &facts, Some(&d)) {
            prop_assert!(
                next.source != first.source,
                "{} still refuses {:?} after adding {}", next, first.source, fix
            );
        }
    }

    /// Hostile requests never panic, and an empty scope never says yes.
    #[test]
    fn arbitrary_requests_never_panic(
        target in proptest::collection::vec(any::<u8>(), 0..200),
        hosts in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..80), 0..3),
        dest_host in "[ -~]{0,40}",
        method in prop_oneof![Just("GET"), Just("CONNECT")],
    ) {
        let mut r = request(method, "/", &[]);
        if let Some(line) = r.line.as_mut() {
            line.target = WireBytes::from(target);
        }
        for h in hosts {
            r.headers.push("Host", h);
        }
        let d = https(&dest_host);
        let s = scope(&["example.com +subs", "*.a.test", "https://[::1]", "127.0.0.1:8080"]);
        let _ = s.check(&r, &ConnectionFacts::default(), Some(&d));
        prop_assert!(Scope::default().check(&r, &ConnectionFacts::default(), Some(&d)).is_err());
    }

    /// Entry text never panics, and what parses prints back to itself.
    #[test]
    fn entry_text_round_trips(text in "[ -~]{0,40}|\\*\\.[a-z.]{1,20}(:[0-9]{1,5})?|https?://[a-zA-Z.]{1,20}(:[0-9]{1,5})?/?") {
        if let Ok(e) = ScopeEntry::parse(&text) {
            let again = ScopeEntry::parse(&e.target_text());
            prop_assert_eq!(again, Ok(e.clone()), "{}", text);
            let json = serde_json::to_string(&e).map_err(|x| TestCaseError::fail(x.to_string()))?;
            let back: Result<ScopeEntry, _> = serde_json::from_str(&json);
            prop_assert_eq!(back.ok(), Some(e));
        }
    }
}

/// bn-19hu: the destination's origin is in scope but the `Host` names
/// another port. No one-port entry covers both ports, so the fix is the host
/// alone, not the origin entry the scope already has.
#[test]
fn a_second_port_makes_the_fix_the_host_not_the_entry_in_scope() {
    let s = scope(&["http://127.0.0.1:18481"]);
    let facts = ConnectionFacts::default();
    let d = dest(Scheme::Http, "127.0.0.1", 18481);
    let r = get("/", "127.0.0.1:18483");
    let e = s.check(&r, &facts, Some(&d)).expect_err("two ports");
    assert_eq!(e.reason, Reason::NotCovered);
    assert_eq!(e.advice().as_deref(), Some("teapot scope add 127.0.0.1"));
    let mut fixed = s.clone();
    let _ = fixed.add(e.fix().expect("a fix"));
    assert!(fixed.check(&r, &facts, Some(&d)).is_ok());
    // A request to the other port that says so is the narrow origin.
    let d = dest(Scheme::Http, "127.0.0.1", 18483);
    let e = s.check(&r, &facts, Some(&d)).expect_err("other port");
    assert_eq!(
        e.advice().as_deref(),
        Some("teapot scope add http://127.0.0.1:18483")
    );
}

#[test]
fn a_port_or_scheme_refusal_names_the_narrow_entry() {
    let s = scope(&["https://example.com"]);
    let facts = ConnectionFacts::default();
    let e = s
        .check(
            &get("/", "example.com:8443"),
            &facts,
            Some(&dest(Scheme::Https, "example.com", 8443)),
        )
        .expect_err("8443");
    assert_eq!(e.reason, Reason::NotCovered);
    assert_eq!(
        e.advice().as_deref(),
        Some("teapot scope add https://example.com:8443")
    );
    // The fix is not the bare host, which would open every port.
    let e = s
        .check(
            &get("/", "example.com"),
            &facts,
            Some(&dest(Scheme::Http, "example.com", 80)),
        )
        .expect_err("http");
    assert_eq!(
        e.advice().as_deref(),
        Some("teapot scope add http://example.com")
    );
    // A host no entry covers still gets the bare host.
    let e = s
        .check(
            &get("/", "other.example"),
            &facts,
            Some(&https("other.example")),
        )
        .expect_err("other");
    assert_eq!(
        e.advice().as_deref(),
        Some("teapot scope add other.example")
    );
}

/// bn-3dh0: `Scope::check` as it was before the names could be passed in
/// (it read them itself), kept verbatim as the reference the differential
/// test below holds the new code to. Test-only.
fn reference_check(
    scope: &Scope,
    request: &Request,
    facts: &ConnectionFacts,
    destination: Option<&Destination>,
) -> Result<(), OutOfScope> {
    let Some(destination) = destination else {
        return Err(OutOfScope {
            reason: Reason::NoDestination,
            source: None,
            host: None,
            origin: None,
        });
    };
    let mut names = vec![(
        ScopeSource::Destination,
        canonicalize_server_name(destination.host.as_bytes()),
    )];
    names.extend(
        extract_names(request, facts)
            .names
            .into_iter()
            .map(|n| (ScopeSource::Wire(n.source), n.host)),
    );
    if scope.is_empty() {
        let (source, host) = names
            .into_iter()
            .find_map(|(s, h)| h.ok().map(|h| (s, h)))
            .map_or((None, None), |(s, h)| (Some(s), Some(h)));
        return Err(OutOfScope {
            reason: Reason::EmptyScope,
            source,
            host,
            origin: None,
        });
    }
    let facts = Facts {
        scheme: destination.scheme,
        ports: ports(request, facts, destination.port),
        paths: path_readings(request),
    };
    for (source, host) in names {
        let host = match host {
            Ok(host) => host,
            Err(e) => {
                return Err(OutOfScope {
                    reason: Reason::Unreadable(e),
                    source: Some(source),
                    host: None,
                    origin: None,
                });
            }
        };
        if scope.entries().iter().any(|e| e.covers(&host, &facts)) {
            continue;
        }
        let (reason, origin) = if scope.covers_host(&host) {
            let narrow = (facts.scheme, destination.port);
            let covers = ScopeEntry::origin(&host, narrow.0, narrow.1).covers(&host, &facts);
            (Reason::NotCovered, covers.then_some(narrow))
        } else {
            (Reason::HostNotCovered, None)
        };
        return Err(OutOfScope {
            reason,
            source: Some(source),
            host: Some(host),
            origin,
        });
    }
    Ok(())
}

/// Host texts as they appear in a destination, a `Host` header, an
/// authority or an SNI: ports, IP literals, IDNA and mixed case, trailing
/// dots, userinfo, escapes, a full stop variant, empty.
fn nasty_host() -> impl Strategy<Value = &'static str> {
    proptest::sample::select(vec![
        "app.test",
        "APP.Test",
        "app.test.",
        "app.test:80",
        "app.test:8080",
        "App.Test:443",
        "other.test",
        "sub.app.test",
        "b\u{fc}cher.test",
        "B\u{dc}CHER.test",
        "xn--bcher-kva.test",
        "xn--bcher-kva.test.",
        "app\u{3002}test",
        "app%2etest",
        "user@app.test",
        "user:pw@app.test:443",
        "127.0.0.1",
        "127.0.0.1:18481",
        "127.0.0.2",
        "[::1]",
        "[::1]:8443",
        "[::2]",
        "0x7f.1",
        "*.test",
        "xn--",
        "a b",
        "",
    ])
}

fn nasty_target() -> impl Strategy<Value = String> {
    let path = proptest::sample::select(vec!["", "/", "/a", "/a/../b", "/%2e%2e/x", "/b?x", "?q"]);
    let scheme = proptest::sample::select(vec!["http", "HTTPS", "https", "ftp"]);
    prop_oneof![
        path.clone().prop_map(|p| format!("/{p}")),
        Just("*".to_owned()),
        nasty_host().prop_map(str::to_owned),
        (scheme, nasty_host(), path).prop_map(|(s, h, p)| format!("{s}://{h}{p}")),
    ]
}

fn nasty_scope() -> impl Strategy<Value = Scope> {
    let entry = proptest::sample::select(vec![
        "app.test",
        "app.test +subs",
        "other.test",
        "bücher.test",
        "http://app.test:8080",
        "https://app.test",
        "127.0.0.1",
        "127.0.0.1:18481",
        "[::1]",
        "https://[::1]:8443",
    ]);
    proptest::collection::vec(entry, 0..4).prop_map(|entries| scope(&entries))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8192))]

    /// bn-3dh0: handing `check_extracted` the request's names, and the
    /// `check` that extracts them itself, both give the verdict of the old
    /// `check` for every request, scope and destination: the same `Ok`, or
    /// the same `OutOfScope` (reason, source, host, narrow origin).
    #[test]
    fn extracting_once_gives_the_old_verdict(
        method in proptest::sample::select(vec!["GET", "CONNECT", "connect", "OPTIONS"]),
        target in nasty_target(),
        hosts in proptest::collection::vec(nasty_host(), 0..3),
        no_line: bool,
        connect_authority in proptest::option::of(nasty_host()),
        client_sni in proptest::option::of(nasty_host()),
        server_sni in proptest::option::of(nasty_host()),
        scope in nasty_scope(),
        dest_host in nasty_host(),
        dest_port in proptest::sample::select(vec![80_u16, 443, 8080, 8443, 18481]),
        https_dest: bool,
        no_destination in proptest::bool::weighted(0.05),
    ) {
        let mut r = request(method, &target, &hosts);
        if no_line {
            r.line = None;
        }
        let tls = |name: &str| TlsFacts {
            version: "TLSv1_3".to_owned(),
            cipher: "TLS13_AES_128_GCM_SHA256".to_owned(),
            sni: Some(name.to_owned()),
            alpn: None,
        };
        let facts = ConnectionFacts {
            connect_authority: connect_authority.map(WireBytes::from),
            client_tls: client_sni.map(tls),
            server_tls: server_sni.map(|n| crate::flow::connection::ServerTls {
                facts: tls(n),
                chain: Vec::new(),
                verification: crate::flow::connection::Verification::Verified,
            }),
            ..ConnectionFacts::default()
        };
        let scheme = if https_dest { Scheme::Https } else { Scheme::Http };
        let d = dest(scheme, dest_host, dest_port);
        let d = (!no_destination).then_some(&d);
        let old = reference_check(&scope, &r, &facts, d);
        prop_assert_eq!(&scope.check(&r, &facts, d), &old);
        prop_assert_eq!(
            &scope.check_extracted(&r, &facts, d, &extract_names(&r, &facts)),
            &old
        );
    }
}

proptest! {
    /// th-27kz8k: the path the scope judges is the path of the target the
    /// serializer writes for an origin, for every request it writes.
    #[test]
    fn the_scope_judges_the_path_that_is_sent(
        method in prop_oneof![
            proptest::sample::select(vec!["GET", "OPTIONS", "options", "CONNECT", "connect"])
                .prop_map(str::to_owned),
            "[A-Za-z]{1,8}",
        ],
        target in prop_oneof![
            nasty_target(),
            "(https?://[a-z@:0-9]{0,6})?[/?#a.%2e*:]{0,12}",
        ],
    ) {
        let r = request(&method, &target, &["app.test"]);
        let line = r.line.as_ref().expect("a request line");
        let message = Message {
            start: Start::Request(line),
            headers: &r.headers,
            anomalies: &r.anomalies,
        };
        let forwarding = Forwarding {
            next_hop: NextHop::Origin,
            persistence: Persistence::KeepAlive,
            framing: OutFraming::NoBody { advertised_length: None },
        };
        if let Ok(written) = write_head(&message, &forwarding, &mut Vec::new()) {
            let mut sent = r.clone();
            sent.line.as_mut().expect("a request line").target =
                WireBytes(written.target.expect("a request target"));
            prop_assert_eq!(path_readings(&r), path_readings(&sent), "{:?}", sent.line);
        }
    }
}

/// bn-3dh0: what one originated gate call costs in UTS 46 passes on the
/// benchmark's request (`GET http://127.0.0.1:<port>/hello`, `Host` the
/// same; `notes/m4-perf.md`, section C). Before: the pass check, the
/// spelling rule and `Scope::check` each extracted the names. Now the gate
/// extracts once and `check_extracted` takes them.
#[test]
fn an_originated_gate_call_reads_the_names_once() {
    use crate::names::canonical::tests::uts46_calls;
    let facts = ConnectionFacts::default();
    let s = scope(&["127.0.0.1", "app.test"]);
    for (target, host, d, per_extraction) in [
        (
            "http://127.0.0.1:18481/hello",
            "127.0.0.1:18481",
            "127.0.0.1",
            2,
        ),
        // A name is read twice (the fixed-point check), so twice the cost.
        ("http://app.test/hello", "app.test", "app.test", 4),
    ] {
        let r = request("GET", target, &[host]);
        let d = dest(Scheme::Http, d, if host.contains(':') { 18481 } else { 80 });
        // The destination, an address: one pass; a name: two.
        let dest_cost = per_extraction / 2;
        let (old, old_verdict) = uts46_calls(|| {
            // The three extractions of the old gate call.
            let _for_the_pass = extract_names(&r, &facts);
            let _for_the_spelling = extract_names(&r, &facts);
            reference_check(&s, &r, &facts, Some(&d))
        });
        let (new, new_verdict) = uts46_calls(|| {
            let extraction = extract_names(&r, &facts);
            s.check_extracted(&r, &facts, Some(&d), &extraction)
        });
        assert_eq!(old_verdict, Ok(()));
        assert_eq!(new_verdict, Ok(()));
        assert_eq!(old, 3 * per_extraction + dest_cost, "{target}: before");
        assert_eq!(new, per_extraction + dest_cost, "{target}: after");
    }
}
