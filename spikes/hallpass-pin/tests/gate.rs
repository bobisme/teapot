//! How teapot's gate will ask hallpass. Fixed `now`, passes parsed from text.

use std::net::{IpAddr, Ipv6Addr};

use hallpass::time::{Duration, OffsetDateTime};
use hallpass::{Decision, HostName, MAX_NAMES, Pass, RefusalCode, Target};

// 2026-11-20T09:00:00Z, inside the pass window (08:00 to 18:00).
const NOW_UNIX: i64 = 1795165200;

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(NOW_UNIX).expect("timestamp")
}

const PASS: &str = r#"
format = 1
id = "spike-1"
name = "hallpass pin spike"

[approval]
owner = "Example Corp"
reference = "email of 2026-11-18"
operator = "Bob"
valid_from = "2026-11-20T08:00:00Z"
valid_until = "2026-11-20T18:00:00Z"
revoked = false

[[destination]]
label = "shared"
address = "198.51.100.7"
protocol = "tcp"
ports = "443"
names = ["app.example.com", "xn--bcher-kva.example"]

[[destination]]
label = "whole"
address = "203.0.113.9"
protocol = "tcp"
ports = "443"
"#;

fn pass() -> Pass {
    match Pass::parse(PASS) {
        Ok(pass) => pass,
        Err(problems) => panic!("spike pass is invalid: {problems:?}"),
    }
}

fn target(text: &str) -> Target {
    text.parse().expect("target")
}

fn name(text: &str) -> HostName {
    text.parse().expect("name")
}

fn code(decision: &Decision) -> Option<RefusalCode> {
    match decision {
        Decision::Allowed { .. } => None,
        Decision::Refused(r) => Some(r.code),
    }
}

fn ask(t: &str, n: Option<&str>) -> Decision {
    let n = n.map(name);
    pass().permits_named(&target(t), n.as_ref(), now(), Duration::ZERO)
}

#[test]
fn allowed_address_and_unlisted_address() {
    let p = pass();
    let d = p.permits(&target("203.0.113.9:443/tcp"), now(), Duration::ZERO);
    assert_eq!(
        d,
        Decision::Allowed {
            label: "whole".into()
        }
    );
    let d = p.permits(&target("203.0.113.10:443/tcp"), now(), Duration::ZERO);
    assert_eq!(code(&d), Some(RefusalCode::AddressNotListed));
    let d = p.permits(&target("203.0.113.9:8080/tcp"), now(), Duration::ZERO);
    assert_eq!(code(&d), Some(RefusalCode::PortNotListed));
    let d = p.permits(&target("203.0.113.9:443/udp"), now(), Duration::ZERO);
    assert_eq!(code(&d), Some(RefusalCode::PortNotListed));
}

#[test]
fn window_uses_the_injected_now() {
    let p = pass();
    let t = target("203.0.113.9:443/tcp");
    let early = now() - Duration::hours(2);
    assert_eq!(
        code(&p.permits(&t, early, Duration::ZERO)),
        Some(RefusalCode::NotYetValid)
    );
    let late = now() + Duration::hours(9);
    assert_eq!(
        code(&p.permits(&t, late, Duration::ZERO)),
        Some(RefusalCode::Expired)
    );
    // `needed` longer than what remains is its own refusal.
    assert_eq!(
        code(&p.permits(&t, now(), Duration::hours(10))),
        Some(RefusalCode::WindowTooShort)
    );
}

#[test]
fn named_destination_listed_unlisted_and_missing_name() {
    let shared = "198.51.100.7:443/tcp";
    assert_eq!(
        ask(shared, Some("app.example.com")),
        Decision::Allowed {
            label: "shared".into()
        }
    );
    assert_eq!(
        code(&ask(shared, Some("other.example.com"))),
        Some(RefusalCode::NameNotListed)
    );
    // A parent or child of a listed name is not the listed name.
    assert_eq!(
        code(&ask(shared, Some("example.com"))),
        Some(RefusalCode::NameNotListed)
    );
    assert_eq!(
        code(&ask(shared, Some("x.app.example.com"))),
        Some(RefusalCode::NameNotListed)
    );
    // No name: refused with its own code, not an allow and not a not-listed.
    assert_eq!(code(&ask(shared, None)), Some(RefusalCode::NameRequired));
    // A name never grants: an unlisted address stays refused by address.
    assert_eq!(
        code(&ask("198.51.100.8:443/tcp", Some("app.example.com"))),
        Some(RefusalCode::AddressNotListed)
    );
    assert_eq!(
        code(&ask("198.51.100.7:80/tcp", Some("app.example.com"))),
        Some(RefusalCode::PortNotListed)
    );
}

#[test]
fn query_spellings_are_normalized_by_from_str() {
    let shared = "198.51.100.7:443/tcp";
    for spelling in ["APP.Example.COM", "app.example.com.", "App.Example.Com."] {
        assert_eq!(
            ask(shared, Some(spelling)),
            Decision::Allowed {
                label: "shared".into()
            },
            "{spelling}"
        );
    }
    assert_eq!(name("App.Example.COM.").as_str(), "app.example.com");
}

#[test]
fn spellings_from_str_rejects_so_teapot_must_fix_them_first() {
    // Port: the caller must split `host:port` before asking.
    assert!("app.example.com:443".parse::<HostName>().is_err());
    // Non-ASCII: the caller must convert to the `xn--` form (IDNA) first.
    assert!("bücher.example".parse::<HostName>().is_err());
    assert!("xn--bcher-kva.example".parse::<HostName>().is_ok());
    assert_eq!(
        ask("198.51.100.7:443/tcp", Some("xn--bcher-kva.example")),
        Decision::Allowed {
            label: "shared".into()
        }
    );
    // Wildcards are not names, in a query or in a pass.
    assert!("*.example.com".parse::<HostName>().is_err());
    // An IP literal is not a name (a request to an IP carries no name).
    assert!("198.51.100.7".parse::<HostName>().is_err());
    assert!("[2001:db8::1]".parse::<HostName>().is_err());
    // Two trailing dots, empty, whitespace, a URL, a path.
    for bad in [
        "app.example.com..",
        "",
        " app.example.com",
        "https://app.example.com",
        "a/b",
    ] {
        assert!(bad.parse::<HostName>().is_err(), "{bad:?}");
    }
}

#[test]
fn canonical_is_strict_where_from_str_is_lenient() {
    assert!(HostName::canonical("app.example.com").is_ok());
    assert!(HostName::canonical("App.example.com").is_err());
    assert!(HostName::canonical("app.example.com.").is_err());
}

#[test]
fn pass_files_must_spell_names_canonically_and_without_wildcards() {
    for bad in [
        r#"["App.example.com"]"#,
        r#"["app.example.com."]"#,
        r#"["*.example.com"]"#,
        r#"["bücher.example"]"#,
        r#"[]"#,
        r#"["a.example", "a.example"]"#,
    ] {
        let text = PASS.replace(r#"["app.example.com", "xn--bcher-kva.example"]"#, bad);
        assert!(Pass::parse(&text).is_err(), "{bad}");
    }
    let many: Vec<String> = (0..=MAX_NAMES)
        .map(|i| format!("\"h{i}.example\""))
        .collect();
    let text = PASS.replace(
        r#"["app.example.com", "xn--bcher-kva.example"]"#,
        &format!("[{}]", many.join(",")),
    );
    assert!(Pass::parse(&text).is_err());
    assert_eq!(MAX_NAMES, 64);
}

#[test]
fn ipv4_mapped_ipv6_is_refused_and_teapot_must_unmap_first() {
    let p = pass();
    // Target::from_str accepts the spelling, but the decision refuses it.
    let mapped = target("[::ffff:203.0.113.9]:443/tcp");
    let d = p.permits(&mapped, now(), Duration::ZERO);
    assert_eq!(code(&d), Some(RefusalCode::EmbeddedIpv4));
    // Teapot's gate: unmap with `to_canonical` before asking.
    let IpAddr::V6(v6) = mapped.ip else {
        panic!("not v6")
    };
    let unmapped = Target {
        ip: IpAddr::V6(v6).to_canonical(),
        ..mapped
    };
    assert_eq!(unmapped.ip.to_string(), "203.0.113.9");
    assert_eq!(
        p.permits(&unmapped, now(), Duration::ZERO),
        Decision::Allowed {
            label: "whole".into()
        }
    );
    // Other transition forms are refused, never unmapped.
    for t in [
        "[64:ff9b::cb00:7109]:443/tcp",
        "[2002:cb00:7109::1]:443/tcp",
    ] {
        assert_eq!(
            code(&p.permits(&target(t), now(), Duration::ZERO)),
            Some(RefusalCode::EmbeddedIpv4),
            "{t}"
        );
    }
    // Target is plain data: it can be built without parsing.
    let direct = Target {
        ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
        port: 443,
        protocol: hallpass::Protocol::Tcp,
    };
    assert_eq!(
        code(&p.permits(&direct, now(), Duration::ZERO)),
        Some(RefusalCode::AddressNotListed)
    );
}

#[test]
fn unrestricted_destination_allows_any_name_or_none() {
    let t = "203.0.113.9:443/tcp";
    let whole = Decision::Allowed {
        label: "whole".into(),
    };
    assert_eq!(ask(t, None), whole);
    assert_eq!(ask(t, Some("anything.example.org")), whole);
    assert_eq!(ask(t, Some("app.example.com")), whole);
}

#[test]
fn refusal_codes_have_stable_spellings() {
    let all = [
        (RefusalCode::NotYetValid, "not-yet-valid"),
        (RefusalCode::Expired, "expired"),
        (RefusalCode::Revoked, "revoked"),
        (RefusalCode::WindowTooShort, "window-too-short"),
        (RefusalCode::EmbeddedIpv4, "embedded-ipv4"),
        (RefusalCode::NetworkOrBroadcast, "network-or-broadcast"),
        (RefusalCode::AddressNotListed, "address-not-listed"),
        (RefusalCode::PortNotListed, "port-not-listed"),
        (RefusalCode::NameRequired, "name-required"),
        (RefusalCode::NameNotListed, "name-not-listed"),
        (RefusalCode::UnknownCounter, "unknown-counter"),
        (RefusalCode::CeilingReached, "ceiling-reached"),
        (RefusalCode::PassChanged, "pass-changed"),
    ];
    for (c, s) in all {
        assert_eq!(c.as_str(), s);
    }
}
