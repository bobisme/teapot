//! Table tests from RFC 6265 (section 3.1 and 5) and the browsers' edge
//! cases, and property tests of the parser and the matcher.

use proptest::prelude::*;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use url::Url;

use super::*;

const T0: OffsetDateTime = datetime!(2026-03-01 12:00 UTC);

fn req(url: &str) -> CookieRequest {
    CookieRequest::from_url(&Url::parse(url).expect("url")).expect("request")
}

fn header(jar: &mut Jar, url: &str, now: OffsetDateTime) -> Option<String> {
    jar.cookie_header(&Url::parse(url).expect("url"), now)
        .map(|s| s.expose_secret().to_owned())
}

fn set(jar: &mut Jar, url: &str, line: &str) -> Result<Stored, Ignored> {
    jar.set_cookie(line.as_bytes(), &req(url), T0)
}

#[test]
fn rfc6265_section_3_1_examples() {
    // Example 1: a host-only cookie, sent back to the same host only.
    let mut jar = Jar::new();
    assert_eq!(
        set(&mut jar, "https://www.example.com/", "SID=31d4d96e407aad42"),
        Ok(Stored::Added)
    );
    assert_eq!(
        header(&mut jar, "https://www.example.com/x", T0).as_deref(),
        Some("SID=31d4d96e407aad42")
    );
    assert_eq!(header(&mut jar, "https://sub.www.example.com/", T0), None);

    // Example 2: a domain cookie, sent to the domain and its subdomains.
    let mut jar = Jar::new();
    set(
        &mut jar,
        "https://www.example.com/",
        "SID=31d4d96e407aad42; Path=/; Domain=example.com",
    )
    .expect("stored");
    for url in [
        "https://example.com/",
        "https://www.example.com/a",
        "https://a.b.example.com/",
    ] {
        assert_eq!(
            header(&mut jar, url, T0).as_deref(),
            Some("SID=31d4d96e407aad42"),
            "{url}"
        );
    }
    assert_eq!(header(&mut jar, "https://notexample.com/", T0), None);

    // Example 3: two cookies; Secure and HttpOnly kept.
    let mut jar = Jar::new();
    set(
        &mut jar,
        "https://www.example.com/",
        "SID=31d4d96e407aad42; Path=/; Secure; HttpOnly",
    )
    .expect("stored");
    set(
        &mut jar,
        "https://www.example.com/",
        "lang=en-US; Path=/; Domain=example.com",
    )
    .expect("stored");
    assert_eq!(
        header(&mut jar, "https://www.example.com/", T0).as_deref(),
        Some("SID=31d4d96e407aad42; lang=en-US")
    );
    let sid = jar.iter().find(|c| c.name == "SID").expect("sid");
    assert!(sid.secure && sid.http_only && sid.host_only);
    // The Secure cookie is not sent over plain HTTP.
    assert_eq!(
        header(&mut jar, "http://www.example.com/", T0).as_deref(),
        Some("lang=en-US")
    );

    // Example 4: an expiry, then deletion by an expiry in the past.
    let mut jar = Jar::new();
    let now = datetime!(2021-06-01 0:00 UTC);
    jar.set_cookie(
        b"lang=en-US; Expires=Wed, 09 Jun 2021 10:18:14 GMT",
        &req("https://www.example.com/"),
        now,
    )
    .expect("stored");
    assert_eq!(
        jar.iter().next().expect("one").expires,
        Some(datetime!(2021-06-09 10:18:14 UTC))
    );
    assert_eq!(
        jar.set_cookie(
            b"lang=; Expires=Sun, 06 Nov 1994 08:49:37 GMT",
            &req("https://www.example.com/"),
            now
        ),
        Ok(Stored::Deleted(true))
    );
    assert!(jar.is_empty());
}

#[test]
fn expiry_on_the_injected_clock() {
    let mut jar = Jar::new();
    set(&mut jar, "https://a.example/", "s=1; Max-Age=60").expect("stored");
    assert_eq!(
        header(&mut jar, "https://a.example/", T0 + Duration::seconds(59)).as_deref(),
        Some("s=1")
    );
    assert_eq!(
        header(&mut jar, "https://a.example/", T0 + Duration::seconds(60)),
        None
    );
    // Sending removed it.
    assert!(jar.is_empty());
    // A session cookie never expires on its own.
    set(&mut jar, "https://a.example/", "t=1").expect("stored");
    assert_eq!(
        header(&mut jar, "https://a.example/", T0 + Duration::days(5000)).as_deref(),
        Some("t=1")
    );
}

#[test]
fn max_age_wins_over_expires_in_either_order() {
    for line in [
        "a=1; Expires=Wed, 09 Jun 2021 10:18:14 GMT; Max-Age=100",
        "a=1; Max-Age=100; Expires=Wed, 09 Jun 2021 10:18:14 GMT",
    ] {
        let mut jar = Jar::new();
        assert_eq!(
            set(&mut jar, "https://a.example/", line),
            Ok(Stored::Added),
            "{line}"
        );
        assert_eq!(
            jar.iter().next().expect("one").expires,
            Some(T0 + Duration::seconds(100))
        );
    }
    // Max-Age=0 and negative delete; an Expires in the future does not save it.
    for line in [
        "a=1; Max-Age=0; Expires=Wed, 09 Jun 2100 10:18:14 GMT",
        "a=1; Max-Age=-5",
    ] {
        let mut jar = Jar::new();
        set(&mut jar, "https://a.example/", "a=0").expect("stored");
        assert_eq!(
            set(&mut jar, "https://a.example/", line),
            Ok(Stored::Deleted(true)),
            "{line}"
        );
        assert!(jar.is_empty());
    }
    // The last valid Max-Age wins; an invalid later one is ignored.
    let mut jar = Jar::new();
    set(
        &mut jar,
        "https://a.example/",
        "a=1; Max-Age=10; Max-Age=20; Max-Age=3x",
    )
    .expect("stored");
    assert_eq!(
        jar.iter().next().expect("one").expires,
        Some(T0 + Duration::seconds(20))
    );
}

#[test]
fn expiry_is_capped_at_400_days() {
    let mut jar = Jar::new();
    set(
        &mut jar,
        "https://a.example/",
        "a=1; Max-Age=999999999999999999999999",
    )
    .expect("stored");
    assert_eq!(
        jar.iter().next().expect("one").expires,
        Some(T0 + MAX_EXPIRY)
    );
    set(
        &mut jar,
        "https://a.example/",
        "b=1; Expires=Fri, 31 Dec 9999 23:59:59 GMT",
    )
    .expect("stored");
    assert_eq!(
        jar.iter().nth(1).expect("two").expires,
        Some(T0 + MAX_EXPIRY)
    );
}

#[test]
fn overwrite_by_name_domain_host_only_and_path() {
    let mut jar = Jar::new();
    let url = "https://www.example.com/a/b";
    assert_eq!(set(&mut jar, url, "id=1; Path=/"), Ok(Stored::Added));
    let created = jar.iter().next().expect("one").created_at;
    // Same name, domain, host-only and path: replaced, creation time kept.
    assert_eq!(
        jar.set_cookie(b"id=2; Path=/", &req(url), T0 + Duration::seconds(5)),
        Ok(Stored::Replaced)
    );
    assert_eq!(jar.len(), 1);
    let only = jar.iter().next().expect("one");
    assert_eq!(only.value.expose_secret(), "2");
    assert_eq!(only.created_at, created);
    // Another path, another cookie.
    assert_eq!(set(&mut jar, url, "id=3; Path=/a"), Ok(Stored::Added));
    // A domain cookie of the same name is a third (host-only differs).
    assert_eq!(
        set(&mut jar, url, "id=4; Path=/; Domain=www.example.com"),
        Ok(Stored::Added)
    );
    assert_eq!(jar.len(), 3);
    // Name is case-sensitive.
    assert_eq!(set(&mut jar, url, "ID=5; Path=/"), Ok(Stored::Added));
    assert_eq!(jar.len(), 4);
    // Longer path first, then older first.
    assert_eq!(
        header(&mut jar, url, T0 + Duration::seconds(10)).as_deref(),
        Some("id=3; id=2; id=4; ID=5")
    );
}

#[test]
fn bad_attributes_are_ignored_not_the_cookie() {
    let mut jar = Jar::new();
    let line = "a=b; Expires=garbage; Max-Age=12x; Max-Age=; Domain=; Path=relative; \
                SameSite=sometimes; Foo=bar; =; ;;; Secure=no-effect-on-insecure";
    // `Secure=...` is still Secure (the value is ignored), so from https.
    assert_eq!(
        set(&mut jar, "https://h.example/dir/page", line),
        Ok(Stored::Added)
    );
    let c = jar.iter().next().expect("one");
    assert_eq!(c.expires, None);
    assert!(c.host_only);
    assert_eq!(c.domain, "h.example");
    assert_eq!(c.path, "/dir");
    assert_eq!(c.same_site, SameSite::Default);
    assert!(c.secure);
    // An attribute value over 1024 bytes is ignored.
    let long = format!("a=b; Path=/{}", "x".repeat(1100));
    let mut jar = Jar::new();
    set(&mut jar, "https://h.example/dir/page", &long).expect("stored");
    assert_eq!(jar.iter().next().expect("one").path, "/dir");
}

#[test]
fn whole_line_refusals() {
    let url = "https://h.example/";
    let mut jar = Jar::new();
    for (line, why) in [
        ("a=b\x01c", Ignored::ControlCharacter),
        ("a=b\nc", Ignored::ControlCharacter),
        ("=", Ignored::Empty),
        ("  ;Path=/", Ignored::Empty),
        ("__Host-x", Ignored::NamelessPrefix),
        ("=__secure-x", Ignored::NamelessPrefix),
    ] {
        assert_eq!(set(&mut jar, url, line), Err(why), "{line:?}");
    }
    assert_eq!(
        jar.set_cookie(b"a=\xff", &req(url), T0),
        Err(Ignored::NotUtf8)
    );
    let big = format!("a={}", "v".repeat(MAX_NAME_VALUE_LEN));
    assert_eq!(set(&mut jar, url, &big), Err(Ignored::NameValueTooLong));
    let huge = format!("a=b; {}", "x".repeat(MAX_SET_COOKIE_LEN));
    assert_eq!(set(&mut jar, url, &huge), Err(Ignored::TooLong));
    assert!(jar.is_empty());
    // No `=`: an empty name, the whole pair is the value; HTAB is allowed.
    assert_eq!(set(&mut jar, url, "\tlonely\t; Path=/"), Ok(Stored::Added));
    assert_eq!(header(&mut jar, url, T0).as_deref(), Some("lonely"));
}

#[test]
fn domain_attribute_rules() {
    let mut jar = Jar::new();
    let url = "https://app.Example.com/";
    // Leading dot and case are dropped.
    set(&mut jar, url, "a=1; Domain=.EXAMPLE.com").expect("stored");
    let c = jar.iter().next().expect("one");
    assert_eq!((c.domain.as_str(), c.host_only), ("example.com", false));
    for (line, why) in [
        ("a=1; Domain=other.example", Ignored::DomainMismatch),
        ("a=1; Domain=pp.example.com", Ignored::DomainMismatch),
        ("a=1; Domain=xample.com", Ignored::DomainMismatch),
        ("a=1; Domain=com", Ignored::PublicSuffix),
        ("a=1; Domain=a b.com", Ignored::BadDomain),
    ] {
        assert_eq!(set(&mut jar, url, line), Err(why), "{line}");
    }
    // A single label equal to the host: host-only.
    let mut jar = Jar::new();
    set(&mut jar, "http://localhost:8080/", "a=1; Domain=localhost").expect("stored");
    assert!(jar.iter().next().expect("one").host_only);
    // IP hosts: a Domain equal to the address is host-only; nothing else.
    let mut jar = Jar::new();
    set(&mut jar, "https://192.0.2.7/", "a=1; Domain=192.0.2.7").expect("stored");
    assert!(jar.iter().next().expect("one").host_only);
    assert!(set(&mut jar, "https://192.0.2.7/", "b=1; Domain=0.2.7").is_err());
    assert_eq!(
        header(&mut jar, "https://192.0.2.7/", T0).as_deref(),
        Some("a=1")
    );
    assert_eq!(header(&mut jar, "https://10.192.0.2.7.example/", T0), None);
    // IPv6.
    let mut jar = Jar::new();
    set(&mut jar, "http://[::1]:9000/", "a=1").expect("stored");
    assert_eq!(
        header(&mut jar, "http://[::1]:9001/", T0).as_deref(),
        Some("a=1")
    );
}

#[test]
fn public_suffix_domain_attributes_follow_the_exact_host_rule() {
    for (attribute, canonical) in [
        (".Co.UK.", "co.uk"),
        ("GitHub.IO", "github.io"),
        ("公司.cn", "xn--55qx5d.cn"),
        ("a.ck", "a.ck"),
        ("r.cloud.int.apple", "r.cloud.int.apple"),
    ] {
        let mut jar = Jar::new();
        let line = format!("id=1; Domain={attribute}");
        let child = format!("https://child.{canonical}/");
        let apex = format!("https://{canonical}/");
        assert_eq!(set(&mut jar, &child, &line), Err(Ignored::PublicSuffix));
        assert!(jar.is_empty());
        assert_eq!(set(&mut jar, &apex, &line), Ok(Stored::Added));
        assert!(jar.iter().all(|cookie| cookie.host_only));
        assert_eq!(header(&mut jar, &apex, T0).as_deref(), Some("id=1"));
        assert_eq!(header(&mut jar, &child, T0), None);
    }
}

#[test]
fn unlisted_and_ip_domains_require_the_exact_host() {
    for domain in ["example.unlisted", "app.localhost"] {
        let mut jar = Jar::new();
        let line = format!("id=1; Domain={domain}");
        let child = format!("https://child.{domain}/");
        let apex = format!("https://{domain}/");
        assert_eq!(set(&mut jar, &child, &line), Err(Ignored::UnlistedSuffix));
        assert_eq!(set(&mut jar, &apex, &line), Ok(Stored::Added));
        assert!(jar.iter().all(|cookie| cookie.host_only));
        assert_eq!(header(&mut jar, &child, T0), None);
    }
    let mut jar = Jar::new();
    assert_eq!(
        set(&mut jar, "http://[::1]:8080/", "id=1; Domain=[::1]:8080"),
        Err(Ignored::BadDomain)
    );
    assert_eq!(
        set(&mut jar, "http://[::1]:8080/", "id=1; Domain=[::1]"),
        Ok(Stored::Added)
    );
    assert!(jar.iter().all(|cookie| cookie.host_only));
    assert_eq!(header(&mut jar, "http://[::2]/", T0), None);
}

#[test]
fn nested_private_suffixes_bound_both_setting_and_sending() {
    let mut jar = Jar::new();
    let parent_line = "id=parent; Domain=amazonaws.com";
    let tenant = "https://tenant.s3.amazonaws.com/";
    assert_eq!(
        set(&mut jar, tenant, parent_line),
        Err(Ignored::CrossSiteDomain)
    );
    assert!(jar.is_empty());
    assert_eq!(
        set(&mut jar, "https://amazonaws.com/", parent_line),
        Ok(Stored::Added)
    );
    assert_eq!(
        header(&mut jar, "https://service.amazonaws.com/", T0).as_deref(),
        Some("id=parent")
    );
    assert_eq!(header(&mut jar, "https://s3.amazonaws.com/", T0), None);
    assert_eq!(header(&mut jar, tenant, T0), None);
}

#[test]
fn path_rules() {
    let mut jar = Jar::new();
    set(&mut jar, "https://h.example/", "a=1; Path=/foo").expect("stored");
    for (path, sent) in [
        ("/foo", true),
        ("/foo/", true),
        ("/foo/bar", true),
        ("/foobar", false),
        ("/", false),
        ("/fo", false),
        ("/FOO", false),
    ] {
        let got = header(&mut jar, &format!("https://h.example{path}?q=1"), T0);
        assert_eq!(got.is_some(), sent, "{path}");
    }
    assert_eq!(default_path("/a/b/c"), "/a/b");
    assert_eq!(default_path("/a"), "/");
    assert_eq!(default_path("/"), "/");
    assert_eq!(default_path(""), "/");
    assert_eq!(default_path("rel/x"), "/");
    assert_eq!(default_path("/a/b/"), "/a/b");
}

#[test]
fn secure_and_prefixes() {
    let mut jar = Jar::new();
    // Secure from plain HTTP: refused, except on loopback (as browsers).
    assert_eq!(
        set(&mut jar, "http://h.example/", "a=1; Secure"),
        Err(Ignored::SecureFromInsecure)
    );
    assert_eq!(
        set(&mut jar, "http://127.0.0.1:8080/", "a=1; Secure"),
        Ok(Stored::Added)
    );
    assert_eq!(
        set(&mut jar, "http://app.localhost/", "a=1; Secure"),
        Ok(Stored::Added)
    );
    // SameSite=None needs Secure.
    assert_eq!(
        set(&mut jar, "https://h.example/", "b=1; SameSite=None"),
        Err(Ignored::SameSiteNoneInsecure)
    );
    assert_eq!(
        set(&mut jar, "https://h.example/", "b=1; SameSite=None; Secure"),
        Ok(Stored::Added)
    );
    assert_eq!(
        set(&mut jar, "https://h.example/", "c=1; SameSite=strict"),
        Ok(Stored::Added)
    );
    assert_eq!(jar.iter().last().expect("c").same_site, SameSite::Strict);
    // __Secure-: Secure required (prefix case-insensitive).
    assert_eq!(
        set(&mut jar, "https://h.example/", "__Secure-a=1"),
        Err(Ignored::SecurePrefix)
    );
    assert_eq!(
        set(&mut jar, "https://h.example/", "__secure-a=1"),
        Err(Ignored::SecurePrefix)
    );
    assert_eq!(
        set(
            &mut jar,
            "https://h.example/",
            "__Secure-a=1; Secure; Domain=h.example"
        ),
        Ok(Stored::Added)
    );
    // __Host-: Secure, host-only and Path=/.
    for line in [
        "__Host-a=1; Secure",
        "__Host-a=1; Path=/",
        "__Host-a=1; Secure; Path=/; Domain=h.example",
        "__Host-a=1; Secure; Path=/x",
        "__HOST-a=1; Path=/",
    ] {
        assert_eq!(
            set(&mut jar, "https://h.example/x/y", line),
            Err(Ignored::HostPrefix),
            "{line}"
        );
    }
    assert_eq!(
        set(
            &mut jar,
            "https://h.example/x/y",
            "__Host-a=1; Secure; Path=/"
        ),
        Ok(Stored::Added)
    );
}

#[test]
fn insecure_origin_cannot_shadow_a_secure_cookie() {
    let mut jar = Jar::new();
    set(
        &mut jar,
        "https://www.example.com/",
        "sid=good; Secure; Path=/; Domain=example.com",
    )
    .expect("stored");
    for line in [
        "sid=evil; Path=/",
        "sid=evil; Path=/login",
        "sid=evil; Domain=example.com",
        "sid=; Max-Age=0; Domain=example.com",
    ] {
        assert_eq!(
            set(&mut jar, "http://www.example.com/", line),
            Err(Ignored::ShadowsSecure),
            "{line}"
        );
    }
    // Another name is fine.
    assert_eq!(
        set(&mut jar, "http://www.example.com/", "other=1"),
        Ok(Stored::Added)
    );
    assert_eq!(
        header(&mut jar, "https://www.example.com/", T0).as_deref(),
        Some("sid=good; other=1")
    );
}

#[test]
fn learn_reads_every_set_cookie_with_a_bound() {
    let mut headers = Headers::new();
    headers.push("Set-Cookie", "a=1; Path=/");
    headers.push("Content-Type", "text/html");
    headers.push("set-cookie", "b=2; Domain=evil.example");
    headers.push("SET-COOKIE", "a=; Max-Age=0; Path=/");
    let mut jar = Jar::new();
    set(&mut jar, "https://h.example/", "a=0").expect("stored");
    let report = jar.learn(&headers, &req("https://h.example/"), T0);
    assert_eq!(report.stored, 1);
    assert_eq!(report.deleted, 1);
    assert_eq!(report.ignored, vec![Ignored::DomainMismatch]);
    assert!(jar.is_empty());

    let mut many = Headers::new();
    for i in 0..(MAX_SET_COOKIE_PER_RESPONSE + 10) {
        many.push("Set-Cookie", format!("c{i}=1"));
    }
    let report = jar.learn(&many, &req("https://h.example/"), T0);
    assert_eq!(report.stored, MAX_SET_COOKIE_PER_RESPONSE);
    assert_eq!(report.skipped, 10);
}

#[test]
fn bounds_evict_the_least_recently_used() {
    let mut jar = Jar::new();
    let request = req("https://h.example/");
    for i in 0..=MAX_COOKIES_PER_DOMAIN {
        let at = T0 + Duration::seconds(i64::try_from(i).expect("small"));
        jar.set_cookie(format!("c{i}=1").as_bytes(), &request, at)
            .expect("stored");
    }
    assert_eq!(jar.len(), MAX_COOKIES_PER_DOMAIN);
    assert!(jar.iter().all(|c| c.name != "c0"), "the oldest went");

    // The whole jar: many domains.
    let mut jar = Jar::new();
    let mut n = 0i64;
    'fill: for d in 0.. {
        let request = req(&format!("https://d{d}.example/"));
        for i in 0..100 {
            n += 1;
            jar.set_cookie(
                format!("c{i}=1").as_bytes(),
                &request,
                T0 + Duration::seconds(n),
            )
            .expect("stored");
            if jar.len() == MAX_COOKIES_PER_JAR
                && n > i64::try_from(MAX_COOKIES_PER_JAR).expect("fits") + 5
            {
                break 'fill;
            }
        }
    }
    assert_eq!(jar.len(), MAX_COOKIES_PER_JAR);
    assert!(
        jar.iter()
            .all(|c| !(c.domain == "d0.example" && c.name == "c0"))
    );
}

#[test]
fn from_cookies_checks_what_storage_gives_back() {
    let mut jar = Jar::new();
    set(&mut jar, "https://h.example/", "a=1").expect("stored");
    set(&mut jar, "https://h.example/", "b=2; Domain=h.example").expect("stored");
    let cookies: Vec<Cookie> = jar.iter().cloned().collect();
    assert_eq!(Jar::from_cookies(cookies.clone()), Ok(jar));
    let mut dup = cookies.clone();
    dup.push(cookies[0].clone());
    assert_eq!(Jar::from_cookies(dup), Err(JarError::Duplicate(2)));
    let mut bad = cookies;
    bad[0].path = "relative".to_owned();
    assert_eq!(Jar::from_cookies(bad), Err(JarError::Malformed(0)));
}

#[test]
fn request_from_wire_parts() {
    let r = CookieRequest::new("https", b"App.Example:443", b"/a/b?x=1#f").expect("request");
    assert_eq!(
        (r.host(), r.path(), r.is_secure()),
        ("app.example", "/a/b", true)
    );
    assert!(CookieRequest::new("http", b"a b", b"/").is_err());
    let r = CookieRequest::new("http", b"[::ffff:127.0.0.1]:80", b"/").expect("mapped");
    assert_eq!(r.host(), "127.0.0.1");
    assert!(r.is_secure(), "loopback");
}

// ---- Property tests -------------------------------------------------------

fn host() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("example.com".to_owned()),
        Just("www.example.com".to_owned()),
        Just("a.b.example.com".to_owned()),
        Just("other.test".to_owned()),
        Just("localhost".to_owned()),
        Just("192.0.2.1".to_owned()),
        Just("[2001:db8::1]".to_owned()),
    ]
}

fn path() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        prop_oneof![Just("a"), Just("b"), Just("ab"), Just("")],
        0..4,
    )
    .prop_map(|parts| format!("/{}", parts.join("/")))
}

/// Attribute soup: real attributes with good and bad values, junk.
fn line() -> impl Strategy<Value = String> {
    let attr = prop_oneof![
        Just("Secure".to_owned()),
        Just("HttpOnly".to_owned()),
        Just("SameSite=None".to_owned()),
        Just("SameSite=Lax".to_owned()),
        Just("Max-Age=0".to_owned()),
        Just("Max-Age=100".to_owned()),
        Just("Max-Age=-1".to_owned()),
        Just("Expires=Wed, 09 Jun 2100 10:18:14 GMT".to_owned()),
        Just("Expires=Sun, 06 Nov 1994 08:49:37 GMT".to_owned()),
        host().prop_map(|h| format!("Domain={h}")),
        Just("Domain=.example.com".to_owned()),
        Just("Domain=com".to_owned()),
        path().prop_map(|p| format!("Path={p}")),
        "[ -~]{0,12}",
    ];
    (
        prop_oneof![
            Just("sid"),
            Just("__Host-x"),
            Just("__Secure-y"),
            Just("a"),
            Just("")
        ],
        "[!-:<-~]{0,8}",
        proptest::collection::vec(attr, 0..6),
    )
        .prop_map(|(n, v, attrs)| {
            let mut s = format!("{n}={v}");
            for a in attrs {
                s.push_str("; ");
                s.push_str(&a);
            }
            s
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..10_000)) {
        let _ = parse_set_cookie(&bytes);
        let _ = date::parse(&bytes);
    }

    #[test]
    fn a_tenant_cookie_never_reaches_a_sibling(label in "[a-z]{1,10}") {
        for suffix in ["co.uk", "github.io", "s3.amazonaws.com"] {
            let mut jar = Jar::new();
            let owner = format!("a-{label}.{suffix}");
            let setter = format!("https://app.{owner}/");
            let sibling = format!("https://b-{label}.{suffix}/");
            let public_cookie = format!("id=wide; Domain={suffix}");
            prop_assert_eq!(set(&mut jar, &setter, &public_cookie), Err(Ignored::PublicSuffix));
            let tenant_cookie = format!("id=tenant; Domain={owner}");
            prop_assert_eq!(set(&mut jar, &setter, &tenant_cookie), Ok(Stored::Added));
            let own_cookie = header(&mut jar, &setter, T0);
            prop_assert_eq!(own_cookie.as_deref(), Some("id=tenant"));
            prop_assert_eq!(header(&mut jar, &sibling, T0), None);
        }
    }

    #[test]
    fn jar_never_panics_and_keeps_its_invariants(
        steps in proptest::collection::vec(
            (prop_oneof![Just("http"), Just("https")], host(), path(), line(), 0i64..1000),
            1..40,
        ),
        raw in proptest::collection::vec(any::<u8>(), 0..300),
    ) {
        let mut jar = Jar::new();
        let mut now = T0;
        for (scheme, host, path, line, advance) in &steps {
            now += Duration::seconds(*advance);
            let request = CookieRequest::new(scheme, host.as_bytes(), path.as_bytes()).expect("request");
            let _ = jar.set_cookie(line.as_bytes(), &request, now);
            let _ = jar.set_cookie(&raw, &request, now);
            for c in &jar {
                prop_assert!(c.is_well_formed());
                prop_assert!(c.expires.is_none_or(|e| e <= now + MAX_EXPIRY));
            }
            // What a line stores domain-matches the host that set it, and a
            // host-only cookie is for exactly that host.
            let mut fresh = Jar::new();
            if fresh.set_cookie(line.as_bytes(), &request, now).is_ok() {
                for c in &fresh {
                    prop_assert!(domain_match(request.host(), request.host_is_ip, &c.domain));
                    prop_assert!(!c.host_only || c.domain == request.host());
                    prop_assert!(!c.secure || request.is_secure());
                }
            }
            if let Some(h) = jar.cookie_header_for(&request, now) {
                let h = h.expose_secret();
                prop_assert!(!h.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)));
                prop_assert!(h.len() <= MAX_COOKIE_HEADER_LEN);
            }
            // Every cookie sent matches by the rules, and Secure ones only
            // go to secure origins.
            for c in jar.matching(&request, now) {
                prop_assert!(!c.secure || request.is_secure());
                prop_assert!(path_match(request.path(), &c.path));
                if c.host_only {
                    prop_assert_eq!(&c.domain, request.host());
                }
            }
            prop_assert!(jar.len() <= MAX_COOKIES_PER_JAR);
        }
        let back = Jar::from_cookies(jar.iter().cloned().collect());
        prop_assert_eq!(back, Ok(jar));
    }

    #[test]
    fn a_plain_cookie_comes_back_to_its_own_request(
        host in host(),
        path in path(),
        name in "[a-zA-Z0-9_]{1,10}",
        value in "[a-zA-Z0-9_]{0,20}",
    ) {
        let mut jar = Jar::new();
        let request = CookieRequest::new("https", host.as_bytes(), path.as_bytes()).expect("request");
        jar.set_cookie(format!("{name}={value}").as_bytes(), &request, T0).expect("stored");
        let got = jar.cookie_header_for(&request, T0).expect("sent");
        prop_assert_eq!(got.expose_secret(), format!("{name}={value}"));
    }

    #[test]
    fn matcher_laws(host in "[a-z]{1,4}(\\.[a-z]{1,4}){0,3}", domain in "[a-z]{1,4}(\\.[a-z]{1,4}){0,2}", p in path(), q in path()) {
        prop_assert!(domain_match(&host, false, &host));
        if domain_match(&host, false, &domain) && host != domain {
            let suffix = format!(".{domain}");
            prop_assert!(host.ends_with(&suffix));
        }
        // An address only matches itself.
        prop_assert!(!domain_match("10.0.0.1", true, "0.0.1"));
        prop_assert!(path_match(&p, &p));
        prop_assert!(path_match(&p, &default_path(&p)));
        prop_assert!(path_match(&p, "/"));
        if path_match(&p, &q) {
            prop_assert!(p.starts_with(&q));
        }
    }
}
