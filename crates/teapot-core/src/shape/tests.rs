//! Table tests over real-world URLs, golden keys, parameter extraction per
//! location, and property tests (key invariance, no panics, bounds).

use proptest::prelude::*;

use super::*;

fn get(target: &str) -> Analysis {
    analyze(&Input::new(
        b"GET",
        "https",
        "example.com",
        443,
        target.as_bytes(),
    ))
}

fn template(target: &str) -> String {
    get(target).shape.template().to_owned()
}

fn key(target: &str) -> ShapeKey {
    get(target).shape.key().clone()
}

fn headers(pairs: &[(&str, &str)]) -> Headers {
    let mut h = Headers::new();
    for (name, value) in pairs {
        h.push(name.as_bytes(), value.as_bytes());
    }
    h
}

fn with_body(method: &str, target: &str, content_type: &str, body: &[u8]) -> Analysis {
    let h = headers(&[("Content-Type", content_type)]);
    analyze(
        &Input::new(
            method.as_bytes(),
            "https",
            "example.com",
            443,
            target.as_bytes(),
        )
        .with_headers(&h)
        .with_body(body),
    )
}

fn names(analysis: &Analysis) -> Vec<String> {
    analysis
        .shape
        .names()
        .iter()
        .map(|n| format!("{} {}", n.location, n.name))
        .collect()
}

fn found(analysis: &Analysis, location: Location) -> Vec<(String, String)> {
    analysis
        .params
        .iter()
        .filter(|p| p.location == location)
        .map(|p| (p.name.clone(), p.value.clone()))
        .collect()
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect()
}

/// Real-world paths and the template each must give.
const TEMPLATES: &[(&str, &str)] = &[
    // REST ids.
    ("/api/users/42", "/api/users/{id}"),
    ("/api/users/42/orders/1001", "/api/users/{id}/orders/{id}"),
    (
        "/api/v3/projects/12345/merge_requests/67/notes",
        "/api/v3/projects/{id}/merge_requests/{id}/notes",
    ),
    ("/app/api/orders/7", "/app/api/orders/{id}"),
    ("/users/42.json", "/users/{id}.json"),
    ("/u/0/drive", "/u/{id}/drive"),
    ("/page/2", "/page/{id}"),
    ("/api/v1/items/0", "/api/v1/items/{id}"),
    // UUIDs, hex, dates.
    (
        "/v1/orders/550e8400-e29b-41d4-a716-446655440000",
        "/v1/orders/{uuid}",
    ),
    (
        "/v1/orders/550E8400-E29B-41D4-A716-446655440000/items",
        "/v1/orders/{uuid}/items",
    ),
    (
        "/repos/rust-lang/rust/commit/3f9a2b1c4d5e6f708192a3b4c5d6e7f809102a3b",
        "/repos/rust-lang/rust/commit/{hex}",
    ),
    ("/api/sessions/a1b2c3d4e5f6", "/api/sessions/{hex}"),
    ("/objects/507f1f77bcf86cd799439011", "/objects/{hex}"),
    ("/archive/2024-05-12", "/archive/{date}"),
    // Tokens.
    ("/watch/dQw4w9WgXcQ", "/watch/{id}"),
    ("/s/Xk9_aB-3cDeFgH12", "/s/{id}"),
    ("/v1/customers/cus_NffrFeUfNVHibq", "/v1/customers/{id}"),
    (
        "/file/d/1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms/edit",
        "/file/d/{id}/edit",
    ),
    ("/products/sku12345", "/products/{id}"),
    ("/orders/ORD-2024-000123", "/orders/{id}"),
    ("/download/IMG_20240512_123456.jpg", "/download/{id}.jpg"),
    ("/static/js/main.3f9a2b1c.js", "/static/js/{id}.js"),
    (
        "/reset/eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "/reset/{id}",
    ),
    // Slugs, words and names that must NOT be templated.
    ("/blog/hello-world", "/blog/hello-world"),
    (
        "/blog/2024/05/12/hello-world",
        "/blog/{id}/{id}/{id}/hello-world",
    ),
    ("/docs/release-notes-v10", "/docs/release-notes-v10"),
    (
        "/en-US/docs/Web/HTTP/Headers",
        "/en-US/docs/Web/HTTP/Headers",
    ),
    ("/api/v1/getUserProfileById", "/api/v1/getUserProfileById"),
    ("/docs/XMLHttpRequest", "/docs/XMLHttpRequest"),
    ("/products/iphone-15-pro", "/products/iphone-15-pro"),
    ("/downloads/windows10", "/downloads/windows10"),
    ("/2fa/setup", "/2fa/setup"),
    ("/users/alice", "/users/alice"),
    ("/tag/rust-lang", "/tag/rust-lang"),
    ("/api/users/me", "/api/users/me"),
    ("/c/Uncategorized", "/c/Uncategorized"),
    ("/top-10-tips", "/top-10-tips"),
    (
        "/wp-content/uploads/2023/11/photo.jpg",
        "/wp-content/uploads/{id}/{id}/photo.jpg",
    ),
    // File names.
    ("/favicon.ico", "/favicon.ico"),
    ("/images/logo.png", "/images/logo.png"),
    (
        "/api/v1/files/report-final.pdf",
        "/api/v1/files/report-final.pdf",
    ),
    ("/index.php", "/index.php"),
    ("/robots.txt", "/robots.txt"),
    // GraphQL.
    ("/graphql", "/graphql"),
    ("/api/graphql", "/api/graphql"),
    // Normalisation.
    ("", "/"),
    ("/", "/"),
    ("/a/b/", "/a/b"),
    ("/a//b", "/a/b"),
    ("/a/./b", "/a/b"),
    ("/a/b/../c", "/a/c"),
    ("/../../a", "/a"),
    ("/caf%c3%a9", "/caf%C3%A9"),
    ("/café", "/caf%C3%A9"),
    ("/a%2Fb", "/a%2Fb"),
    ("/%7Bid%7D", "/%7Bid%7D"),
    ("/{id}", "/%7Bid%7D"),
    ("/a%2e%2e/b", "/a../b"),
    ("/%2e%2e/b", "/%2E%2E/b"),
    ("/hello%20world", "/hello%20world"),
    ("/%7euser", "/~user"),
    ("/orders;jsessionid=ABC123DEF/5", "/orders/{id}"),
    ("https://other.example/x/9?y=1", "/x/{id}"),
    ("/a#frag", "/a"),
    ("*", "*"),
];

#[test]
fn real_world_templates() {
    assert!(TEMPLATES.len() >= 40);
    let mut wrong = Vec::new();
    for (target, want) in TEMPLATES {
        let got = template(target);
        if got != *want {
            wrong.push(format!("{target:?}: got {got:?}, want {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn same_endpoint_same_key() {
    for (a, b) in [
        ("/item/1", "/item/2"),
        ("/api/users/42/orders/1001", "/api/users/7/orders/3"),
        ("/search?q=shoes", "/search?q=boots"),
        ("/search?page=2&q=x", "/search?q=y&page=3"),
        ("/items?ids[0]=1&ids[1]=2", "/items?ids[0]=9"),
        ("/a/b/", "/a//b"),
        ("/index.php?page=about", "/index.php?page=contact"),
        ("/x?_=1712345678", "/x?_=1712345999"),
        ("/x?1712345678", "/x?1712345999"),
        ("/q?a=1&a=2", "/q?a=3"),
        (
            "/v1/orders/550e8400-e29b-41d4-a716-446655440000",
            "/v1/orders/123e4567-e89b-12d3-a456-426614174000",
        ),
    ] {
        assert_eq!(key(a), key(b), "{a} and {b}");
    }
}

#[test]
fn different_endpoint_different_key() {
    for (a, b) in [
        ("/search?q=x", "/search?q=x&page=2"),
        ("/search?q=x", "/search?query=x"),
        ("/search", "/search?q=x"),
        ("/item/1", "/item/1/edit"),
        ("/blog/hello-world", "/blog/goodbye-world"),
        ("/item/1", "/item/{id}"),
        ("/users/1", "/users/550e8400-e29b-41d4-a716-446655440000"),
    ] {
        assert_ne!(key(a), key(b), "{a} and {b}");
    }
    let base = Input::new(b"GET", "https", "example.com", 443, b"/a");
    let k = Shape::of(&base).key().clone();
    for other in [
        Input::new(b"HEAD", "https", "example.com", 443, b"/a"),
        Input::new(b"POST", "https", "example.com", 443, b"/a"),
        Input::new(b"GET", "http", "example.com", 443, b"/a"),
        Input::new(b"GET", "https", "example.org", 443, b"/a"),
        Input::new(b"GET", "https", "example.com", 8443, b"/a"),
    ] {
        assert_ne!(Shape::of(&other).key(), &k, "{other:?}");
    }
    // Host spelling and method case are not differences.
    for same in [
        Input::new(b"GET", "https", "EXAMPLE.com", 443, b"/a"),
        Input::new(b"GET", "https", "example.com.", 443, b"/a"),
        Input::new(b"get", "HTTPS", "example.com", 443, b"/a"),
    ] {
        assert_eq!(Shape::of(&same).key(), &k, "{same:?}");
    }
}

#[test]
fn graphql_operations_are_endpoints() {
    let ct = "application/json";
    let feed = with_body(
        "POST",
        "/graphql",
        ct,
        br#"{"operationName":"Feed","query":"query Feed { feed { id } }","variables":{"first":10}}"#,
    );
    let profile = with_body(
        "POST",
        "/graphql",
        ct,
        br#"{"operationName":"Profile","query":"query Profile { me { id } }","variables":{"first":10}}"#,
    );
    let feed_again = with_body(
        "POST",
        "/graphql",
        ct,
        br#"{"variables":{"first":99},"query":"query Feed { feed { id name } }","operationName":"Feed"}"#,
    );
    assert_eq!(feed.shape.operation(), Some("Feed"));
    assert_eq!(profile.shape.operation(), Some("Profile"));
    assert_eq!(feed.shape.template(), profile.shape.template());
    assert_ne!(feed.shape.key(), profile.shape.key());
    assert_eq!(feed.shape.key(), feed_again.shape.key());
    // GET with the operation in the query.
    let get_feed = get("/graphql?operationName=Feed&query=query%20Feed%7Bfeed%7D");
    assert_eq!(get_feed.shape.operation(), Some("Feed"));
    let get_other = get("/graphql?operationName=Other&query=query%20Other%7Bx%7D");
    assert_ne!(get_feed.shape.key(), get_other.shape.key());
    // A bare GraphQL document.
    let bare = with_body(
        "POST",
        "/graphql",
        "application/graphql",
        b"query Search($q: String) { search(q: $q) { id } }",
    );
    assert_eq!(bare.shape.operation(), Some("Search"));
    // An operation name that is not a GraphQL name is ignored.
    assert_eq!(get("/graphql?operationName=a%20b").shape.operation(), None);
}

/// Golden keys: these pin the key format. A change here means stored keys
/// stop matching; bump `KEY_VERSION` (module doc, "The key").
#[test]
fn golden_keys() {
    let plain = get("/v1/orders/42?page=2&sort=asc");
    assert_eq!(
        plain.shape.canonical(),
        "teapot-shape 1\nmethod GET\nscheme https\nhost example.com\nport 443\n\
         template /v1/orders/{id}\nname query page\nname query sort\n"
    );
    assert_eq!(
        plain.shape.key().as_str(),
        "s1-658a3c055bbc77ab7ec1393e184bb92d"
    );

    let json = with_body(
        "POST",
        "/app/api/orders",
        "application/json",
        br#"{"items":[{"sku":"A1","qty":2}],"note":"x y"}"#,
    );
    assert_eq!(
        json.shape.canonical(),
        "teapot-shape 1\nmethod POST\nscheme https\nhost example.com\nport 443\n\
         template /app/api/orders\nname json $.items[].qty\nname json $.items[].sku\n\
         name json $.note\n"
    );
    assert_eq!(
        json.shape.key().as_str(),
        "s1-3471f84d7cced400e467466008550413"
    );

    let graphql = with_body(
        "POST",
        "/graphql",
        "application/json",
        br#"{"operationName":"Feed","query":"query Feed { feed }"}"#,
    );
    assert_eq!(
        graphql.shape.canonical(),
        "teapot-shape 1\nmethod POST\nscheme https\nhost example.com\nport 443\n\
         template /graphql\noperation Feed\nname json $.operationName\nname json $.query\n"
    );
    assert_eq!(
        graphql.shape.key().as_str(),
        "s1-c00924922b2899663f67952e7b4bb32e"
    );

    let odd = analyze(&Input::new(
        b"PROPFIND",
        "http",
        "[::1]",
        8080,
        b"/caf%C3%A9/x?a%20b=1",
    ));
    assert_eq!(
        odd.shape.canonical(),
        "teapot-shape 1\nmethod PROPFIND\nscheme http\nhost ::1\nport 8080\n\
         template /caf%25C3%25A9/x\nname query a%20b\n"
    );
    assert_eq!(
        odd.shape.key().as_str(),
        "s1-c0c960ecec6cc8828412152acc09183e"
    );
}

#[test]
fn key_text_round_trips_and_validates() {
    let k = key("/a");
    assert_eq!(k.as_str().parse::<ShapeKey>(), Ok(k.clone()));
    let json = serde_json::to_string(&k).unwrap_or_default();
    assert_eq!(serde_json::from_str::<ShapeKey>(&json).ok(), Some(k));
    for bad in [
        "",
        "s1-",
        "s2-00000000000000000000000000000000",
        "s1-0000000000000000000000000000000G",
        "s1-0000000000000000000000000000000",
        "S1-00000000000000000000000000000000",
    ] {
        assert!(bad.parse::<ShapeKey>().is_err(), "{bad:?}");
    }
}

#[test]
fn query_params() {
    let a = get("/search?q=red+shoes&page=2&empty=&flag&%61b=%E2%9C%93&&");
    assert_eq!(
        found(&a, Location::Query),
        pairs(&[
            ("q", "red shoes"),
            ("page", "2"),
            ("empty", ""),
            ("flag", ""),
            ("ab", "✓"),
        ])
    );
    assert_eq!(
        names(&a),
        [
            "query ab",
            "query empty",
            "query flag",
            "query page",
            "query q"
        ]
    );
}

#[test]
fn form_params() {
    let a = with_body(
        "POST",
        "/login",
        "application/x-www-form-urlencoded",
        b"user=alice&pass=s3cr%21t&items[0][qty]=1&items[1][qty]=2",
    );
    assert_eq!(
        found(&a, Location::Form),
        pairs(&[
            ("user", "alice"),
            ("pass", "s3cr!t"),
            ("items[0][qty]", "1"),
            ("items[1][qty]", "2"),
        ])
    );
    assert_eq!(names(&a), ["form items[][qty]", "form pass", "form user"]);
}

#[test]
fn json_params_nested_and_arrays() {
    let a = with_body(
        "POST",
        "/api/cart",
        "application/json; charset=utf-8",
        br#"{"user":{"id":7,"tags":["a","b"],"meta":{}},"items":[{"qty":1,"sku":null},{"qty":2,"extra":true}],"empty":[],"a.b":1,"8812":{"name":"x"}}"#,
    );
    let json: Vec<(String, String)> = found(&a, Location::Json);
    assert_eq!(
        json,
        pairs(&[
            ("$.8812.name", "x"),
            ("$[\"a.b\"]", "1"),
            ("$.empty", "[]"),
            ("$.items[0].qty", "1"),
            ("$.items[0].sku", "null"),
            ("$.items[1].extra", "true"),
            ("$.items[1].qty", "2"),
            ("$.user.id", "7"),
            ("$.user.meta", "{}"),
            ("$.user.tags[0]", "a"),
            ("$.user.tags[1]", "b"),
        ])
    );
    // Each path is the edit language's and finds its value.
    let body = br#"{"user":{"id":7,"tags":["a","b"],"meta":{}},"items":[{"qty":1,"sku":null},{"qty":2,"extra":true}],"empty":[],"a.b":1,"8812":{"name":"x"}}"#;
    for p in a.params.iter().filter(|p| p.location == Location::Json) {
        let path = p.json_path.as_ref().map(|j| j.rooted().to_string());
        assert_eq!(path.as_deref(), Some(p.name.as_str()));
        let parsed = JsonPath::parse(&p.name).unwrap_or_default();
        assert!(
            crate::edit::json_path::locate(body, &parsed).is_ok(),
            "{}",
            p.name
        );
    }
    assert_eq!(
        names(&a),
        [
            "json $.empty",
            "json $.items[].extra",
            "json $.items[].qty",
            "json $.items[].sku",
            "json $.user.id",
            "json $.user.meta",
            "json $.user.tags[]",
            "json $[\"a.b\"]",
            "json $[\"{id}\"].name",
        ]
    );
    // A top-level scalar and a top-level array.
    let scalar = with_body("POST", "/x", "application/json", b"42");
    assert_eq!(found(&scalar, Location::Json), pairs(&[("$", "42")]));
    let array = with_body("POST", "/x", "application/json", br#"[{"a":1},{"a":2}]"#);
    assert_eq!(names(&array), ["json $[].a"]);
    // JSON sent as text/plain is still JSON; broken JSON gives nothing.
    let plain = with_body("POST", "/x", "text/plain", br#"{"k":"v"}"#);
    assert_eq!(found(&plain, Location::Json), pairs(&[("$.k", "v")]));
    let broken = with_body("POST", "/x", "application/json", br#"{"k":"#);
    assert_eq!(broken.params, []);
}

#[test]
fn multipart_params() {
    let body = b"--XyZ\r\n\
Content-Disposition: form-data; name=\"title\"\r\n\r\n\
Hello\r\n\
--XyZ\r\n\
Content-Disposition: form-data; name=\"upload\"; filename=\"cat.png\"\r\n\
Content-Type: image/png\r\n\r\n\
\x89PNG\r\n\x1a\nbinary\r\n\
--XyZ\r\n\
content-disposition: form-data; name=\"tags[0]\"\r\n\r\n\
a\r\n\
--XyZ\r\n\
Content-Type: text/plain\r\n\r\n\
no name\r\n\
--XyZ--\r\n";
    let a = with_body("POST", "/upload", "multipart/form-data; boundary=XyZ", body);
    assert_eq!(
        found(&a, Location::Multipart),
        pairs(&[("title", "Hello"), ("upload", "cat.png"), ("tags[0]", "a")])
    );
    assert_eq!(
        names(&a),
        ["multipart tags[]", "multipart title", "multipart upload"]
    );
}

#[test]
fn cookie_and_header_params() {
    let h = headers(&[
        ("Cookie", "session=abc123; theme=dark"),
        ("cookie", " lang = en ;; =x"),
        ("Authorization", "Bearer t0ken"),
        ("X-CSRF-Token", "csrf1"),
        ("User-Agent", "curl/8"),
    ]);
    let a = analyze(&Input::new(b"GET", "https", "example.com", 443, b"/me").with_headers(&h));
    assert_eq!(
        found(&a, Location::Cookie),
        pairs(&[("session", "abc123"), ("theme", "dark"), ("lang", "en")])
    );
    assert_eq!(
        found(&a, Location::Header),
        pairs(&[("authorization", "Bearer t0ken"), ("x-csrf-token", "csrf1")])
    );
    // Neither is in the key.
    assert_eq!(a.shape.names(), []);
    assert_eq!(a.shape.key(), &key("/me"));
}

#[test]
fn path_params() {
    let a = get("/api/users/42/files/550e8400-e29b-41d4-a716-446655440000/v/7.json");
    assert_eq!(
        found(&a, Location::Path),
        pairs(&[
            ("{id}@3", "42"),
            ("{uuid}@5", "550e8400-e29b-41d4-a716-446655440000"),
            ("{id}.json@7", "7.json"),
        ])
    );
    assert_eq!(a.shape.names(), []);
}

/// A parameter's location, name, occurrence, segment and raw value.
type Row<'a> = (Location, &'a str, usize, Option<usize>, Option<&'a [u8]>);

/// The raw bytes a parameter's range points at.
fn raw<'a>(input: &Input<'a>, p: &Param) -> Option<&'a [u8]> {
    let r = p.value_range?;
    let part = match r.part {
        Part::Path => input.path,
        Part::Query => input.query.unwrap_or_default(),
        Part::Body => input.body,
    };
    part.get(r.start..r.end)
}

#[test]
fn concrete_locations() {
    let body = b"--b\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\nhi there\r\n--b\r\n\
Content-Disposition: form-data; name=\"f\"; filename=\"x.bin\"\r\n\r\nzz\r\n--b--\r\n";
    let h = headers(&[("Content-Type", "multipart/form-data; boundary=b")]);
    let input = Input::new(
        b"POST",
        "https",
        "example.com",
        443,
        b"/a/./x/../users/4%32;jsessionid=Q/b?a=1&b=x%20y&a=2&flag",
    )
    .with_headers(&h)
    .with_body(body);
    let a = analyze(&input);
    let got: Vec<Row<'_>> = a
        .params
        .iter()
        .map(|p| {
            (
                p.location,
                p.name.as_str(),
                p.occurrence,
                p.segment,
                raw(&input, p),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (Location::Path, "{id}@3", 0, Some(3), Some(&b"4%32"[..])),
            (Location::Query, "a", 0, None, Some(&b"1"[..])),
            (Location::Query, "b", 0, None, Some(&b"x%20y"[..])),
            (Location::Query, "a", 1, None, Some(&b"2"[..])),
            (Location::Query, "flag", 0, None, Some(&b""[..])),
            (Location::Multipart, "t", 0, None, Some(&b"hi there"[..])),
            (Location::Multipart, "f", 0, None, None),
        ]
    );
    // A form body: ranges count in the body.
    let form = b"x=1&y=%41";
    let h = headers(&[("Content-Type", "application/x-www-form-urlencoded")]);
    let input = Input::new(b"POST", "https", "example.com", 443, b"/f")
        .with_headers(&h)
        .with_body(form);
    let a = analyze(&input);
    let ranges: Vec<Option<&[u8]>> = a.params.iter().map(|p| raw(&input, p)).collect();
    assert_eq!(ranges, [Some(&b"1"[..]), Some(&b"%41"[..])]);
    // A JSON value is found by its concrete path.
    let json = br#"{"a":[{"b":5},{"b":6}]}"#;
    let j = with_body("POST", "/j", "application/json", json);
    let second = j.params.iter().find(|p| p.name == "$.a[1].b");
    let span = second
        .and_then(|p| p.json_path.as_ref())
        .and_then(|path| crate::edit::json_path::locate(json, path).ok());
    assert_eq!(span.map(|s| &json[s.start..s.end]), Some(&b"6"[..]));
    assert_eq!(second.map(|p| p.shape_name.as_str()), Some("$.a[].b"));
}

#[test]
fn from_request_and_url() {
    use crate::flow::{HttpVersion, RequestLine, Scheme, Timing, WireBytes};
    let destination = Destination {
        scheme: Scheme::Https,
        host: "example.com".to_owned(),
        port: 443,
    };
    let request = Request {
        line: Some(RequestLine {
            method: WireBytes::new(b"POST".to_vec()),
            target: WireBytes::new(b"/api/orders/9?x=1".to_vec()),
            version: HttpVersion::from_bytes(b"HTTP/1.1"),
        }),
        headers: headers(&[("Content-Type", "application/json")]),
        body: None,
        trailers: None,
        raw_head: WireBytes::new(Vec::new()),
        anomalies: Vec::new(),
        timing: Timing::starting(time::OffsetDateTime::UNIX_EPOCH),
    };
    let body = br#"{"qty":1}"#;
    let input = Input::from_request(&destination, &request, body);
    let a = input.map(|i| analyze(&i));
    let a = a.as_ref();
    assert_eq!(a.map(|a| a.shape.template()), Some("/api/orders/{id}"));
    assert_eq!(
        a.map(names),
        Some(vec!["json $.qty".to_owned(), "query x".to_owned()])
    );
    let url = url::Url::parse("https://Example.com/api/orders/10?x=2#top").ok();
    let from_url = url.as_ref().and_then(|u| Input::from_url(b"GET", u));
    let k = from_url.map(|i| Shape::of(&i).key().clone());
    assert_eq!(k, Some(key("/api/orders/3?x=5")));
}

#[test]
fn limits_bound_the_output() {
    // Many query parameters.
    let q: String = std::iter::once("/x?".to_owned())
        .chain((0..1000).map(|n| format!("p{n}=v&")))
        .collect();
    let a = get(&q);
    assert_eq!(a.params.len(), MAX_PARAMS);
    assert_eq!(a.shape.names().len(), MAX_KEY_NAMES);
    assert!(a.truncated);
    // The kept names are the smallest, whatever the order.
    let reversed: String = std::iter::once("/x?".to_owned())
        .chain((0..1000).rev().map(|n| format!("p{n}=w&")))
        .collect();
    assert_eq!(get(&reversed).shape.key(), a.shape.key());
    // Long names and values are cut.
    let long = format!("/x?{}={}", "n".repeat(5000), "v".repeat(5000));
    let a = get(&long);
    assert!(
        a.params
            .iter()
            .all(|p| p.name.len() <= MAX_NAME && p.value.len() <= MAX_VALUE)
    );
    // Deep JSON.
    let deep = format!("{}1{}", "[".repeat(100), "]".repeat(100));
    let a = with_body("POST", "/x", "application/json", deep.as_bytes());
    assert_eq!(a.params.len(), 1);
    assert!(a.truncated);
    // Too deep for serde_json: no parameters, no panic.
    let deeper = format!("{}1{}", "[".repeat(10_000), "]".repeat(10_000));
    let a = with_body("POST", "/x", "application/json", deeper.as_bytes());
    assert_eq!(a.params, []);
    // Many segments.
    let path = "/a".repeat(100);
    let a = get(&path);
    assert!(a.shape.template().ends_with("/{rest}"));
    assert!(a.truncated);
    // A huge JSON array: listed up to the cap, one key name.
    let items: Vec<String> = (0..5000).map(|n| format!("{{\"id\":{n}}}")).collect();
    let big = format!("[{}]", items.join(","));
    let a = with_body("POST", "/x", "application/json", big.as_bytes());
    assert_eq!(a.params.len(), MAX_PARAMS);
    assert_eq!(names(&a), ["json $[].id"]);
}

fn query_of(names: &[String], values: &[String]) -> String {
    let mut q = String::from("/api/search?");
    for (n, v) in names.iter().zip(values) {
        q.push_str(n);
        q.push('=');
        q.push_str(v);
        q.push('&');
    }
    q
}

fn json_of(names: &[String], values: &[String]) -> Vec<u8> {
    let map: serde_json::Map<String, serde_json::Value> = names
        .iter()
        .zip(values)
        .map(|(n, v)| (n.clone(), serde_json::Value::String(v.clone())))
        .collect();
    serde_json::to_vec(&serde_json::Value::Object(map)).unwrap_or_default()
}

/// Writes the members of a JSON object in the given order (serde's map
/// would sort them).
fn json_in_order(names: &[String], values: &[String]) -> Vec<u8> {
    let members: Vec<String> = names
        .iter()
        .zip(values)
        .map(|(n, v)| {
            format!(
                "{}:{}",
                serde_json::Value::from(n.as_str()),
                serde_json::Value::from(v.as_str())
            )
        })
        .collect();
    format!("{{{}}}", members.join(",")).into_bytes()
}

fn check_bounds(a: &Analysis) {
    assert!(a.params.len() <= MAX_PARAMS);
    assert!(a.shape.names().len() <= MAX_KEY_NAMES);
    for p in &a.params {
        assert!(p.name.len() <= MAX_NAME && p.shape_name.len() <= MAX_NAME);
        assert!(p.value.len() <= MAX_VALUE);
    }
    assert!(a.shape.template().is_ascii());
    assert!(a.shape.key().as_str().parse::<ShapeKey>().is_ok());
    // One field per line: `name <location> <name>` has the most spaces.
    assert!(
        a.shape
            .canonical()
            .lines()
            .all(|l| l.split(' ').count() <= 3)
    );
}

proptest! {
    #[test]
    fn key_ignores_query_order_and_values(
        names in proptest::collection::btree_set("[a-z]{1,8}", 1..12),
        values_a in proptest::collection::vec("[a-zA-Z0-9]{0,12}", 12),
        values_b in proptest::collection::vec("[a-zA-Z0-9]{0,12}", 12),
        turn in any::<usize>(),
        swap in any::<usize>(),
    ) {
        let names: Vec<String> = names.into_iter().collect();
        let mut shuffled = names.clone();
        let len = shuffled.len();
        shuffled.rotate_left(turn % len);
        shuffled.swap(0, swap % len);
        let a = key(&query_of(&names, &values_a));
        let b = key(&query_of(&shuffled, &values_b));
        prop_assert_eq!(a, b);
    }

    #[test]
    fn key_ignores_json_order_and_values(
        names in proptest::collection::btree_set("[a-z]{1,8}", 1..12),
        values_a in proptest::collection::vec(".{0,12}", 12),
        values_b in proptest::collection::vec(".{0,12}", 12),
    ) {
        let names: Vec<String> = names.into_iter().collect();
        let mut reversed = names.clone();
        reversed.reverse();
        let a = with_body("POST", "/api/x", "application/json", &json_of(&names, &values_a));
        let b = with_body("POST", "/api/x", "application/json", &json_in_order(&reversed, &values_b));
        prop_assert_eq!(a.shape.key(), b.shape.key());
    }

    #[test]
    fn key_changes_with_a_name(
        names in proptest::collection::btree_set("[a-z]{1,8}", 1..12),
        pick in any::<usize>(),
        values in proptest::collection::vec("[a-z0-9]{0,6}", 12),
    ) {
        let names: Vec<String> = names.into_iter().collect();
        let mut renamed = names.clone();
        let at = pick % renamed.len();
        // Upper case never occurs in the generated names, so this is new.
        renamed[at].push('X');
        prop_assert_ne!(key(&query_of(&names, &values)), key(&query_of(&renamed, &values)));
        let a = with_body("POST", "/api/x", "application/json", &json_of(&names, &values));
        let b = with_body("POST", "/api/x", "application/json", &json_of(&renamed, &values));
        prop_assert_ne!(a.shape.key(), b.shape.key());
        let added = key(&format!("{}ADDED=1", query_of(&names, &values)));
        prop_assert_ne!(key(&query_of(&names, &values)), added);
    }

    #[test]
    fn never_panics_and_stays_bounded(
        method in proptest::collection::vec(any::<u8>(), 0..40),
        host in ".{0,40}",
        target in proptest::collection::vec(any::<u8>(), 0..400),
        content_type in proptest::collection::vec(any::<u8>(), 0..60),
        body in proptest::collection::vec(any::<u8>(), 0..600),
        cookie in proptest::collection::vec(any::<u8>(), 0..100),
        port in any::<u16>(),
    ) {
        let mut h = Headers::new();
        h.push(b"cookie".to_vec(), cookie);
        h.push(b"authorization".to_vec(), b"x".to_vec());
        let input = Input::new(&method, "https", &host, port, &target)
            .with_headers(&h)
            .with_body(&body);
        let mut input_ct = input;
        input_ct.content_type = Some(&content_type);
        for i in [input, input_ct] {
            let a = analyze(&i);
            check_bounds(&a);
            for p in &a.params {
                prop_assert!(p.value_range.is_none() || raw(&i, p).is_some());
            }
            // Deterministic.
            prop_assert_eq!(&analyze(&i), &a);
        }
    }

    #[test]
    fn never_panics_on_shaped_bodies(
        body in "(\\{|\\}|\\[|\\]|\"|:|,|a|1|-|\\\\|--b|\r\n|name=\"|; |=|&|%|\\.)*",
        kind in 0..4usize,
    ) {
        let ct = ["application/json", "multipart/form-data; boundary=b", "application/x-www-form-urlencoded", "application/graphql"][kind];
        let a = with_body("POST", "/x", ct, body.as_bytes());
        check_bounds(&a);
    }

    #[test]
    fn templates_are_canonical_paths(target in "(/|a|1|%2F|%2e|\\.|\\.\\.|;jsessionid=1|7f3a9c2e|%7B|é|~|\\?|#)*") {
        let a = get(&target);
        let t = a.shape.template();
        prop_assert!(t.starts_with('/') || t == "*");
        prop_assert!(!t.contains("//") && (t == "/" || !t.ends_with('/')));
        prop_assert!(!t.contains('?') && !t.contains('#'));
    }
}
