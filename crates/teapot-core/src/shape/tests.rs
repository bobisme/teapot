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
    assert!(!a.truncated);
}

fn multipart_body(boundary: &str, body: &[u8]) -> Analysis {
    with_body(
        "POST",
        "/m",
        &format!("multipart/form-data; boundary={boundary}"),
        body,
    )
}

#[test]
fn multipart_boundary_inside_a_value_does_not_split() {
    // The reviewer's case: the token is part of the value, mid-line.
    let body = b"--XyZ\r\n\
Content-Disposition: form-data; name=\"redirect\"\r\n\r\n\
/safe--XyZcapability-abc123\r\n\
--XyZ--\r\n";
    let a = multipart_body("XyZ", body);
    assert_eq!(
        found(&a, Location::Multipart),
        pairs(&[("redirect", "/safe--XyZcapability-abc123")])
    );
    assert!(!a.truncated);
    // A token at the end of a line is still not at a line start.
    let body = b"--XyZ\r\n\
Content-Disposition: form-data; name=\"note\"\r\n\r\n\
x--XyZ\r\n\
zq9secret\r\n\
--XyZ\r\n\
Content-Disposition: form-data; name=\"b\"\r\n\r\n\
2\r\n\
--XyZ--\r\n";
    let a = multipart_body("XyZ", body);
    assert_eq!(
        found(&a, Location::Multipart),
        pairs(&[("note", "x--XyZ\r\nzq9secret"), ("b", "2")])
    );
    assert!(!a.truncated);
    // A line that starts with the token but goes on is content too, and so
    // is one with a bare LF before it.
    let body = b"--XyZ\r\n\
Content-Disposition: form-data; name=\"n\"\r\n\r\n\
a\r\n--XyZmore\r\nb\n--XyZ\r\nc\r\n\
--XyZ--\r\n";
    // Before bn-26rd round 10 this was read as one value; a delimiter after
    // a bare LF is ambiguous now (th-pilve3).
    let a = multipart_body("XyZ", body);
    assert!(a.truncated);
    assert_eq!(found(&a, Location::Multipart), []);
    let body = b"--XyZ\r\n\
Content-Disposition: form-data; name=\"n\"\r\n\r\n\
a\r\n--XyZmore\r\nb\r\nc\r\n\
--XyZ--\r\n";
    let a = multipart_body("XyZ", body);
    assert_eq!(
        found(&a, Location::Multipart),
        pairs(&[("n", "a\r\n--XyZmore\r\nb\r\nc")])
    );
}

#[test]
fn multipart_lf_only_body_is_cut() {
    // RFC 2046 needs CRLF. A server may read this body in another way, so
    // nothing is trusted and the analysis says it was cut.
    let body = b"--XyZ\nContent-Disposition: form-data; name=\"a\"\n\n1\n--XyZ--\n";
    let a = multipart_body("XyZ", body);
    assert_eq!(found(&a, Location::Multipart), []);
    assert!(a.truncated);
}

#[test]
fn multipart_preamble_and_epilogue() {
    // bn-26rd round 15 (th-1g2rmg): the body starts with its first
    // delimiter and ends at the close, or one CRLF after it.
    let part = "Content-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n";
    let late = "--XyZ\r\nContent-Disposition: form-data; name=\"late\"\r\n\r\n2\r\n";
    for body in [
        format!("This is the preamble --XyZ\r\n{part}--XyZ--\r\n"),
        format!("preamble\r\n--XyZ\r\n{part}--XyZ--\r\n"),
        format!("\r\n--XyZ\r\n{part}--XyZ--\r\n"),
        format!("--XyZ\r\n{part}--XyZ--\r\nepilogue\r\n{late}"),
        format!("--XyZ\r\n{part}--XyZ--\r\n\r\n"),
        format!("--XyZ\r\n{part}--XyZ--\n"),
    ] {
        let a = multipart_body("XyZ", body.as_bytes());
        assert!(a.truncated, "{body:?}");
        assert_eq!(found(&a, Location::Multipart), [], "{body:?}");
    }
    for body in [
        format!("--XyZ\r\n{part}--XyZ--\r\n"),
        format!("--XyZ\r\n{part}--XyZ--"),
    ] {
        let a = multipart_body("XyZ", body.as_bytes());
        assert_eq!(found(&a, Location::Multipart), pairs(&[("a", "1")]));
        assert!(!a.truncated);
    }
}

#[test]
fn multipart_transport_padding() {
    // bn-26rd round 15 (th-1g2rmg): a delimiter line with padding (a
    // candidate `--B` followed by a space or tab) is ambiguous, not content.
    for body in [
        "--XyZ \t \r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--XyZ--\r\n",
        "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--XyZ\t\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n--XyZ--\r\n",
        "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--XyZ--  \r\n",
        "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--XyZ  x\r\n2\r\n--XyZ--\r\n",
    ] {
        let a = multipart_body("XyZ", body.as_bytes());
        assert!(a.truncated, "{body:?}");
        assert_eq!(found(&a, Location::Multipart), [], "{body:?}");
    }
}

#[test]
fn multipart_without_close_delimiter_or_delimiter_is_cut() {
    let body = b"--XyZ\r\n\
Content-Disposition: form-data; name=\"a\"\r\n\r\n\
1\r\n\
--XyZ\r\n\
Content-Disposition: form-data; name=\"b\"\r\n\r\n\
2\r\n";
    let a = multipart_body("XyZ", body);
    assert!(a.truncated);
    assert_eq!(found(&a, Location::Multipart)[0], pairs(&[("a", "1")])[0]);
    // No delimiter at all.
    let a = multipart_body("XyZ", b"name=a&b=c\r\n--XyZx\r\n");
    assert_eq!(found(&a, Location::Multipart), []);
    assert!(a.truncated);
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

// ---- bn-26rd review cr-2ks2tr: one strict multipart reader ------------------

const HEAD_A: &str = "Content-Disposition: form-data; name=\"a\"\r\n\r\n";

fn part(name: &str, value: &str) -> String {
    format!("--B\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
}

#[test]
fn multipart_false_close_delimiter_is_content_th_33q6r6() {
    // `--B--junk` is not the close; the scan goes on to the real one.
    let body = format!(
        "{}--B--junk\r\nSECRET\r\n--B\r\n{HEAD_A}2\r\n--B--\r\n",
        part("password", "prefix\r\n").replace("prefix\r\n\r\n", "prefix\r\n")
    );
    let a = multipart_body("B", body.as_bytes());
    assert_eq!(
        found(&a, Location::Multipart),
        pairs(&[("password", "prefix\r\n--B--junk\r\nSECRET"), ("a", "2")])
    );
    assert!(!a.truncated);
    // Only a false close, then the end: no real close, so the analysis is cut.
    for tail in ["--B--x", "--B---", "--B-- x", "--B--\rx"] {
        let body = format!("{}{tail}", part("password", "v"));
        let a = multipart_body("B", body.as_bytes());
        assert!(a.truncated, "{tail}");
    }
    // A valid close at the end of the body, no CRLF; one with padding is
    // ambiguous (round 15).
    let body = format!("{}--B--", part("a", "v"));
    let a = multipart_body("B", body.as_bytes());
    assert!(!a.truncated);
    assert_eq!(found(&a, Location::Multipart), pairs(&[("a", "v")]));
    let body = format!("{}--B--  ", part("a", "v"));
    assert!(multipart_body("B", body.as_bytes()).truncated);
}

#[test]
fn multipart_part_headers_that_cannot_be_proven_are_cut_th_2z30ri() {
    let cases: [(&str, &str); 8] = [
        (
            "folded",
            "--B\r\nContent-Disposition: form-data;\r\n name=\"password\"\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "bare LF in the header block",
            "--B\r\nX-A: b\nContent-Disposition: form-data; name=\"password\"\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "duplicate disposition",
            "--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "duplicate name",
            "--B\r\nContent-Disposition: form-data; name=\"a\"; name=\"password\"\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "unterminated quote",
            "--B\r\nContent-Disposition: form-data; name=\"password\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "no blank line",
            "--B\r\nContent-Disposition: form-data; name=\"password\"\nSECRET\r\n--B--\r\n",
        ),
        (
            "extended name",
            "--B\r\nContent-Disposition: form-data; name*=utf-8''password\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "header without colon",
            "--B\r\nContent-Disposition form-data; name=\"password\"\r\n\r\nSECRET\r\n--B--\r\n",
        ),
    ];
    for (what, body) in cases {
        let a = multipart_body("B", body.as_bytes());
        assert!(a.truncated, "{what}");
        assert_eq!(found(&a, Location::Multipart), [], "{what}");
    }
    // The same disposition on one line, a clean header block: read.
    let a = multipart_body(
        "B",
        b"--B\r\nContent-Disposition: form-data; name=\"password\"\r\nContent-Type: text/plain\r\n\r\nSECRET\r\n--B--\r\n",
    );
    assert_eq!(
        found(&a, Location::Multipart),
        pairs(&[("password", "SECRET")])
    );
    assert!(!a.truncated);
    // A part with no headers (its CRLF straight after the delimiter line).
    let a = multipart_body("B", b"--B\r\n\r\nraw\r\n--B--\r\n");
    assert!(!a.truncated);
    // A continuation at the field-count limit: 17 fields are cut.
    let fields = "; f=1".repeat(17);
    let body =
        format!("--B\r\nContent-Disposition: form-data; name=\"a\"{fields}\r\n\r\nv\r\n--B--\r\n");
    assert!(multipart_body("B", body.as_bytes()).truncated);
    // And a disposition longer than what is read.
    let long = "x".repeat(4 * MAX_NAME);
    let body = format!(
        "--B\r\nContent-Disposition: form-data; name=\"a\"; z=\"{long}\"\r\n\r\nv\r\n--B--\r\n"
    );
    assert!(multipart_body("B", body.as_bytes()).truncated);
}

fn declared(content_type: &str, body: &[u8]) -> Analysis {
    with_body("POST", "/m", content_type, body)
}

#[test]
fn declared_multipart_that_cannot_be_read_is_cut_th_1tl0nw() {
    let body = format!("{}--B--\r\n", part("a", "1"));
    let body = body.as_bytes();
    // The header is read through byte 256: the boundary just before it.
    let pad = |n: usize| "x".repeat(n);
    // (Round 14: any parameter but `boundary` and a `charset` is ambiguous,
    // so a padded type is cut wherever the padding stands.)
    let before = format!("multipart/form-data; x={}; boundary=B", pad(256 - 36 - 2));
    assert!(before.len() <= 256, "{}", before.len());
    let a = declared(&before, body);
    assert!(a.truncated);
    assert_eq!(found(&a, Location::Multipart), []);
    // A boundary that starts after byte 256 is lost: cut, not Other.
    let after = format!("multipart/form-data; x={}; boundary=B", pad(300));
    let a = declared(&after, body);
    assert!(a.truncated);
    assert_eq!(found(&a, Location::Multipart), []);
    // A boundary that straddles byte 256 is cut too.
    let across = format!("multipart/form-data; x={}; boundary=B", pad(256 - 32));
    let a = declared(&across, body);
    assert!(a.truncated);
    // A long valid extension parameter after the boundary: the header was
    // cut, so a second boundary could have been lost.
    let ext = format!("multipart/form-data; boundary=B; x={}", pad(400));
    let a = declared(&ext, body);
    assert!(a.truncated);
    // The one gate reads nothing of a cut type (round 13, th-cvsov5).
    assert_eq!(found(&a, Location::Multipart), []);
    // No boundary, empty, 200 and 201 bytes.
    assert!(declared("multipart/form-data", body).truncated);
    assert!(declared("multipart/form-data; boundary=", body).truncated);
    assert!(declared("multipart/form-data; boundary=\"\"", body).truncated);
    assert!(declared("multipart/form-data; boundary=A; boundary=B", body).truncated);
    // RFC 2046 allows 70 bytes (round 15).
    let ok70 = "B".repeat(70);
    let wire = format!("--{ok70}\r\n{HEAD_A}1\r\n--{ok70}--\r\n");
    let a = declared(
        &format!("multipart/form-data; boundary={ok70}"),
        wire.as_bytes(),
    );
    assert!(!a.truncated);
    assert_eq!(found(&a, Location::Multipart), pairs(&[("a", "1")]));
    let long = "B".repeat(71);
    let wire = format!("--{long}\r\n{HEAD_A}1\r\n--{long}--\r\n");
    let a = declared(
        &format!("multipart/form-data; boundary={long}"),
        wire.as_bytes(),
    );
    assert!(a.truncated);
    assert_eq!(found(&a, Location::Multipart), []);
}

#[test]
fn multipart_body_size_is_checked_before_the_boundary() {
    let tail = "\r\n--B--\r\n";
    let fill = |total: usize| {
        // A file part's content is not a value, so it may be long.
        let file = "Content-Disposition: form-data; name=\"f\"; filename=\"a\"\r\n\r\n";
        let n = total - 5 - file.len() - tail.len();
        format!("--B\r\n{file}{}{tail}", "e".repeat(n))
    };
    let at = fill(MAX_BODY);
    let over = fill(MAX_BODY + 1);
    assert!(!declared("multipart/form-data; boundary=B", at.as_bytes()).truncated);
    assert!(declared("multipart/form-data; boundary=B", over.as_bytes()).truncated);
    // A boundary that is refused still reports a body that is too big.
    let a = declared("multipart/form-data; boundary=", over.as_bytes());
    assert!(a.truncated);
    let long = format!("multipart/form-data; boundary={}", "B".repeat(71));
    assert!(declared(&long, over.as_bytes()).truncated);
}

#[test]
fn multipart_boundary_is_a_parameter_not_a_substring() {
    let body = format!("{}--Real--\r\n", part("a", "1").replace("--B", "--Real"));
    for ct in [
        "multipart/form-data;boundary=Real",
        "multipart/form-data; Boundary=\"Real\"",
        "multipart/form-data; boundary=Real; charset=utf-8",
    ] {
        let a = declared(ct, body.as_bytes());
        assert_eq!(found(&a, Location::Multipart), pairs(&[("a", "1")]), "{ct}");
        assert!(!a.truncated, "{ct}");
    }
    // bn-26rd round 14 (th-1g2rmg): any other parameter, and any second
    // occurrence of the word `boundary` in the field, is ambiguous.
    for ct in [
        "multipart/form-data; xboundary=Wrong; boundary=Real",
        "multipart/form-data; notboundary=Wrong; boundary=Real",
        "multipart/form-data; note=\"boundary=Wrong\"; boundary=Real",
        "multipart/form-data; boundary=Real; charset=\"BOUNDARY\"",
        "multipart/form-data; boundary=Real; charset=utf-16",
        "multipart/form-data; boundary=Real; charset=utf-8; charset=utf-8",
        "multipart/form-data; boundary=Real; format=flowed",
        "multipart/form-data; boundary=Real; boundary=Wrong",
        "multipart/form-data",
        "multipart/form-data; boundary = Real",
        "multipart/form-data; charset=US-ASCII; boundary=Real",
    ] {
        let a = declared(ct, body.as_bytes());
        assert!(a.truncated, "{ct}");
        assert_eq!(found(&a, Location::Multipart), [], "{ct}");
    }
    // A quoted-pair boundary.
    let body = "--a\"b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--a\"b--\r\n";
    // A backslash in a quoted value is ambiguous (th-3ib4u6); before bn-26rd
    // round 9 this was read as the boundary `a"b`.
    let a = declared("multipart/form-data; boundary=\"a\\\"b\"", body.as_bytes());
    assert!(a.truncated);
    assert_eq!(found(&a, Location::Multipart), []);
    // An unterminated quote and a quoted `;` are read as written.
    assert!(declared("multipart/form-data; boundary=\"Real", body.as_bytes()).truncated);
}

// ---- bn-24zw / review th-3azy80: a cut name or value is reported ----------

fn cut_by_query(query: &str) -> bool {
    get(&format!("/p?{query}")).truncated
}

fn cut_by_form(body: &str) -> bool {
    with_body(
        "POST",
        "/f",
        "application/x-www-form-urlencoded",
        body.as_bytes(),
    )
    .truncated
}

fn cut_by_json(body: &str) -> bool {
    with_body("POST", "/j", "application/json", body.as_bytes()).truncated
}

fn cut_by_multipart(name: &str, value: &str) -> bool {
    let body = format!(
        "--B\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n--B--\r\n"
    );
    multipart_body("B", body.as_bytes()).truncated
}

fn cut_by_headers(fields: &[(&str, &str)]) -> bool {
    let h = headers(fields);
    analyze(&Input::new(b"GET", "https", "example.com", 443, b"/h").with_headers(&h)).truncated
}

#[test]
fn a_value_or_name_at_the_limit_is_whole_and_one_byte_more_is_cut() {
    let v = |n: usize| "a".repeat(n);
    // Query and form: raw, percent-encoded and multibyte, name and value.
    for cut in [cut_by_query as fn(&str) -> bool, cut_by_form] {
        assert!(!cut(&format!("q={}", v(MAX_VALUE))));
        assert!(cut(&format!("q={}", v(MAX_VALUE + 1))));
        assert!(!cut(&format!("{}=1", v(MAX_NAME))));
        assert!(cut(&format!("{}=1", v(MAX_NAME + 1))));
        // Percent encoding: the decoded length is what counts, and the raw
        // bytes cut before decoding count too.
        assert!(!cut(&format!("q={}", "%41".repeat(MAX_VALUE))));
        assert!(cut(&format!("q={}", "%41".repeat(MAX_VALUE + 1))));
        assert!(cut(&format!("q={}", "%41".repeat(4 * MAX_VALUE))));
        assert!(!cut(&format!("{}=1", "%41".repeat(MAX_NAME))));
        assert!(cut(&format!("{}=1", "%41".repeat(MAX_NAME + 1))));
        assert!(cut(&format!("{}=1", "%41".repeat(4 * MAX_NAME))));
        // Multibyte: 512 two-byte characters fill the value; a character
        // that straddles the limit is dropped whole.
        assert!(!cut(&format!("q={}", "%C3%A9".repeat(MAX_VALUE / 2))));
        assert!(cut(&format!("q={}%C3%A9", "%C3%A9".repeat(MAX_VALUE / 2))));
        assert!(cut(&format!("q={}%C3%A9", v(MAX_VALUE - 1))));
        assert!(!cut(&format!("{}=1", "%C3%A9".repeat(MAX_NAME / 2))));
        assert!(cut(&format!("{}%C3%A9=1", v(MAX_NAME - 1))));
    }
    // JSON: a leaf, and a key (the name is `$.` and the key).
    assert!(!cut_by_json(&format!(r#"{{"k":"{}"}}"#, v(MAX_VALUE))));
    assert!(cut_by_json(&format!(r#"{{"k":"{}"}}"#, v(MAX_VALUE + 1))));
    assert!(cut_by_json(&format!(r#"{{"k":"{}é"}}"#, v(MAX_VALUE - 1))));
    assert!(!cut_by_json(&format!(r#"{{"{}":1}}"#, v(MAX_NAME - 2))));
    assert!(cut_by_json(&format!(r#"{{"{}":1}}"#, v(MAX_NAME - 1))));
    assert!(cut_by_json(&format!(r#"{{"{}":1}}"#, v(MAX_NAME + 1))));
    // Multipart: a name, content, and a file name.
    assert!(!cut_by_multipart(&v(MAX_NAME), "x"));
    assert!(cut_by_multipart(&v(MAX_NAME + 1), "x"));
    assert!(!cut_by_multipart("a", &v(MAX_VALUE)));
    assert!(cut_by_multipart("a", &v(MAX_VALUE + 1)));
    assert!(cut_by_multipart("a", &format!("{}é", v(MAX_VALUE - 1))));
    let file = |n: usize| {
        let body = format!(
            "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"{}\"\r\n\r\nx\r\n--B--\r\n",
            v(n)
        );
        multipart_body("B", body.as_bytes()).truncated
    };
    // (The disposition itself is read to 4 * MAX_NAME bytes, so a file name
    // of the full value limit is cut by that limit first.)
    assert!(!file(900));
    assert!(file(MAX_VALUE + 1));
    // Cookies and headers: value and cookie name.
    let cookie = |c: String| cut_by_headers(&[("Cookie", &c)]);
    assert!(!cookie(format!("s={}", v(MAX_VALUE))));
    assert!(cookie(format!("s={}", v(MAX_VALUE + 1))));
    assert!(!cookie(format!("{}=1", v(MAX_NAME))));
    assert!(cookie(format!("{}=1", v(MAX_NAME + 1))));
    assert!(cookie(format!("s={}é", v(MAX_VALUE - 1))));
    assert!(!cut_by_headers(&[("Authorization", &v(MAX_VALUE))]));
    assert!(cut_by_headers(&[("Authorization", &v(MAX_VALUE + 1))]));
    assert!(cut_by_headers(&[(
        "X-Api-Key",
        &format!("{}é", v(MAX_VALUE - 1))
    )]));
}

// ---- review th-370rrl: one Content-Type, or the body is not read -------------

#[test]
fn two_content_type_fields_make_the_body_unread_and_the_analysis_cut() {
    let mp = "--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nSECRET\r\n--B--\r\n";
    let run = |fields: &[(&str, &str)], body: &[u8]| {
        let h = headers(fields);
        analyze(
            &Input::new(b"POST", "https", "example.com", 443, b"/m")
                .with_headers(&h)
                .with_body(body),
        )
    };
    let form = "application/x-www-form-urlencoded";
    let multi = "multipart/form-data; boundary=B";
    // Both orders, a form against a multipart, and plain text against it.
    for (first, second) in [
        (form, multi),
        (multi, form),
        ("text/plain", multi),
        (multi, "text/plain"),
        (multi, multi),
        ("multipart/form-data; boundary=A", multi),
    ] {
        let a = run(
            &[("Content-Type", first), ("Content-Type", second)],
            mp.as_bytes(),
        );
        assert!(a.truncated, "{first} / {second}");
        assert_eq!(found(&a, Location::Multipart), [], "{first} / {second}");
        assert_eq!(found(&a, Location::Form), [], "{first} / {second}");
    }
    // JSON against form, and an XML type.
    let a = run(
        &[("Content-Type", "application/json"), ("Content-Type", form)],
        br#"{"password":"SECRET"}"#,
    );
    assert!(a.truncated);
    assert_eq!(found(&a, Location::Json), []);
    // A list of types in one field.
    let a = run(
        &[("Content-Type", &format!("text/plain, {multi}"))],
        mp.as_bytes(),
    );
    assert!(a.truncated);
    assert_eq!(found(&a, Location::Multipart), []);
    // A comma anywhere in the field is ambiguous, quoted or not (th-cvsov5).
    let a = run(
        &[(
            "Content-Type",
            "multipart/form-data; boundary=B; note=\"a,b\"",
        )],
        mp.as_bytes(),
    );
    assert!(a.truncated);
    assert_eq!(found(&a, Location::Multipart), []);
    // No body, nothing to hide: not cut.
    let a = run(&[("Content-Type", form), ("Content-Type", multi)], b"");
    assert!(!a.truncated);
}

// ---- review th-3c3rev: continued and look-alike disposition parameters ------

#[test]
fn continued_and_look_alike_name_parameters_cut_the_analysis() {
    for spec in [
        "name=\"note\"; name*0=\"pass\"; name*1=\"word\"",
        "name*0*=utf-8''pa; name*1*=ss",
        "name=\"password\"; name*=utf-8''note",
        "name=\"note\"; filename*0=\"a\"; filename*1*=\"b\"",
        "name=\"note\"; filename=\"a\"; filename*=utf-8''b",
        "name=\"note\"; x*=1",
        "name=\"note\"; names=\"password\"",
        "name=\"note\"; name2=\"password\"",
        "name=\"note\"; FileName1=\"a\"",
    ] {
        let body =
            format!("--B\r\nContent-Disposition: form-data; {spec}\r\n\r\nSECRET\r\n--B--\r\n");
        let a = multipart_body("B", body.as_bytes());
        assert!(a.truncated, "{spec}");
        assert_eq!(found(&a, Location::Multipart), [], "{spec}");
    }
    // Plain `name` and `filename` still read.
    let a = multipart_body(
        "B",
        b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nx\r\n--B--\r\n",
    );
    assert!(!a.truncated);
    assert_eq!(found(&a, Location::Multipart), pairs(&[("f", "a.txt")]));
}

// ---- review th-r57qxj: a continued or look-alike boundary is ambiguous -----

#[test]
fn an_extended_or_look_alike_boundary_cuts_the_analysis() {
    let body = "--Real\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--Real--\r\n";
    for ct in [
        "multipart/form-data; boundary=Decoy; boundary*=utf-8''Real",
        "multipart/form-data; boundary*=utf-8''Real; boundary=Decoy",
        "multipart/form-data; boundary*0=\"Re\"; boundary*1=\"al\"",
        "multipart/form-data; boundary=Real; boundary*0*=utf-8''Re",
        "multipart/form-data; boundary=Real; charset*=utf-8''utf-8",
        "multipart/form-data; boundary=Real; x*=1",
        "multipart/form-data; boundary=Real; boundary2=Other",
        "multipart/form-data; boundary=Real; Boundaryx=Other",
    ] {
        let a = declared(ct, body.as_bytes());
        assert!(a.truncated, "{ct}");
        assert_eq!(found(&a, Location::Multipart), [], "{ct}");
    }
    let a = declared("multipart/form-data; boundary=Real", body.as_bytes());
    assert!(!a.truncated);
}

// ---- review th-1w24fk: bodies that may not be ASCII-compatible text ---------

fn utf16(text: &str, big_endian: bool, bom: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if bom {
        out.extend_from_slice(if big_endian {
            &[0xfe, 0xff]
        } else {
            &[0xff, 0xfe]
        });
    }
    for unit in text.encode_utf16() {
        let bytes = if big_endian {
            unit.to_be_bytes()
        } else {
            unit.to_le_bytes()
        };
        out.extend_from_slice(&bytes);
    }
    out
}

fn utf32(text: &str, big_endian: bool, bom: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if bom {
        out.extend_from_slice(if big_endian {
            &[0, 0, 0xfe, 0xff]
        } else {
            &[0xff, 0xfe, 0, 0]
        });
    }
    for c in text.chars() {
        let n = u32::from(c);
        out.extend_from_slice(&if big_endian {
            n.to_be_bytes()
        } else {
            n.to_le_bytes()
        });
    }
    out
}

#[test]
fn a_body_that_may_be_wide_text_or_in_another_charset_cuts_the_analysis() {
    let form = "application/x-www-form-urlencoded";
    let cases: Vec<(String, String, Vec<u8>)> = vec![
        (
            "form UTF-16LE".into(),
            form.into(),
            utf16("password=SECRET", false, false),
        ),
        (
            "form UTF-16BE BOM".into(),
            form.into(),
            utf16("password=SECRET", true, true),
        ),
        (
            "json UTF-16LE".into(),
            "application/json".into(),
            utf16("{\"password\":\"SECRET\"}", false, false),
        ),
        (
            "json UTF-32LE".into(),
            "application/json".into(),
            utf32("{\"password\":\"SECRET\"}", false, false),
        ),
        (
            "json UTF-32BE BOM".into(),
            "application/json".into(),
            utf32("{\"a\":1}", true, true),
        ),
        (
            "charset utf-16le".into(),
            "text/plain; charset=utf-16le".into(),
            b"password=SECRET".to_vec(),
        ),
        (
            "charset UTF-16 quoted".into(),
            "application/json; charset=\"UTF-16\"".into(),
            b"{}".to_vec(),
        ),
        (
            "charset latin2".into(),
            format!("{form}; charset=iso-8859-2"),
            b"a=1".to_vec(),
        ),
        (
            "duplicate charset".into(),
            format!("{form}; charset=utf-8; charset=utf-8"),
            b"a=1".to_vec(),
        ),
        (
            "conflicting charset".into(),
            format!("{form}; charset=utf-8; charset=utf-16"),
            b"a=1".to_vec(),
        ),
        (
            "xml declaration".into(),
            "text/xml".into(),
            b"<?xml version=\"1.0\" encoding=\"utf-16\"?><a/>".to_vec(),
        ),
        (
            "xml declaration, no type".into(),
            String::new(),
            b"<?xml version='1.0' encoding='EBCDIC'?><a/>".to_vec(),
        ),
        (
            "NUL in json".into(),
            "application/json".into(),
            b"{\"a\":\"\0\"}".to_vec(),
        ),
    ];
    for (what, ct, body) in cases {
        let a = if ct.is_empty() {
            analyze(&Input::new(b"POST", "https", "example.com", 443, b"/w").with_body(&body))
        } else {
            with_body("POST", "/w", &ct, &body)
        };
        assert!(a.truncated, "{what}");
        assert_eq!(
            a.params
                .iter()
                .filter(|p| p.location != Location::Path)
                .count(),
            0,
            "{what}"
        );
    }
    // The ASCII-compatible names, in any case, are read.
    for charset in [
        "utf-8",
        "UTF8",
        "US-ASCII",
        "ascii",
        "ISO-8859-1",
        "\"Utf-8\"",
    ] {
        let a = with_body("POST", "/w", &format!("{form}; charset={charset}"), b"a=1");
        assert!(!a.truncated, "{charset}");
        assert_eq!(found(&a, Location::Form), pairs(&[("a", "1")]), "{charset}");
    }
}

// ---- review th-kqe2hv: a present Content-Type that does not parse ----------

#[test]
fn a_present_content_type_that_does_not_parse_is_never_sniffed() {
    let body = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B--\r\n";
    let one = |ct: &[u8], body: &[u8]| {
        let mut h = Headers::new();
        h.push(b"Content-Type", ct.to_vec());
        analyze(
            &Input::new(b"POST", "https", "example.com", 443, b"/m")
                .with_headers(&h)
                .with_body(body),
        )
    };
    for ct in [
        &b"multipart/form-data; boundary=B; x=\xff"[..],
        b"multipart/form-data; \x80oundary=B",
        b"no slash at all",
        b"multi part/form-data; boundary=B",
        b"",
    ] {
        let a = one(ct, body);
        assert!(a.truncated, "{ct:?}");
        assert_eq!(found(&a, Location::Multipart), [], "{ct:?}");
    }
    // A declared boundary that disagrees with the first line reads nothing.
    let a = declared("multipart/form-data; boundary=Other", body);
    assert!(a.truncated);
    assert_eq!(found(&a, Location::Multipart), []);
}

// ---- review th-3ib4u6: a backslash in a quoted value is ambiguous -----------

#[test]
fn a_backslash_in_a_quoted_parameter_cuts_the_analysis() {
    let nested = "--BC\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\n\
                  --B\\C\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nSECRET\r\n--B\\C--\r\n\
                  \r\n--BC--\r\n";
    for ct in [
        r#"multipart/form-data; boundary="B\C""#,
        r#"multipart/form-data; boundary="B\"C""#,
        r"multipart/form-data; boundary=B\C",
    ] {
        let a = declared(ct, nested.as_bytes());
        assert!(a.truncated, "{ct}");
        assert_eq!(found(&a, Location::Multipart), [], "{ct}");
    }
    let plain = declared(r#"multipart/form-data; boundary="BC""#, nested.as_bytes());
    assert!(!plain.truncated);
    assert_ne!(found(&plain, Location::Multipart).len(), 0);

    // The disposition parameters.
    let part = |disposition: &str| {
        format!("--B\r\nContent-Disposition: {disposition}\r\n\r\nv\r\n--B--\r\n")
    };
    let ct = "multipart/form-data; boundary=B";
    for d in [
        r#"form-data; name="pass\word""#,
        r#"form-data; name="a"; filename="a\b""#,
        r#"form-data; name="a\"b""#,
        r"form-data; name=pass\word",
    ] {
        let a = declared(ct, part(d).as_bytes());
        assert!(a.truncated, "{d}");
    }
    for d in [
        r#"form-data; name="password""#,
        r#"form-data; name="a"; filename="ab""#,
    ] {
        let a = declared(ct, part(d).as_bytes());
        assert!(!a.truncated, "{d}");
        assert_ne!(found(&a, Location::Multipart).len(), 0, "{d}");
    }
}

// ---- review th-pilve3, th-3gqlo0, th-34bbbf (round 10) ----------------------

#[test]
fn mixed_line_endings_and_part_headers_outside_the_allow_list_cut_the_analysis() {
    let cases: [(&str, &str); 11] = [
        // th-pilve3: a delimiter after a bare LF (start, preamble, inside a part, after the close).
        (
            "lf frame first",
            "--B\nContent-Disposition: form-data; name=\"password\"\n\nSECRET\n--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\r\n--B--\r\n",
        ),
        (
            "lf in preamble",
            "pre\n--B\nContent-Disposition: form-data; name=\"password\"\n\nSECRET\n--B--\n--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\r\n--B--\r\n",
        ),
        (
            "lf inside a part",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\n--B\nContent-Disposition: form-data; name=\"password\"\n\nSECRET\r\n--B--\r\n",
        ),
        (
            "lf after the close",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\r\n--B--\r\nepilogue\n--B\nContent-Disposition: form-data; name=\"password\"\n\nSECRET\n--B--\n",
        ),
        // th-3gqlo0: part headers outside the allow list.
        (
            "quoted-printable",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nBearer=20SECRET\r\n--B--\r\n",
        ),
        (
            "base64 part",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Transfer-Encoding: base64\r\n\r\nU0VDUkVU\r\n--B--\r\n",
        ),
        (
            "utf-16 charset",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Type: text/plain;charset=utf-16le\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "extra header",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nX-Extra: 1\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "non-text field type",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Type: application/json\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "file with encoding",
            "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Transfer-Encoding: base64\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "file with utf-16",
            "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain; charset=utf-16\r\n\r\nSECRET\r\n--B--\r\n",
        ),
    ];
    for (what, body) in cases {
        let a = multipart_body("B", body.as_bytes());
        assert!(a.truncated, "{what}");
        assert!(
            found(&a, Location::Multipart)
                .iter()
                .all(|(_, v)| v != "SECRET"),
            "{what}"
        );
    }
    for body in [
        "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nok\r\n--B--\r\n",
        "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\nPNG\r\n--B--\r\n",
    ] {
        let a = multipart_body("B", body.as_bytes());
        assert!(!a.truncated, "{body}");
        assert_ne!(found(&a, Location::Multipart).len(), 0, "{body}");
    }
}

#[test]
fn a_raw_semicolon_in_a_urlencoded_body_or_query_cuts_the_analysis() {
    let form = "application/x-www-form-urlencoded";
    let a = with_body("POST", "/f", form, b"safe=ok;is_admin=true");
    assert!(a.truncated);
    let a = with_body("POST", "/f?safe=ok;is_admin=true", form, b"a=1");
    assert!(a.truncated);
    // %3B stays a value, and ordinary bodies are read.
    let a = with_body("POST", "/f?q=a%3Bb", form, b"safe=ok%3Bis_admin%3Dtrue&b=2");
    assert!(!a.truncated);
    assert_eq!(
        found(&a, Location::Form),
        pairs(&[("safe", "ok;is_admin=true"), ("b", "2")])
    );
}

const LF_LINE_ENDINGS: [(&str, &str); 4] = [
    (
        "lf-terminated opening line after a preamble",
        "pre\r\n--B\nContent-Disposition: form-data; name=\"password\"\r\n\r\nSECRET\r\n--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\r\n--B--\r\n",
    ),
    (
        "lf-terminated close only",
        "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nSECRET\r\n--B--\n",
    ),
    (
        "padding then a bare lf",
        "--B \t\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nSECRET\r\n--B \t\nContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n--B--\r\n",
    ),
    (
        "bare cr terminator",
        "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nSECRET\r\n--B\rContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n--B--\r\n",
    ),
];
const STRICT_CRLF_BODY: &str = "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nSECRET\r\n--B\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n--B--\r\n";

/// bn-26rd (review th-pilve3, round 11): every `--B` line must end in CRLF.
#[test]
fn an_lf_or_cr_terminated_delimiter_line_cuts_the_analysis() {
    for (what, body) in LF_LINE_ENDINGS {
        let a = multipart_body("B", body.as_bytes());
        assert!(a.truncated, "{what}");
        assert_eq!(found(&a, Location::Multipart), [], "{what}");
    }
    let a = multipart_body("B", STRICT_CRLF_BODY.as_bytes());
    assert!(!a.truncated);
    assert_eq!(
        found(&a, Location::Multipart),
        pairs(&[("safe", "SECRET"), ("x", "1")])
    );
}

/// bn-26rd (review th-es91ee, round 11): a `;` is only ever data as `%3B`.
#[test]
fn query_cut_is_the_query_alone() {
    assert!(query_cut(b"a=1;b=2"));
    assert!(!query_cut(b"a=1%3Bb=2"));
    assert!(!query_cut(b""));
    // The value cap: exactly at it is read whole, one byte over is cut.
    let at_cap = format!("a={}", "v".repeat(MAX_VALUE));
    assert!(!query_cut(at_cap.as_bytes()));
    let over = format!("a={}", "v".repeat(MAX_VALUE + 1));
    assert!(query_cut(over.as_bytes()));
    // The name cap, and the parameter count cap.
    let name = format!("{}=1", "n".repeat(MAX_NAME));
    assert!(!query_cut(name.as_bytes()));
    let name = format!("{}=1", "n".repeat(MAX_NAME + 1));
    assert!(query_cut(name.as_bytes()));
}

/// A multipart body whose one part has a header block of exactly `len` bytes.
fn part_with_head_of(len: usize) -> String {
    let base = "Content-Disposition: form-data; name=\"password\"\r\nContent-Type: text/plain";
    format!(
        "--B\r\n{base}{}\r\n\r\nSECRET\r\n--B--\r\n",
        " ".repeat(len - base.len())
    )
}

/// A urlencoded `Content-Type` with `params` parameters. (A multipart type
/// may carry only a boundary and a charset, so the cap is for other types.)
fn form_type_with(params: usize) -> String {
    format!(
        "application/x-www-form-urlencoded{}",
        "; p=1".repeat(params)
    )
}

/// bn-26rd (review th-cvsov5, round 12): a comma anywhere in the one field,
/// and two fields (multipart, then urlencoded), cut the analysis.
#[test]
fn a_comma_anywhere_in_a_content_type_cuts_the_analysis() {
    let mp = "--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nSECRET\r\n--B--\r\n";
    for ct in [
        "multipart/form-data; boundary=B; x=y, application/x-www-form-urlencoded",
        "multipart/form-data; boundary=B; note=\"a,b\"",
        "multipart/form-data, boundary=B",
    ] {
        let a = with_body("POST", "/m", ct, mp.as_bytes());
        assert!(a.truncated, "{ct}");
        assert_eq!(found(&a, Location::Multipart), [], "{ct}");
    }
    let h = headers(&[
        ("Content-Type", "multipart/form-data; boundary=B"),
        ("Content-Type", "application/x-www-form-urlencoded"),
    ]);
    let a = analyze(
        &Input::new(b"POST", "https", "example.com", 443, b"/m")
            .with_headers(&h)
            .with_body(mp.as_bytes()),
    );
    assert!(a.truncated);
    assert_eq!(found(&a, Location::Multipart), []);
    assert_eq!(found(&a, Location::Form), []);
    let read = body_analysis(&h, mp.as_bytes());
    assert!(read.doubtful);
}

/// bn-26rd (review th-3hxv48, round 12): 32 parameters and an 8 KiB part
/// header block are read; one more of either is ambiguous.
#[test]
fn content_type_parameter_and_part_header_caps_cut_the_analysis_at_the_boundary() {
    let form = b"password=SECRET";
    let a = with_body("POST", "/f", &form_type_with(32), form);
    assert!(!a.truncated);
    assert_eq!(found(&a, Location::Form), pairs(&[("password", "SECRET")]));
    let a = with_body("POST", "/f", &form_type_with(33), form);
    assert!(a.truncated);
    assert_eq!(found(&a, Location::Form), []);
    let at = part_with_head_of(crate::multipart::MAX_PART_HEAD);
    let a = multipart_body("B", at.as_bytes());
    assert!(!a.truncated);
    assert_eq!(
        found(&a, Location::Multipart),
        pairs(&[("password", "SECRET")])
    );
    let over = part_with_head_of(crate::multipart::MAX_PART_HEAD + 1);
    let a = multipart_body("B", over.as_bytes());
    assert!(a.truncated);
    assert_eq!(found(&a, Location::Multipart), []);
}

// ---- round 13: one gate, one table (th-cvsov5) -------------------------------

mod gate_table {
    use super::*;
    include!("../sniff/hostile_bodies.in");

    fn run(types: &[Vec<u8>], body: &[u8]) -> Analysis {
        let fields: Vec<(&str, &str)> = types
            .iter()
            .map(|t| ("Content-Type", std::str::from_utf8(t).unwrap_or_default()))
            .collect();
        let h = headers(&fields);
        analyze(
            &Input::new(b"POST", "https", "example.com", 443, b"/m")
                .with_headers(&h)
                .with_body(body),
        )
    }

    #[test]
    fn every_hostile_type_and_body_cuts_the_analysis_and_every_clean_one_is_read() {
        for (what, types, body) in hostile_bodies() {
            let a = run(&types, &body);
            assert!(a.truncated, "{what}");
            for location in [Location::Form, Location::Json, Location::Multipart] {
                assert_eq!(found(&a, location), [], "{what}");
            }
            let fields: Vec<(&str, &str)> = types
                .iter()
                .map(|t| ("Content-Type", std::str::from_utf8(t).unwrap_or_default()))
                .collect();
            assert!(body_analysis(&headers(&fields), &body).doubtful, "{what}");
        }
        for (kind, (what, types, body)) in clean_bodies() {
            let a = run(&types, &body);
            assert!(!a.truncated, "{what}");
            let location = match kind {
                CleanKind::Form => Location::Form,
                CleanKind::Json => Location::Json,
                CleanKind::Multipart => Location::Multipart,
            };
            assert!(!found(&a, location).is_empty(), "{what}");
        }
    }
}

// ---- round 14: PHP rfc1867 differentials (th-1g2rmg, th-s9c2x4) -------------

mod php_cases {
    use super::*;
    include!("../sniff/php_cases.in");

    #[test]
    fn only_the_canonical_multipart_shape_is_read() {
        for (what, ct, body) in hostile_raw() {
            let a = with_body("POST", "/m", &ct, body.as_bytes());
            assert!(a.truncated, "{what}");
            assert_eq!(found(&a, Location::Multipart), [], "{what}");
        }
        for (what, ct, body, _) in real_clients() {
            let a = with_body("POST", "/m", &ct, body.as_bytes());
            assert!(!a.truncated, "{what}");
            assert_eq!(
                found(&a, Location::Multipart),
                pairs(&[("password", "SECRET")]),
                "{what}"
            );
        }
    }

    #[test]
    fn a_second_boundary_word_and_an_ambiguous_disposition_cut_the_analysis() {
        for (what, ct) in boundary_cases() {
            let a = with_body("POST", "/m", ct, NESTED_BODY.as_bytes());
            assert!(a.truncated, "{what}");
            assert_eq!(found(&a, Location::Multipart), [], "{what}");
        }
        let a = with_body("POST", "/m", PLAIN_TYPE, PLAIN_BODY.as_bytes());
        assert!(!a.truncated);
        assert_eq!(
            found(&a, Location::Multipart),
            pairs(&[("password", "SECRET")])
        );
        for (what, spec) in disposition_cases() {
            let a = with_body(
                "POST",
                "/m",
                "multipart/form-data; boundary=B",
                disposition_body(&spec).as_bytes(),
            );
            assert!(a.truncated, "{what}");
            assert_eq!(found(&a, Location::Multipart), [], "{what}");
        }
        for spec in GOOD_DISPOSITIONS {
            let a = with_body(
                "POST",
                "/m",
                "multipart/form-data; boundary=B",
                disposition_body(spec).as_bytes(),
            );
            assert!(!a.truncated, "{spec}");
            assert!(!found(&a, Location::Multipart).is_empty(), "{spec}");
        }
    }
}

#[test]
fn a_json_body_that_repeats_a_key_is_not_read_whole() {
    // bn-3pn5 (review cr-21i0w9): only the last member is a parameter.
    assert!(cut_by_json(r#"{"p":"first","p":"second"}"#));
    assert!(cut_by_json(r#"{"a":[{"p":1,"p":2}]}"#));
    assert!(!cut_by_json(r#"{"a":{"p":1},"b":{"p":2}}"#));
}

#[test]
fn the_duplicate_key_guard_follows_the_body_gate() {
    // bn-3pn5 (review cr-21i0w9): judged only where the gate reads JSON,
    // and then exactly when the analysis is cut for it.
    let dup = br#"{"a":1,"a":2}"#;
    let once = br#"{"a":1,"b":2}"#;
    for (content_type, body, json) in [
        (Some("application/json"), &dup[..], true),
        (Some("application/vnd.api+json"), &dup[..], true),
        (Some("application/x-www-form-urlencoded"), &dup[..], false),
        (Some("text/plain"), &dup[..], true),
        (None, &dup[..], true),
        (Some("application/json"), &once[..], false),
        (None, &once[..], false),
    ] {
        let h = headers(&content_type.map_or_else(Vec::new, |t| vec![("Content-Type", t)]));
        let input = Input::new(b"POST", "https", "example.com", 443, b"/j")
            .with_headers(&h)
            .with_body(body);
        let guard = json_body_with_duplicate_key(&input);
        assert_eq!(guard, json, "{content_type:?}");
        // The guard and the analysis agree: a guarded body is cut and read
        // by doubt, and a form-typed one stays a form.
        if guard {
            assert!(analyze(&input).truncated && cut_by_doubt(&input));
        }
    }
    let form = with_body("POST", "/f", "application/x-www-form-urlencoded", dup);
    assert!(!form.truncated, "{form:?}");
    assert!(form.params.iter().all(|p| p.location == Location::Form));
}
