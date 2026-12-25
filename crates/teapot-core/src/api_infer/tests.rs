//! Tests of `core::api_infer`: unions, optional fields, order independence,
//! the read-back through `api_doc`, masking, and every limit charged as it
//! is read.

#![allow(
    clippy::literal_string_with_formatting_args,
    clippy::format_push_string,
    reason = "path templates are spelled with braces; fixtures are built by appending"
)]

use serde_json::Value;

use super::*;
use crate::flow::Headers;

/// A test rule in the shape of the site map's: every cookie, a name with
/// `token` or `session` in it (any JSON path segment), and a value holding
/// `SECRET` or a secret format ([`secret`], as the site map's holds).
fn rule(location: Location, name: &str, value: &str) -> bool {
    let name = name.to_ascii_lowercase();
    location == Location::Cookie
        || name.contains("token")
        || name.contains("session")
        || name == "authorization"
        || value.contains("SECRET")
        || secret(value)
}

/// The store's secret rule (`teapot_store::sitemap::text_is_secret`): the
/// standard redactor finds something to mask.
fn secret(text: &str) -> bool {
    static REDACTOR: std::sync::LazyLock<crate::redact::Redactor> =
        std::sync::LazyLock::new(crate::redact::Redactor::standard);
    REDACTOR.scrub(text.as_bytes()) != text.as_bytes()
}

const RULES: Rules = Rules {
    sample: rule,
    secret,
};

/// One exchange to build.
#[derive(Clone)]
struct X {
    method: &'static str,
    host: &'static str,
    target: &'static str,
    headers: Vec<(&'static str, &'static str)>,
    body: Vec<u8>,
    session: Option<&'static str>,
    status: u16,
    media: Option<&'static str>,
    response: Vec<u8>,
    /// The request body was read whole.
    whole: bool,
}

fn x(method: &'static str, target: &'static str) -> X {
    X {
        method,
        host: "api.example.test",
        target,
        headers: Vec::new(),
        body: Vec::new(),
        session: None,
        status: 200,
        media: None,
        response: Vec::new(),
        whole: true,
    }
}

impl X {
    fn json(mut self, body: &str) -> Self {
        self.headers.push(("content-type", "application/json"));
        self.body = body.as_bytes().to_vec();
        self
    }

    fn header(mut self, name: &'static str, value: &'static str) -> Self {
        self.headers.push((name, value));
        self
    }

    fn answer(mut self, status: u16, body: &str) -> Self {
        self.status = status;
        self.media = Some("application/json");
        self.response = body.as_bytes().to_vec();
        self
    }

    fn session(mut self, name: &'static str) -> Self {
        self.session = Some(name);
        self
    }

    fn body(mut self, media: &'static str, body: &str) -> Self {
        self.headers.push(("content-type", media));
        self.body = body.as_bytes().to_vec();
        self
    }

    fn answer_as(mut self, status: u16, media: &'static str, body: &str) -> Self {
        self.status = status;
        self.media = Some(media);
        self.response = body.as_bytes().to_vec();
        self
    }

    const fn cut(mut self) -> Self {
        self.whole = false;
        self
    }
}

/// Feeds `flows` to `inferrer`.
fn feed(inferrer: &mut Inferrer, flows: &[X]) -> Result<(), InferError> {
    for f in flows {
        let mut headers = Headers::default();
        for (n, v) in &f.headers {
            headers.push(n.as_bytes().to_vec(), v.as_bytes().to_vec());
        }
        if !inferrer.admit(f.host)? {
            continue;
        }
        let request = shape::Input::new(
            f.method.as_bytes(),
            "https",
            f.host,
            443,
            f.target.as_bytes(),
        )
        .with_headers(&headers)
        .with_body(&f.body);
        let exchange = Exchange {
            request,
            request_body_whole: f.whole,
            session: f.session,
            flow: None,
            response: Some(Answer {
                status: f.status,
                media_type: f.media,
                body: f.media.map(|_| f.response.as_slice()),
            }),
        };
        inferrer.add(&exchange)?;
    }
    Ok(())
}

fn infer_with(host: Option<&str>, limits: Limits, flows: &[X]) -> Result<Inferred, InferError> {
    let mut inferrer = Inferrer::new(host, limits, RULES);
    feed(&mut inferrer, flows)?;
    Ok(inferrer.finish())
}

fn infer(flows: &[X]) -> Inferred {
    infer_with(None, Limits::DEFAULT, flows).expect("infers")
}

fn document(inferred: &Inferred) -> (String, Value) {
    let bytes = inferred.to_json().expect("writes");
    let text = String::from_utf8(bytes).expect("utf-8");
    let value = serde_json::from_str(&text).expect("json");
    (text, value)
}

/// Every permutation of `items` (Heap's algorithm).
fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    fn heap<T: Clone>(k: usize, a: &mut Vec<T>, out: &mut Vec<Vec<T>>) {
        if k <= 1 {
            out.push(a.clone());
            return;
        }
        heap(k - 1, a, out);
        for i in 0..k - 1 {
            if k.is_multiple_of(2) {
                a.swap(i, k - 1);
            } else {
                a.swap(0, k - 1);
            }
            heap(k - 1, a, out);
        }
    }
    let mut a = items.to_vec();
    let mut out = Vec::new();
    heap(a.len(), &mut a, &mut out);
    out
}

/// Heterogeneous traffic of one small API.
fn orders() -> Vec<X> {
    vec![
        x("POST", "/v1/orders?dry=true")
            .json(r#"{"item":"tea","qty":2,"note":null,"tags":["a"]}"#)
            .answer(201, r#"{"id":7,"state":"new"}"#)
            .session("alice"),
        x("POST", "/v1/orders")
            .json(r#"{"item":"cup","qty":1.5,"gift":{"to":"bob"},"tags":[]}"#)
            .answer(201, r#"{"id":8,"state":"new","eta":"soon"}"#)
            .session("bob"),
        x("POST", "/v1/orders")
            .json(r#"{"item":"pot","qty":"many"}"#)
            .answer(400, r#"{"error":"bad qty"}"#),
        x("GET", "/v1/orders/7?expand=items").answer(200, r#"{"id":7,"items":[{"sku":1}]}"#),
        x("GET", "/v1/orders/8").answer(404, r#"{"error":"gone"}"#),
    ]
}

#[test]
fn every_capture_order_gives_the_same_bytes() {
    let flows = orders();
    let first = infer(&flows).to_json().expect("writes");
    for order in permutations(&flows) {
        assert_eq!(
            infer(&order).to_json().expect("writes"),
            first,
            "a capture order changed the document"
        );
    }
}

#[test]
fn bodies_fold_into_unions_and_optional_fields_stay_optional() {
    let (_, doc) = document(&infer(&orders()));
    let post = &doc["paths"]["/v1/orders"]["post"];
    let schema = &post["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(schema["type"], "object");
    // `item` and `qty` are in every body; the others in some.
    assert_eq!(schema["required"], serde_json::json!(["item", "qty"]));
    for optional in ["note", "gift", "tags"] {
        assert!(schema["properties"].get(optional).is_some(), "{schema:#}");
    }
    // 2, 1.5 and "many": a union, most structured first, integer folded
    // into number.
    assert_eq!(
        schema["properties"]["qty"]["type"],
        serde_json::json!(["string", "number"])
    );
    assert_eq!(schema["properties"]["note"]["type"], "null");
    assert_eq!(schema["properties"]["tags"]["items"]["type"], "string");
    assert_eq!(
        schema["properties"]["gift"]["properties"]["to"]["type"],
        "string"
    );
    // The example is the smallest value seen.
    assert_eq!(schema["properties"]["item"]["example"], "cup");
    assert_eq!(post["requestBody"]["required"], true);
    // `dry` was in one flow of three.
    let dry = post["parameters"]
        .as_array()
        .expect("parameters")
        .iter()
        .find(|p| p["name"] == "dry")
        .expect("dry");
    assert_eq!(dry["required"], false);
    assert_eq!(dry["schema"]["type"], "boolean");
    assert_eq!(dry["example"], true);
    // Responses by status, their schemas folded too.
    let created = &post["responses"]["201"]["content"]["application/json"]["schema"];
    assert_eq!(created["required"], serde_json::json!(["id", "state"]));
    assert_eq!(created["properties"]["id"]["type"], "integer");
    assert_eq!(post["responses"]["201"]["description"], "Observed 2 times");
    assert!(post["responses"]["400"].is_object());
    assert_eq!(
        post["x-teapot"],
        serde_json::json!({"flows": 3, "sessions": ["alice", "bob"]})
    );
    // The path parameter is typed by its values, and exampled by the
    // smallest.
    let get = &doc["paths"]["/v1/orders/{id}"]["get"];
    let id = &get["parameters"][0];
    assert_eq!(id["name"], "id");
    assert_eq!(id["in"], "path");
    assert_eq!(id["required"], true);
    assert_eq!(id["schema"]["type"], "integer");
    assert_eq!(id["example"], 7);
    assert_eq!(get["responses"]["404"]["description"], "Observed 1 time");
}

/// `api_doc` reads the document back as [`Inferred::operations`].
fn assert_reads_back(inferred: &Inferred) -> Vec<Operation> {
    let bytes = inferred.to_json().expect("writes");
    let doc = api_doc::parse(&bytes, &api_doc::Options::default()).expect("parses back");
    assert_eq!(doc.format, api_doc::Format::OpenApi3);
    assert_eq!(doc.spec_version.as_deref(), Some(OPENAPI_VERSION));
    assert_eq!(doc.external_refs, 0);
    assert_eq!(doc.skipped, 0);
    let ours = inferred.operations();
    assert_eq!(doc.operations.len(), ours.len());
    for (read, made) in doc.operations.iter().zip(&ours) {
        assert_eq!(read.key(), made.key());
        assert_eq!(read.method, made.method);
        assert_eq!(read.origin, made.origin);
        assert_eq!(read.template, made.template);
        assert_eq!(read.pattern, made.pattern);
        assert_eq!(read.content_type, made.content_type, "{}", made.template);
        let strip = |p: &api_doc::Param| (p.location, p.name.clone(), p.ty, p.required);
        assert_eq!(
            read.params.iter().map(strip).collect::<Vec<_>>(),
            made.params.iter().map(strip).collect::<Vec<_>>(),
            "{} {}",
            made.method,
            made.template
        );
        for (r, m) in read.params.iter().zip(&made.params) {
            if m.example.is_some() {
                assert_eq!(r.example, m.example, "{}", m.name);
            }
        }
    }
    ours
}

#[test]
fn the_document_reads_back_through_api_doc_as_the_same_operations() {
    let mut flows = orders();
    flows.push(
        x("PUT", "/v1/users/9f8e7d6c5b4a39281706f5e4d3c2b1a0/avatar")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("x-api-key", "k-1"),
    );
    flows.last_mut().expect("last").body = b"size=12&shape=round".to_vec();
    flows.push(x("DELETE", "/v1/orders/9").header("cookie", "sid=abc"));
    let ops = assert_reads_back(&infer(&flows));
    let put = ops.iter().find(|o| o.method == "PUT").expect("put");
    assert_eq!(put.template, "/v1/users/{hex}/avatar");
    assert_eq!(put.pattern, "/v1/users/{*}/avatar");
    assert_eq!(
        put.content_type.as_deref(),
        Some("application/x-www-form-urlencoded")
    );
    let origin = put.origin.as_ref().expect("origin");
    assert_eq!(origin.label(), "https://api.example.test");
    let post = ops.iter().find(|o| o.method == "POST").expect("post");
    let body: Vec<(&str, ParamType, bool)> = post
        .params
        .iter()
        .filter(|p| p.location == DocLocation::Body)
        .map(|p| (p.name.as_str(), p.ty, p.required))
        .collect();
    assert_eq!(
        body,
        [
            ("gift", ParamType::Object, false),
            ("item", ParamType::String, true),
            ("note", ParamType::Unknown, false),
            ("qty", ParamType::String, true),
            ("tags", ParamType::Array, false),
        ]
    );
}

#[test]
fn placeholders_are_named_by_what_was_seen_and_kept_apart() {
    let flows = [
        x("GET", "/items/42"),
        x("GET", "/items/0b6e1b5c-3f3a-4bd1-9c43-0a7ad6f1e2f9"),
        x("GET", "/shops/12/items/34"),
        x("GET", "/files/77.json"),
    ];
    let inferred = infer(&flows);
    let (_, doc) = document(&inferred);
    let paths: Vec<&str> = doc["paths"]
        .as_object()
        .expect("paths")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        paths,
        [
            "/files/{id}.json",
            "/items/{id_or_uuid}",
            "/shops/{id2}/items/{id4}"
        ]
    );
    let item = &doc["paths"]["/items/{id_or_uuid}"]["get"]["parameters"][0];
    // 42 and a UUID: text.
    assert_eq!(item["schema"]["type"], "string");
    let file = &doc["paths"]["/files/{id}.json"]["get"]["parameters"][0];
    assert_eq!(
        file["schema"]["type"], "integer",
        "the extension is not in the value"
    );
    assert_eq!(file["example"], 77);
    assert_reads_back(&inferred);
}

#[test]
fn variable_keys_fold_into_additional_properties() {
    let flows = [x("GET", "/stock").answer(
        200,
        r#"{"by_id":{"12345678":{"n":1},"87654321":{"n":2,"low":true}},"total":3}"#,
    )];
    let (_, doc) = document(&infer(&flows));
    let schema =
        &doc["paths"]["/stock"]["get"]["responses"]["200"]["content"]["application/json"]["schema"];
    let by_id = &schema["properties"]["by_id"];
    assert!(by_id.get("properties").is_none(), "{by_id:#}");
    assert_eq!(
        by_id["additionalProperties"]["properties"]["n"]["type"],
        "integer"
    );
}

#[test]
fn sensitive_values_never_become_examples() {
    let flows = [
        x("POST", "/login?token=QTOKEN1&page=2")
            .header("cookie", "sid=COOKIE1")
            .header("authorization", "Bearer AUTH1")
            .json(r#"{"user":"ann","api_token":"BODY1","note":"has SECRET inside"}"#)
            .answer(
                200,
                r#"{"session":{"id":"RESP1"},"user":"ann","hint":"a SECRET"}"#,
            ),
        x("POST", "/login?token=QTOKEN2&page=3")
            .header("cookie", "sid=COOKIE2")
            .header("authorization", "Bearer AUTH2")
            .json(r#"{"user":"bob","api_token":"BODY2","note":"plain"}"#),
    ];
    let inferred = infer(&flows);
    let (text, doc) = document(&inferred);
    for marker in [
        "QTOKEN", "COOKIE1", "COOKIE2", "AUTH1", "AUTH2", "BODY1", "BODY2", "RESP1", "SECRET",
    ] {
        assert!(!text.contains(marker), "{marker} in {text}");
    }
    let params = doc["paths"]["/login"]["post"]["parameters"]
        .as_array()
        .expect("parameters");
    let example = |name: &str| {
        params
            .iter()
            .find(|p| p["name"] == name)
            .unwrap_or_else(|| panic!("{name}"))["example"]
            .clone()
    };
    assert_eq!(example("token"), MASK);
    assert_eq!(example("sid"), MASK);
    assert_eq!(example("authorization"), MASK);
    assert_eq!(example("page"), 2);
    let body = &doc["paths"]["/login"]["post"]["requestBody"]["content"]["application/json"]["schema"]
        ["properties"];
    assert_eq!(body["api_token"]["example"], MASK);
    // One note was sensitive, the other is shown.
    assert_eq!(body["note"]["example"], "plain");
    assert_eq!(body["user"]["example"], "ann");
    assert!(inferred.masked() >= 5, "{}", inferred.masked());
}

#[test]
fn hosts_are_named_or_the_one_seen() {
    let flows = [
        x("GET", "/a"),
        X {
            host: "other.example.test",
            ..x("GET", "/b")
        },
    ];
    let named = infer_with(Some("API.Example.Test"), Limits::DEFAULT, &flows).expect("infers");
    assert_eq!(named.host(), Some("api.example.test"));
    assert_eq!(named.flows(), 1);
    let ops = named.operations();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].template, "/a");
    let refused = infer_with(None, Limits::DEFAULT, &flows).expect_err("two hosts");
    assert_eq!(
        refused,
        InferError::SeveralHosts {
            first: "api.example.test".to_owned(),
            second: "other.example.test".to_owned()
        }
    );
}

#[test]
fn nothing_captured_is_an_empty_description_that_reads_back() {
    let inferred = infer(&[]);
    let (_, doc) = document(&inferred);
    assert_eq!(doc["openapi"], OPENAPI_VERSION);
    assert_eq!(doc["paths"], serde_json::json!({}));
    assert!(doc.get("servers").is_none());
    assert_eq!(assert_reads_back(&inferred), Vec::<Operation>::new());
}

#[test]
fn methods_and_targets_openapi_cannot_hold_are_counted() {
    let flows = [x("PROPFIND", "/dav"), x("OPTIONS", "*"), x("GET", "/ok")];
    let inferred = infer(&flows);
    assert_eq!(inferred.skipped().methods, 1);
    assert_eq!(inferred.skipped().targets, 1);
    assert_eq!(inferred.operation_count(), 1);
}

#[test]
fn deep_documents_are_typed_at_the_cut_not_walked() {
    let depth = MAX_JSON_DEPTH + 10;
    let body = format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
    let flows = [x("GET", "/deep").answer(200, &body)];
    let (_, doc) = document(&infer(&flows));
    let mut schema =
        &doc["paths"]["/deep"]["get"]["responses"]["200"]["content"]["application/json"]["schema"];
    for _ in 0..MAX_JSON_DEPTH {
        assert_eq!(schema["type"], "array");
        schema = &schema["items"];
    }
    assert_eq!(schema["type"], "array");
    assert!(schema.get("items").is_none());
    assert!(
        schema["description"]
            .as_str()
            .is_some_and(|d| d.contains("not read"))
    );
}

#[test]
fn the_document_is_ascii_whatever_the_flows_held() {
    let flows = [x("GET", "/caf%C3%A9?q=%1B%5B31m%E2%80%AE").answer(
        200,
        "{\"\\u001b]0;x\\u0007\":\"\u{202e}\u{1F600}\",\"k\":\"\\u007f\"}",
    )];
    let inferred = infer(&flows);
    let bytes = inferred.to_json().expect("writes");
    assert!(
        bytes
            .iter()
            .all(|b| (b' '..=b'~').contains(b) || *b == b'\n'),
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let (_, doc) = document(&inferred);
    let get = &doc["paths"]["/caf%C3%A9"]["get"];
    assert_eq!(get["parameters"][0]["example"], "\u{1b}[31m\u{202e}");
    let props = &get["responses"]["200"]["content"]["application/json"]["schema"]["properties"];
    assert_eq!(props["\u{1b}]0;x\u{7}"]["example"], "\u{202e}\u{1F600}");
    assert_reads_back(&inferred);
}

// ---- Limits -------------------------------------------------------------------------

#[test]
fn each_limit_refuses_the_run() {
    let small = |f: fn(&mut Limits)| {
        let mut limits = Limits::DEFAULT;
        f(&mut limits);
        limits
    };
    let two = [x("GET", "/a"), x("GET", "/b")];
    assert_eq!(
        infer_with(None, small(|l| l.max_flows = 1), &two).expect_err("flows"),
        InferError::TooManyFlows { limit: 1 }
    );
    assert_eq!(
        infer_with(None, small(|l| l.max_operations = 1), &two).expect_err("operations"),
        InferError::TooManyOperations { limit: 1 }
    );
    let bodies = [x("POST", "/a").json(r#"{"a":1}"#)];
    assert_eq!(
        infer_with(None, small(|l| l.max_body_bytes = 6), &bodies).expect_err("bodies"),
        InferError::TooMuchBody { limit: 6 }
    );
    let wide = [x("GET", "/w?a=1&b=2&c=3")];
    assert_eq!(
        infer_with(None, small(|l| l.max_parameters = 2), &wide).expect_err("parameters"),
        InferError::TooManyParameters { limit: 2 }
    );
    // Top-level fields of a request body count as parameters.
    let fields = [x("POST", "/f?a=1").json(r#"{"b":1,"c":2}"#)];
    assert_eq!(
        infer_with(None, small(|l| l.max_parameters = 2), &fields).expect_err("fields"),
        InferError::TooManyParameters { limit: 2 }
    );
    let inferred = infer_with(None, small(|l| l.max_document = 64), &two).expect("infers");
    assert_eq!(
        inferred.to_json().expect_err("document"),
        InferError::DocumentTooLarge { limit: 64 }
    );
}

/// A response with very many keys is refused while it is read: the fold
/// stops at the key that passes the limit, having made no more than the
/// limit allows.
#[test]
fn a_wide_body_is_charged_key_by_key_as_it_is_read() {
    let keys = 20_000;
    let mut body = String::from("{");
    for i in 0..keys {
        if i > 0 {
            body.push(',');
        }
        // Letters only: a name with five digits in a row is a variable key.
        let mut name = String::from("f_");
        let mut n = i;
        loop {
            name.push(char::from(b'a' + u8::try_from(n % 26).expect("letter")));
            n /= 26;
            if n == 0 {
                break;
            }
        }
        body.push_str(&format!("\"{name}\":{i}"));
    }
    body.push('}');
    let limit = 64 * schema::NODE_COST as u64 + OP_COST as u64 * 2;
    let limits = Limits {
        max_bytes: limit,
        ..Limits::DEFAULT
    };
    let mut inferrer = Inferrer::new(None, limits, RULES);
    let refused =
        feed(&mut inferrer, &[x("GET", "/wide").answer(200, &body)]).expect_err("refused");
    assert_eq!(refused, InferError::TooLarge { limit });
    assert!(inferrer.budget.bytes() <= limit);
    let made: usize = inferrer
        .ops
        .values()
        .flat_map(|op| op.responses.values())
        .flat_map(|r| r.media.values().flatten())
        .map(|n| n.props.len())
        .sum();
    // Each property was charged at least a node before it was made.
    assert!(
        made as u64 * schema::NODE_COST as u64 <= limit && made < keys,
        "{made} properties were made under a limit of {limit} bytes"
    );
    // The same body under the default limits is described whole.
    let whole = infer(&[x("GET", "/wide").answer(200, &body)]);
    let (_, doc) = document(&whole);
    let props = &doc["paths"]["/wide"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
        ["properties"];
    assert_eq!(props.as_object().map(serde_json::Map::len), Some(keys));
}

/// A limit is passed in every order of a capture or in none: nothing is
/// evicted, so the totals are those of the whole capture.
#[test]
fn a_limit_is_passed_in_every_order_or_in_none() {
    let flows = orders();
    let need = infer(&flows).bytes();
    for (max_bytes, fits) in [(need, true), (need - 1, false)] {
        let limits = Limits {
            max_bytes,
            ..Limits::DEFAULT
        };
        for order in permutations(&flows) {
            assert_eq!(
                infer_with(None, limits, &order).is_ok(),
                fits,
                "max_bytes {max_bytes}"
            );
        }
    }
}

#[test]
fn text_values_join_to_the_narrowest_type() {
    use Scalar::{Boolean, Integer, Number, String};
    assert_eq!(Scalar::of("42"), Integer);
    assert_eq!(Scalar::of("-0"), Integer);
    assert_eq!(Scalar::of("007"), String);
    assert_eq!(Scalar::of("1.25"), Number);
    assert_eq!(Scalar::of("1."), String);
    assert_eq!(Scalar::of("true"), Boolean);
    assert_eq!(Scalar::of(""), String);
    assert_eq!(Scalar::of("1234567890123456789"), String);
    assert_eq!(Integer.join(Number), Number);
    assert_eq!(Integer.join(Boolean), String);
    assert_eq!(Number.join(Number), Number);
}

// ---- Secrets in what is not an example (review th-5saxbb) -----------------------

/// `text`, for the `'static` fields of [`X`].
fn leak(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}

/// The three secrets the review names: its GitHub token, a JWT, a `Bearer`
/// credential. Each is `(as written in a path or a name, its tell-tale)`.
/// The token and the credential are letters only, so `shape` keeps them as
/// literal text (a value with digits it already writes as a variable).
const SECRETS: [(&str, &str); 3] = [
    (
        "ghp_abcdefghijklmnopqrstuvwxyzabcdef",
        "abcdefghijklmnopqrstuvwxyzabcdef",
    ),
    (
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbm4ifQ.c2lnbmF0dXJlLXZhbHVl",
        "c2lnbmF0dXJlLXZhbHVl",
    ),
    ("Bearer Zqwmxkpvrtlnhbcd", "Zqwmxkpvrtlnhbcd"),
];

/// Flows that put `secret` in every place a flow's text reaches the
/// document: a path segment, a query, header, cookie and form name, a JSON
/// key of a request and of a response (top level and nested), a request
/// and a response media type, and a session label.
fn secret_everywhere(secret: &str) -> Vec<X> {
    let encoded = secret.replace(' ', "%20");
    let form = secret.replace(' ', "+");
    let raw_media = leak(format!("application/{secret}"));
    // The store keeps a response's media type in lower case.
    let media = leak(format!("application/{}", secret.to_ascii_lowercase()));
    // A header or cookie name cannot hold a space: a `Bearer` credential
    // cannot be one, so that flow carries none there.
    let (header, cookie) = if secret.contains(' ') {
        ("x-plain", "plain=v; theme=dark")
    } else {
        (
            leak(format!("x-{secret}")),
            leak(format!("{secret}=v; theme=dark")),
        )
    };
    let key = leak(format!(r#"{{"{secret}":1,"a":{{"{secret}":true}}}}"#));
    vec![
        // The review's capture: path, query name, JSON key, response type.
        x("POST", leak(format!("/{encoded}?{encoded}=1")))
            .json(key)
            .answer_as(200, media, key)
            .session(leak(secret.to_owned())),
        x("POST", "/forms").body(
            "application/x-www-form-urlencoded",
            leak(format!("{form}=1&plain=2")),
        ),
        x("PUT", "/blobs").body(raw_media, "raw"),
        x("GET", leak(format!("/items/{encoded}/x")))
            .header(header, "1")
            .header("cookie", cookie)
            .answer(200, key),
    ]
}

#[test]
fn a_secret_in_a_path_name_key_media_type_or_session_never_reaches_the_document() {
    for (secret, tell) in SECRETS {
        let inferred = infer(&secret_everywhere(secret));
        let (text, doc) = document(&inferred);
        let decoded = doc.to_string();
        for (what, written) in [
            ("document", text.as_str()),
            ("decoded", decoded.as_str()),
            ("operations", &format!("{:?}", inferred.operations())),
        ] {
            assert!(
                !written.contains(tell),
                "{secret}: the {what} holds it: {written}"
            );
        }
        assert!(
            doc["paths"]["/blobs"]["put"]["requestBody"]["content"]
                .get(REDACTED_MEDIA)
                .is_some(),
            "{secret}: {doc:#}"
        );
        assert_reads_back(&inferred);
        // `shape` already writes a JWT as a variable (`/{id}`, a key in
        // `additionalProperties`), and its lower-case spelling is not one.
        if secret.starts_with("eyJ") {
            continue;
        }
        // Each place is kept, shown as the module says.
        let paths = doc["paths"].as_object().expect("paths");
        assert!(paths.contains_key("/{secret}"), "{secret}: {paths:?}");
        assert!(
            paths.contains_key("/items/{secret}/x"),
            "{secret}: {paths:?}"
        );
        let post = &doc["paths"]["/{secret}"]["post"];
        assert!(
            post["parameters"]
                .as_array()
                .expect("parameters")
                .iter()
                .any(|p| p["name"] == MASK && p["in"] == "query"),
            "{secret}: {post:#}"
        );
        let request = &post["requestBody"]["content"]["application/json"]["schema"];
        assert_eq!(
            request["properties"][MASK]["type"], "integer",
            "{request:#}"
        );
        assert_eq!(
            request["properties"]["a"]["properties"][MASK]["type"],
            "boolean"
        );
        assert!(
            post["responses"]["200"]["content"]
                .as_object()
                .expect("content")
                .contains_key(REDACTED_MEDIA),
            "{post:#}"
        );
        assert_eq!(post["x-teapot"]["sessions"], serde_json::json!([MASK]));
        let form = &doc["paths"]["/forms"]["post"]["requestBody"]["content"]["application/x-www-form-urlencoded"]
            ["schema"]["properties"];
        assert!(
            form.get(MASK).is_some() && form.get("plain").is_some(),
            "{form:#}"
        );
    }
}

#[test]
fn a_host_that_holds_a_secret_is_never_written() {
    let host = "ghp_abcdefghijklmnopqrstuvwxyzabcdef.example.test";
    let tell = "abcdefghijklmnopqrstuvwxyzabcdef";
    let mut flow = x("GET", "/a");
    flow.host = host;
    for named in [None, Some(host)] {
        let inferred = infer_with(named, Limits::DEFAULT, &[flow.clone()]).expect("infers");
        assert_eq!(inferred.host(), None);
        assert_eq!(inferred.flows(), 1);
        let (text, doc) = document(&inferred);
        assert!(!text.contains(tell), "{text}");
        assert_eq!(doc["info"]["title"], "Observed API");
        assert!(doc.get("servers").is_none(), "{text}");
        assert!(doc["paths"]["/a"]["get"].get("servers").is_none(), "{text}");
        let ops = inferred.operations();
        assert_eq!(ops[0].origin, None);
        assert!(!format!("{ops:?}").contains(tell));
        assert_reads_back(&inferred);
    }
    // Nor in the error that names the hosts.
    let refused = infer_with(None, Limits::DEFAULT, &[flow, x("GET", "/b")]).expect_err("two");
    assert!(!refused.to_string().contains(tell), "{refused}");
    assert_eq!(
        refused,
        InferError::SeveralHosts {
            first: "api.example.test".to_owned(),
            second: MASK.to_owned(),
        }
    );
}

#[test]
fn the_gate_refuses_a_document_with_a_secret_in_any_string() {
    let wire = wire::Wire::new(secret);
    let max = Limits::DEFAULT.max_document;
    for (secret, tell) in SECRETS {
        for value in [
            serde_json::json!({ "key": secret }),
            serde_json::json!({ secret: 1 }),
            serde_json::json!(["fine", format!("built from {secret}")]),
        ] {
            let refused = openapi::write_value(&value, max, wire).expect_err("refused");
            assert_eq!(refused, InferError::Internal(openapi::WITHHELD.to_owned()));
            assert!(!refused.to_string().contains(tell));
        }
    }
    // A string split by escapes is judged whole.
    let split = serde_json::json!({ "k": "Bearer\tZq7Wm2Xk9Pv4Rt8Ln3Hb\n" });
    assert!(openapi::write_value(&split, max, wire).is_err());
    let fine = serde_json::json!({ "token": MASK, "path": "/v1/{secret}", "n": 3 });
    assert!(openapi::write_value(&fine, max, wire).is_ok());
}

// ---- Bodies not read whole (review th-1fguk3) ------------------------------------

#[test]
fn a_form_or_multipart_body_not_read_whole_is_counted_not_described() {
    let multipart = "--b\r\ncontent-disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b--\r\n";
    let inferred = infer(&[
        x("POST", "/f")
            .body("application/x-www-form-urlencoded", "a=1")
            .cut(),
        x("POST", "/m")
            .body("multipart/form-data; boundary=b", multipart)
            .cut(),
        x("POST", "/whole").body("application/x-www-form-urlencoded", "b=2"),
    ]);
    assert_eq!(inferred.skipped().bodies, 2);
    let (text, doc) = document(&inferred);
    for path in ["/f", "/m"] {
        let op = &doc["paths"][path]["post"];
        assert!(op.get("requestBody").is_none(), "{path}: {text}");
        assert!(op.get("parameters").is_none(), "{path}: {text}");
    }
    assert_eq!(
        doc["paths"]["/whole"]["post"]["requestBody"]["content"]["application/x-www-form-urlencoded"]
            ["schema"]["properties"]["b"]["example"],
        2
    );
    assert_reads_back(&inferred);
}

// ---- What names and bodies are (bn-3907) ------------------------------------------

/// The names of `path`'s operation at `location`.
fn names_at(inferred: &Inferred, path: &str, location: DocLocation) -> Vec<Name> {
    let observed = inferred.observed();
    let op = observed
        .iter()
        .find(|o| o.operation.template == path)
        .unwrap_or_else(|| panic!("{path}"));
    op.names
        .iter()
        .filter(|(l, _)| *l == location)
        .map(|(_, n)| n.clone())
        .collect()
}

#[test]
fn names_are_what_the_step_that_made_them_decided_not_what_they_spell() {
    let token = SECRETS[0].0;
    let pairs = leak(format!(
        "debug%7Bmode%7D=1&%5BREDACTED%5D=2&%7Bid%7D=3&12345=4&{token}=5&%7Bsecret%7D=6"
    ));
    let key = leak(format!(
        r#"{{"debug{{mode}}":1,"[REDACTED]":2,"{{id}}":3,"{token}":4,"{{secret}}":5}}"#
    ));
    let inferred = infer(&[
        x("GET", leak(format!("/items?{pairs}"))),
        x("POST", "/forms").body("application/x-www-form-urlencoded", pairs),
        x("POST", "/json").json(key),
    ]);
    let literal = |s: &str| Name::Literal(s.to_owned());
    let literals = [
        literal("[REDACTED]"),
        literal("debug{mode}"),
        literal("{id}"),
        literal("{secret}"),
    ];
    let pair_names: Vec<Name> = literals
        .iter()
        .cloned()
        .chain([Name::Variable, Name::Withheld])
        .collect();
    assert_eq!(
        names_at(&inferred, "/items", DocLocation::Query),
        pair_names
    );
    assert_eq!(names_at(&inferred, "/forms", DocLocation::Body), pair_names);
    // A variable key is no property: its values fold under
    // `additionalProperties`.
    let json_names: Vec<Name> = literals.iter().cloned().chain([Name::Withheld]).collect();
    assert_eq!(names_at(&inferred, "/json", DocLocation::Body), json_names);
    // The written names are what they were: a literal and a withheld name
    // spelled alike are one, and the secret is never written.
    let observed = inferred.observed();
    let items = observed
        .iter()
        .find(|o| o.operation.template == "/items")
        .expect("items");
    let written: Vec<&str> = items
        .operation
        .params
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(written, ["[REDACTED]", "debug{mode}", "{id}", "{secret}"]);
    let (text, _) = document(&inferred);
    assert!(!text.contains(SECRETS[0].1), "{text}");
    assert_eq!(
        inferred.operations(),
        observed
            .into_iter()
            .map(|o| o.operation)
            .collect::<Vec<_>>()
    );
}

#[test]
fn whether_a_request_body_was_read_is_kept_for_each_operation() {
    let big = leak(format!(r#"{{"a":"{}"}}"#, "x".repeat(MAX_BODY)));
    let inferred = infer(&[
        x("POST", "/absent"),
        x("POST", "/read").json(r#"{"a":1}"#),
        x("POST", "/cut-json").json(r#"{"a":1}"#).cut(),
        x("POST", "/big-json").json(big),
        x("POST", "/invalid-json").json(r#"{"a":"#),
        x("POST", "/cut-form")
            .body("application/x-www-form-urlencoded", "a=1")
            .cut(),
        x("POST", "/text").body("text/plain", "a"),
        x("POST", "/mixed").json(r#"{"a":1}"#),
        x("POST", "/mixed").json(r#"{"b":1}"#).cut(),
    ]);
    let bodies: Vec<(String, RequestBody)> = inferred
        .observed()
        .into_iter()
        .map(|o| (o.operation.template, o.body))
        .collect();
    let cut = RequestBody::NotRead(NotRead::Cut);
    assert_eq!(
        bodies,
        [
            ("/absent".to_owned(), RequestBody::Absent),
            ("/big-json".to_owned(), cut),
            ("/cut-form".to_owned(), cut),
            ("/cut-json".to_owned(), cut),
            (
                "/invalid-json".to_owned(),
                RequestBody::NotRead(NotRead::Invalid)
            ),
            ("/mixed".to_owned(), cut),
            ("/read".to_owned(), RequestBody::Read),
            ("/text".to_owned(), RequestBody::NotRead(NotRead::Media)),
        ]
    );
    // The bodies read still give their fields.
    assert_eq!(
        names_at(&inferred, "/mixed", DocLocation::Body),
        [Name::Literal("a".to_owned())]
    );
}

/// bn-13a6o: the flows kept to show something are the first ones, whatever
/// the order they come in.
#[test]
fn evidence_is_the_first_flows_in_any_order() {
    let kept = |ids: &[u64]| {
        let mut evidence = Evidence::default();
        for id in ids {
            evidence.add(Some(FlowId(*id)));
        }
        evidence.add(None);
        evidence.flows().iter().map(|f| f.0).collect::<Vec<_>>()
    };
    assert_eq!(kept(&[]), Vec::<u64>::new());
    assert_eq!(kept(&[3, 1, 3, 2]), [1, 2, 3]);
    let first: Vec<u64> = (1..=MAX_EVIDENCE as u64).collect();
    let up: Vec<u64> = (1..=20).collect();
    let down: Vec<u64> = (1..=20).rev().collect();
    assert_eq!(kept(&up), first);
    assert_eq!(kept(&down), first);
}
