//! Tests of the recording mark, the step selection and the builder.

use std::path::Path;

use teapot_core::flow::{
    Body as FlowBody, Destination, Headers, HttpVersion, Request, RequestLine, Response,
    StatusLine, Timing, WireBytes,
};
use teapot_core::session::Secret;
use teapot_store::macros::{parse, to_file_text};

use super::*;

/// A fixed instant: the builder only compares times.
const T0: OffsetDateTime = time::macros::datetime!(2026-11-21 10:00:00 UTC);

fn recording(name: &str) -> Recording {
    Recording {
        name: name.to_owned(),
        session: None,
        keep_literals: false,
        after_flow: 7,
        started_at: T0,
    }
}

#[test]
fn one_recording_at_a_time() {
    let r = Recorder::default();
    assert!(r.current().is_none());
    assert!(r.status().is_none());
    r.start(recording("a")).expect("first starts");
    let running = r.start(recording("b")).expect_err("second is refused");
    assert_eq!(running.name, "a");
    assert_eq!(r.status().map(|s| s.name), Some("a".to_owned()));
    assert!(!r.end(&recording("b")), "ending another leaves it");
    assert!(r.end(&recording("a")));
    assert!(r.current().is_none());
    r.start(recording("b")).expect("free again");
}

// ---- The bounds of a recording ------------------------------------------------------

/// `n` flow ids from 8, each started `step` seconds after the one before.
fn timed(n: u64, step: i64) -> Vec<(u64, OffsetDateTime)> {
    (0..n)
        .map(|i| {
            let offset = i64::try_from(i).expect("small") * step;
            (8 + i, T0 + time::Duration::seconds(offset))
        })
        .collect()
}

#[test]
fn the_thousand_and_first_flow_ends_a_recording_and_the_rest_are_counted() {
    use teapot_api::commands::macros_record::MAX_RECORD_FLOWS;
    let max = u64::try_from(MAX_RECORD_FLOWS).expect("small");
    assert_eq!(max, 1000);

    // Exactly the bound: all are taken, no cut.
    let (kept, ended) = cut(timed(max, 0), max, &recording("a"));
    assert_eq!(kept.len(), MAX_RECORD_FLOWS);
    assert_eq!(ended, None);

    // 1,500 flows after the mark, the first 1,001 read: 1,000 taken, the
    // 500 left out are counted and the reason given.
    let (kept, ended) = cut(timed(max + 1, 0), 1500, &recording("a"));
    assert_eq!(kept.len(), MAX_RECORD_FLOWS);
    assert_eq!(kept.first(), Some(&8));
    assert_eq!(kept.last(), Some(&(8 + max - 1)));
    assert_eq!(
        ended,
        Some(Cut {
            reason: CutReason::MaxFlows,
            left_out: 500
        })
    );
    assert_eq!(CutReason::MaxFlows.as_str(), "max-flows");
}

#[test]
fn a_flow_an_hour_after_the_mark_ends_a_recording_and_the_rest_are_counted() {
    use teapot_api::commands::macros_record::RECORD_TIME_LIMIT_SECS;
    let limit = i64::from(RECORD_TIME_LIMIT_SECS);
    assert_eq!(limit, 3600);

    // One flow every 15 minutes: at 0, 15, 30, 45 minutes taken; the one at
    // 60 minutes is at the bound, so it and the two after are left out.
    let rows = timed(7, 900);
    let (kept, ended) = cut(rows, 7, &recording("a"));
    assert_eq!(kept, [8, 9, 10, 11]);
    assert_eq!(
        ended,
        Some(Cut {
            reason: CutReason::TimeLimit,
            left_out: 3
        })
    );
    assert_eq!(CutReason::TimeLimit.as_str(), "time-limit");

    // A second before the bound is still in.
    let rows = vec![(8, T0), (9, T0 + time::Duration::seconds(limit - 1))];
    assert_eq!(cut(rows, 2, &recording("a")), (vec![8, 9], None));

    // A late flow ends the recording even when an earlier-started one follows
    // it by id: nothing after the end is taken, and every one is counted.
    let rows = vec![
        (8, T0),
        (9, T0 + time::Duration::seconds(limit)),
        (10, T0 + time::Duration::seconds(5)),
    ];
    let (kept, ended) = cut(rows, 3, &recording("a"));
    assert_eq!(kept, [8]);
    assert_eq!(ended.map(|c| c.left_out), Some(2));
}

// ---- Flows ------------------------------------------------------------------------

const PORT: u16 = 8080;

fn destination() -> Destination {
    Destination {
        scheme: Scheme::Http,
        host: "127.0.0.1".to_owned(),
        port: PORT,
    }
}

fn headers(pairs: &[(&str, &str)]) -> Headers {
    pairs.iter().map(|(n, v)| (*n, v.as_bytes())).collect()
}

fn request(method: &str, target: &str, pairs: &[(&str, &str)], body: &[u8]) -> Request {
    Request {
        line: Some(RequestLine {
            method: method.into(),
            target: target.into(),
            version: HttpVersion::Http11,
        }),
        headers: headers(pairs),
        body: (!body.is_empty()).then(|| FlowBody::complete_bytes(body.to_vec())),
        trailers: None,
        raw_head: WireBytes::from(""),
        anomalies: Vec::new(),
        timing: Timing::starting(T0),
    }
}

fn response(pairs: &[(&str, &str)], body: &[u8]) -> Response {
    Response {
        line: Some(StatusLine {
            version: HttpVersion::Http11,
            status: 200,
            reason: "OK".into(),
        }),
        headers: headers(pairs),
        body: Some(FlowBody::complete_bytes(body.to_vec())),
        trailers: None,
        raw_head: WireBytes::from(""),
        anomalies: Vec::new(),
        timing: Timing::starting(T0),
    }
}

struct Spec<'a> {
    method: &'a str,
    target: &'a str,
    headers: Vec<(&'a str, &'a str)>,
    body: Vec<u8>,
    reply_headers: Vec<(&'a str, &'a str)>,
    reply: Vec<u8>,
}

fn spec<'a>(method: &'a str, target: &'a str) -> Spec<'a> {
    Spec {
        method,
        target,
        headers: vec![("Host", "127.0.0.1:8080"), ("User-Agent", "test")],
        body: Vec::new(),
        reply_headers: vec![("Content-Type", "text/html")],
        reply: Vec::new(),
    }
}

impl<'a> Spec<'a> {
    fn header(mut self, name: &'a str, value: &'a str) -> Self {
        self.headers.push((name, value));
        self
    }

    fn body(mut self, body: &str) -> Self {
        self.body = body.as_bytes().to_vec();
        self
    }

    fn reply_header(mut self, name: &'a str, value: &'a str) -> Self {
        self.reply_headers.push((name, value));
        self
    }

    fn reply(mut self, body: &str) -> Self {
        self.reply = body.as_bytes().to_vec();
        self
    }

    fn flow(self, id: u64) -> StepFlow {
        StepFlow {
            id,
            destination: destination(),
            http_version: None,
            request: request(self.method, self.target, &self.headers, &self.body),
            request_body: self.body,
            request_body_whole: true,
            request_body_decoded: false,
            response: response(&self.reply_headers, &self.reply),
            response_body: self.reply,
        }
    }
}

fn opts(rules: &Redactor) -> BuildOptions<'_> {
    BuildOptions {
        session: None,
        keep_literals: false,
        rules,
    }
}

fn session_view(name: &str) -> SessionView {
    SessionView {
        name: name.to_owned(),
        jar: Jar::new(),
        headers: Vec::new(),
        secrets: Vec::new(),
        now: T0,
    }
}

/// The file text of `built`, which must load back.
fn file_text(built: &Built) -> String {
    let text = to_file_text(&built.mac).expect("serialises");
    parse(
        &built.mac.name,
        Path::new("/x.toml"),
        &text,
        &Redactor::standard(),
    )
    .expect("the file loads back");
    text
}

const NONCE: &str = "n7Qx2LkP9vWmR4sT8yZb3cDf";
const CART: &str = "cart-5e8a1f9c3b7d2e64";

/// A page with a nonce, a POST that sends it and answers a cart ID, a POST
/// that sends the cart ID.
fn checkout() -> Vec<StepFlow> {
    let page = format!(
        "<html><body><form method=\"post\" action=\"/cart\"><input type=\"hidden\" name=\"nonce\" value=\"{NONCE}\"><input name=\"item\" value=\"teapot\"></form></body></html>"
    );
    let cart_reply = format!("{{\"cart\":\"{CART}\",\"items\":1}}");
    let confirm = format!("{{\"cart\":\"{CART}\",\"qty\":2}}");
    vec![
        spec("GET", "/checkout").reply(&page).flow(11),
        spec("POST", "/cart")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(&format!("nonce={NONCE}&item=teapot"))
            .reply_header("Content-Type", "application/json")
            .reply(&cart_reply)
            .flow(12),
        spec("POST", "/confirm")
            .header("Content-Type", "application/json")
            .body(&confirm)
            .reply_header("Content-Type", "application/json")
            .reply("{\"order\":2001}")
            .flow(14),
    ]
}

#[test]
fn explained_values_become_variables_and_leave_the_file() {
    let rules = Redactor::standard();
    let built = build("checkout", &checkout(), opts(&rules)).expect("builds");
    assert_eq!(built.mac.steps.len(), 3);
    assert_eq!(built.flows, [11, 12, 14]);
    assert_eq!(built.mac.state_changing_steps(), [2, 3]);
    assert!(built.new_secrets.is_empty(), "{:?}", built.notes);
    assert!(
        built.rules.iter().any(|r| r.contains("nonce")),
        "{:?}",
        built.rules
    );
    let text = file_text(&built);
    assert!(!text.contains(NONCE), "{text}");
    assert!(!text.contains(CART), "{text}");
    assert!(!text.contains("Host"), "hop headers are not copied: {text}");
    assert!(text.contains("http://127.0.0.1:8080/cart"), "{text}");
    // The same flows give the same file.
    let again = build("checkout", &checkout(), opts(&rules)).expect("builds");
    assert_eq!(file_text(&again), text);
}

#[test]
fn recorded_protocol_is_preserved_in_the_macro_step() {
    let rules = Redactor::standard();
    let mut flows = checkout();
    flows[0].http_version = Some(FlowHttpVersion::Http2);
    let built = build("checkout", &flows, opts(&rules)).expect("builds");
    assert_eq!(
        built.mac.steps[0].request.http_version,
        Some(FlowHttpVersion::Http2)
    );
    assert!(file_text(&built).contains("http_version = \"HTTP/2\""));
}

#[test]
fn credentials_without_a_session_block_and_say_where_not_what() {
    let rules = Redactor::standard();
    let mut flows = checkout();
    flows[1] = spec("POST", "/cart")
        .header("Cookie", "sid=MARKERsid0123456789abcdef")
        .header("Authorization", "Bearer MARKERbearer0123456789abcdef")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(&format!("nonce={NONCE}&password=MARKERpass0123456789"))
        .reply("{}")
        .flow(12);
    let error = build("checkout", &flows, opts(&rules)).expect_err("needs a session");
    let text = error.to_string();
    assert!(matches!(error, BuildError::NeedsSession(_)), "{text}");
    assert!(!text.contains("MARKER"), "{text}");
    for place in ["cookie sid", "header authorization", "form password"] {
        assert!(text.contains(place), "{place}: {text}");
    }
    // --keep-literals never lets a credential through.
    let keep = BuildOptions {
        keep_literals: true,
        ..opts(&rules)
    };
    let error = build("checkout", &flows, keep).expect_err("still blocked");
    assert!(matches!(error, BuildError::NeedsSession(_)));
}

#[test]
fn with_a_session_credentials_become_references_and_secrets() {
    let rules = Redactor::standard();
    let mut flows = checkout();
    flows[1] = spec("POST", "/cart")
        .header("Cookie", "sid=MARKERsid0123456789abcdef; theme=dark")
        .header("Authorization", "Bearer MARKERbearer0123456789abcdef")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(&format!("nonce={NONCE}&password=MARKERpass0123456789"))
        .reply("{}")
        .flow(12);
    let session = session_view("alice");
    let built = build(
        "checkout",
        &flows,
        BuildOptions {
            session: Some(&session),
            ..opts(&rules)
        },
    )
    .expect("builds");
    let text = file_text(&built);
    assert!(!text.contains("MARKER"), "{text}");
    assert!(text.contains("{{session.cookie.sid}}"), "{text}");
    assert!(text.contains("{{secret:alice.authorization}}"), "{text}");
    assert!(text.contains("{{secret:alice.password}}"), "{text}");
    let cookies: Vec<&str> = built.new_cookies.iter().map(|c| c.name.as_str()).collect();
    assert!(cookies.contains(&"sid"), "{cookies:?}");
    let secrets: Vec<&str> = built.new_secrets.iter().map(|s| s.name.as_str()).collect();
    assert!(secrets.contains(&"password"), "{secrets:?}");
    assert!(secrets.contains(&"authorization"), "{secrets:?}");
    assert_eq!(
        built.origins,
        [(Scheme::Http, "127.0.0.1".to_owned(), PORT)]
    );
    // Debug output never holds a value.
    let debug = format!("{:?} {:?}", built.new_secrets, built.new_cookies);
    assert!(!debug.contains("MARKER"), "{debug}");
    for note in &built.notes {
        assert!(!format!("{note:?}").contains("MARKER"));
    }
    // A secret the session holds with the same value is reused, not stored.
    let mut held = session_view("alice");
    held.secrets
        .push(("password".to_owned(), Secret::new("MARKERpass0123456789")));
    let again = build(
        "checkout",
        &flows,
        BuildOptions {
            session: Some(&held),
            ..opts(&rules)
        },
    )
    .expect("builds");
    assert!(
        !again.new_secrets.iter().any(|s| s.name == "password"),
        "{:?}",
        again.new_secrets
    );
    // One with another value gets the next name.
    let mut other = session_view("alice");
    other.secrets.push((
        "password".to_owned(),
        Secret::new("something-else-entirely"),
    ));
    let next = build(
        "checkout",
        &flows,
        BuildOptions {
            session: Some(&other),
            ..opts(&rules)
        },
    )
    .expect("builds");
    assert!(next.new_secrets.iter().any(|s| s.name == "password-2"));
}

#[test]
fn a_repeated_secret_field_gets_one_substitution_per_occurrence() {
    // bn-3pn5: `form:password` sets the first `password` and drops the
    // second, so each occurrence is written `form#<n>:password`, and the
    // second value goes out encoded, not as written in place.
    let rules = Redactor::standard();
    let mut flows = checkout();
    flows[1] = spec("POST", "/cart")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(&format!(
            "nonce={NONCE}&password=MARKERpass0123456789&password=MARKER%26pass%2B9%25x+y"
        ))
        .reply("{}")
        .flow(12);
    let session = session_view("alice");
    let built = build(
        "checkout",
        &flows,
        BuildOptions {
            session: Some(&session),
            ..opts(&rules)
        },
    )
    .expect("builds");
    let text = file_text(&built);
    assert!(!text.contains("MARKER"), "{text}");
    let at: Vec<&str> = built.mac.steps[1]
        .substitute
        .iter()
        .map(|s| s.at.as_str())
        .filter(|a| a.contains("password"))
        .collect();
    assert_eq!(at, ["form#1:password", "form#2:password"], "{text}");
    let secrets: Vec<(&str, &str)> = built
        .new_secrets
        .iter()
        .map(|s| (s.name.as_str(), s.value.expose_secret()))
        .collect();
    assert!(
        secrets.contains(&("password-2", "MARKER&pass+9%x y")),
        "{secrets:?}"
    );
}

#[test]
fn a_json_body_that_repeats_a_key_is_refused() {
    // Review cr-21i0w9 (bn-3pn5): only the last `password` is read, so the
    // first would reach the file unchecked.
    let rules = Redactor::standard();
    let mut flows = checkout();
    flows[1] = spec("POST", "/cart")
        .header("Content-Type", "application/json")
        .body(r#"{"nonce":"x","password":"MARKERfirst0123456","password":"MARKERsecond0123456"}"#)
        .reply("{}")
        .flow(12);
    let session = session_view("alice");
    let got = build(
        "checkout",
        &flows,
        BuildOptions {
            session: Some(&session),
            ..opts(&rules)
        },
    );
    assert!(
        matches!(got, Err(BuildError::DuplicateJsonKey { step: 2, flow: 12 })),
        "{:?}",
        got.map(|b| b.mac)
    );
    // Review cr-21i0w9 round 2: the same bytes sent as a form are a form
    // (one pair with no `=`), recorded as before; with no type, the gate
    // sniffs JSON and refuses, as for a JSON type.
    flows[1] = spec("POST", "/cart")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(r#"{"a":1,"a":2}"#)
        .reply("{}")
        .flow(12);
    let form = build(
        "checkout",
        &flows,
        BuildOptions {
            session: Some(&session),
            ..opts(&rules)
        },
    );
    assert!(form.is_ok(), "{:?}", form.map(|b| b.mac));
    flows[1] = spec("POST", "/cart")
        .body(r#"{"a":1,"a":2}"#)
        .reply("{}")
        .flow(12);
    let untyped = build(
        "checkout",
        &flows,
        BuildOptions {
            session: Some(&session),
            ..opts(&rules)
        },
    );
    assert!(
        matches!(
            untyped,
            Err(BuildError::DuplicateJsonKey { step: 2, flow: 12 })
        ),
        "{:?}",
        untyped.map(|b| b.mac)
    );
    // The same key in two objects is no repeat.
    flows[1] = spec("POST", "/cart")
        .header("Content-Type", "application/json")
        .body(r#"{"a":{"k":1},"b":{"k":2}}"#)
        .reply("{}")
        .flow(12);
    let control = build(
        "checkout",
        &flows,
        BuildOptions {
            session: Some(&session),
            ..opts(&rules)
        },
    );
    assert!(control.is_ok(), "{:?}", control.map(|b| b.mac));
}

const TOKEN_B: &str = "MARKERckt7Hq2Lm9Xw4Rz8Tb3";
const ODD_TOKEN: &str = "MARKERodd5Jd8Kp2Wq7Ns4Vc";

/// A basket answer issuing two tokens, then a confirm sending them in
/// request headers `core::shape` does not list, with a constant header too.
fn custom_header_checkout() -> Vec<StepFlow> {
    let basket = format!("{{\"checkout_token\":\"{TOKEN_B}\",\"odd\":\"{ODD_TOKEN}\"}}");
    vec![
        spec("POST", "/basket")
            .header("Content-Type", "application/json")
            .body("{\"item\":\"teapot\"}")
            .reply_header("Content-Type", "application/json")
            .reply(&basket)
            .flow(21),
        spec("POST", "/confirm")
            .header("Content-Type", "application/json")
            .header("X-Checkout-Token", TOKEN_B)
            .header("X-Odd!#$%&'*+.^_`|~9", ODD_TOKEN)
            .header("X-Client-Build", "build-20261121-a7f3")
            .body("{\"ok\":1}")
            .reply_header("Content-Type", "application/json")
            .reply("{\"status\":\"placed\"}")
            .flow(22),
    ]
}

#[test]
fn a_token_in_a_custom_request_header_becomes_a_variable_in_that_header_not_a_secret() {
    let rules = Redactor::standard();
    let session = session_view("alice");
    for session in [None, Some(&session)] {
        let built = build(
            "checkout",
            &custom_header_checkout(),
            BuildOptions {
                session,
                ..opts(&rules)
            },
        )
        .expect("builds: every rotating value has a rule, the constant is no credential");
        assert!(built.new_secrets.is_empty(), "{:?}", built.notes);
        assert!(built.secret_names.is_empty(), "{:?}", built.secret_names);
        assert!(
            built
                .rules
                .iter()
                .any(|r| r.contains("step 1 json_pointer -> step 2 header x-checkout-token")),
            "{:?}",
            built.rules
        );
        let confirm = &built.mac.steps[1].request.headers;
        let value_of = |name: &str| {
            confirm
                .iter()
                .find(|HeaderLine(n, _)| n == name)
                .map_or_else(
                    || panic!("no {name}: {confirm:?}"),
                    |HeaderLine(_, v)| v.as_str().to_owned(),
                )
        };
        assert_eq!(value_of("X-Checkout-Token"), "{{checkout_token}}");
        assert_eq!(value_of("X-Odd!#$%&'*+.^_`|~9"), "{{odd}}");
        // A constant no response issued stays as it was.
        assert_eq!(value_of("X-Client-Build"), "build-20261121-a7f3");
        // A header name of every token byte goes into the file and back.
        let text = file_text(&built);
        assert!(!text.contains("MARKER"), "{text}");
        assert!(!text.contains("{{secret:alice"), "{text}");
        let back = parse("checkout", Path::new("/x.toml"), &text, &rules).expect("loads");
        assert_eq!(back.mac, built.mac);
    }
}

#[test]
fn bounds_are_refused_with_the_flow() {
    let rules = Redactor::standard();
    let none: Vec<StepFlow> = Vec::new();
    assert!(matches!(
        build("x", &none, opts(&rules)),
        Err(BuildError::NoSteps)
    ));
    let many: Vec<StepFlow> = (0..=MAX_STEPS)
        .map(|i| spec("GET", "/").flow(u64::try_from(i).unwrap_or_default() + 1))
        .collect();
    assert!(matches!(
        build("x", &many, opts(&rules)),
        Err(BuildError::TooManySteps(n)) if n == MAX_STEPS + 1
    ));
    let mut big = spec("POST", "/upload").flow(9);
    big.request_body = vec![b'a'; MAX_BODY_BYTES + 1];
    let error = build("x", &[big], opts(&rules)).expect_err("too large");
    assert!(
        matches!(error, BuildError::BodyTooLarge { flow: 9, .. }),
        "{error}"
    );
    let mut cut = spec("POST", "/upload").body("abc").flow(10);
    cut.request_body_whole = false;
    assert!(matches!(
        build("x", &[cut], opts(&rules)),
        Err(BuildError::BodyCut { flow: 10, .. })
    ));
}

#[test]
fn a_binary_body_is_base64_and_a_decoded_body_drops_its_coding() {
    let rules = Redactor::standard();
    let mut binary = spec("POST", "/blob")
        .header("Content-Type", "application/octet-stream")
        .flow(3);
    binary.request_body = vec![0xff, 0x02, 0xfe, 0x01];
    // Before bn-26rd round 8 a binary body was kept as base64. It is no JSON,
    // form or multipart, so it is masked whole and is a literal now.
    assert!(matches!(
        build("blob", &[binary], opts(&rules)),
        Err(BuildError::Literal(_))
    ));
    let mut json = spec("POST", "/j")
        .header("Content-Type", "application/json")
        .flow(5);
    json.request_body = br#"{"a":1}"#.to_vec();
    let built = build("j", &[json], opts(&rules)).expect("builds");
    assert!(built.mac.steps[0].request.body.is_some());
    let mut decoded = spec("POST", "/z")
        .header("Content-Encoding", "gzip")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body("a=1")
        .flow(4);
    decoded.request_body_decoded = true;
    let built = build("z", &[decoded], opts(&rules)).expect("builds");
    assert!(
        !built.mac.steps[0]
            .request
            .headers
            .iter()
            .any(|h| h.0.eq_ignore_ascii_case("content-encoding"))
    );
}

#[test]
fn methods_decide_state_changing() {
    for (method, changes) in [
        ("GET", false),
        ("head", false),
        ("OPTIONS", false),
        ("POST", true),
        ("PUT", true),
        ("DELETE", true),
        ("PATCH", true),
    ] {
        assert_eq!(changes_state(method), changes, "{method}");
    }
}

// ---- Selection ------------------------------------------------------------------------

fn candidate(id: u64) -> Candidate {
    Candidate {
        id,
        origin: "proxy".to_owned(),
        job: false,
        state: "complete".to_owned(),
        error: None,
        noise: NoiseClass::None,
        websocket: false,
    }
}

#[test]
fn columns_alone_drop_noise_and_other_traffic() {
    let base = candidate(1);
    assert_eq!(drop_reason(&base, true), None);
    let cases = [
        (
            Candidate {
                origin: "replay".to_owned(),
                ..candidate(2)
            },
            Some(DropReason::NotBrowser),
            None,
        ),
        (
            Candidate {
                job: true,
                ..candidate(3)
            },
            Some(DropReason::NotBrowser),
            None,
        ),
        (
            Candidate {
                state: "live".to_owned(),
                ..candidate(4)
            },
            Some(DropReason::InFlight),
            Some(DropReason::InFlight),
        ),
        (
            Candidate {
                state: "passthrough".to_owned(),
                ..candidate(5)
            },
            Some(DropReason::Tunnel),
            Some(DropReason::Tunnel),
        ),
        (
            Candidate {
                error: Some("refused (scope): out of scope".to_owned()),
                ..candidate(6)
            },
            Some(DropReason::Refused),
            Some(DropReason::Refused),
        ),
        (
            Candidate {
                noise: NoiseClass::Telemetry,
                ..candidate(7)
            },
            Some(DropReason::Telemetry),
            Some(DropReason::Telemetry),
        ),
        (
            Candidate {
                websocket: true,
                ..candidate(8)
            },
            Some(DropReason::WebSocket),
            Some(DropReason::WebSocket),
        ),
    ];
    for (c, recorded, created) in cases {
        assert_eq!(drop_reason(&c, true), recorded, "{c:?}");
        assert_eq!(drop_reason(&c, false), created, "{c:?}");
    }
}

fn reason(
    method: &str,
    target: &str,
    pairs: &[(&str, &str)],
    reply: Option<&[(&str, &str)]>,
) -> Option<DropReason> {
    let req = request(method, target, pairs, b"");
    let res = reply.map(|r| response(r, b""));
    asset_reason(&req, res.as_ref())
}

#[test]
fn assets_are_told_from_documents_and_api_calls() {
    let asset = Some(DropReason::Asset);
    assert_eq!(reason("GET", "/f/x.woff2", &[], Some(&[])), asset);
    assert_eq!(
        reason("GET", "/x", &[("Sec-Fetch-Dest", "font")], Some(&[])),
        asset
    );
    assert_eq!(
        reason("GET", "/img", &[], Some(&[("Content-Type", "image/png")])),
        asset
    );
    assert_eq!(
        reason("POST", "/r", &[("Sec-Fetch-Dest", "report")], Some(&[])),
        Some(DropReason::Telemetry)
    );
    assert_eq!(
        reason(
            "GET",
            "/checkout",
            &[("Sec-Fetch-Dest", "document")],
            Some(&[("Content-Type", "text/html")])
        ),
        None
    );
    assert_eq!(
        reason(
            "POST",
            "/api/x.js",
            &[],
            Some(&[("Content-Type", "application/javascript")])
        ),
        None,
        "a POST is never an asset"
    );
    assert_eq!(
        reason("GET", "/checkout", &[], None),
        Some(DropReason::NoResponse)
    );
}

#[test]
fn the_tally_counts_and_lists_the_first() {
    let mut tally = Tally::default();
    for id in 1..=30 {
        tally.add(DropReason::Asset, id);
    }
    tally.add(DropReason::Static, 99);
    tally.add_counted(DropReason::NotBrowser, 500, &[7, 8]);
    let dropped = tally.dropped();
    assert_eq!(dropped[0].reason, "static");
    assert_eq!(dropped[1].reason, "asset");
    assert_eq!(dropped[1].count, 30);
    assert_eq!(dropped[1].flows.len(), DROPPED_LISTED);
    assert_eq!(dropped[2].count, 500);
}
