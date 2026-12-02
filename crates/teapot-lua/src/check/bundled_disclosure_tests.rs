//! The bundled passive pack of information disclosure, secrets and transport
//! (`bundled/passive-{disclosure,secrets,transport}.lua`; bn-3cr6) run on
//! built flows: what each check reports and, as much, what it never does.
//!
//! The testbed pages (`teapot_testbed::endpoints::app::passive`) are covered
//! end to end by `teapot-engine`'s `lab/passive_disclosure.rs`; these tests
//! reach what the plain-http testbed cannot (https mixed content), the
//! "does not fire" rules, hostile and large bodies, and the rule that no
//! finding holds a secret's value.
//!
//! The harness is a trimmed copy of `bundled_passive_tests.rs` (its helpers
//! are private to that file, and the sibling pack's bone edits it).

use std::fmt::Write as _;
use std::sync::mpsc;
use std::time::Duration;

use serde_json::Value as Json;
use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Response, StatusLine, Timing, WireBytes,
};

use super::*;
use crate::handoff::{BodyState, FlowSnapshot};
use crate::loader::bundled::ALL;
use crate::loader::{Choice, Planned, ScriptFile, check_setup, commit, prepare};
use crate::ops::{Caller, CompletionFn, JobResult};
use crate::script::{Generation, ScriptId, Source};

/// Hang guard only (rule 11).
const HANG: Duration = Duration::from_secs(30);

/// Answers every operation with nothing: the pack reads the flow only.
struct Quiet;

impl OpRunner for Quiet {
    fn start(&self, _job: JobId, _op: OpId, _request: OpRequest, done: CompletionFn) {
        done(Ok(OpValue::Json(serde_json::json!({}))));
    }

    fn cancel(&self, _job: JobId) {}
}

/// The bundled scripts, loaded as the engine loads them.
fn pack() -> Setup {
    Box::new(|lua: &Lua| {
        check_setup(&[])(lua)?;
        let files: Vec<ScriptFile> = ALL
            .iter()
            .map(|b| {
                ScriptFile::new(
                    ScriptId::new(b.name, Source::Bundled, None),
                    b.text.as_bytes().to_vec(),
                )
            })
            .collect();
        let prepared = prepare(lua, Generation(1), &files, &|| {});
        for (p, f) in prepared.iter().zip(&files) {
            assert!(p.is_ok(), "{}: {p:?}", f.id.name);
        }
        let plan: Vec<Planned> = files
            .iter()
            .map(|f| Planned {
                name: f.id.name.clone(),
                choice: Choice::New,
            })
            .collect();
        commit(lua, Generation(1), &plan).map_err(|e| mlua::Error::runtime(format!("{e:?}")))?;
        Ok(())
    })
}

/// Every check of this pack: id and the script that holds it.
const CHECKS: &[(&str, &str)] = &[
    ("disclosure.server-banner", "passive-disclosure"),
    ("disclosure.x-powered-by", "passive-disclosure"),
    ("disclosure.aspnet-version", "passive-disclosure"),
    ("disclosure.stack-trace", "passive-disclosure"),
    ("disclosure.internal-ip", "passive-disclosure"),
    ("disclosure.source-map", "passive-disclosure"),
    ("disclosure.directory-listing", "passive-disclosure"),
    ("disclosure.secret-aws-access-key", "passive-secrets"),
    ("disclosure.secret-github-token", "passive-secrets"),
    ("disclosure.secret-slack-token", "passive-secrets"),
    ("disclosure.secret-stripe-key", "passive-secrets"),
    ("disclosure.secret-private-key", "passive-secrets"),
    ("transport.mixed-content", "passive-transport"),
    ("transport.form-http", "passive-transport"),
    ("transport.cacheable-auth", "passive-transport"),
];

/// A flow to judge.
struct Case {
    https: bool,
    host: &'static str,
    method: &'static str,
    target: String,
    request: Vec<(&'static str, String)>,
    status: u16,
    response: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

/// A response of `ctype` and `status` with `body`, to `GET /page` over https.
fn reply(ctype: &str, status: u16, body: impl Into<Vec<u8>>) -> Case {
    Case {
        https: true,
        host: "shop.example.com",
        method: "GET",
        target: "/page".to_owned(),
        request: Vec::new(),
        status,
        response: vec![("Content-Type", ctype.to_owned())],
        body: body.into(),
    }
}

fn html(body: &str) -> Case {
    reply("text/html; charset=utf-8", 200, body)
}

fn snapshot(c: &Case) -> FlowSnapshot {
    let timing: Timing = serde_json::from_str(
        r#"{"start":"2026-11-19T10:00:00Z","headers_done":null,"body_done":null}"#,
    )
    .expect("timing");
    let headers = |list: &[(&'static str, String)]| -> Headers {
        let mut h = Headers::default();
        for (n, v) in list {
            h.push(*n, v.as_bytes().to_vec());
        }
        h
    };
    FlowSnapshot {
        flow: Flow {
            http_version: None,
            h2_stream: None,
            id: FlowId(1),
            state: FlowState::Complete,
            origin: Origin::Proxy,
            parent: None,
            provenance: Provenance::Relayed,
            destination: Some(Destination {
                scheme: if c.https { Scheme::Https } else { Scheme::Http },
                host: c.host.to_owned(),
                port: if c.https { 443 } else { 80 },
            }),
            connection: ConnectionFacts::default(),
            request: Request {
                line: Some(RequestLine {
                    method: c.method.into(),
                    target: c.target.as_str().into(),
                    version: HttpVersion::Http11,
                }),
                headers: headers(&c.request),
                body: None,
                trailers: None,
                raw_head: WireBytes::default(),
                anomalies: vec![],
                timing: timing.clone(),
            },
            request_sent: None,
            response: Some(Response {
                line: Some(StatusLine {
                    version: HttpVersion::Http11,
                    status: c.status,
                    reason: "".into(),
                }),
                headers: headers(&c.response),
                body: None,
                trailers: None,
                raw_head: WireBytes::default(),
                anomalies: vec![],
                timing,
            }),
            response_sent: None,
            tunnel: None,
            websocket: None,
            error: None,
            annotations: Annotations::default(),
        },
        request_body: BodyState::None,
        response_body: if c.body.is_empty() {
            BodyState::None
        } else {
            BodyState::Buffered {
                decoded: c.body.clone(),
                raw: None,
            }
        },
        in_scope: true,
    }
}

/// Runs every check of the pack on `case`; the reports by check id (only the
/// checks that reported).
fn judge(case: &Case) -> Vec<(String, Json)> {
    let host = CheckHost::start(Limits::default(), Arc::new(Quiet), pack()).expect("start");
    let flow = Arc::new(snapshot(case));
    let mut out = Vec::new();
    for (n, (check, script)) in CHECKS.iter().enumerate() {
        let (tx, rx) = mpsc::channel::<(JobId, JobResult)>();
        let id = JobId(n as u64 + 1);
        host.submit(Job {
            id,
            kind: JobKind::Passive(Box::new(PassiveCall {
                script: (*script).to_owned(),
                check: (*check).to_owned(),
                flow: Arc::clone(&flow),
                instructions: 1_000_000,
                read_only_commands: Arc::from(Vec::<String>::new()),
            })),
            caller: Caller {
                script: Some((*script).to_owned()),
                depth: 0,
            },
            done: Box::new(move |r| {
                let _ = tx.send((id, r));
            }),
        })
        .expect("queued");
        let (_, result) = rx.recv_timeout(HANG).expect("done");
        let value = result.unwrap_or_else(|e| panic!("{check}: {e:?}"));
        match value {
            Json::Null => {}
            Json::Array(list) => out.extend(list.into_iter().map(|r| ((*check).to_owned(), r))),
            Json::Object(m) if m.is_empty() => {}
            other => out.push(((*check).to_owned(), other)),
        }
    }
    host.stop();
    out
}

fn ids(reports: &[(String, Json)]) -> Vec<&str> {
    reports.iter().map(|(id, _)| id.as_str()).collect()
}

fn fires(case: &Case, check: &str) -> bool {
    ids(&judge(case)).contains(&check)
}

/// The reports of `check`.
fn of<'a>(reports: &'a [(String, Json)], check: &str) -> Vec<&'a Json> {
    reports
        .iter()
        .filter(|(id, _)| id == check)
        .map(|(_, r)| r)
        .collect()
}

/// The one report of `check`.
fn one<'a>(reports: &'a [(String, Json)], check: &str) -> &'a Json {
    let list = of(reports, check);
    assert_eq!(list.len(), 1, "{check}: {:?}", ids(reports));
    list[0]
}

fn silent(case: &Case) {
    let reports = judge(case);
    assert!(reports.is_empty(), "{reports:?}");
}

/// Printable ASCII and bounded: what a finding may hold of wire text.
fn printable(text: &str, max: usize) {
    assert!(text.len() <= max, "{} > {max}", text.len());
    assert!(text.chars().all(|c| (' '..='~').contains(&c)), "{text:?}");
}

// Secrets are built at run time: no complete token sits in this source.
fn aws_key() -> String {
    format!("{}{}", "AKIA", "TESTMARKERKEY004")
}

fn github_token() -> String {
    format!("{}_{}", "ghp", "TestMarkerGithubToken000000000000AB")
}

fn slack_token() -> String {
    format!("{}-{}", "xoxb", "123456789012-TestMarkerSlack")
}

fn stripe_key(mode: &str) -> String {
    format!("{}_{mode}_{}", "sk", "TestMarkerStripe00000000")
}

// ---- banners --------------------------------------------------------------

#[test]
fn version_banners_are_found_once_per_host_and_never_hold_more_than_the_header() {
    let mut c = html("<p>x</p>");
    c.response
        .push(("Server", "Apache/2.4.29 (Ubuntu)".to_owned()));
    c.response.push(("X-Powered-By", "PHP/5.6.40".to_owned()));
    c.response
        .push(("X-AspNet-Version", "4.0.30319".to_owned()));
    let reports = judge(&c);
    for (check, point) in [
        ("disclosure.server-banner", "response-header:server"),
        ("disclosure.x-powered-by", "response-header:x-powered-by"),
        (
            "disclosure.aspnet-version",
            "response-header:x-aspnet-version",
        ),
    ] {
        let r = one(&reports, check);
        assert_eq!(r["scope"], "host", "{check}");
        assert_eq!(r["point"], point, "{check}");
    }
    assert_eq!(
        one(&reports, "disclosure.server-banner")["detail"]["value"],
        "Apache/2.4.29 (Ubuntu)"
    );
    // Banners are read on any response: an error page and a script too.
    let mut script = reply("text/javascript", 200, "var a=1;");
    script.response.push(("Server", "nginx/1.18.0".to_owned()));
    assert!(fires(&script, "disclosure.server-banner"));
}

#[test]
fn a_product_name_without_a_version_is_not_a_banner() {
    for (header, value) in [
        ("Server", "nginx"),
        ("Server", "cloudflare"),
        ("Server", "ECS (dcb/7F83)"),
        ("Server", "Apache/2"),
        ("X-Powered-By", "Express"),
        ("X-Powered-By", "ASP.NET"),
    ] {
        let mut c = html("<p>x</p>");
        c.response.push((header, value.to_owned()));
        let reports = judge(&c);
        assert!(
            !ids(&reports).iter().any(|i| i.starts_with("disclosure.")),
            "{header}: {value}: {reports:?}"
        );
    }
}

#[test]
fn a_hostile_banner_is_cut_to_printable_text() {
    let mut c = html("<p>x</p>");
    c.response
        .push(("Server", format!("A/1.2\u{1}\u{e9}{}", "x".repeat(3000))));
    let reports = judge(&c);
    let value = one(&reports, "disclosure.server-banner")["detail"]["value"]
        .as_str()
        .expect("value")
        .to_owned();
    printable(&value, 120);
}

// ---- stack traces ---------------------------------------------------------

const JAVA: &str = "java.lang.NullPointerException: x\n\tat com.example.shop.OrderService.total(OrderService.java:88)\n\tat com.example.shop.OrderController.show(OrderController.java:41)\n";
const PYTHON: &str = "Traceback (most recent call last):\n  File \"/srv/shop/views.py\", line 42, in order_total\n    return render(order.total)\nAttributeError: 'NoneType' object\n";

fn traces(case: &Case) -> Vec<String> {
    judge(case)
        .iter()
        .filter(|(id, _)| id == "disclosure.stack-trace")
        .map(|(_, r)| r["detail"]["language"].as_str().unwrap_or("").to_owned())
        .collect()
}

#[test]
fn each_language_of_stack_trace_is_found_and_the_point_names_it() {
    let cases: &[(&str, &str)] = &[
        ("java", JAVA),
        ("python", PYTHON),
        (
            "dotnet",
            "System.NullReferenceException\n   at Shop.Orders.Total(Order o) in C:\\src\\Shop\\Orders.cs:line 41\n",
        ),
        (
            "node",
            "TypeError: x\n    at Object.<anonymous> (/srv/app/index.js:10:5)\n    at Module._compile (node:internal/modules/cjs/loader:1105:14)\n",
        ),
        (
            "php",
            "#0 /var/www/shop/index.php(12): total()\n#1 /var/www/shop/lib.php(40): run()\n",
        ),
        (
            "ruby",
            "app/models/order.rb:41:in `total'\napp/controllers/orders_controller.rb:9:in `show'\n",
        ),
        (
            "go",
            "goroutine 1 [running]:\nmain.main()\n\t/srv/app/main.go:12 +0x1d\n",
        ),
    ];
    for (language, text) in cases {
        let page = reply("text/html", 500, format!("<pre>{text}</pre>"));
        let reports = judge(&page);
        let r = one(&reports, "disclosure.stack-trace");
        assert_eq!(r["detail"]["language"], *language);
        assert_eq!(r["point"], format!("response-body:{language}"));
        assert!(
            r.get("confidence").and_then(Json::as_str) == Some("firm"),
            "{language}"
        );
        printable(r["detail"]["first"].as_str().expect("first"), 200);
    }
    // PHP fatal error text, and a trace inside a JSON string (escaped).
    let fatal = reply(
        "text/html",
        500,
        "Fatal error: Uncaught Exception: boom in /var/www/shop/x.php:12",
    );
    assert_eq!(traces(&fatal), ["php"]);
    let json = reply(
        "application/json",
        500,
        "{\"trace\":\"java.lang.Error\\n\\tat com.example.A.run(A.java:1)\\n\\tat com.example.B.run(B.java:2)\"}",
    );
    assert_eq!(traces(&json), ["java"]);
}

#[test]
fn the_planted_page_has_a_java_and_a_python_finding() {
    let page = reply("text/html", 500, format!("<pre>{JAVA}\n{PYTHON}</pre>"));
    assert_eq!(traces(&page), ["java", "python"]);
}

#[test]
fn a_trace_on_a_success_page_is_tentative_and_prose_is_silent() {
    let docs = html(&format!("<pre>{JAVA}</pre>"));
    let reports = judge(&docs);
    assert_eq!(
        one(&reports, "disclosure.stack-trace")["confidence"],
        "tentative"
    );
    for prose in [
        "<p>A NullPointerException is thrown when code uses a null reference. A Python Traceback lists the calls.</p>",
        "<p>Call stack: see line 42 of the manual, at com.example.Main.</p>",
        "<p>one frame only: at com.example.A.run(A.java:1)</p>",
        "<p>Traceback (most recent call last): is what Python prints.</p>",
    ] {
        assert!(
            traces(&reply("text/html", 500, prose)).is_empty(),
            "{prose}"
        );
    }
    // Scripts and images are not read.
    assert_eq!(
        traces(&reply("text/javascript", 500, JAVA)),
        Vec::<String>::new()
    );
    assert_eq!(traces(&reply("image/png", 500, JAVA)), Vec::<String>::new());
}

#[test]
fn a_huge_hostile_body_costs_a_bounded_scan_and_a_bounded_finding() {
    // Two megabytes of near-frames: no catastrophic pattern, and only the
    // first mebibyte is read.
    let unit = "\tat a.b.c.d.e.f(x\n\t(((((((((((((((( at at at at\n";
    let mut text = String::new();
    while text.len() < 2 * 1024 * 1024 {
        text.push_str(unit);
    }
    assert_eq!(
        traces(&reply("text/html", 500, text.clone())),
        Vec::<String>::new()
    );
    // Real frames beyond the first mebibyte are never seen; those before it
    // are, and the report stays small.
    let mut late = JAVA.to_owned();
    late.push_str(&text);
    let reports = judge(&reply("text/html", 500, late));
    let r = one(&reports, "disclosure.stack-trace");
    assert!(r.to_string().len() < 2000, "{}", r.to_string().len());
    assert!(r["detail"]["frames"].as_u64().unwrap_or(0) <= 50);
    // Binary junk, NULs and invalid UTF-8 do not break the call.
    let junk: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    silent(&reply("text/plain", 500, junk));
}

// ---- internal addresses ---------------------------------------------------

#[test]
fn private_and_loopback_addresses_are_reported_by_class() {
    let page = reply(
        "application/json",
        502,
        "{\"upstream\":\"10.12.0.7:8080\",\"replica\":\"192.168.1.20\",\"cache\":\"172.16.4.9\",\"debug\":\"127.0.0.1\"}",
    );
    let reports = judge(&page);
    let r = one(&reports, "disclosure.internal-ip");
    assert_eq!(r["point"], "response-body:internal-ip");
    assert_eq!(
        r["detail"]["kinds"],
        serde_json::json!(["loopback", "rfc1918"])
    );
    assert_eq!(r["detail"]["distinct"], 4);
    assert_eq!(
        r["detail"]["addresses"],
        serde_json::json!(["10.12.0.7", "192.168.1.20", "172.16.4.9", "127.0.0.1"])
    );
}

#[test]
fn versions_public_addresses_and_malformed_numbers_are_not_internal_addresses() {
    for body in [
        "<li>1.2.3.4 first release</li><li>2.0.1.7</li><li>4.17.21.3</li>",
        "<p>172.32.0.1, 172.15.0.1, 192.169.1.1, 203.0.113.7, 8.8.8.8</p>",
        "<p>the typo 10.0.0.256 and 10.0.0.1.5 and 10.0.0.12345 and 300.168.1.1</p>",
        "<p>Release v10.1.2.3 and version 192.168.0.1 and ver. 10.9.9.9</p>",
        "<p>1.10.0.0.1</p>",
        "<p>no numbers here</p>",
    ] {
        assert!(!fires(&html(body), "disclosure.internal-ip"), "{body}");
    }
    // The site's own address is the site's business.
    let mut own = html("<a href=\"http://192.168.1.5/x\">self</a>");
    own.host = "192.168.1.5";
    assert!(!fires(&own, "disclosure.internal-ip"));
    // Scripts and stylesheets (libraries full of sample addresses) are not read.
    assert!(!fires(
        &reply("text/javascript", 200, "var ip = \"192.168.0.1\";"),
        "disclosure.internal-ip"
    ));
}

#[test]
fn many_addresses_are_counted_but_only_a_few_are_listed() {
    let mut text = String::new();
    for i in 0..400 {
        let _ = write!(text, "10.1.{}.{} ", i % 200, i % 250);
    }
    let reports = judge(&html(&text));
    let r = one(&reports, "disclosure.internal-ip");
    assert_eq!(r["detail"]["addresses"].as_array().map(Vec::len), Some(5));
}

// ---- source maps ----------------------------------------------------------

#[test]
fn a_source_map_reference_is_tentative_and_the_map_file_is_firm() {
    let script = reply(
        "text/javascript",
        200,
        "function total(o){return o.qty*o.price}\n//# sourceMappingURL=app.js.map\n",
    );
    let reports = judge(&script);
    let r = one(&reports, "disclosure.source-map");
    assert_eq!(r["detail"]["kind"], "reference");
    assert_eq!(r["detail"]["target"], "app.js.map");
    assert_eq!(r["confidence"], "tentative");
    assert_eq!(r["severity"], "info");

    let css = reply(
        "text/css",
        200,
        "a{color:red}\n/*# sourceMappingURL=site.css.map */\n",
    );
    assert!(fires(&css, "disclosure.source-map"));

    let map = reply(
        "application/json",
        200,
        r#"{"version":3,"file":"app.js","sources":["src/total.ts"],"sourcesContent":["export const total = 1;"],"names":[],"mappings":"AAAA"}"#,
    );
    let reports = judge(&map);
    let r = one(&reports, "disclosure.source-map");
    assert_eq!(r["detail"]["kind"], "file");
    assert_eq!(r["severity"], "medium");
    assert!(r.get("confidence").is_none(), "firm");
    // A map with no embedded sources is less.
    let bare = reply(
        "application/json",
        200,
        r#"{"version":3,"sources":["a.ts"],"mappings":"AAAA"}"#,
    );
    assert_eq!(
        one(&judge(&bare), "disclosure.source-map")["severity"],
        "low"
    );

    let mut header = reply("text/javascript", 200, "var a=1;");
    header
        .response
        .push(("SourceMap", "/maps/a.js.map?token=abc".to_owned()));
    let reports = judge(&header);
    let r = one(&reports, "disclosure.source-map");
    assert_eq!(r["detail"]["kind"], "header");
    assert_eq!(
        r["detail"]["target"], "/maps/a.js.map",
        "the query is dropped"
    );
}

#[test]
fn a_script_with_the_words_source_map_in_a_comment_is_not_a_reference() {
    for (ctype, body) in [
        (
            "text/javascript",
            "// Build notes: no source map is published for this file.\nfunction greet(n){return 'hi '+n}\n",
        ),
        ("text/html", "<p>//# sourceMappingURL=a.map</p>"),
        ("application/json", r#"{"name":"x","version":3}"#),
        ("application/json", r#"{"version":3,"sources":["a"]}"#),
    ] {
        assert!(
            !fires(&reply(ctype, 200, body), "disclosure.source-map"),
            "{body}"
        );
    }
    // An inline map is a firm finding with no target text.
    let inline = reply(
        "text/javascript",
        200,
        "var a=1;\n//# sourceMappingURL=data:application/json;base64,eyJ2ZXJzaW9uIjozfQ==\n",
    );
    let reports = judge(&inline);
    let r = one(&reports, "disclosure.source-map");
    assert_eq!(r["detail"]["kind"], "inline");
    assert!(!r.to_string().contains("eyJ2"), "{r}");
}

// ---- directory listings ---------------------------------------------------

#[test]
fn a_server_generated_listing_is_found_and_an_ordinary_index_page_is_not() {
    let apache = html(
        "<html><head><title>Index of /files</title></head><body><h1>Index of /files</h1><pre><a href=\"?C=N\">Name</a> <a href=\"?C=M\">Last modified</a><hr><a href=\"/\">Parent Directory</a>\n<a href=\"a.pdf\">a.pdf</a></pre></body></html>",
    );
    let reports = judge(&apache);
    let listing = one(&reports, "disclosure.directory-listing");
    assert_eq!(listing["detail"]["server"], "apache-or-nginx");
    // A property of the directory: the query (its own sort links) is not
    // part of the identity (bn-1hr5).
    assert_eq!(listing["scope"], "path");
    let nginx = html(
        "<html><head><title>Index of /x/</title></head><body><h1>Index of /x/</h1><hr><pre><a href=\"../\">../</a>\n<a href=\"b.txt\">b.txt</a></pre><hr></body></html>",
    );
    assert!(fires(&nginx, "disclosure.directory-listing"));
    let python = html(
        "<html><head><title>Directory listing for /</title></head><body><ul><li><a href=\"a\">a</a></li></ul></body></html>",
    );
    assert_eq!(
        one(&judge(&python), "disclosure.directory-listing")["detail"]["server"],
        "python"
    );
    let iis = html("<body><H1>host - /files/</H1><pre>[To Parent Directory]<br><br></pre></body>");
    assert!(fires(&iis, "disclosure.directory-listing"));

    for body in [
        "<title>Index of articles</title><h1>Index of articles</h1><ul><li><a href=\"/a\">A</a></li></ul>",
        "<title>Index of /docs</title><p>This is the documentation index.</p>",
        "<p>The words Parent Directory and Index of /x appear in prose.</p>",
    ] {
        assert!(
            !fires(&html(body), "disclosure.directory-listing"),
            "{body}"
        );
    }
    // An error page that happens to say it is not judged.
    let mut missing = apache;
    missing.status = 404;
    assert!(!fires(&missing, "disclosure.directory-listing"));
}

// ---- secrets --------------------------------------------------------------

/// Every report of the secret checks, as one text.
fn secret_text(case: &Case) -> String {
    judge(case)
        .iter()
        .filter(|(id, _)| id.starts_with("disclosure.secret-"))
        .map(|(_, r)| r.to_string())
        .collect()
}

#[test]
fn an_aws_key_is_reported_by_kind_and_shape_and_its_value_is_nowhere() {
    let key = aws_key();
    let page = reply(
        "application/json",
        200,
        format!("{{\"aws_access_key_id\":\"{key}\",\"region\":\"eu-west-1\"}}"),
    );
    let reports = judge(&page);
    let r = one(&reports, "disclosure.secret-aws-access-key");
    assert_eq!(r["detail"]["kind"], "aws-access-key");
    assert_eq!(r["detail"]["length"], 20);
    assert_eq!(r["detail"]["masked"], "AKIA****************");
    let fingerprint = r["detail"]["fingerprint"].as_str().expect("fingerprint");
    assert_eq!(fingerprint.len(), 16);
    assert_eq!(r["point"], format!("response-body:{fingerprint}"));
    assert!(r.get("confidence").is_none(), "a real-looking key is firm");
    assert_eq!(r["detail"]["status"], 200);
    // The value is in no report at all, not even in part beyond the prefix.
    let text = secret_text(&page);
    assert!(!text.contains(&key), "{text}");
    assert!(!text.contains("TESTMARKERKEY"), "{text}");
    // Nor in the other families' reports.
    assert!(
        !judge(&page)
            .iter()
            .any(|(_, r)| r.to_string().contains(&key)),
        "leaked"
    );
}

#[test]
fn every_format_is_found_and_no_value_is_kept() {
    let github = github_token();
    let slack = slack_token();
    let stripe = stripe_key("live");
    let cases: Vec<(&str, String)> = vec![
        ("disclosure.secret-github-token", github),
        ("disclosure.secret-slack-token", slack),
        ("disclosure.secret-stripe-key", stripe),
    ];
    for (check, value) in cases {
        let page = html(&format!("<script>var cfg = \"{value}\";</script>"));
        let reports = judge(&page);
        let r = one(&reports, check);
        assert_eq!(r["detail"]["length"], value.len());
        let text = secret_text(&page);
        assert!(!text.contains(&value), "{check}: {text}");
        assert!(
            !text.contains(&value[4..]),
            "{check}: more than the prefix: {text}"
        );
    }
    // The same key twice is one finding; two keys are two points.
    let key = aws_key();
    let other = format!("{}5", &key[..key.len() - 1]);
    let twice = html(&format!("<p>{key}</p><p>{key}</p><p>{other}</p>"));
    let reports = judge(&twice);
    let list = of(&reports, "disclosure.secret-aws-access-key");
    assert_eq!(list.len(), 2);
    assert_ne!(list[0]["point"], list[1]["point"]);
}

#[test]
fn a_private_key_block_is_found_and_none_of_its_body_is_kept() {
    let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7TESTMARKERPRIVATEKEYBODY";
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n");
    let page = reply("text/plain", 200, pem);
    let reports = judge(&page);
    let r = one(&reports, "disclosure.secret-private-key");
    assert_eq!(r["detail"]["kind"], "private-key");
    assert_eq!(r["detail"]["type"], "PKCS#8");
    let text = secret_text(&page);
    assert!(!text.contains("MIIEvQ"), "{text}");
    assert!(!text.contains("TESTMARKERPRIVATEKEYBODY"), "{text}");
    let rsa = reply(
        "application/json",
        200,
        format!(
            "{{\"key\":\"-----BEGIN RSA PRIVATE KEY-----\\n{body}\\n-----END RSA PRIVATE KEY-----\"}}"
        ),
    );
    assert_eq!(
        one(&judge(&rsa), "disclosure.secret-private-key")["detail"]["type"],
        "RSA"
    );
    // The words in a sentence are not a key.
    assert!(!fires(
        &html("<p>Never publish a -----BEGIN PRIVATE KEY----- block.</p>"),
        "disclosure.secret-private-key"
    ));
    // A public key or certificate is not private.
    assert!(!fires(
        &reply(
            "text/plain",
            200,
            format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----")
        ),
        "disclosure.secret-private-key"
    ));
}

#[test]
fn strings_that_only_look_like_keys_are_silent() {
    let page = html(
        "<p>short: AKIAIOSFODNN7EXAMPL</p><p>lower: akiaiosfodnn7example</p><p>too long: AKIAIOSFODNN7EXAMPLEXTRA</p><p>short token: ghp_FAKE</p><p>commit: 4b825dc642cb6eb9a060e54bf8d69288fbee4904</p><p>id: 123e4567-e89b-12d3-a456-426614174000</p><p>number: 4111 1111 1111 1112</p><p>test key: sk_test_TestMarkerStripe00000000</p><p>maps: AIzaSyA-TestMarkerGoogleKey000000000000000</p>",
    );
    silent(&page);
    // Not text: an image is not read for keys.
    silent(&reply("image/png", 200, format!("x{}x", aws_key())));
}

#[test]
fn a_value_the_client_sent_is_not_a_leak_and_a_placeholder_is_tentative() {
    let key = aws_key();
    let mut echo = html(&format!("<p>you sent {key}</p>"));
    echo.target = format!("/page?key={key}");
    silent(&echo);
    let mut by_header = html(&format!("<p>{key}</p>"));
    by_header.request.push(("X-Api-Key", key));
    silent(&by_header);

    let example = html("<code>aws_access_key_id = AKIAIOSFODNN7EXAMPLE</code>");
    let reports = judge(&example);
    assert_eq!(
        one(&reports, "disclosure.secret-aws-access-key")["confidence"],
        "tentative"
    );
}

#[test]
fn a_two_megabyte_body_is_scanned_to_one_mebibyte_only() {
    let key = aws_key();
    let filler = "lorem ipsum dolor sit amet ".repeat(80_000);
    assert!(filler.len() > 2 * 1024 * 1024);
    let early = html(&format!("{key} {filler}"));
    assert!(fires(&early, "disclosure.secret-aws-access-key"));
    let late = html(&format!("{filler} {key}"));
    assert!(!fires(&late, "disclosure.secret-aws-access-key"));
    // A pathological run of key-like prefixes is linear.
    let hostile = html(&"AKIAAKIAAKIAAKIA".repeat(100_000));
    silent(&hostile);
    let many = html(&format!("{key} ").repeat(50_000));
    let reports = judge(&many);
    assert_eq!(of(&reports, "disclosure.secret-aws-access-key").len(), 1);
}

// ---- mixed content --------------------------------------------------------

const MIXED: &str = "<script src=\"http://cdn.teapot-testbed.invalid/lib.js\"></script>\n<img src=\"http://cdn.teapot-testbed.invalid/logo.png\">";

#[test]
fn an_https_page_that_loads_over_http_is_found_by_load_kind() {
    let reports = judge(&html(MIXED));
    let r = one(&reports, "transport.mixed-content");
    assert_eq!(r["point"], "response-body:mixed-content");
    assert_eq!(r["severity"], "medium");
    assert_eq!(r["detail"]["active"], 1);
    assert_eq!(r["detail"]["display"], 1);
    assert_eq!(r["detail"]["loads"], serde_json::json!(["image", "script"]));
    assert_eq!(
        r["detail"]["hosts"],
        serde_json::json!(["cdn.teapot-testbed.invalid"])
    );
    // Images alone are display content: low.
    let images = html("<img src=\"http://img.example.net/a.png\">");
    assert_eq!(
        one(&judge(&images), "transport.mixed-content")["severity"],
        "low"
    );
    // A stylesheet is an active load.
    let sheet = html("<link rel=\"stylesheet\" href=\"http://static.example.net/a.css\">");
    let reports = judge(&sheet);
    let r = one(&reports, "transport.mixed-content");
    assert_eq!(r["severity"], "medium");
    assert_eq!(r["detail"]["loads"], serde_json::json!(["stylesheet"]));
}

#[test]
fn links_http_pages_this_machine_and_upgraded_loads_are_not_mixed_content() {
    for body in [
        "<script src=\"https://cdn.example.net/lib.js\"></script><img src=\"/static/logo.png\"><p><a href=\"http://example.test/\">An http page</a></p>",
        "<script src=\"//cdn.example.net/lib.js\"></script>",
        "<script src=\"http://localhost:3000/dev.js\"></script><img src=\"http://127.0.0.1/a.png\">",
        "<link rel=\"icon\" href=\"http://x.example.net/f.ico\"><link rel=\"canonical\" href=\"http://x.example.net/\">",
        "<p>plain text http://x.example.net/a.js in prose</p>",
    ] {
        assert!(!fires(&html(body), "transport.mixed-content"), "{body}");
    }
    // The same page over plain http is not "mixed".
    let mut plain = html(MIXED);
    plain.https = false;
    assert!(!fires(&plain, "transport.mixed-content"));
    // upgrade-insecure-requests makes the browser load them over https.
    let mut upgraded = html(MIXED);
    upgraded.response.push((
        "Content-Security-Policy",
        "default-src 'self'; upgrade-insecure-requests".to_owned(),
    ));
    assert!(!fires(&upgraded, "transport.mixed-content"));
    // Not a document: JSON, scripts, redirects.
    assert!(!fires(
        &reply("application/json", 200, MIXED),
        "transport.mixed-content"
    ));
    assert!(!fires(
        &reply("text/html", 302, MIXED),
        "transport.mixed-content"
    ));
}

#[test]
fn a_page_of_ten_thousand_http_loads_is_bounded() {
    let mut page = String::new();
    for i in 0..20_000 {
        let _ = write!(page, "<img src=\"http://h{i}.example.net/a.png\">");
    }
    let reports = judge(&html(&page));
    let r = one(&reports, "transport.mixed-content");
    assert_eq!(r["detail"]["hosts"].as_array().map(Vec::len), Some(5));
    assert!(r["detail"]["display"].as_u64().unwrap_or(0) <= 500);
}

// ---- sensitive forms ------------------------------------------------------

#[test]
fn a_password_form_that_posts_to_http_is_found_without_its_values() {
    let page = html(
        "<form method=\"post\" action=\"http://login.teapot-testbed.invalid/signin?next=TESTMARKER-next\">\n<input name=\"user\" value=\"TESTMARKER-user\"><input type=\"password\" name=\"pass\">\n<input type=\"hidden\" name=\"csrf_token\" value=\"TESTMARKER-csrf\"><button>Sign in</button></form>",
    );
    let reports = judge(&page);
    let r = one(&reports, "transport.form-http");
    assert_eq!(r["point"], "response-body:form-http");
    let form = &r["detail"]["forms"][0];
    assert_eq!(form["action_host"], "login.teapot-testbed.invalid");
    assert_eq!(form["action_path"], "/signin");
    assert_eq!(form["holds"], "password");
    assert_eq!(form["page_scheme"], "https");
    assert!(!r.to_string().contains("TESTMARKER"), "{r}");
    // A card form too.
    let card = html(
        "<form action=\"http://pay.example.net/pay\"><input name=\"card_number\"><input name=\"cvv\"></form>",
    );
    assert_eq!(
        one(&judge(&card), "transport.form-http")["detail"]["forms"][0]["holds"],
        "card"
    );
    // A password form with no action on a plain-http page is sent in clear.
    let mut bare = html("<form method=\"post\"><input type=\"password\" name=\"p\"></form>");
    bare.https = false;
    assert!(fires(&bare, "transport.form-http"));
}

#[test]
fn search_forms_https_targets_and_local_dev_servers_are_not_sensitive_forms() {
    for (https, body) in [
        (
            true,
            "<form method=\"get\" action=\"http://search.example.net/\"><input name=\"q\"></form>",
        ),
        (
            true,
            "<form method=\"post\" action=\"https://login.example.net/signin\"><input type=\"password\" name=\"p\"></form>",
        ),
        (
            true,
            "<form method=\"post\" action=\"/signin\"><input type=\"password\" name=\"p\"></form>",
        ),
        (
            true,
            "<form action=\"http://localhost:8080/signin\"><input type=\"password\" name=\"p\"></form>",
        ),
        (
            true,
            "<form action=\"http://x.example.net/\"><input type=\"hidden\" name=\"cvv\" value=\"1\"></form>",
        ),
        (true, "<p>Enter your password</p><input type=\"password\">"),
        (
            false,
            "<form method=\"post\"><input type=\"password\" name=\"p\"></form>",
        ),
    ] {
        let mut page = html(body);
        page.https = https;
        // The last row is a plain-http page on this machine's name.
        if !https {
            page.host = "localhost";
        }
        assert!(!fires(&page, "transport.form-http"), "{body}");
    }
}

// ---- cacheable authenticated responses -----------------------------------

fn account(cache: &str, cookie: Option<&str>) -> Case {
    let mut c = html("<h1>Your account</h1>");
    c.response.push(("Cache-Control", cache.to_owned()));
    if let Some(cookie) = cookie {
        c.request.push(("Cookie", cookie.to_owned()));
    }
    c
}

#[test]
fn a_public_page_for_a_signed_in_request_is_a_tentative_hint_and_never_holds_the_cookie() {
    let c = account(
        "public, max-age=86400",
        Some("sid=TESTMARKER-account-cookie"),
    );
    let reports = judge(&c);
    let r = one(&reports, "transport.cacheable-auth");
    assert_eq!(r["point"], "response-header:cache-control");
    assert_eq!(r["detail"]["request_has"], "session");
    assert_eq!(r["severity"], "low");
    assert!(r.get("confidence").is_none() || r["confidence"] == "tentative");
    assert!(!r.to_string().contains("TESTMARKER"), "{r}");
    // An Authorization header is explicit: firm, medium.
    let mut auth = account("public, max-age=60", None);
    auth.request
        .push(("Authorization", "Bearer TESTMARKER-bearer".to_owned()));
    let reports = judge(&auth);
    let r = one(&reports, "transport.cacheable-auth");
    assert_eq!(r["severity"], "medium");
    assert_eq!(r["confidence"], "firm");
    assert!(!r.to_string().contains("TESTMARKER"), "{r}");
    // s-maxage alone allows shared caches.
    assert!(fires(
        &account("s-maxage=600", Some("session=1")),
        "transport.cacheable-auth"
    ));
}

#[test]
fn private_no_store_anonymous_vary_and_static_responses_are_not_cacheable_auth() {
    let signed = Some("sid=1");
    for (cache, cookie) in [
        ("no-store, private", signed),
        ("private, max-age=600", signed),
        ("public, no-cache", signed),
        ("public, max-age=3600", None),
        ("public, max-age=3600", Some("theme=dark; lang=en")),
        ("public, max-age=3600", Some("csrftoken=abc")),
        ("max-age=3600", signed),
        ("public, max-age=0", signed),
        ("s-maxage=0", signed),
    ] {
        assert!(
            !fires(&account(cache, cookie), "transport.cacheable-auth"),
            "{cache} {cookie:?}"
        );
    }
    let mut vary = account("public, max-age=60", signed);
    vary.response
        .push(("Vary", "Accept-Encoding, Cookie".to_owned()));
    assert!(!fires(&vary, "transport.cacheable-auth"));
    // A static file sent to a signed-in browser is cached on purpose.
    let mut script = reply("text/javascript", 200, "var a=1;");
    script
        .response
        .push(("Cache-Control", "public, max-age=31536000".to_owned()));
    script.request.push(("Cookie", "sid=1".to_owned()));
    assert!(!fires(&script, "transport.cacheable-auth"));
    // Only a 200 GET is judged.
    let mut post = account("public, max-age=60", signed);
    post.method = "POST";
    assert!(!fires(&post, "transport.cacheable-auth"));
}

// ---- the pack as a whole --------------------------------------------------

#[test]
fn an_ordinary_page_gets_nothing_from_this_pack() {
    let mut page = html(
        "<html><head><title>Shop</title><link rel=\"stylesheet\" href=\"/s.css\"></head><body><h1>Welcome</h1><p>Prices from 1.2.3.4 euros? Version 2.0.1.7.</p><form action=\"/search\"><input name=\"q\"></form><a href=\"http://partner.example.net/\">partner</a></body></html>",
    );
    page.response.push(("Server", "nginx".to_owned()));
    page.response.push(("Cache-Control", "no-store".to_owned()));
    page.request.push(("Cookie", "sid=abc".to_owned()));
    silent(&page);
}

// ---- bn-35jk: HTML error pages, listings of serve-index and IIS -----------

const EXPRESS_FRAMES: &str = "<pre>Error: boom<br> &nbsp; &nbsp;at /app/build/routes/redirect.js:18:18<br> &nbsp; &nbsp;at Layer.handle [as handle_request] (/app/node_modules/express/lib/router/layer.js:95:5)<br> &nbsp; &nbsp;at next (/app/node_modules/express/lib/router/route.js:149:13)</pre>";

#[test]
fn an_express_html_error_page_with_nbsp_before_at_is_a_node_trace() {
    let page = reply("text/html", 500, EXPRESS_FRAMES);
    assert_eq!(traces(&page), ["node"]);
    let reports = judge(&page);
    let r = one(&reports, "disclosure.stack-trace");
    assert_eq!(r["detail"]["frames"], 3, "the path-only frame counts too");
    // List form, as Express writes it.
    let list = reply(
        "text/html",
        500,
        "<ul><li> &nbsp; &nbsp;at Layer.handle (/app/node_modules/express/lib/router/layer.js:95:5)</li><li> &nbsp; &nbsp;at next (/app/node_modules/express/lib/router/route.js:149:13)</li></ul>",
    );
    assert_eq!(traces(&list), ["node"]);
    // Frames with no function name and no parentheses, two of them.
    let bare = reply(
        "text/plain",
        500,
        "Error: x\n    at /srv/app/a.js:1:2\n    at /srv/app/b.js:3:4\n",
    );
    assert_eq!(traces(&bare), ["node"]);
}

#[test]
fn nbsp_and_path_text_that_is_not_a_trace_stays_silent() {
    for body in [
        // One frame only.
        "<pre>&nbsp; &nbsp;at /srv/app/a.js:1:2</pre>",
        // Prose with a path and no line and column.
        "<p>Meet me&nbsp;at /srv/app/a.js and then&nbsp;at /srv/app/b.js again.</p>",
        // A URL path is not a frame without a file extension and line.
        "<p>&nbsp;at /api/users:1:2 &nbsp;at /api/orders:3:4</p>",
    ] {
        assert!(traces(&reply("text/html", 500, body)).is_empty(), "{body}");
    }
}

#[test]
fn serve_index_and_iis_listings_are_found_and_their_lookalikes_are_not() {
    let serve_index = html(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>listing directory /ftp</title></head><body class=\"directory\"><div id=\"wrapper\"><h1><a href=\"/\">~</a>/<a href=\"/ftp\">ftp</a></h1><ul id=\"files\"><li><a href=\"/ftp/quarantine\" class=\"icon icon-directory\"><span class=\"name\">quarantine</span></a></li></ul></div></body></html>",
    );
    assert_eq!(
        one(&judge(&serve_index), "disclosure.directory-listing")["detail"]["server"],
        "node-serve-index"
    );
    let iis = html(
        "<html><head><title>localhost - /ftp/</title></head><body><H1>localhost - /ftp/</H1><hr>\r\n\r\n<pre><A HREF=\"/\">[To Parent Directory]</A><br><br> 1/1/2024  1:00 PM    123 <A HREF=\"/ftp/a.pdf\">a.pdf</A><br></pre><hr></body></html>",
    );
    assert_eq!(
        one(&judge(&iis), "disclosure.directory-listing")["detail"]["server"],
        "iis"
    );
    // The IIS root has no parent link; the title, heading and <pre> carry it.
    let iis_root = html(
        "<html><head><title>localhost:8080 - /</title></head><body><H1>localhost:8080 - /</H1><hr>\r\n<pre><br><A HREF=\"/a/\">a</A><br></pre><hr></body></html>",
    );
    assert_eq!(
        one(&judge(&iis_root), "disclosure.directory-listing")["detail"]["server"],
        "iis"
    );
    for body in [
        // A product page whose title has the same shape, with no <pre> listing.
        "<html><head><title>Acme - /pricing</title></head><body><h1>Acme - /pricing</h1><p>Plans</p></body></html>",
        // A title in the same shape and a heading, no hr and pre.
        "<html><head><title>docs - /guide</title></head><body><h1>docs - /guide</h1><pre>code</pre></body></html>",
        // The words in prose, or a title with no path.
        "<html><head><title>listing directory</title></head><body><p>Use listing directory /x to see.</p></body></html>",
        "<html><head><title>Listing directories in Node</title></head><body><p>serve-index</p></body></html>",
    ] {
        assert!(
            !fires(&html(body), "disclosure.directory-listing"),
            "{body}"
        );
    }
}
