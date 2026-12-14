//! CLI tests of `api infer` (bn-2u1k, M6.5, notes/m6-5-layout.md, plan
//! 9.11).
//!
//! Each test stores flows in a project (`flows.rs`' writer helpers) and runs
//! the binary with private XDG directories; one test starts an engine, the
//! others run the offline handler.
//!
//! Covered: the description parses back through `api import`'s reader
//! (`teapot_core::api_doc`) as the operations seen, and is the same bytes
//! whatever order the flows were captured in; credentials in a cookie, an
//! `Authorization` header, a JSON body's token field and a query token are
//! never an example, and a secret format in a path, a name, a key, a media
//! type, a session label or the host is never written (review th-5saxbb);
//! an empty capture is an empty description; a named host
//! keeps its flows only, and with none named flows on two hosts are refused;
//! flows of scans, fuzzing, races and minimisation are never read and are
//! counted; `--output` writes the document to a private file; hostile bytes
//! come out escaped as ASCII; the engine's handler gives the same bytes.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use teapot_core::flow::{Body, Flow, Origin};

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{flow, spec, write_flows};
use crate::m5_surface::{Case, Surface};

/// The surface of `api infer` (`m6_surface.rs`).
pub const SURFACE: Surface = Surface {
    bone: "bn-2u1k",
    commands: &["api.infer"],
    // The description holds names, types and examples the flows carried.
    shows_captured: &["api.infer"],
    escape_tested_in: &[(
        "api.infer",
        "m6_5_api_infer.rs: hostile_bytes_come_out_escaped_as_ascii",
    )],
    real_output,
    printed_as_is: &[
        // The fix of an invalid host.
        ("teapot api infer app.example.test", 0),
        // The path does not exist: the write fails (exit 2), which is the
        // point of a fix line that tells an engine's caller to give a path.
        (
            "teapot api infer app.example.test --output /absolute/path/api.json",
            2,
        ),
        // The fix of a store that could not be read.
        ("teapot projects verify", 0),
    ],
    printed_templates: &[
        ("teapot api infer {}", "teapot/tests/cli/m6_5_api_infer.rs"),
        (
            "teapot sitemap show {}",
            "teapot/tests/cli/m6_5_api_infer.rs",
        ),
    ],
    ..Surface::EMPTY
};

fn real_output(case: &mut Case<'_>) {
    case(&["api", "infer", "app.example.test"], &[0]);
    // The lab holds flows on several hosts: one must be named.
    case(&["api", "infer"], &[1]);
}

const HOST: &str = "app.example.test";

struct Lab {
    tmp: tempfile::TempDir,
    root: PathBuf,
}

impl Lab {
    /// A project (made by `projects init`) holding `flows`.
    fn with(flows: &[Flow]) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("p");
        let lab = Self { tmp, root };
        let out = lab.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        if !flows.is_empty() {
            write_flows(&lab.root, flows);
        }
        lab
    }

    fn work(&self) -> &Path {
        self.tmp.path()
    }

    fn run(&self, args: &[&str]) -> Output {
        let home = self.tmp.path().join("home");
        Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .arg("--project")
            .arg(&self.root)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join("data"))
            .env("XDG_STATE_HOME", home.join("state"))
            .env("XDG_RUNTIME_DIR", home.join("run"))
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(self.tmp.path())
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs")
    }

    /// Runs with `--json`; the exit and the envelope (stderr on an error).
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        let text = if code(&out) == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        let last = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .unwrap_or("null");
        let value = serde_json::from_str(last)
            .unwrap_or_else(|e| panic!("{e}: {}{}", stdout(&out), stderr(&out)));
        (code(&out), value)
    }

    /// The description printed for `args` (text output: the document alone).
    fn document(&self, args: &[&str]) -> Vec<u8> {
        let out = self.run(args);
        assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
        out.stdout
    }
}

fn reason(envelope: &Value) -> &str {
    envelope["error"]["reason"].as_str().unwrap_or("")
}

fn advice(envelope: &Value) -> Vec<&str> {
    envelope["advice"].as_array().map_or_else(Vec::new, |a| {
        a.iter().filter_map(|x| x["type"].as_str()).collect()
    })
}

/// A flow to `host`: `method target`, with request headers and an optional
/// request body, answered with `response` as JSON.
fn exchange(
    host: &'static str,
    method: &'static [u8],
    target: &str,
    headers: &[(&str, &str)],
    request: Option<(&str, &[u8])>,
    response: &[u8],
) -> Flow {
    let mut s = spec(target);
    s.host = host;
    s.method = method;
    s.request_headers = vec![(b"host".to_vec(), host.as_bytes().to_vec())];
    for (name, value) in headers {
        s.request_headers
            .push((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
    }
    if let Some((media, _)) = request {
        s.request_headers
            .push((b"content-type".to_vec(), media.as_bytes().to_vec()));
    }
    s.content_type = b"application/json";
    s.body = response.to_vec();
    let mut f = flow(s);
    if let Some((_, body)) = request {
        f.request.body = Some(Body::complete_bytes(body.to_vec()));
    }
    f
}

/// A small shop: reads, a create with a JSON body, sessions.
fn shop() -> Vec<Flow> {
    let mut flows = vec![
        exchange(
            HOST,
            b"GET",
            "/v1/orders/17?page=2",
            &[],
            None,
            br#"{"id":17,"total":12.5,"items":[{"sku":"a1"}]}"#,
        ),
        exchange(
            HOST,
            b"GET",
            "/v1/orders/42",
            &[],
            None,
            br#"{"id":42,"total":3,"note":null,"items":[]}"#,
        ),
        exchange(
            HOST,
            b"POST",
            "/v1/orders",
            &[],
            Some(("application/json", br#"{"sku":"a1","qty":2,"gift":true}"#)),
            br#"{"id":43}"#,
        ),
        exchange(
            HOST,
            b"POST",
            "/v1/orders",
            &[],
            Some(("application/json", br#"{"sku":"b2","qty":1}"#)),
            br#"{"id":44}"#,
        ),
        exchange(HOST, b"DELETE", "/v1/orders/44", &[], None, b"{}"),
    ];
    flows[0].annotations.session = Some("alice".to_owned());
    flows[2].annotations.session = Some("bob".to_owned());
    flows
}

/// `api import`'s reader of the description.
fn read_back(document: &[u8]) -> teapot_core::api_doc::ApiDoc {
    teapot_core::api_doc::parse(document, &teapot_core::api_doc::Options::default())
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(document)))
}

#[test]
fn the_description_reads_back_and_is_the_same_in_every_capture_order() {
    let flows = shop();
    let mut reversed = shop();
    reversed.reverse();
    let mut rotated = shop();
    rotated.rotate_left(2);
    let docs: Vec<Vec<u8>> = [flows, reversed, rotated]
        .iter()
        .map(|flows| Lab::with(flows).document(&["api", "infer", HOST]))
        .collect();
    assert_eq!(docs[0], docs[1], "reversed capture");
    assert_eq!(docs[0], docs[2], "rotated capture");

    let doc = read_back(&docs[0]);
    let mut ops: Vec<(String, String)> = doc
        .operations
        .iter()
        .map(|o| (o.method.clone(), o.template.clone()))
        .collect();
    ops.sort();
    assert_eq!(
        ops,
        [
            ("DELETE".to_owned(), "/v1/orders/{id}".to_owned()),
            ("GET".to_owned(), "/v1/orders/{id}".to_owned()),
            ("POST".to_owned(), "/v1/orders".to_owned()),
        ]
    );
    let post = doc
        .operations
        .iter()
        .find(|o| o.method == "POST")
        .expect("post");
    assert_eq!(post.content_type.as_deref(), Some("application/json"));
    let required: Vec<(&str, bool)> = post
        .params
        .iter()
        .map(|p| (p.name.as_str(), p.required))
        .collect();
    // `gift` was seen in one body of two: optional.
    assert!(required.contains(&("sku", true)), "{required:?}");
    assert!(required.contains(&("qty", true)), "{required:?}");
    assert!(required.contains(&("gift", false)), "{required:?}");

    let value: Value = serde_json::from_slice(&docs[0]).expect("json");
    assert_eq!(value["openapi"], "3.1.0");
    assert_eq!(value["servers"][0]["url"], "https://app.example.test");
    let get = &value["paths"]["/v1/orders/{id}"]["get"];
    let page = get["parameters"]
        .as_array()
        .expect("parameters")
        .iter()
        .find(|p| p["name"] == "page")
        .expect("page");
    assert_eq!(page["in"], "query");
    assert_eq!(page["schema"]["type"], "integer");
    let body = &get["responses"]["200"]["content"]["application/json"]["schema"];
    // `note` was seen once, as null: optional, and the union keeps null.
    assert_eq!(
        body["required"],
        serde_json::json!(["id", "items", "total"])
    );
    assert_eq!(body["properties"]["total"]["type"], "number");
    assert_eq!(get["x-teapot"]["sessions"], serde_json::json!(["alice"]));

    let lab = Lab::with(&shop());
    let (exit, json) = lab.json(&["api", "infer", HOST]);
    assert_eq!(exit, 0, "{json:#}");
    let r = &json["api"];
    assert_eq!(r["flows"], 5, "{json:#}");
    assert_eq!(r["operations"], 3);
    assert_eq!(r["openapi"], "3.1.0");
    assert_eq!(r["host"], HOST);
    assert_eq!(
        r["content"].as_str().map(str::as_bytes),
        Some(&docs[0][..]),
        "the JSON reply carries the document printed"
    );
}

#[test]
fn sessions_are_attributed_as_the_site_map_attributes_them() {
    let mut flows = shop();
    // `authz compare`'s own sends are not their session's traffic (bn-10kq).
    let mut compared = exchange(HOST, b"GET", "/v1/orders/9", &[], None, b"{}");
    compared.annotations.session = Some("carol".to_owned());
    compared.annotations.tags.insert("authz-compare".to_owned());
    flows.push(compared);
    let lab = Lab::with(&flows);
    let value: Value =
        serde_json::from_slice(&lab.document(&["api", "infer", HOST])).expect("json");
    let paths = &value["paths"];
    assert_eq!(
        paths["/v1/orders/{id}"]["get"]["x-teapot"]["sessions"],
        serde_json::json!(["alice"]),
        "{paths:#}"
    );
    assert_eq!(paths["/v1/orders/{id}"]["get"]["x-teapot"]["flows"], 3);
    assert_eq!(
        paths["/v1/orders"]["post"]["x-teapot"]["sessions"],
        serde_json::json!(["bob"])
    );
}

#[test]
fn credentials_never_become_examples() {
    let markers = [
        "Cookie0d6e1fMarker",
        "Bearer0f3a2bMarker",
        "Body9c4e7aMarker",
        "Query5b8d3cMarker",
    ];
    let flows = vec![exchange(
        HOST,
        b"POST",
        &format!("/v1/login?access_token={}&lang=en", markers[3]),
        &[
            ("cookie", &format!("sid={}; theme=dark", markers[0])),
            ("authorization", &format!("Bearer {}", markers[1])),
        ],
        Some((
            "application/json",
            format!(r#"{{"user":"ann","token":"{}"}}"#, markers[2]).as_bytes(),
        )),
        br#"{"ok":true}"#,
    )];
    let lab = Lab::with(&flows);
    let printed = lab.document(&["api", "infer", HOST]);
    let (exit, json) = lab.json(&["api", "infer", HOST]);
    assert_eq!(exit, 0, "{json:#}");
    let out = lab.work().join("api.json");
    let (exit, written) = lab.json(&["api", "infer", HOST, "--output", "api.json"]);
    assert_eq!(exit, 0, "{written:#}");
    let file = fs::read(&out).expect("written");
    for (what, bytes) in [
        ("printed", printed.clone()),
        ("json reply", json.to_string().into_bytes()),
        ("file", file),
        ("file reply", written.to_string().into_bytes()),
    ] {
        let text = String::from_utf8_lossy(&bytes);
        for marker in markers {
            assert!(!text.contains(marker), "{what} holds {marker}: {text}");
        }
    }
    // The names stay, their examples are masked; a plain value is kept.
    let value: Value = serde_json::from_slice(&printed).expect("json");
    let post = &value["paths"]["/v1/login"]["post"];
    let params = post["parameters"].as_array().expect("parameters");
    let example = |name: &str| {
        params
            .iter()
            .find(|p| p["name"] == name)
            .unwrap_or_else(|| panic!("no {name}: {post:#}"))["example"]
            .clone()
    };
    assert_eq!(example("access_token"), "[REDACTED]");
    assert_eq!(example("sid"), "[REDACTED]");
    assert_eq!(example("theme"), "[REDACTED]", "every cookie is masked");
    assert_eq!(example("authorization"), "[REDACTED]");
    assert_eq!(example("lang"), "en");
    let props = &post["requestBody"]["content"]["application/json"]["schema"]["properties"];
    assert_eq!(props["token"]["example"], "[REDACTED]");
    assert_eq!(props["user"]["example"], "ann");
    assert!(
        json["api"]["masked_examples"].as_u64() >= Some(5),
        "{json:#}"
    );
    assert!(advice(&json).contains(&"examples-masked"), "{json:#}");
}

/// The review's capture (th-5saxbb) with `secret` in every place a flow's
/// text reaches the description: the path, a query name, a JSON key of the
/// request and of the response, the response's media type; and in the
/// other flows a form name, a request media type, a header and a cookie
/// name (when the secret holds no space) and the session label.
fn secret_everywhere(secret: &str) -> Vec<Flow> {
    let encoded = secret.replace(' ', "%20");
    let key = format!(r#"{{"{secret}":1,"a":{{"{secret}":true}}}}"#);
    let mut review = exchange(
        HOST,
        b"POST",
        &format!("/{encoded}?{encoded}=1"),
        &[],
        Some(("application/json", key.as_bytes())),
        key.as_bytes(),
    );
    let mut media = teapot_core::flow::Headers::default();
    media.push(
        b"content-type".to_vec(),
        format!("application/{secret}").into_bytes(),
    );
    if let Some(response) = review.response.as_mut() {
        response.headers = media;
    }
    review.annotations.session = Some(secret.to_owned());
    let form = format!("{}=1&plain=2", secret.replace(' ', "+"));
    let raw_media = format!("application/{secret}");
    let names = if secret.contains(' ') {
        vec![("x-plain", "1".to_owned())]
    } else {
        vec![("cookie", format!("{secret}=v; theme=dark"))]
    };
    let header = format!("x-{secret}");
    let mut headers: Vec<(&str, &str)> = names.iter().map(|(n, v)| (*n, v.as_str())).collect();
    if !secret.contains(' ') {
        headers.push((header.as_str(), "1"));
    }
    vec![
        review,
        exchange(
            HOST,
            b"POST",
            "/forms",
            &[],
            Some(("application/x-www-form-urlencoded", form.as_bytes())),
            b"{}",
        ),
        exchange(
            HOST,
            b"PUT",
            "/blobs",
            &[],
            Some((raw_media.as_str(), b"raw")),
            b"{}",
        ),
        exchange(HOST, b"GET", "/items/7", &headers, None, key.as_bytes()),
    ]
}

#[test]
fn a_secret_in_a_path_name_key_media_type_or_session_is_never_written() {
    for (secret, tell) in [
        // The review's: a GitHub token in its standard format.
        (
            "ghp_abcdefghijklmnopqrstuvwxyzabcdef",
            "abcdefghijklmnopqrstuvwxyzabcdef",
        ),
        (
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbm4ifQ.c2lnbmF0dXJlLXZhbHVl",
            "c2lnbmF0dXJlLXZhbHVl",
        ),
        ("Bearer Zqwmxkpvrtlnhbcd", "Zqwmxkpvrtlnhbcd"),
    ] {
        let lab = Lab::with(&secret_everywhere(secret));
        let printed = lab.document(&["api", "infer", HOST]);
        let (exit, json) = lab.json(&["api", "infer", HOST]);
        assert_eq!(exit, 0, "{secret}: {json:#}");
        let (exit, written) = lab.json(&["api", "infer", HOST, "--output", "api.json"]);
        assert_eq!(exit, 0, "{secret}: {written:#}");
        let file = fs::read(lab.work().join("api.json")).expect("written");
        let decoded = serde_json::from_slice::<Value>(&printed)
            .expect("json")
            .to_string();
        for (what, bytes) in [
            ("printed", printed.clone()),
            ("decoded", decoded.into_bytes()),
            ("json reply", json.to_string().into_bytes()),
            ("file", file.clone()),
            ("file reply", written.to_string().into_bytes()),
        ] {
            let text = String::from_utf8_lossy(&bytes);
            assert!(
                !text.contains(tell),
                "{secret}: the {what} holds it: {text}"
            );
        }
        assert_eq!(file, printed);
        read_back(&printed);
        assert!(
            String::from_utf8_lossy(&printed).contains("[REDACTED]"),
            "{secret}: nothing is marked"
        );
    }
}

#[test]
fn a_host_that_holds_a_secret_is_never_named() {
    let host = "ghp_abcdefghijklmnopqrstuvwxyzabcdef.example.test";
    let tell = "abcdefghijklmnopqrstuvwxyzabcdef";
    let lab = Lab::with(&[exchange(host, b"GET", "/a", &[], None, b"{}")]);
    let printed = lab.run(&["api", "infer"]);
    let (exit, json) = lab.json(&["api", "infer"]);
    assert_eq!(code(&printed), 0, "{}", stderr(&printed));
    assert_eq!(exit, 0, "{json:#}");
    for text in [stdout(&printed), stderr(&printed), json.to_string()] {
        assert!(!text.contains(tell), "{text}");
    }
    assert!(
        json["api"].get("host").is_none_or(Value::is_null),
        "{json:#}"
    );
    assert_eq!(json["api"]["flows"], 1);
    read_back(&printed.stdout);
    // Nor in the error that names two hosts: it is [REDACTED] there, and
    // the fix line names the other.
    write_flows(&lab.root, &[exchange(HOST, b"GET", "/b", &[], None, b"{}")]);
    let (exit, both) = lab.json(&["api", "infer"]);
    assert_eq!(exit, 1, "{both:#}");
    assert_eq!(reason(&both), "api-infer-several-hosts");
    assert!(!both.to_string().contains(tell), "{both:#}");
    assert!(
        both["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("[REDACTED]")),
        "{both:#}"
    );
    assert!(
        both["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot api infer app.example.test ")),
        "{both:#}"
    );
}

#[test]
fn an_empty_capture_is_an_empty_description() {
    let lab = Lab::with(&[]);
    for args in [&["api", "infer"][..], &["api", "infer", HOST][..]] {
        let printed = lab.document(args);
        let doc = read_back(&printed);
        assert!(doc.operations.is_empty(), "{args:?}");
        let (exit, json) = lab.json(args);
        assert_eq!(exit, 0, "{json:#}");
        assert_eq!(json["api"]["flows"], 0);
        assert_eq!(json["api"]["operations"], 0);
        assert!(advice(&json).contains(&"no-flows"), "{json:#}");
    }
}

#[test]
fn a_named_host_keeps_its_flows_and_two_hosts_unnamed_are_refused() {
    let mut flows = shop();
    flows.push(exchange(
        "other.example.test",
        b"GET",
        "/elsewhere/7",
        &[],
        None,
        b"{}",
    ));
    let lab = Lab::with(&flows);
    let (exit, json) = lab.json(&["api", "infer", HOST]);
    assert_eq!(exit, 0, "{json:#}");
    assert_eq!(json["api"]["flows"], 5);
    let content = json["api"]["content"].as_str().expect("content");
    assert!(!content.contains("elsewhere"), "{content}");
    // The host is named in any case, with a port or a trailing dot.
    let (exit, upper) = lab.json(&["api", "infer", "APP.Example.TEST."]);
    assert_eq!(exit, 0, "{upper:#}");
    assert_eq!(upper["api"]["content"], json["api"]["content"]);

    let (exit, other) = lab.json(&["api", "infer", "other.example.test"]);
    assert_eq!(exit, 0, "{other:#}");
    assert_eq!(other["api"]["flows"], 1);
    assert!(
        other["api"]["content"]
            .as_str()
            .is_some_and(|c| c.contains("/elsewhere/{id}") && !c.contains("orders")),
        "{other:#}"
    );

    let (exit, none) = lab.json(&["api", "infer", "nobody.example.test"]);
    assert_eq!(exit, 0, "{none:#}");
    assert_eq!(none["api"]["flows"], 0);

    let (exit, both) = lab.json(&["api", "infer"]);
    assert_eq!(exit, 1, "{both:#}");
    assert_eq!(reason(&both), "api-infer-several-hosts");
    assert!(
        both["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot api infer app.example.test ")),
        "{both:#}"
    );

    let (exit, bad) = lab.json(&["api", "infer", "https://app.example.test/x"]);
    assert_eq!(exit, 1, "{bad:#}");
    assert_eq!(reason(&bad), "invalid-host");
}

#[test]
fn flows_teapot_sent_itself_are_never_read() {
    let mut flows = shop();
    for (origin, path) in [
        (Origin::Scan, "/scan-probe/1?q=%27"),
        (Origin::Fuzz, "/fuzz-probe/2"),
        (Origin::Race, "/race-probe/3"),
        (Origin::Minimise, "/minimise-probe/4"),
    ] {
        let mut f = exchange(HOST, b"GET", path, &[], None, b"{}");
        f.origin = origin;
        flows.push(f);
    }
    // A replay is the operator's own request: read.
    let mut replay = exchange(HOST, b"GET", "/replayed/5", &[], None, b"{}");
    replay.origin = Origin::Replay;
    flows.push(replay);
    let lab = Lab::with(&flows);
    // With no host named, too: the probes never reach the host rule.
    for args in [&["api", "infer", HOST][..], &["api", "infer"][..]] {
        let (exit, json) = lab.json(args);
        assert_eq!(exit, 0, "{json:#}");
        let content = json["api"]["content"].as_str().expect("content");
        assert!(!content.contains("probe"), "{content}");
        assert!(content.contains("/replayed/{id}"), "{content}");
        assert_eq!(json["api"]["flows"], 6, "{json:#}");
        assert_eq!(json["api"]["excluded_active"], 4, "{json:#}");
        assert!(advice(&json).contains(&"active-flows-not-read"), "{json:#}");
    }
    // Active flows of another host are not counted against this one.
    let mut f = exchange("other.example.test", b"GET", "/x", &[], None, b"{}");
    f.origin = Origin::Scan;
    write_flows(&lab.root, &[f]);
    let (exit, json) = lab.json(&["api", "infer", HOST]);
    assert_eq!(exit, 0, "{json:#}");
    assert_eq!(json["api"]["excluded_active"], 4, "{json:#}");
}

#[test]
fn output_writes_a_private_file_and_prints_no_document() {
    let lab = Lab::with(&shop());
    let printed = lab.document(&["api", "infer", HOST]);
    let (exit, json) = lab.json(&["api", "infer", HOST, "-o", "out/api.json"]);
    // The directory does not exist: nothing is made.
    assert_eq!(exit, 2, "{json:#}");
    fs::create_dir(lab.work().join("out")).expect("dir");
    let (exit, json) = lab.json(&["api", "infer", HOST, "-o", "out/api.json"]);
    assert_eq!(exit, 0, "{json:#}");
    let path = lab.work().join("out/api.json");
    // The temporary directory may be reached through a link.
    let reported = json["api"]["path"].as_str().expect("path");
    assert!(Path::new(reported).is_absolute(), "{reported}");
    assert_eq!(
        fs::canonicalize(reported).expect("reported"),
        fs::canonicalize(&path).expect("path")
    );
    assert_eq!(json["api"]["mode"], "0600");
    assert!(
        json["api"].get("content").is_none_or(Value::is_null),
        "{json:#}"
    );
    assert_eq!(fs::read(&path).expect("file"), printed);
    let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(json["api"]["bytes"].as_u64(), Some(printed.len() as u64));
    // Text output with a file says where it went, not the document.
    let out = lab.run(&["api", "infer", HOST, "-o", "out/api.json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(!stdout(&out).contains("\"openapi\""), "{}", stdout(&out));
}

#[test]
fn hostile_bytes_come_out_escaped_as_ascii() {
    let flows = vec![
        exchange(
            HOST,
            b"POST",
            "/caf\u{e9}/\x1b]52;c;x\x07?n\u{202e}ame=\x1b[2Jv",
            &[("x-evil", "\u{1b}[31mred")],
            Some((
                "application/json",
                "{\"k\\u001b[1m\":\"\\u202e\\u0007v\",\"\u{1f600}\":1}".as_bytes(),
            )),
            br#"{"\u0007bell":"\u001b]8;;http://x\u0007"}"#,
        ),
        exchange(HOST, b"GET", "/plain", &[], None, b"\xff\xfe not json"),
    ];
    let lab = Lab::with(&flows);
    let printed = lab.document(&["api", "infer", HOST]);
    assert!(
        printed
            .iter()
            .all(|b| b.is_ascii() && (*b >= b' ' || *b == b'\n')),
        "{}",
        String::from_utf8_lossy(&printed)
    );
    let value: Value = serde_json::from_slice(&printed).expect("json");
    // Intact in the document: escaped, not dropped.
    let mut texts = Vec::new();
    strings(&value, &mut texts);
    assert!(texts.iter().any(|t| t == "k\u{1b}[1m"), "{texts:?}");
    assert!(texts.iter().any(|t| t == "\u{1f600}"), "{texts:?}");
    assert!(texts.iter().any(|t| t == "\u{202e}\u{7}v"), "{texts:?}");
    assert!(texts.iter().any(|t| t == "\u{7}bell"), "{texts:?}");
    read_back(&printed);
}

/// Every string and object key in `value`.
fn strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => items.iter().for_each(|v| strings(v, out)),
        Value::Object(map) => {
            for (k, v) in map {
                out.push(k.clone());
                strings(v, out);
            }
        }
        _ => {}
    }
}

#[test]
fn the_engine_gives_the_same_bytes() {
    let lab = Lab::with(&shop());
    let offline = lab.document(&["api", "infer", HOST]);
    let (exit, started) = lab.json(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
    assert_eq!(exit, 0, "{started:#}");
    let stop = || {
        let _ = lab.run(&["proxy", "stop", "--timeout", "10"]);
    };
    let printed = lab.run(&["api", "infer", HOST]);
    // The CLI makes a relative path absolute before the engine sees it.
    let (exit_file, written) = lab.json(&["api", "infer", HOST, "--output", "api.json"]);
    let (exit_two, two) = lab.json(&["api", "infer", "x y"]);
    stop();
    assert_eq!(code(&printed), 0, "{}", stderr(&printed));
    assert_eq!(printed.stdout, offline);
    assert_eq!(exit_file, 0, "{written:#}");
    assert_eq!(
        fs::read(lab.work().join("api.json")).expect("file"),
        offline
    );
    assert_eq!(exit_two, 1, "{two:#}");
    assert_eq!(reason(&two), "invalid-host");
}

#[test]
fn the_help_says_what_is_read_and_what_never_is() {
    let lab = Lab::with(&[]);
    let out = lab.run(&["api", "infer", "--help"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for needle in ["OpenAPI 3.1", "scan", "[REDACTED]", "--output"] {
        assert!(text.contains(needle), "help lacks {needle:?}: {text}");
    }
}
