//! The bundled active check `exposed.files` (`bundled/active-exposed.lua`;
//! bn-1455) run on built answers through a fake sender: each kind of file
//! found by its shape, every way a site can answer 200 or redirect without
//! having the file, and the ways an answer can be no evidence (challenged,
//! refused, cut, unstable). The same check against the testbed through a
//! real scan is `teapot-engine`'s `lab/active_exposed.rs`.
//!
//! The harness is a trimmed copy of the one of `bundled_ssti_tests.rs`
//! (its helpers are private to that file and the sibling bone owns it).

use std::fmt::Write as _;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use teapot_core::findings::Confidence;
use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Response, StatusLine, Timing, WireBytes,
};
use teapot_core::points::{Options, points};
use teapot_core::session::logged_out::CompiledRule;

use super::*;
use crate::api::check_ctx::{
    ActiveCall, CheckOp, CheckResponse, CheckValue, ReportRequest, ResponseClass,
};
use crate::handoff::{BodyState, FlowSnapshot, OpId};
use crate::loader::bundled::ALL;
use crate::loader::{Choice, Planned, ScriptFile, check_setup, commit, prepare};
use crate::ops::{Caller, CompletionFn, Job, JobId, JobKind, JobResult, OpRunner, OpValue};
use crate::script::{Generation, ScriptId, Source};

/// Hang guard only (rule 11).
const HANG: Duration = Duration::from_secs(30);

/// The check's id.
const CHECK: &str = "exposed.files";

/// A marker value a test `.env` holds: no finding may carry it.
const MARKER: &str = "marker-value-5c1e9a07";

/// Sends of a silent site: the two random names and the 118 list names.
const SILENT_SENDS: usize = 120;

/// What a site makes of a name (the payload written at the last segment).
type Site = Box<dyn Fn(&str) -> CheckResponse + Send + Sync>;

/// Answers each check op from a [`Site`] and keeps what the check did.
struct Fake {
    site: Site,
    /// Refuse every send after this many with `payload-ceiling`.
    ceiling: Option<usize>,
    sent: Mutex<Vec<String>>,
    reports: Mutex<Vec<ReportRequest>>,
}

fn answer(status: u16, ctype: &str, body: &[u8]) -> CheckResponse {
    let mut headers = Headers::new();
    headers.push("Content-Type", ctype);
    CheckResponse {
        class: ResponseClass::Answered,
        status: Some(status),
        headers,
        body: body.to_vec(),
        length: body.len() as u64,
        truncated: false,
        elapsed: Duration::from_millis(5),
        blocked: None,
        flow: Some(FlowId(1)),
        refused: None,
        message: None,
    }
}

fn text(status: u16, body: &str) -> CheckResponse {
    answer(status, "text/plain", body.as_bytes())
}

fn html(status: u16, body: &str) -> CheckResponse {
    answer(status, "text/html", body.as_bytes())
}

fn not_found() -> CheckResponse {
    html(404, "<h1>Not found</h1>")
}

impl OpRunner for Fake {
    fn start(&self, _job: JobId, _op: OpId, request: OpRequest, done: CompletionFn) {
        let OpRequest::Check(op) = request else {
            panic!("only check ops are expected");
        };
        let value = match op {
            CheckOp::Send(edit) => {
                let name = String::from_utf8_lossy(&edit.payload).into_owned();
                let n = {
                    let mut sent = self.sent.lock().expect("lock");
                    sent.push(name.clone());
                    sent.len()
                };
                let mut r = if self.ceiling.is_some_and(|c| n > c) {
                    CheckResponse::refused("payload-ceiling", "the declared payloads are sent")
                } else {
                    (self.site)(&name)
                };
                if r.flow.is_some() {
                    r.flow = Some(FlowId(100 + n as u64));
                }
                CheckValue::Response(Box::new(r))
            }
            CheckOp::Report(report) => {
                self.reports.lock().expect("lock").push(*report);
                CheckValue::Reported {
                    finding: 1,
                    new: true,
                }
            }
            other => panic!("unexpected {other:?}"),
        };
        done(Ok(OpValue::Check(value)));
    }

    fn cancel(&self, _job: JobId) {}
}

/// The bundled scripts, loaded as the engine loads them.
fn pack() -> crate::check::Setup {
    Box::new(|lua: &Lua| {
        check_setup(crate::loader::bundled::LIBRARY)(lua)?;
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

/// The base flow: `method target`, answered `200` with `captured`.
fn snapshot(method: &str, target: &str, captured: &str) -> FlowSnapshot {
    let timing: Timing = serde_json::from_str(
        r#"{"start":"2026-11-19T10:00:00Z","headers_done":null,"body_done":null}"#,
    )
    .expect("timing");
    let mut headers = Headers::default();
    headers.push("Content-Type", b"text/html".to_vec());
    FlowSnapshot {
        flow: Flow {
            http_version: None,
            h2_stream: None,
            id: FlowId(7),
            state: FlowState::Complete,
            origin: Origin::Proxy,
            parent: None,
            provenance: Provenance::Relayed,
            destination: Some(Destination {
                scheme: Scheme::Http,
                host: "shop.example.com".to_owned(),
                port: 80,
            }),
            connection: ConnectionFacts::default(),
            request: Request {
                line: Some(RequestLine {
                    method: method.into(),
                    target: target.into(),
                    version: HttpVersion::Http11,
                }),
                headers: Headers::default(),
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
                    status: 200,
                    reason: "".into(),
                }),
                headers,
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
        response_body: BodyState::Buffered {
            decoded: captured.as_bytes().to_vec(),
            raw: None,
        },
        in_scope: true,
    }
}

/// What one run did.
struct Outcome {
    sent: Vec<String>,
    reports: Vec<ReportRequest>,
}

/// Runs the check once at the path point called `at` of `method target`.
fn run_at(method: &str, target: &str, at: &str, ceiling: Option<usize>, site: Site) -> Outcome {
    let fake = Arc::new(Fake {
        site,
        ceiling,
        sent: Mutex::new(Vec::new()),
        reports: Mutex::new(Vec::new()),
    });
    let runner: Arc<dyn OpRunner> = Arc::clone(&fake) as Arc<dyn OpRunner>;
    let host = CheckHost::start(Limits::default(), runner, pack()).expect("start");
    let snap = snapshot(method, target, "<h1>Cart</h1>");
    let point = points(&snap.flow.request, b"", &Options::default())
        .into_iter()
        .find(|p| p.name == at)
        .unwrap_or_else(|| panic!("the point {at}"));
    let (tx, rx) = mpsc::channel::<(JobId, JobResult)>();
    host.submit(Job {
        id: JobId(1),
        kind: JobKind::Active(Box::new(ActiveCall {
            macro_target: false,
            nonce: String::new(),
            script: "active-exposed".to_owned(),
            check: CHECK.to_owned(),
            flow: Arc::new(snap),
            point: Some(point),
            probe: None,
        })),
        caller: Caller {
            script: Some("active-exposed".to_owned()),
            depth: 0,
        },
        done: Box::new(move |r| {
            let _ = tx.send((JobId(1), r));
        }),
    })
    .expect("queued");
    let (_, result) = rx.recv_timeout(HANG).expect("done");
    result.unwrap_or_else(|e| panic!("the run failed: {e:?}"));
    host.stop();
    let sent = fake.sent.lock().expect("lock").clone();
    let reports = fake.reports.lock().expect("lock").clone();
    Outcome { sent, reports }
}

/// The ordinary run: `GET /shop/cart`, at its last segment.
fn run_on(site: Site) -> Outcome {
    run_at("GET", "/shop/cart", "cart@2", None, site)
}

/// A site that serves `files` (name, answer) and answers `404` otherwise.
fn serving(files: Vec<(&'static str, CheckResponse)>) -> Site {
    Box::new(move |name: &str| {
        files
            .iter()
            .find(|(n, _)| *n == name)
            .map_or_else(not_found, |(_, r)| r.clone())
    })
}

fn silent(o: &Outcome) {
    assert!(o.reports.is_empty(), "no finding expected: {:?}", o.reports);
}

fn one(o: &Outcome) -> &ReportRequest {
    assert_eq!(o.reports.len(), 1, "one finding: {:?}", o.reports);
    &o.reports[0]
}

const GIT_HEAD: &str = "ref: refs/heads/main\n";

fn env_file() -> String {
    format!(
        "APP_ENV=production\nDB_HOST=db.internal.test\nDB_PASSWORD={MARKER}\nSESSION_SALT=salt-{MARKER}\n"
    )
}

fn zip() -> CheckResponse {
    answer(
        200,
        "application/zip",
        b"PK\x03\x04\x14\x00\x00\x00\x00\x00fake archive\x00",
    )
}

const ADMIN_PAGE: &str = "<html><head><title>Administrator login</title></head><body><h1>Administrator login</h1><input type=\"password\" name=\"pw\"></body></html>";

// ---- found ----------------------------------------------------------------

#[test]
fn a_git_head_is_found_by_its_ref_and_asked_for_twice() {
    let o = run_on(serving(vec![(".git/HEAD", text(200, GIT_HEAD))]));
    let report = one(&o);
    assert_eq!(report.confidence, Confidence::Firm);
    assert_eq!(report.detail["name"], ".git/HEAD");
    assert_eq!(
        report.point.as_deref(),
        Some(".git/HEAD"),
        "one finding per file"
    );
    assert_eq!(report.detail["kind"], "git");
    assert_eq!(report.detail["format"], "head");
    assert_eq!(report.detail["directory"], "/shop/");
    assert_eq!(report.detail["confirmed"], true);
    // The two random names, the list until the hit, the hit again, then the
    // rest of the list.
    assert_eq!(o.sent.len(), SILENT_SENDS + 1, "{:?}", o.sent);
    assert_eq!(o.sent.iter().filter(|n| *n == ".git/HEAD").count(), 2);
    // The answer, its confirmation and the random-name control.
    assert_eq!(report.evidence.len(), 3, "{:?}", report.evidence);
    assert!(
        report.detail["point"]
            .as_str()
            .is_some_and(|p| p.ends_with("path:2")),
        "{:?}",
        report.detail
    );
}

#[test]
fn an_env_is_reported_by_key_names_and_never_a_value() {
    let body = env_file();
    let o = run_on(serving(vec![(".env", text(200, &body))]));
    let report = one(&o);
    assert_eq!(report.confidence, Confidence::Firm);
    assert_eq!(
        report.detail["names"],
        serde_json::json!(["APP_ENV", "DB_HOST", "DB_PASSWORD", "SESSION_SALT"])
    );
    assert_eq!(report.detail["count"], 4);
    assert_eq!(report.detail["masked"], "KEY=****");
    assert_eq!(report.detail["bytes"], body.len());
    let everything = format!("{report:?}");
    assert!(!everything.contains(MARKER), "{everything}");
    assert!(!everything.contains("db.internal.test"), "{everything}");
    assert!(!everything.contains("production"), "{everything}");
}

#[test]
fn a_backup_archive_is_found_by_its_magic_in_each_format() {
    let formats: [(&[u8], &str); 6] = [
        (b"PK\x03\x04rest", "zip"),
        (b"\x1f\x8b\x08\x00rest", "gzip"),
        (b"BZh91AY&SYrest", "bzip2"),
        (b"7z\xbc\xaf\x27\x1c\x00\x04rest", "7z"),
        (b"Rar!\x1a\x07\x00rest", "rar"),
        (b"\xfd7zXZ\x00rest", "xz"),
    ];
    for (magic, format) in formats {
        let o = run_on(serving(vec![(
            "backup.zip",
            answer(200, "application/octet-stream", magic),
        )]));
        assert_eq!(o.reports.len(), 1, "{format}: {:?}", o.reports);
        let report = one(&o);
        assert_eq!(report.detail["kind"], "archive", "{format}");
        assert_eq!(report.detail["format"], format);
        assert_eq!(report.confidence, Confidence::Firm);
    }
    let mut tar = vec![0u8; 512];
    tar[257..262].copy_from_slice(b"ustar");
    let o = run_on(serving(vec![(
        "backup.zip",
        answer(200, "application/x-tar", &tar),
    )]));
    assert_eq!(one(&o).detail["format"], "tar");
}

#[test]
fn an_admin_page_is_found_by_its_own_shape_and_is_only_tentative() {
    let o = run_on(serving(vec![("administrator", html(200, ADMIN_PAGE))]));
    let report = one(&o);
    assert_eq!(report.confidence, Confidence::Tentative);
    assert_eq!(report.detail["kind"], "admin");
    assert_eq!(report.detail["format"], "login-page");
}

#[test]
fn every_kind_is_found_by_its_shape() {
    let cases: Vec<(&str, CheckResponse)> = vec![
        (
            ".git/config",
            text(200, "[core]\n\trepositoryformatversion = 0\n"),
        ),
        (
            ".git/logs/HEAD",
            text(
                200,
                &format!("{0} {0} Dev <d@x> 1 +0000\tclone\n", "a".repeat(40)),
            ),
        ),
        (
            ".git/index",
            answer(
                200,
                "application/octet-stream",
                b"DIRC\0\0\0\x02\0\0\0\x01rest",
            ),
        ),
        (".svn/entries", text(200, "12\n\ndir\n0\n")),
        (
            ".svn/wc.db",
            answer(200, "application/octet-stream", b"SQLite format 3\0rest"),
        ),
        (".hg/requires", text(200, "revlogv1\nstore\nfncache\n")),
        (
            ".DS_Store",
            answer(200, "application/octet-stream", b"\0\0\0\x01Bud1\0\0"),
        ),
        (
            ".htpasswd",
            text(200, "admin:$apr1$abcdefgh$0123456789abcdefghijkl\n"),
        ),
        (
            "backup.sql",
            text(200, "-- MySQL dump 10.13\nCREATE TABLE t (a int);\n"),
        ),
        (
            "wp-config.php.bak",
            text(200, "<?php\ndefine('DB_NAME', 'x');\n"),
        ),
        (
            "id_rsa",
            text(
                200,
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0123456789\n-----END RSA PRIVATE KEY-----\n",
            ),
        ),
        (
            ".git-credentials",
            text(200, "https://user:pass@example.test\n"),
        ),
        (
            ".npmrc",
            text(200, "//registry.example.test/:_authToken=abc\n"),
        ),
        (
            ".docker/config.json",
            text(200, "{\"auths\": {\"r.test\": {}}}"),
        ),
        (
            ".aws/credentials",
            text(200, "[default]\naws_access_key_id = AKIAEXAMPLE\n"),
        ),
    ];
    each_is_found(cases);
}

/// `text` as a Latin-1 page has it.
fn latin1(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| u8::try_from(c).expect("a Latin-1 character"))
        .collect()
}

/// bn-384g9: a title and an attribute in any charset; lines that begin with a
/// byte that is no UTF-8 are counted like the others.
#[test]
fn a_page_in_another_charset_is_judged_like_the_same_page_in_utf8() {
    let login = "<title>Administración</title><input placeholder=\"Contraseña\" type=\"password\">";
    let env = "# clé\nNOM=été\nÉTAT=1\nDB_HOST=db\nDB_USER=café\n";
    let prose = "A=1\nB=2\nété un\nété deux\nété trois\n";
    for (charset, bytes) in [
        ("latin-1", latin1 as fn(&str) -> Vec<u8>),
        ("utf-8", |text| text.as_bytes().to_vec()),
    ] {
        let page = |name, ctype, body: &str| {
            let site = serving(vec![(name, answer(200, ctype, &bytes(body)))]);
            run_on(site)
        };
        let found = page("administrator", "text/html", login);
        assert_eq!(found.reports.len(), 1, "{charset}");
        assert_eq!(one(&found).detail["format"], "login-page", "{charset}");
        let found = page(".env", "text/plain", env);
        assert_eq!(found.reports.len(), 1, "{charset}");
        assert_eq!(one(&found).detail["kind"], "env", "{charset}");
        silent(&page(".env", "text/plain", prose));
        // th-zpaok7: also in the tag, and in a title that is the whole sign.
        for (name, format, body) in [
            (
                "administrator",
                "login-page",
                "<title lang=\"café\">Admin</title><input type=\"password\">",
            ),
            (
                "phpmyadmin/",
                "phpmyadmin",
                "<title>café phpMyAdmin</title>",
            ),
            (
                "phpmyadmin/",
                "adminer",
                "<title>Connexion à Adminer</title>",
            ),
        ] {
            let found = page(name, "text/html", body);
            assert_eq!(found.reports.len(), 1, "{charset}: {body}");
            assert_eq!(one(&found).detail["format"], format, "{charset}");
            // The rule holds for the very page it was made from.
            let verify = one(&found).detail["verify"].as_str().expect("a rule");
            let mut snap = snapshot("GET", "/x", "");
            let response = snap.flow.response.as_mut().expect("response");
            response.line.as_mut().expect("line").status = 200;
            response.headers = Headers::default();
            response.headers.push("Content-Type", "text/html");
            let rule = CompiledRule::parse(verify).expect("a rule");
            assert!(
                rule.matches(response, &bytes(body), true),
                "{charset}: {verify}"
            );
        }
    }
}

/// Each (name, answer) alone on a site: one confirmed finding for the name.
fn each_is_found(cases: Vec<(&'static str, CheckResponse)>) {
    for (name, response) in cases {
        let o = run_on(serving(vec![(name, response)]));
        assert_eq!(o.reports.len(), 1, "{name}: {:?}", o.reports);
        assert_eq!(o.reports[0].detail["name"], name);
        assert_eq!(o.reports[0].detail["confirmed"], true, "{name}");
    }
}

#[test]
fn every_diagnostic_listing_and_admin_kind_is_found_by_its_shape() {
    let cases: Vec<(&str, CheckResponse)> = vec![
        (
            "phpinfo.php",
            html(200, "<title>phpinfo()</title><body>PHP</body>"),
        ),
        (
            "server-status",
            html(200, "<h1>Apache Server Status for shop (via 1.2.3.4)</h1>"),
        ),
        (
            "actuator/env",
            answer(200, "application/json", b"{\"propertySources\": []}"),
        ),
        ("elmah.axd", html(200, "<h1>Error Log for SHOP</h1>")),
        ("console", html(200, "<h1>Interactive Console</h1>")),
        (
            "backup/",
            html(
                200,
                "<html><head><title>Index of /shop/backup</title></head></html>",
            ),
        ),
        (
            "phpmyadmin/",
            html(200, "<html><head><title>phpMyAdmin</title></head></html>"),
        ),
        (
            "wp-login.php",
            html(200, "<form><input id=\"user_login\"></form>"),
        ),
        (
            "db.sqlite",
            answer(200, "application/octet-stream", b"SQLite format 3\0rest"),
        ),
    ];
    each_is_found(cases);
}

#[test]
fn the_verify_rule_holds_for_the_file_and_not_for_the_soft_page() {
    let soft = "<h1>Sorry</h1><p>We could not find that page.</p>";
    let cases: Vec<(&str, CheckResponse)> = vec![
        (".git/HEAD", text(200, GIT_HEAD)),
        (
            ".git/config",
            text(200, "[core]\n\trepositoryformatversion = 0\n"),
        ),
        (".env", text(200, &env_file())),
        ("backup.sql", text(200, "-- MySQL dump 10.13\n")),
        ("wp-config.php.bak", text(200, "<?php\n$x = 1;\n")),
        (
            "id_rsa",
            text(
                200,
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0123456789\n",
            ),
        ),
        ("phpinfo.php", html(200, "<title>phpinfo()</title>")),
        ("administrator", html(200, ADMIN_PAGE)),
        ("backup/", html(200, "<title>Index of /shop/backup</title>")),
        ("phpmyadmin/", html(200, "<title>phpMyAdmin</title>")),
        ("backup.zip", zip()),
        (
            ".DS_Store",
            answer(200, "application/octet-stream", b"\0\0\0\x01Bud1\0\0"),
        ),
    ];
    for (name, response) in cases {
        let body = response.body.clone();
        let o = run_on(serving(vec![(name, response)]));
        let verify = one(&o).detail["verify"]
            .as_str()
            .unwrap_or_else(|| panic!("{name}: a verify rule"))
            .to_owned();
        let rule = CompiledRule::parse(&verify).unwrap_or_else(|e| panic!("{name}: {verify}: {e}"));
        let on = |status: u16, body: &[u8], ctype: &str| {
            let mut snap = snapshot("GET", "/shop/x", "");
            let response = snap.flow.response.as_mut().expect("response");
            response.line.as_mut().expect("line").status = status;
            response.headers = Headers::default();
            response
                .headers
                .push("Content-Type", ctype.as_bytes().to_vec());
            rule.matches(response, body, true)
        };
        let ctype = if name == ".DS_Store" || name == "backup.zip" {
            "application/octet-stream"
        } else {
            "text/plain"
        };
        assert!(on(200, &body, ctype), "{name}: {verify} on the file");
        assert!(!on(404, &body, ctype), "{name}: {verify} on a 404");
        assert!(
            !on(200, soft.as_bytes(), "text/html"),
            "{name}: {verify} on the soft page"
        );
    }
}

/// bn-384g9: the rule for a binary file goes by what the filter's `type:` looks
/// at, so it holds for the very answer it was made from.
#[test]
fn the_rule_for_a_binary_file_reads_the_type_as_the_filter_does() {
    for (ctype, verify) in [
        ("application/zip", "status:200 not type:html"),
        (
            "application/zip; name=\"a.html.zip\"",
            "status:200 not type:html",
        ),
        ("application/zip, text/html", "status:200"),
        ("text/html; charset=utf-8", "status:200"),
        ("", "status:200"),
    ] {
        let magic = b"PK\x03\x04rest";
        let o = run_on(serving(vec![("backup.zip", answer(200, ctype, magic))]));
        assert_eq!(one(&o).detail["verify"], verify, "{ctype}");
        let mut snap = snapshot("GET", "/shop/backup.zip", "");
        let response = snap.flow.response.as_mut().expect("response");
        response.line.as_mut().expect("line").status = 200;
        response.headers = Headers::default();
        if !ctype.is_empty() {
            response.headers.push("Content-Type", ctype);
        }
        let rule = CompiledRule::parse(verify).expect("a rule");
        assert!(rule.matches(response, magic, true), "{ctype}");
    }
}

#[test]
fn a_hit_is_a_finding_and_the_list_keeps_going() {
    let body = env_file();
    let o = run_on(serving(vec![
        (".env", text(200, &body)),
        (".git/HEAD", text(200, GIT_HEAD)),
    ]));
    assert_eq!(o.reports.len(), 2, "{:?}", o.reports);
    assert_eq!(o.sent.len(), SILENT_SENDS + 2);
}

// ---- silent ---------------------------------------------------------------

#[test]
fn a_site_with_none_of_the_files_is_silent_and_sends_exactly_its_list() {
    let o = run_on(serving(vec![]));
    silent(&o);
    assert_eq!(o.sent.len(), SILENT_SENDS, "{:?}", o.sent);
    // Random names first, then the list in priority order.
    assert_eq!(o.sent[0], "tpt-nf-4f9a2c7e");
    assert_eq!(o.sent[1], "tpt-nf-81d03b5a.zip");
    assert_eq!(&o.sent[2..5], [".git/HEAD", ".env", ".git/config"]);
    let mut unique = o.sent;
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), SILENT_SENDS, "no name twice");
}

#[test]
fn a_site_that_answers_200_to_everything_is_silent() {
    let page = "<h1>Sorry</h1><p>We could not find the page you were looking for.</p>";
    let o = run_on(Box::new(move |_| html(200, page)));
    silent(&o);
    assert_eq!(o.sent.len(), SILENT_SENDS);
}

#[test]
fn a_site_whose_every_path_is_the_same_file_shaped_page_is_silent() {
    // Every path answers the same KEY=value text, a git ref, a zip: not a
    // file the site holds, a site that answers one thing for any name.
    for page in [
        env_file().into_bytes(),
        GIT_HEAD.as_bytes().to_vec(),
        ADMIN_PAGE.as_bytes().to_vec(),
        b"PK\x03\x04same".to_vec(),
    ] {
        let o = run_on(Box::new(move |_| answer(200, "text/html", &page)));
        silent(&o);
    }
}

#[test]
fn a_site_that_answers_every_path_with_a_login_page_is_silent() {
    // The 200 login wall: the admin shape is there, but so it is for a
    // random name.
    let o = run_on(Box::new(|_| html(200, ADMIN_PAGE)));
    silent(&o);
    // A redirect to the login page.
    let o = run_on(Box::new(|_| {
        let mut r = text(302, "");
        r.headers.push("Location", "/login");
        r
    }));
    silent(&o);
    assert_eq!(o.sent.len(), SILENT_SENDS);
}

#[test]
fn a_site_with_a_dynamic_soft_page_does_not_report_its_admin_look() {
    // 200 for any name, the page changes each time and always looks like a
    // login page.
    let count = Arc::new(Mutex::new(0u32));
    let o = run_on(Box::new(move |_| {
        let n = {
            let mut guard = count.lock().expect("lock");
            *guard += 1;
            *guard
        };
        html(
            200,
            &ADMIN_PAGE.replace("Administrator", &format!("Administrator {n}")),
        )
    }));
    silent(&o);
}

#[test]
fn a_challenge_ends_the_run_and_is_never_evidence() {
    let blocked = || {
        let mut r = html(403, "Just a moment...");
        r.class = ResponseClass::Blocked;
        r.blocked = Some("cloudflare/cloudflare-mitigated".to_owned());
        r
    };
    // At the control.
    let o = run_on(Box::new(move |_| blocked()));
    silent(&o);
    assert_eq!(o.sent.len(), 1, "{:?}", o.sent);
    // Part way through the list: the file is not asked for again.
    let o = run_on(Box::new(move |name| {
        if name == ".env" {
            blocked()
        } else {
            not_found()
        }
    }));
    silent(&o);
    assert_eq!(o.sent.len(), 4, "{:?}", o.sent);
}

#[test]
fn a_refusal_ends_the_run_at_the_first_refused_send() {
    let o = run_at("GET", "/shop/cart", "cart@2", Some(5), serving(vec![]));
    silent(&o);
    assert_eq!(
        o.sent.len(),
        6,
        "five sent, one refused, no loop: {:?}",
        o.sent
    );
    let o = run_on(Box::new(|_| {
        CheckResponse::refused("out-of-scope", "not in scope")
    }));
    silent(&o);
    assert_eq!(o.sent.len(), 1);
}

#[test]
fn a_ceiling_reached_at_the_confirmation_gives_a_tentative_finding() {
    // 2 random names, .git/HEAD, then the confirmation is the 4th send.
    let o = run_at(
        "GET",
        "/shop/cart",
        "cart@2",
        Some(3),
        serving(vec![(".git/HEAD", text(200, GIT_HEAD))]),
    );
    let report = one(&o);
    assert_eq!(report.confidence, Confidence::Tentative);
    assert_eq!(report.detail["confirmed"], false);
    assert_eq!(o.sent.len(), 4);
    assert_eq!(report.evidence.len(), 2, "the answer and the control");
}

#[test]
fn an_unstable_site_gives_no_finding() {
    // The probes fail.
    let o = run_on(Box::new(|_| html(503, "busy")));
    silent(&o);
    assert_eq!(o.sent.len(), 1);
    let o = run_on(Box::new(|_| html(429, "slow down")));
    silent(&o);
    // The file is there once and gone the second time.
    let count = Arc::new(Mutex::new(0u32));
    let o = run_on(Box::new(move |name| {
        if name == ".git/HEAD" {
            let mut n = count.lock().expect("lock");
            *n += 1;
            if *n == 1 {
                return text(200, GIT_HEAD);
            }
        }
        not_found()
    }));
    silent(&o);
    assert_eq!(o.sent.len(), SILENT_SENDS + 1, "asked twice, then went on");
}

#[test]
fn a_200_is_not_the_file() {
    // The name answers 200 with something that has the wrong shape.
    let o = run_on(serving(vec![
        (".git/HEAD", html(200, "<html>Welcome</html>")),
        (
            ".env",
            html(200, "<html><body>a = 1\nb = 2\n</body></html>"),
        ),
        ("backup.zip", html(200, "<html>PK\x03\x04</html>")),
        ("administrator", html(200, "<h1>Welcome</h1>")),
        (".htpasswd", text(200, "nothing here")),
        ("id_rsa", text(200, "-----BEGIN RSA PRIVATE KEY-----")),
    ]));
    silent(&o);
}

#[test]
fn a_text_file_cut_at_the_cap_is_not_a_file_but_a_big_archive_is() {
    let mut cut = text(200, &env_file());
    cut.truncated = true;
    silent(&run_on(serving(vec![(".env", cut)])));
    let mut big = zip();
    big.truncated = true;
    let o = run_on(serving(vec![("backup.zip", big)]));
    assert_eq!(o.reports.len(), 1);
}

#[test]
fn an_empty_or_error_answer_is_not_a_file() {
    silent(&run_on(serving(vec![
        (".env", text(200, "")),
        (".git/HEAD", text(403, GIT_HEAD)),
        ("backup.zip", answer(500, "application/zip", b"PK\x03\x04")),
    ])));
}

// ---- where it runs --------------------------------------------------------

#[test]
fn it_acts_only_at_the_last_segment_of_a_get_file_path() {
    // Not the last segment: nothing is sent.
    let o = run_at("GET", "/shop/cart", "shop@1", None, serving(vec![]));
    assert!(o.sent.is_empty(), "{:?}", o.sent);
    // A directory path (trailing slash) is not written.
    let o = run_at("GET", "/shop/cart/", "cart@2", None, serving(vec![]));
    assert!(o.sent.is_empty(), "{:?}", o.sent);
    // POST.
    let o = run_at("POST", "/shop/cart", "cart@2", None, serving(vec![]));
    assert!(o.sent.is_empty(), "{:?}", o.sent);
    // A longer path: its own last segment, any query is not a segment.
    let o = run_at("GET", "/a/b/c/d?x=1", "d@4", None, serving(vec![]));
    assert_eq!(o.sent.len(), SILENT_SENDS);
    let o = run_at("GET", "/a/b/c/d?x=1", "c@3", None, serving(vec![]));
    assert!(o.sent.is_empty(), "{:?}", o.sent);
}

// ---- hostile text ---------------------------------------------------------

#[test]
fn a_hostile_env_is_bounded_and_printable() {
    // Longer than the head that is read: judged from a part, never a finding.
    let mut big = String::new();
    for i in 0..20_000 {
        let _ = writeln!(big, "K{i}={}", "v".repeat(40));
    }
    let mut r = text(200, &big);
    r.length = big.len() as u64;
    silent(&run_on(serving(vec![(".env", r)])));
    // More than 400 lines inside the head: also never a finding from a part.
    let mut many = String::new();
    for i in 0..500 {
        let _ = writeln!(many, "K{i}=v");
    }
    assert!(many.len() < 16_384);
    silent(&run_on(serving(vec![(".env", text(200, &many))])));
    // Inside both bounds: reported by names, bounded.
    let mut mid = String::new();
    for i in 0..300 {
        let _ = writeln!(mid, "K{i}={}", "v".repeat(20));
    }
    assert!(mid.len() < 16_384);
    let mut r = text(200, &mid);
    r.length = mid.len() as u64;
    let o = run_on(serving(vec![(".env", r)]));
    let report = one(&o);
    let names = report.detail["names"].as_array().expect("names");
    assert!(names.len() <= 50, "{}", names.len());
    assert!(names.iter().all(|n| n.as_str().is_some_and(|s| {
        s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
    })));
    assert!(report.detail["count"].as_u64().is_some_and(|c| c <= 400));
}

#[test]
fn a_hostile_path_is_cut_and_escaped_in_the_directory() {
    let long = "d".repeat(2000);
    let target = format!("/{long}\u{7}/cart");
    let o = run_at(
        "GET",
        &target,
        "cart@2",
        None,
        serving(vec![(".git/HEAD", text(200, GIT_HEAD))]),
    );
    let dir = one(&o).detail["directory"]
        .as_str()
        .expect("directory")
        .to_owned();
    assert!(dir.len() <= 200, "{}", dir.len());
    assert!(dir.bytes().all(|b| (0x20..0x7f).contains(&b)), "{dir:?}");
}

#[test]
fn binary_garbage_and_control_bytes_in_a_body_do_not_break_matching() {
    let junk: Vec<u8> = (0..=255u8).cycle().take(200_000).collect();
    let o = run_on(Box::new(move |_| {
        answer(200, "application/octet-stream", &junk)
    }));
    silent(&o);
}

#[test]
fn the_check_is_registered_with_the_declared_ceilings() {
    let lua = Lua::new();
    (check_setup(crate::loader::bundled::LIBRARY))(&lua).expect("setup");
    let file = ScriptFile::new(
        ScriptId::new("active-exposed", Source::Bundled, None),
        include_bytes!("../../bundled/active-exposed.lua").to_vec(),
    );
    let regs = prepare(&lua, Generation(1), &[file], &|| {})
        .remove(0)
        .expect("loads")
        .checks;
    assert_eq!(regs.len(), 1);
    let spec = regs[0].spec().expect("active");
    assert_eq!(spec.id, CHECK);
    assert_eq!(spec.classes, [teapot_core::points::PointClass::Path]);
    assert_eq!(
        (
            spec.payloads.quick,
            spec.payloads.standard,
            spec.payloads.thorough
        ),
        (10, 40, 120)
    );
    assert_eq!(spec.baselines, 0);
    // The ceiling is the most a silent run sends in each profile; the list
    // is the thorough ceiling less the two random names.
    assert_eq!(SILENT_SENDS, 120);
}
