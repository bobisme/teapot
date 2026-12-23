//! CLI tests of bn-oy72: a login or bearer token seen on in-scope traffic is
//! offered as a session, on `flows list` (advice) and `flows tail` (an
//! `advice` item), once each, until a session holds it; the offered command
//! saves it; the capture proposes a probe page and a logged-out rule, so
//! `sessions check` works with no `--url` and tells when the session is
//! expired server-side. No token or cookie value is printed anywhere.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};

use serde_json::Value;
use teapot_test_support::sock::bounded;

use crate::exit_codes::{stderr, stdout};
use crate::sessions_capture::{World, bare, log_in, send, wait_for};

const PASSWORD: &str = "alice-pass-1";
const TOKEN: &str = "testbed-bearer-alice-1";

/// The `session-offer` advice of an envelope: (message, command).
fn offers(value: &Value) -> Vec<(String, String)> {
    value["advice"].as_array().map_or_default(|advice| {
        advice
            .iter()
            .filter(|a| a["type"] == "session-offer")
            .map(|a| {
                (
                    a["message"].as_str().unwrap_or_default().to_owned(),
                    bare(&a["command"]),
                )
            })
            .collect()
    })
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one recorded login and token, then each place the offer shows and what saving it does"
)]
fn a_login_and_a_token_are_offered_once_until_saved_and_the_saved_session_tells_when_it_expires() {
    let world = World::new();
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();

    // Out of scope, nothing is offered.
    let (_, sid) = log_in(&listener, origin, "alice", PASSWORD);
    wait_for("two flows", || world.flow_count() == 2);
    let (listed, _) = world.json(&["flows", "list"], 0);
    assert!(offers(&listed).is_empty(), "{listed}");

    // In scope (the earlier login too, now): a login again, the page that
    // follows it, and a token sent twice.
    world.json(&["scope", "add", "127.0.0.1"], 0);
    let first = sid;
    let (_, sid) = log_in(&listener, origin, "alice", PASSWORD);
    let cookie = format!("sid={sid}");
    let account = send(
        Some(&listener),
        origin,
        "GET",
        "/app/account",
        &[("cookie", &cookie)],
        "",
    );
    assert!(account.starts_with("HTTP/1.1 200"), "{account}");
    let bearer = format!("Bearer {TOKEN}");
    for _ in 0..2 {
        let me = send(
            Some(&listener),
            origin,
            "GET",
            "/app/api/bearer/me",
            &[("authorization", &bearer)],
            "",
        );
        assert!(me.starts_with("HTTP/1.1 200"), "{me}");
    }
    wait_for("seven flows", || world.flow_count() == 7);
    let base = format!("http://{origin}");

    // `flows list`: one offer for the login (the newest), one for the token.
    let (listed, printed) = world.json(&["flows", "list"], 0);
    let found = offers(&listed);
    assert_eq!(found.len(), 2, "{listed}");
    let (login_message, login_command) = found
        .iter()
        .find(|(m, _)| m.starts_with("login at "))
        .expect("the login offer")
        .clone();
    assert!(
        login_message.starts_with(&format!("login at POST {base}: flow 4 ")),
        "{login_message}"
    );
    // bn-oy72: the testbed's password `alice-pass-1` holds the user name,
    // so the offer does not name the session after it.
    assert_eq!(login_command, "teapot sessions capture flow-4 --from 4");
    let (token_message, token_command) = found
        .iter()
        .find(|(m, _)| m.starts_with("bearer token "))
        .expect("the token offer")
        .clone();
    assert!(
        token_message.contains(&format!(" on {base}: flow 7 ")),
        "{token_message}"
    );
    let print = token_message
        .trim_start_matches("bearer token ")
        .split(' ')
        .next()
        .expect("fingerprint")
        .to_owned();
    assert_eq!(print.len(), 8, "{token_message}");
    assert_eq!(
        token_command,
        format!("teapot sessions capture bearer-{print} --from 7")
    );
    let mut outputs = vec![printed];

    // In text, the advice line with the command.
    let text = world.text(&["flows", "list"], 0);
    assert!(
        text.contains(&format!("Note: login at POST {base}: flow 4 ")),
        "{text}"
    );
    assert!(
        text.contains("Try: teapot sessions capture flow-4 --from 4"),
        "{text}"
    );
    outputs.push(text);

    // `flows tail`: an `advice` item after the row that raised it, once each.
    let out = world.run(&["flows", "tail", "--since", "0", "--max", "7", "--json"]);
    let tail = String::from_utf8_lossy(&out.stdout).into_owned();
    let items: Vec<Value> = tail
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let advice = items
        .iter()
        .filter(|i| i["item"] == "advice" && i["type"] == "session-offer")
        .count();
    assert_eq!(advice, 2, "{tail}");
    let after = |flow: u64| {
        let at = items
            .iter()
            .position(|i| i["item"] == "flow" && i["id"] == flow)
            .expect("the row");
        items[at + 1].clone()
    };
    // Oldest first: the first flow of each login and token raises it.
    assert_eq!(after(2)["item"], "advice", "{tail}");
    assert_eq!(
        bare(&after(2)["command"]),
        "teapot sessions capture flow-2 --from 2"
    );
    assert_eq!(after(4)["item"], "flow", "the same login again: {tail}");
    assert_eq!(after(6)["item"], "advice", "{tail}");
    assert_ne!(after(7)["item"], "advice", "the same token again: {tail}");
    outputs.push(tail);
    let text = world.text(&["flows", "tail", "--since", "0", "--max", "7"], 0);
    assert!(text.contains("Note: bearer token "), "{text}");
    outputs.push(text);

    // The offered command saves the login, and says how it will tell it
    // expired: the login's redirect target, a 401 of that page or a redirect to sign in.
    let args: Vec<&str> = login_command.split(' ').skip(1).collect();
    let (made, all) = world.json(&args, 0);
    outputs.push(all);
    let c = &made["capture"];
    assert_eq!(c["probe"], format!("{base}/app/account"), "{made}");
    assert_eq!(c["probe_from"], "login-redirect");
    // Bound to the origin of the 2xx proof (bn-39fr).
    let port = origin.port();
    assert_eq!(
        c["logged_out"],
        format!(
            "(status:401 and method:GET and scheme:http and host~/^127\\.0\\.0\\.1$/ and port:{port} and path~/^\\/app\\/account$/) or (status:3xx and res.header:location=\"/app/login\")"
        )
    );
    assert_eq!(c["logged_out_from"], "login-page");
    assert!(
        made["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "expiry-proposed"
                && a["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("redirect target"))),
        "{made}"
    );
    let config =
        std::fs::read_to_string(world.project().join(".teapot/config.toml")).expect("config");
    assert!(
        config.contains(&format!("probe = \"{base}/app/account\"")),
        "{config}"
    );

    // The login is held now: only the token is offered.
    let (listed, _) = world.json(&["flows", "list"], 0);
    let found = offers(&listed);
    assert_eq!(found.len(), 1, "{listed}");
    assert!(found[0].0.starts_with("bearer token "), "{listed}");

    // The token's command makes a header session; its value stays out.
    let args: Vec<&str> = token_command.split(' ').skip(1).collect();
    let (made, all) = world.json(&args, 0);
    outputs.push(all);
    let c = &made["capture"];
    assert_eq!(
        c["recognised"],
        serde_json::json!(["bearer-header"]),
        "{made}"
    );
    assert_eq!(c["headers"], serde_json::json!(["Authorization"]));
    assert_eq!(c["login"], "");
    assert_eq!(c["replays"], "no-login");
    // bn-oy72: the token's only page, /app/api/bearer/me, has a segment
    // (`bearer`) the token holds (`testbed-bearer-alice-1`), so it is not
    // the probe.
    assert_eq!(c["probe"], Value::Null, "{made}");
    assert_eq!(c["probe_from"], Value::Null, "{made}");
    // bn-39fr: no probe page, so no 401 rule (a 401 of any other URL is no
    // sign of a logout).
    assert_eq!(c["logged_out"], Value::Null, "{made}");
    let (listed, _) = world.json(&["flows", "list"], 0);
    assert!(offers(&listed).is_empty(), "{listed}");

    // `sessions check` needs no --url: the probe page. Logged in, then
    // expired on the server, logged out.
    let (checked, all) = world.json(&["sessions", "check", "flow-4"], 0);
    outputs.push(all);
    assert_eq!(checked["check"]["url_from"], "probe", "{checked}");
    assert_eq!(checked["check"]["state"], "logged-in", "{checked}");
    let expired = send(
        None,
        origin,
        "POST",
        "/app/_expire",
        &[("cookie", &cookie)],
        "",
    );
    assert!(expired.starts_with("HTTP/1.1 200"), "{expired}");
    let (checked, all) = world.json(&["sessions", "check", "flow-4"], 0);
    outputs.push(all);
    assert_eq!(checked["check"]["state"], "logged-out", "{checked}");
    let page = format!("{base}/app/api/bearer/me");
    let (checked, all) = world.json(
        &[
            "sessions",
            "check",
            &format!("bearer-{print}"),
            "--url",
            &page,
        ],
        0,
    );
    outputs.push(all);
    assert_eq!(checked["check"]["state"], "unknown", "{checked}");
    assert_eq!(checked["check"]["reason"], "no-rule", "{checked}");

    for (i, out) in outputs.iter().enumerate() {
        for marker in [TOKEN, sid.as_str(), first.as_str(), PASSWORD] {
            assert!(!out.contains(marker), "output {i} holds `{marker}`:\n{out}");
        }
    }
    world.stop(&engine);
    testbed.shutdown();
}

/// A stand-in site whose logins live at paths that hold a value: every
/// request is answered `302` to `/home` with a session cookie. Serves
/// `count` requests.
fn path_login_site(count: usize) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let site = std::thread::spawn(move || {
        for n in 0..count {
            let (stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(bounded(stream));
            let mut length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).expect("head") == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).expect("body");
            let answer = format!(
                "HTTP/1.1 302 Found\r\nlocation: /home\r\nset-cookie: sid=site-session-{n}-q7; Path=/; HttpOnly\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            );
            reader
                .get_mut()
                .write_all(answer.as_bytes())
                .expect("answer");
        }
    });
    (addr, site)
}

/// bn-oy72 review: a login whose path holds a password names no path in
/// its offer: not in `flows list` or `flows tail`, JSON or text. A second
/// login endpoint on the same origin is told apart by its flow.
#[test]
fn a_login_offer_names_no_path_even_when_the_path_holds_a_credential() {
    const IN_PATH: &str = "correcthorsebattery";
    let world = World::new();
    let (site, served) = path_login_site(2);
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();
    world.json(&["scope", "add", "127.0.0.1"], 0);
    let form = [("content-type", "application/x-www-form-urlencoded")];
    for path in [format!("/login/{IN_PATH}"), format!("/signin/{IN_PATH}-2")] {
        let answer = send(
            Some(&listener),
            site,
            "POST",
            &path,
            &form,
            "username=alice&password=hunter2-hunter2",
        );
        assert!(answer.starts_with("HTTP/1.1 302"), "{answer}");
    }
    served.join().expect("the site");
    wait_for("two flows", || world.flow_count() == 2);
    let base = format!("http://{site}");

    let (listed, printed) = world.json(&["flows", "list"], 0);
    let mut subjects: Vec<String> = offers(&listed)
        .into_iter()
        .map(|(m, _)| m.split(": flow ").next().unwrap_or_default().to_owned())
        .collect();
    subjects.sort();
    // Newest first: flow 2 has the plain subject, flow 1 its flow.
    assert_eq!(
        subjects,
        [
            format!("login at POST {base}"),
            format!("login at POST {base}, flow 1"),
        ],
        "{listed}"
    );
    // The rows name their paths (that is what a flow list is); the offers
    // must not. Advice only: the JSON envelope's and tail's advice, and
    // the text's Note/Try lines.
    let mut said: Vec<String> = offers(&listed)
        .into_iter()
        .flat_map(<[String; 2]>::from)
        .collect();
    let out = world.run(&["flows", "tail", "--since", "0", "--max", "2", "--json"]);
    let tail = String::from_utf8_lossy(&out.stdout).into_owned();
    let items: Vec<Value> = tail
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .filter(|i: &Value| i["item"] == "advice")
        .collect();
    assert_eq!(items.len(), 2, "{tail}");
    said.extend(items.iter().map(Value::to_string));
    for args in [
        &["flows", "list"][..],
        &["flows", "tail", "--since", "0", "--max", "2"],
    ] {
        let text = world.text(args, 0);
        said.extend(
            text.lines()
                .filter(|l| l.contains("Note:") || l.contains("Try:"))
                .map(str::to_owned),
        );
    }
    assert!(
        said.iter().filter(|l| l.contains("login at POST")).count() >= 4,
        "{said:?}"
    );
    for line in &said {
        assert!(!line.contains(IN_PATH), "{line}");
        assert!(
            !line.contains("/login") && !line.contains("/signin"),
            "{line}"
        );
    }
    assert!(!printed.contains("hunter2"), "{printed}");
    world.stop(&engine);
}

/// bn-oy72 review: a page whose path holds a credential (the password, the
/// session cookie, the CSRF token or the password percent-encoded in a
/// later page; the bearer token in its own page) is never the probe nor
/// named: not in the capture's JSON, text or advice, nor in config.toml.
/// The login's redirect target is; with none and no safe page left, no
/// probe is set and `sessions check` still asks for `--url`. (A redirect
/// field such as `next` is left out of the macro, and its value is never
/// the probe: bn-1yqm.)
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one login and its pages, then two captures and every place a value could show"
)]
fn a_page_whose_path_holds_a_captured_value_is_never_the_probe() {
    let world = World::new();
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();
    world.json(&["scope", "add", "127.0.0.1"], 0);

    // The login, sent on to the testbed's own default page.
    let page = send(Some(&listener), origin, "GET", "/app/login", &[], "");
    let marker = "name=\"csrf_token\" value=\"";
    let at = page.find(marker).expect("a token") + marker.len();
    let csrf = page[at..at + page[at..].find('"').expect("quote")].to_owned();
    let form = format!("csrf_token={csrf}&username=alice&password={PASSWORD}");
    let answer = send(
        Some(&listener),
        origin,
        "POST",
        "/app/login",
        &[("content-type", "application/x-www-form-urlencoded")],
        &form,
    );
    assert!(answer.starts_with("HTTP/1.1 302"), "{answer}");
    assert!(
        answer
            .to_ascii_lowercase()
            .contains("location: /app/account"),
        "{answer}"
    );
    let lower = answer.to_ascii_lowercase();
    let at = lower.find("set-cookie: sid=").expect("a cookie") + "set-cookie: sid=".len();
    let sid = lower[at..at + lower[at..].find(';').expect("end")].to_owned();
    let cookie = format!("sid={sid}");
    for path in [
        format!("/app/vuln/soft/{PASSWORD}"),
        format!("/app/vuln/soft/{sid}"),
        format!("/app/vuln/soft/{csrf}"),
        "/app/vuln/soft/alice%2Dpass%2D1".to_owned(),
        "/app/account".to_owned(),
    ] {
        let got = send(
            Some(&listener),
            origin,
            "GET",
            &path,
            &[("cookie", &cookie)],
            "",
        );
        assert!(got.starts_with("HTTP/1.1 200"), "{path}: {got}");
    }
    // The token in the path of the only page that sends it.
    let bearer = format!("Bearer {TOKEN}");
    let got = send(
        Some(&listener),
        origin,
        "GET",
        &format!("/app/vuln/soft/{TOKEN}"),
        &[("authorization", &bearer)],
        "",
    );
    assert!(got.starts_with("HTTP/1.1 200"), "{got}");
    wait_for("eight flows", || world.flow_count() == 8);
    let base = format!("http://{origin}");
    let mut outputs = Vec::new();

    // The login: its redirect target, the account page, is the probe;
    // no later page is named.
    let (made, all) = world.json(&["sessions", "capture", "alice", "--from", "2"], 0);
    outputs.push(all);
    let c = &made["capture"];
    assert_eq!(c["probe"], format!("{base}/app/account"), "{made}");
    assert_eq!(c["probe_from"], "login-redirect");
    outputs.push(world.text(
        &["sessions", "capture", "carol", "--from", "2", "--dry-run"],
        0,
    ));

    // The token: its only page is passed over, so no probe, and the
    // advice says why without the path.
    let (made, all) = world.json(&["sessions", "capture", "tok", "--from", "8"], 0);
    outputs.push(all);
    let c = &made["capture"];
    assert_eq!(
        c["recognised"],
        serde_json::json!(["bearer-header"]),
        "{made}"
    );
    assert_eq!(c["probe"], Value::Null, "{made}");
    assert!(
        made["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "expiry-proposed"
                && a["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("may carry a credential") && m.contains("--url"))),
        "{made}"
    );
    let (refused, all) = world.json(&["sessions", "check", "tok"], 1);
    outputs.push(all);
    assert_eq!(refused["error"]["reason"], "probe-url-needed", "{refused}");

    let config =
        std::fs::read_to_string(world.project().join(".teapot/config.toml")).expect("config");
    assert!(
        config.contains(&format!("probe = \"{base}/app/account\"")),
        "{config}"
    );
    outputs.push(config);
    for (i, out) in outputs.iter().enumerate() {
        for value in [
            PASSWORD,
            "alice%2Dpass%2D1",
            sid.as_str(),
            csrf.as_str(),
            TOKEN,
        ] {
            assert!(!out.contains(value), "output {i} holds `{value}`:\n{out}");
        }
    }
    world.stop(&engine);
    testbed.shutdown();
}

/// A stand-in site: a request that is not a `GET` (a login) is answered
/// `302` to `location` with
/// the `Set-Cookie` lines `set_cookies`, a `GET` with a small HTML page
/// that holds a login form with the `hidden` field (a CSRF token the login
/// sends back), if any. Serves `count` requests.
fn stand_in_site(
    count: usize,
    location: String,
    set_cookies: Vec<String>,
    hidden: Option<String>,
) -> (SocketAddr, std::thread::JoinHandle<()>) {
    stand_in_site_with(count, location, set_cookies, hidden, None)
}

/// [`stand_in_site`], and a `GET` that sends no `sid` cookie is answered
/// `302` to `anon`, when given (a logged-out answer).
fn stand_in_site_with(
    count: usize,
    location: String,
    set_cookies: Vec<String>,
    hidden: Option<String>,
    anon: Option<String>,
) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let site = std::thread::spawn(move || {
        for _ in 0..count {
            let (stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(bounded(stream));
            let mut first = String::new();
            reader.read_line(&mut first).expect("line");
            let mut length = 0usize;
            let mut session = false;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).expect("head") == 0 || line == "\r\n" {
                    break;
                }
                let lower = line.to_ascii_lowercase();
                if let Some(v) = lower.strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap_or(0);
                }
                session |= lower.starts_with("cookie:") && lower.contains("sid=");
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).expect("body");
            // Any method but GET is a login (a custom one too).
            let answer = if !first.starts_with("GET") {
                let cookies = set_cookies.iter().fold(String::new(), |mut out, c| {
                    use std::fmt::Write as _;
                    let _ = write!(out, "set-cookie: {c}\r\n");
                    out
                });
                format!(
                    "HTTP/1.1 302 Found\r\nlocation: {location}\r\n{cookies}content-length: 0\r\nconnection: close\r\n\r\n"
                )
            } else if let Some(anon) = anon.as_deref().filter(|_| !session) {
                format!(
                    "HTTP/1.1 302 Found\r\nlocation: {anon}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                )
            } else {
                let field = hidden.as_deref().map_or_else(String::new, |v| {
                    format!(
                        "<form method=\"post\" action=\"/signin\"><input type=\"hidden\" name=\"csrf_token\" value=\"{v}\"><input name=\"username\"><input type=\"password\" name=\"password\"></form>"
                    )
                });
                let page = format!("<html><body><p>Welcome back.</p>{field}</body></html>");
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{page}",
                    page.len()
                )
            };
            reader
                .get_mut()
                .write_all(answer.as_bytes())
                .expect("answer");
        }
    });
    (addr, site)
}

/// bn-oy72 re-review: a cookie value of 1, 2 or 3 bytes under a strict name
/// (bn-u8x9: here `auth`, one the login sets; a short password refuses the
/// capture outright) is never dropped
/// from what a proposed page or rule may not hold; it cannot be looked for as a
/// substring, so no path is proposed at all (fail closed). The login's
/// redirect target and the later pages, raw and percent-encoded, hold it;
/// even the page that does not is withheld. No probe, the path-free
/// `status:401`, and no candidate path in the capture's JSON, text or
/// advice, the check's output, or config.toml.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "three cookie values, each one login and its pages, a capture and every place a path could show"
)]
fn a_short_cookie_value_withholds_every_proposed_path() {
    for marker in ["Z", "Zq", "Zqx"] {
        let encoded = marker.bytes().fold(String::new(), |mut out, b| {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
            out
        });
        let world = World::new();
        let (site, served) = stand_in_site(
            5,
            format!("/app/{marker}"),
            vec![
                "sid=short-site-session-77; Path=/; HttpOnly".to_owned(),
                format!("auth={marker}; Path=/"),
            ],
            None,
        );
        let engine = world.start();
        let listener = engine["listener"].as_str().expect("listener").to_owned();
        world.json(&["scope", "add", "127.0.0.1"], 0);
        let answer = send(
            Some(&listener),
            site,
            "POST",
            "/signin",
            &[("content-type", "application/x-www-form-urlencoded")],
            "username=alice&password=long-password-1",
        );
        assert!(answer.starts_with("HTTP/1.1 302"), "{answer}");
        let pages = [
            format!("/app/{marker}"),
            format!("/files/{marker}"),
            format!("/files/{encoded}"),
            "/app/account".to_owned(),
        ];
        for path in &pages {
            let got = send(
                Some(&listener),
                site,
                "GET",
                path,
                &[("cookie", "sid=short-site-session-77")],
                "",
            );
            assert!(got.starts_with("HTTP/1.1 200"), "{path}: {got}");
        }
        served.join().expect("the site");
        wait_for("five flows", || world.flow_count() == 5);

        let mut outputs = Vec::new();
        let (made, all) = world.json(&["sessions", "capture", "alice", "--from", "1"], 0);
        outputs.push(all);
        let c = &made["capture"];
        assert_eq!(c["probe"], Value::Null, "{marker}: {made}");
        assert_eq!(c["probe_from"], Value::Null, "{marker}: {made}");
        // bn-39fr: no page to scope a 401 to, so no rule.
        assert_eq!(c["logged_out"], Value::Null, "{marker}: {made}");
        assert_eq!(c["logged_out_from"], Value::Null, "{marker}: {made}");
        assert!(
            made["advice"]
                .as_array()
                .expect("advice")
                .iter()
                .any(|a| a["type"] == "expiry-proposed"
                    && a["message"].as_str().is_some_and(
                        |m| m.contains("may carry a credential") && m.contains("--url")
                    )),
            "{marker}: {made}"
        );
        outputs.push(world.text(
            &["sessions", "capture", "carol", "--from", "1", "--dry-run"],
            0,
        ));
        let (refused, all) = world.json(&["sessions", "check", "alice"], 1);
        outputs.push(all);
        assert_eq!(refused["error"]["reason"], "probe-url-needed", "{refused}");
        let config =
            std::fs::read_to_string(world.project().join(".teapot/config.toml")).expect("config");
        assert!(!config.contains("probe ="), "{marker}: {config}");
        assert!(!config.contains("logged-out"), "{marker}: {config}");
        outputs.push(config);

        for (i, out) in outputs.iter().enumerate() {
            for path in pages.iter().map(String::as_str).chain([
                format!("/app/{encoded}").as_str(),
                // No login-page literal in a rule.
                "res.header:location",
            ]) {
                assert!(
                    !out.contains(path),
                    "{marker}: output {i} holds `{path}`:\n{out}"
                );
            }
            if marker.len() == 3 {
                assert!(!out.contains(marker), "{marker}: output {i}:\n{out}");
            }
        }
        world.stop(&engine);
    }
}

/// bn-oy72 re-review A: every cookie value the login set or a step sent is
/// secret, however weak, and short under a strict name (bn-u8x9). A
/// response cookie `auth=ab` (2 bytes)
/// withholds every path; a weak request cookie `theme=darkmode` keeps
/// `/theme/darkmode` from being the probe.
#[test]
fn a_short_or_weak_cookie_value_never_reaches_the_probe() {
    // A short response cookie: fail closed.
    let world = World::new();
    let (site, served) = stand_in_site(
        2,
        "/home".to_owned(), // skip-guard: test data: a path given to the code under test, never looked up here
        vec![
            "sid=long-session-token-31; Path=/; HttpOnly".to_owned(),
            "auth=ab; Path=/".to_owned(),
        ],
        None,
    );
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();
    world.json(&["scope", "add", "127.0.0.1"], 0);
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let body = "username=alice&password=long-password-1";
    assert!(
        send(Some(&listener), site, "POST", "/signin", &form, body).starts_with("HTTP/1.1 302")
    );
    let cookie = "sid=long-session-token-31; auth=ab";
    assert!(
        send(
            Some(&listener),
            site,
            "GET",
            "/account/ab",
            &[("cookie", cookie)],
            ""
        )
        .starts_with("HTTP/1.1 200")
    );
    served.join().expect("the site");
    wait_for("two flows", || world.flow_count() == 2);
    let (made, all) = world.json(&["sessions", "capture", "alice", "--from", "1"], 0);
    assert_eq!(made["capture"]["probe"], Value::Null, "{made}");
    assert_eq!(made["capture"]["logged_out"], Value::Null, "{made}");
    let config =
        std::fs::read_to_string(world.project().join(".teapot/config.toml")).expect("config");
    for out in [&all, &config] {
        assert!(!out.contains("/account/ab"), "{out}");
    }
    world.stop(&engine);

    // A weak request cookie of 8 bytes: the login's redirect target and
    // the first page after it hold it, so both are passed over for the
    // next page.
    let world = World::new();
    let (site, served) = stand_in_site(
        3,
        "/theme/darkmode".to_owned(),
        vec!["sid=long-session-token-31; Path=/; HttpOnly".to_owned()],
        None,
    );
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();
    world.json(&["scope", "add", "127.0.0.1"], 0);
    let cookie = "theme=darkmode; sid=long-session-token-31";
    let answer = send(
        Some(&listener),
        site,
        "POST",
        "/signin",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", "theme=darkmode"),
        ],
        body,
    );
    assert!(answer.starts_with("HTTP/1.1 302"), "{answer}");
    for path in ["/theme/darkmode", "/app/account"] {
        assert!(
            send(
                Some(&listener),
                site,
                "GET",
                path,
                &[("cookie", cookie)],
                ""
            )
            .starts_with("HTTP/1.1 200")
        );
    }
    served.join().expect("the site");
    wait_for("three flows", || world.flow_count() == 3);
    let (made, all) = world.json(&["sessions", "capture", "alice", "--from", "1"], 0);
    let probe = made["capture"]["probe"]
        .as_str()
        .expect("a probe")
        .to_owned();
    assert!(probe.ends_with("/app/account"), "{made}");
    let config =
        std::fs::read_to_string(world.project().join(".teapot/config.toml")).expect("config");
    for out in [&all, &config] {
        assert!(!out.contains("/theme/darkmode"), "{out}");
    }
    world.stop(&engine);
}

const CSRF: &str = "csrf-0123456789abcdef";

/// A two-step login through the stand-in site: `GET form_path` (the page
/// gives the CSRF token the login sends back, so the macro keeps it as a
/// step), then `POST login_path` with `body` (`{csrf}` in it is the
/// token). The login is answered with `set_cookies`.
fn two_step_login(
    form: Page<'_>,
    login: Page<'_>,
    body: &str,
    set_cookies: &[&str],
) -> (World, Value) {
    let world = World::new();
    let mut cookies = vec!["sid=long-session-token-31; Path=/; HttpOnly".to_owned()];
    cookies.extend(set_cookies.iter().map(|c| (*c).to_owned()));
    // skip-guard: test data: a path given to the code under test, never looked up here
    let (site, served) = stand_in_site(2, "/home".to_owned(), cookies, Some(CSRF.to_owned()));
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();
    world.json(&["scope", "add", "127.0.0.1"], 0);
    let page = send(Some(&listener), site, "GET", form.0, form.1, "");
    assert!(page.contains(CSRF), "{page}");
    let mut headers = vec![("content-type", "application/x-www-form-urlencoded")];
    if body.starts_with('{') {
        headers[0].1 = "application/json";
    }
    headers.extend_from_slice(login.1);
    let body = body.replace("{csrf}", CSRF);
    let answer = send(Some(&listener), site, "POST", login.0, &headers, &body);
    assert!(answer.starts_with("HTTP/1.1 302"), "{answer}");
    served.join().expect("the site");
    wait_for("two flows", || world.flow_count() == 2);
    (world, engine)
}

/// The capture of flow 2 is refused (`capture-leak`, JSON and `--dry-run`
/// text), nothing is written (no macro, no session), and no output holds
/// any of `needles`. Returns the JSON error message.
fn assert_refused(world: &World, case: &str, needles: &[&str]) -> String {
    let mut outputs = Vec::new();
    let (refused, all) = world.json(&["sessions", "capture", "alice", "--from", "2"], 2);
    assert_eq!(
        refused["error"]["reason"], "capture-leak",
        "{case}: {refused}"
    );
    let message = refused["error"]["message"]
        .as_str()
        .expect("message")
        .to_owned();
    outputs.push(all);
    outputs.push(world.text(
        &["sessions", "capture", "alice", "--from", "2", "--dry-run"],
        2,
    ));
    let root = world.project().join(".teapot");
    assert!(!root.join("macros/login-alice.toml").exists(), "{case}");
    let config = std::fs::read_to_string(root.join("config.toml")).unwrap_or_default();
    assert!(!config.contains("[sessions.alice]"), "{case}: {config}");
    let (listed, all) = world.json(&["sessions", "list"], 0);
    assert!(
        !listed.to_string().contains("\"alice\""),
        "{case}: {listed}"
    );
    outputs.push(all);
    outputs.push(config);
    // The random name of the test's own directory can hold a short needle
    // (`.tmpMZqxgL` and `Zqx`).
    let project = world.project().display().to_string();
    for (i, out) in outputs.iter().enumerate() {
        let out = out.replace(&project, "<project>");
        for needle in needles {
            assert!(
                !out.contains(needle),
                "{case}: output {i} holds `{needle}`:\n{out}"
            );
        }
    }
    message
}

const NO_HEADERS: &[(&str, &str)] = &[];

/// Extra request headers.
type Headers<'a> = &'a [(&'a str, &'a str)];

/// A request of [`two_step_login`]: its path and extra headers.
type Page<'a> = (&'a str, &'a [(&'a str, &'a str)]);

/// A case of the short cookie test: the form page's path, the login's
/// path, its extra headers, its body, the cookies its answer sets.
type CookieCase<'a> = (
    &'a str,
    &'a str,
    &'a [(&'a str, &'a str)],
    &'a str,
    &'a [&'a str],
);

/// bn-oy72 re-review, rule A: a credential of 1, 2 or 3 bytes refuses the
/// capture outright, wherever it is or is not repeated: in the login path
/// or an earlier kept step's path (raw, encoded, beside an encoded `/`),
/// in another form or JSON field, in an `X-Note` header of the login or of
/// the earlier step, or nowhere else at all.
#[test]
fn a_short_credential_refuses_the_capture_outright() {
    for marker in ["Z", "Zq", "Zqx"] {
        let encoded = marker.bytes().fold(String::new(), |mut out, b| {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
            out
        });
        let note = [("x-note", marker)];
        let form = format!("csrf_token={{csrf}}&username=alice&password={marker}");
        let noted = format!("{form}&note={marker}");
        let json = format!(
            r#"{{"csrf_token":"{{csrf}}","username":"alice","password":"{marker}","note":"{marker}"}}"#
        );
        let login_path = format!("/login/{encoded}");
        let slash_path = format!("/login/%2F{marker}");
        let form_path = format!("/form/x%2F{marker}");
        let raw_form_path = format!("/form/{marker}");
        let cases: Vec<(Page<'_>, Page<'_>, &str)> = vec![
            (("/form", NO_HEADERS), (&login_path, NO_HEADERS), &form),
            (("/form", NO_HEADERS), (&slash_path, NO_HEADERS), &form),
            ((&form_path, NO_HEADERS), ("/signin", NO_HEADERS), &form),
            ((&raw_form_path, NO_HEADERS), ("/signin", NO_HEADERS), &form),
            (("/form", NO_HEADERS), ("/signin", NO_HEADERS), &noted),
            (("/form", NO_HEADERS), ("/signin", NO_HEADERS), &json),
            (("/form", NO_HEADERS), ("/signin", &note), &form),
            (("/form", &note), ("/signin", NO_HEADERS), &form),
            (("/form", NO_HEADERS), ("/signin", NO_HEADERS), &form),
        ];
        for (form_page, login, body) in cases {
            let case = format!("{marker} {} {} {body}", form_page.0, login.0);
            let (world, engine) = two_step_login(form_page, login, body, &[]);
            let message = assert_refused(
                &world,
                &case,
                &[
                    &login_path,
                    &slash_path,
                    &form_path,
                    &raw_form_path,
                    &format!("note={marker}"),
                    &format!("\"note\":\"{marker}\""),
                ],
            );
            assert!(
                message.contains("shorter than 4 bytes"),
                "{case}: {message}"
            );
            world.stop(&engine);
        }
    }
}

/// bn-oy72 re-review, rule B: a cookie value of 1-3 bytes under a strict
/// name (bn-u8x9: `auth`; one the login set or a step sent) refuses the capture when it is a whole word of
/// anything the macro sends, read raw and decoded (`%2F`, a doubly encoded
/// `%252F`, a `+`): the login path, an earlier kept step's path, a query, a
/// header, a form body. A short cookie value that holds a byte that is not
/// a letter or digit refuses it outright. A short cookie that is no word
/// of the macro (`lang=en`) is taken.
#[test]
fn a_short_cookie_value_in_what_the_macro_sends_refuses_the_capture() {
    const COOKIE: &str = "Zqx";
    let password = "csrf_token={csrf}&username=alice&password=long-password-1";
    let noted = format!("{password}&note={COOKIE}");
    let sent = [("cookie", "auth=Zqx")];
    let header = [("x-note", "a Zqx")];
    let answered = ["auth=Zqx; Path=/"];
    let cases: Vec<CookieCase<'_>> = vec![
        ("/form", "/login/%2FZqx", &sent, password, &[]),
        ("/form/x%252FZqx", "/signin", &sent, password, &[]),
        ("/form", "/signin?n=a+Zqx", &sent, password, &[]),
        ("/form", "/signin", &header, password, &answered),
        ("/form", "/signin", NO_HEADERS, &noted, &answered),
        ("/form", "/login/Zqx", NO_HEADERS, password, &answered),
    ];
    for (form_path, login_path, headers, body, set_cookies) in cases {
        let case = format!("{form_path} {login_path} {headers:?} {body} {set_cookies:?}");
        let (world, engine) =
            two_step_login((form_path, &sent), (login_path, headers), body, set_cookies);
        let message = assert_refused(&world, &case, &[COOKIE]);
        assert!(message.contains("would hold a value"), "{case}: {message}");
        world.stop(&engine);
    }

    // A short cookie value with a separator in it: refused outright.
    let (world, engine) = two_step_login(
        ("/form", &[("cookie", "auth=a.b")]),
        ("/signin", &[("cookie", "auth=a.b")]),
        password,
        &[],
    );
    assert_refused(&world, "auth=a.b", &["a.b"]);
    world.stop(&engine);

    // The control: `lang=en`, and no word `en` in the macro.
    let lang = [("cookie", "lang=en")];
    let (world, engine) = two_step_login(("/form", &lang), ("/signin", &lang), password, &[]);
    let (made, _) = world.json(&["sessions", "capture", "alice", "--from", "2"], 0);
    assert_eq!(made["capture"]["saved"], true, "{made}");
    world.stop(&engine);
}

/// bn-u8x9 (owner decision 2026-12-04), through the proxy and the CLI: a
/// short value of a plain cookie (`lang=en`, `consent=1`) is no secret, so
/// with `/en/` in both paths the capture is taken and the probe chosen.
#[test]
fn a_short_plain_cookie_is_captured() {
    let password = "csrf_token={csrf}&username=alice&password=long-password-1";
    let plain = [("cookie", "lang=en; consent=1")];
    let (world, engine) = two_step_login(
        ("/en/form", &plain),
        ("/en/signin", &plain),
        password,
        &["consent=1; Path=/"],
    );
    let (made, _) = world.json(&["sessions", "capture", "alice", "--from", "2"], 0);
    assert_eq!(made["capture"]["saved"], true, "{made}");
    let probe = made["capture"]["probe"].as_str().expect("a probe");
    assert!(probe.ends_with("/home"), "{made}"); // skip-guard: test data: a path given to the code under test, never looked up here
    world.stop(&engine);
}

/// bn-oy72 re-review: a value holding `{{` is written in the macro's own
/// spelling as `{{open}}`, so what the macro sends is read as it renders.
/// A long password with `{{` in the login path (raw or encoded), in a kept
/// earlier step's path, or in a literal query value refuses the capture;
/// a short one is refused outright (rule A), and so is a short cookie value
/// with `{{` (rule B). A password sent in the query, which the macro
/// replaces by its reference, is still accepted.
#[test]
fn a_captured_value_with_braces_in_a_step_url_refuses_the_capture() {
    const MARKER: &str = "pw{{long-7";
    let encoded = MARKER.replace('{', "%7B");
    let body = format!("csrf_token={{csrf}}&username=alice&password={encoded}");
    let normal = "csrf_token={csrf}&username=alice&password=long-password-1";
    let short = "csrf_token={csrf}&username=alice&password=a%7B%7B";
    let paths = [
        ("/form".to_owned(), format!("/login/{MARKER}"), body.clone()),
        (
            "/form".to_owned(),
            format!("/login/{encoded}"),
            body.clone(),
        ),
        (
            format!("/form/{MARKER}"),
            "/signin".to_owned(),
            body.clone(),
        ),
        ("/form".to_owned(), format!("/signin?note={encoded}"), body),
        (
            "/form".to_owned(),
            "/login/a{{".to_owned(),
            short.to_owned(),
        ),
    ];
    for (form_path, login_path, body) in &paths {
        let case = format!("{form_path} {login_path}");
        let (world, engine) =
            two_step_login((form_path, NO_HEADERS), (login_path, NO_HEADERS), body, &[]);
        assert_refused(
            &world,
            &case,
            &[MARKER, &encoded, "{{open}}", "a{{", "a%7B%7B"],
        );
        world.stop(&engine);
    }
    let (world, engine) = two_step_login(
        ("/form", NO_HEADERS),
        ("/login/a{{", NO_HEADERS),
        normal,
        &["auth=a{{; Path=/"],
    );
    assert_refused(
        &world,
        "a short cookie with braces",
        &["a{{", "a%7B%7B", "{{open}}"],
    );
    world.stop(&engine);

    // The control: the password sent in the login's query is a reference
    // in the macro, and the capture is taken.
    let (world, engine) = two_step_login(
        ("/form", NO_HEADERS),
        (
            &format!("/signin?username=alice&password={encoded}"),
            NO_HEADERS,
        ),
        "",
        &[],
    );
    let (made, all) = world.json(&["sessions", "capture", "alice", "--from", "2"], 0);
    assert_eq!(made["capture"]["saved"], true, "{made}");
    let mac = std::fs::read_to_string(world.project().join(".teapot/macros/login-alice.toml"))
        .expect("the macro");
    assert!(mac.contains("{{secret:alice.password}}"), "{mac}");
    for out in [&all, &mac] {
        assert!(!out.contains(&encoded), "{out}");
        assert!(!out.contains(MARKER), "{out}");
    }
    world.stop(&engine);
}

/// bn-oy72 re-review: a candidate probe page is checked against what its
/// own requests sent as well as what the capture saw. The login sends no
/// `auth`, `theme` or `Authorization`; a later page carries the session
/// cookie and one of them, and its path holds that value (the login also
/// redirects there). That page is never the probe (a short value under a
/// strict name withholds it outright); the next clean page is. No output, advice, config or
/// `sessions check` output names it.
#[test]
fn a_value_only_the_candidate_page_sent_keeps_it_from_being_the_probe() {
    let cases = [
        (
            "/account/ab",
            "cookie",
            "sid=long-session-token-31; auth=ab",
        ),
        (
            "/theme/darkmode",
            "cookie",
            "sid=long-session-token-31; theme=darkmode",
        ),
        ("/keys/dXNlcjpwYXNz", "authorization", "Basic dXNlcjpwYXNz"),
    ];
    for (marked, header, value) in cases {
        let world = World::new();
        let (site, served) = stand_in_site(
            3,
            marked.to_owned(),
            vec!["sid=long-session-token-31; Path=/; HttpOnly".to_owned()],
            None,
        );
        let engine = world.start();
        let listener = engine["listener"].as_str().expect("listener").to_owned();
        world.json(&["scope", "add", "127.0.0.1"], 0);
        let answer = send(
            Some(&listener),
            site,
            "POST",
            "/signin",
            &[("content-type", "application/x-www-form-urlencoded")],
            "username=alice&password=long-password-1",
        );
        assert!(answer.starts_with("HTTP/1.1 302"), "{answer}");
        let session = ("cookie", "sid=long-session-token-31");
        let headers: Vec<(&str, &str)> = if header == "cookie" {
            vec![(header, value)]
        } else {
            vec![session, (header, value)]
        };
        for (path, headers) in [(marked, headers.as_slice()), ("/app/account", &[session])] {
            let got = send(Some(&listener), site, "GET", path, headers, "");
            assert!(got.starts_with("HTTP/1.1 200"), "{path}: {got}");
        }
        served.join().expect("the site");
        wait_for("three flows", || world.flow_count() == 3);

        let mut outputs = Vec::new();
        let (made, all) = world.json(&["sessions", "capture", "alice", "--from", "1"], 0);
        outputs.push(all);
        let probe = made["capture"]["probe"].as_str().expect("a probe");
        assert!(probe.ends_with("/app/account"), "{marked}: {made}");
        assert_eq!(made["capture"]["probe_from"], "first-authenticated-get");
        outputs.push(world.text(
            &["sessions", "capture", "carol", "--from", "1", "--dry-run"],
            0,
        ));
        let check = world.run(&["sessions", "check", "alice"]);
        outputs.push(format!("{}{}", stdout(&check), stderr(&check)));
        outputs.push(
            std::fs::read_to_string(world.project().join(".teapot/config.toml")).expect("config"),
        );
        let secret = marked.rsplit('/').next().expect("segment");
        for (i, out) in outputs.iter().enumerate() {
            assert!(!out.contains(marked), "{marked}: output {i}:\n{out}");
            if secret.len() > 3 {
                assert!(!out.contains(secret), "{marked}: output {i}:\n{out}");
            }
        }
        world.stop(&engine);
    }
}

/// bn-oy72 re-review: a page's requests BEFORE the login count too. An
/// earlier `GET /account/ab` sent `auth=ab` (the login does not), and the
/// login redirects there: that page is not the probe, and with no other
/// page there is none. An earlier logged-out `GET /account` sent
/// `theme=darkmode` and was redirected to `/login/darkmode`: the probe is
/// `/account`, but the rule inferred from that answer would name
/// `/login/darkmode`, so it is not used. No output, advice, config or
/// `sessions check` output names either.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "two logins, each with its earlier page, a capture and every place a value could show"
)]
fn an_earlier_request_for_the_page_counts_for_its_path_and_its_rule() {
    // The short cookie, on an earlier request for the redirect target.
    let world = World::new();
    let (site, served) = stand_in_site(
        2,
        "/account/ab".to_owned(),
        vec!["sid=long-session-token-31; Path=/; HttpOnly".to_owned()],
        None,
    );
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();
    world.json(&["scope", "add", "127.0.0.1"], 0);
    let got = send(
        Some(&listener),
        site,
        "GET",
        "/account/ab",
        &[("cookie", "auth=ab")],
        "",
    );
    assert!(got.starts_with("HTTP/1.1 200"), "{got}");
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let body = "username=alice&password=long-password-1";
    let answer = send(Some(&listener), site, "POST", "/signin", &form, body);
    assert!(answer.starts_with("HTTP/1.1 302"), "{answer}");
    served.join().expect("the site");
    wait_for("two flows", || world.flow_count() == 2);
    let mut outputs = Vec::new();
    let (made, all) = world.json(&["sessions", "capture", "alice", "--from", "2"], 0);
    outputs.push(all);
    assert_eq!(made["capture"]["probe"], Value::Null, "{made}");
    let check = world.run(&["sessions", "check", "alice"]);
    outputs.push(format!("{}{}", stdout(&check), stderr(&check)));
    outputs.push(
        std::fs::read_to_string(world.project().join(".teapot/config.toml")).expect("config"),
    );
    for (i, out) in outputs.iter().enumerate() {
        assert!(!out.contains("/account/ab"), "output {i}:\n{out}");
    }
    world.stop(&engine);

    // The weak cookie, on the earlier logged-out answer the rule is
    // inferred from.
    let world = World::new();
    let (site, served) = stand_in_site_with(
        3,
        "/account".to_owned(),
        vec!["sid=long-session-token-31; Path=/; HttpOnly".to_owned()],
        None,
        Some("/login/darkmode".to_owned()),
    );
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();
    world.json(&["scope", "add", "127.0.0.1"], 0);
    let got = send(
        Some(&listener),
        site,
        "GET",
        "/account",
        &[("cookie", "theme=darkmode")],
        "",
    );
    assert!(got.contains("location: /login/darkmode"), "{got}");
    let answer = send(Some(&listener), site, "POST", "/signin", &form, body);
    assert!(answer.starts_with("HTTP/1.1 302"), "{answer}");
    let got = send(
        Some(&listener),
        site,
        "GET",
        "/account",
        &[("cookie", "sid=long-session-token-31")],
        "",
    );
    assert!(got.starts_with("HTTP/1.1 200"), "{got}");
    served.join().expect("the site");
    wait_for("three flows", || world.flow_count() == 3);
    let mut outputs = Vec::new();
    let (made, all) = world.json(&["sessions", "capture", "alice", "--from", "2"], 0);
    outputs.push(all);
    let probe = made["capture"]["probe"].as_str().expect("a probe");
    assert!(probe.ends_with("/account"), "{made}");
    assert_ne!(made["capture"]["logged_out_from"], "anon-answer", "{made}");
    outputs.push(world.text(
        &["sessions", "capture", "carol", "--from", "2", "--dry-run"],
        0,
    ));
    let check = world.run(&["sessions", "check", "alice"]);
    outputs.push(format!("{}{}", stdout(&check), stderr(&check)));
    outputs.push(
        std::fs::read_to_string(world.project().join(".teapot/config.toml")).expect("config"),
    );
    for (i, out) in outputs.iter().enumerate() {
        assert!(!out.contains("darkmode"), "output {i}:\n{out}");
    }
    world.stop(&engine);
}

/// bn-oy72 re-review: the name a login offer suggests is its user name
/// only when that name overlaps no other value of the login: not when it
/// equals the password, a hidden field the login sends back, or a cookie
/// the request sends. Then the offer is `flow-N`, and neither `flows list`,
/// `flows tail` nor the capture's own output shows the value.
#[test]
fn an_offer_never_names_a_session_after_a_value_of_the_login() {
    // (the value, the login's body, its extra headers)
    let cases: [(&str, &str, Headers<'_>); 3] = [
        (
            "hunter2",
            "csrf_token={csrf}&username=hunter2&password=hunter2",
            &[],
        ),
        (
            CSRF,
            "csrf_token={csrf}&username={csrf}&password=long-password-1",
            &[],
        ),
        (
            "bobsmith",
            "csrf_token={csrf}&username=bobsmith&password=long-password-1",
            &[("cookie", "pref=bobsmith")],
        ),
    ];
    for (value, body, headers) in cases {
        let (world, engine) =
            two_step_login(("/form", NO_HEADERS), ("/signin", headers), body, &[]);
        let mut outputs = Vec::new();
        let (listed, all) = world.json(&["flows", "list"], 0);
        let found = offers(&listed);
        assert_eq!(found.len(), 1, "{value}: {listed}");
        assert_eq!(
            found[0].1, "teapot sessions capture flow-2 --from 2",
            "{value}: {listed}"
        );
        outputs.push(all);
        outputs.push(world.text(&["flows", "list"], 0));
        let tail = world.run(&["flows", "tail", "--since", "0", "--max", "2", "--json"]);
        let tail = format!("{}{}", stdout(&tail), stderr(&tail));
        assert!(
            tail.contains("sessions capture flow-2 --from 2"),
            "{value}: {tail}"
        );
        outputs.push(tail);
        outputs.push(world.text(&["flows", "tail", "--since", "0", "--max", "2"], 0));
        // The capture: refused here (the macro would send the value as the
        // user name), and naming no user either way.
        let made = world.run(&[
            "sessions",
            "capture",
            "flow-2",
            "--from",
            "2",
            "--dry-run",
            "--json",
        ]);
        let made = format!("{}{}", stdout(&made), stderr(&made));
        assert!(!made.contains("login_identity\":{"), "{value}: {made}");
        outputs.push(made);
        for (i, out) in outputs.iter().enumerate() {
            assert!(!out.contains(value), "{value}: output {i}:\n{out}");
        }
        world.stop(&engine);
    }
}

/// bn-oy72 re-review: a probe page's path is read decoded as often as a
/// macro literal is. The password `hunter2` encoded twice or three times
/// (`%2568unter2`, `%252568unter2`), and behind an encoded `/`, is in no
/// form one decode shows, yet the page is never the probe, from either
/// source: the login's redirect target, or the first page after it. The
/// next clean page is. No output, config or `sessions check` output names
/// it.
#[test]
fn a_probe_path_that_holds_a_value_encoded_many_times_is_never_chosen() {
    const PASSWORD: &str = "hunter2";
    for marked in [
        "/account/%2568unter2",
        "/account/%252568unter2",
        "/account/x%252F%2568unter2",
        "/account/x%25252F%252568unter2",
    ] {
        // The redirect target, then the first page after the login.
        for location in [marked, "/signin"] {
            let case = format!("{marked} via {location}");
            let world = World::new();
            let (site, served) = stand_in_site(
                3,
                location.to_owned(),
                vec!["sid=long-session-token-31; Path=/; HttpOnly".to_owned()],
                None,
            );
            let engine = world.start();
            let listener = engine["listener"].as_str().expect("listener").to_owned();
            world.json(&["scope", "add", "127.0.0.1"], 0);
            let answer = send(
                Some(&listener),
                site,
                "POST",
                "/signin",
                &[("content-type", "application/x-www-form-urlencoded")],
                &format!("username=alice&password={PASSWORD}"),
            );
            assert!(answer.starts_with("HTTP/1.1 302"), "{case}: {answer}");
            let session = [("cookie", "sid=long-session-token-31")];
            for path in [marked, "/app/account"] {
                let got = send(Some(&listener), site, "GET", path, &session, "");
                assert!(got.starts_with("HTTP/1.1 200"), "{case}: {path}: {got}");
            }
            served.join().expect("the site");
            wait_for("three flows", || world.flow_count() == 3);
            let mut outputs = Vec::new();
            let (made, all) = world.json(&["sessions", "capture", "alice", "--from", "1"], 0);
            outputs.push(all);
            let probe = made["capture"]["probe"].as_str().expect("a probe");
            assert!(probe.ends_with("/app/account"), "{case}: {made}");
            outputs.push(world.text(
                &["sessions", "capture", "carol", "--from", "1", "--dry-run"],
                0,
            ));
            let check = world.run(&["sessions", "check", "alice"]);
            outputs.push(format!("{}{}", stdout(&check), stderr(&check)));
            outputs.push(
                std::fs::read_to_string(world.project().join(".teapot/config.toml"))
                    .expect("config"),
            );
            for (i, out) in outputs.iter().enumerate() {
                for needle in [marked, "unter2", PASSWORD] {
                    assert!(
                        !out.contains(needle),
                        "{case}: output {i} holds {needle}:\n{out}"
                    );
                }
            }
            world.stop(&engine);
        }
    }
}

/// bn-oy72 re-review: a login sent with a method that is not a standard
/// one (here the password itself, `hunter2 /signin`) is offered as a login
/// at `other`: the method never reaches `flows list`, `flows tail` or the
/// offer command.
#[test]
fn a_login_method_that_is_not_standard_is_never_shown() {
    let world = World::new();
    let (site, served) = stand_in_site(
        1,
        "/home".to_owned(), // skip-guard: test data: a path given to the code under test, never looked up here
        vec!["sid=long-session-token-31; Path=/; HttpOnly".to_owned()],
        None,
    );
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();
    world.json(&["scope", "add", "127.0.0.1"], 0);
    let answer = send(
        Some(&listener),
        site,
        "hunter2",
        "/signin",
        &[("content-type", "application/x-www-form-urlencoded")],
        "username=alice&password=hunter2",
    );
    assert!(answer.starts_with("HTTP/1.1 302"), "{answer}");
    served.join().expect("the site");
    wait_for("one flow", || world.flow_count() == 1);
    let mut outputs = Vec::new();
    let (listed, _) = world.json(&["flows", "list"], 0);
    let found = offers(&listed);
    assert_eq!(found.len(), 1, "{listed}");
    assert!(found[0].0.starts_with("login at other http://"), "{listed}");
    // The flow's own row shows its method; the offer never does.
    outputs.push(listed["advice"].to_string());
    let tail = world.run(&["flows", "tail", "--since", "0", "--max", "1", "--json"]);
    let tail = format!("{}{}", stdout(&tail), stderr(&tail));
    let advice: Vec<String> = tail
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|i| i["item"] == "advice")
        .map(|i| i.to_string())
        .collect();
    assert!(
        advice.iter().any(|a| a.contains("login at other http://")),
        "{tail}"
    );
    outputs.extend(advice);
    for (i, out) in outputs.iter().enumerate() {
        assert!(!out.contains("hunter2"), "output {i}:\n{out}");
    }
    world.stop(&engine);
}

/// bn-oy72: a replay gap whose field name a captured value holds (the
/// password `q7-csrf_token-q7` holds `csrf_token`) is named `a field` in the
/// result, and the `will-not-replay` advice does not quote it.
#[test]
fn a_gap_field_name_a_captured_value_holds_is_not_shown() {
    const PASSWORD: &str = "q7-csrf_token-q7";
    let world = World::new();
    let (site, served) = stand_in_site(
        1,
        "/home".to_owned(), // skip-guard: test data: a path given to the code under test, never looked up here
        vec!["sid=long-session-token-31; Path=/; HttpOnly".to_owned()],
        None,
    );
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();
    world.json(&["scope", "add", "127.0.0.1"], 0);
    let answer = send(
        Some(&listener),
        site,
        "POST",
        "/signin",
        &[("content-type", "application/x-www-form-urlencoded")],
        &format!("username=alice&password={PASSWORD}&csrf_token=zz9q-made-up-77"),
    );
    assert!(answer.starts_with("HTTP/1.1 302"), "{answer}");
    served.join().expect("the site");
    wait_for("one flow", || world.flow_count() == 1);
    let (made, _) = world.json(&["sessions", "capture", "gap", "--from", "1"], 0);
    let gap = &made["capture"]["gaps"][0];
    assert_eq!(gap["name"], "a field", "{made}");
    // The secret that holds the value is shown by `a field` too.
    let fields: Vec<&str> = made["capture"]["secrets"]
        .as_array()
        .expect("secrets")
        .iter()
        .filter_map(|s| s["field"].as_str())
        .collect();
    assert!(fields.contains(&"a field"), "{made}");
    assert!(!fields.contains(&"csrf_token"), "{made}");
    assert_eq!(gap["location"], "form", "{made}");
    let warned = made["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "will-not-replay")
        .unwrap_or_else(|| panic!("{made}"))
        .to_string();
    assert!(
        warned.contains("a form value whose name is not shown"),
        "{warned}"
    );
    assert!(!warned.contains("csrf_token"), "{warned}");
    let text = world.text(&["sessions", "capture", "gap2", "--from", "1"], 0);
    let warned: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("will probably not replay"))
        .collect();
    assert_eq!(warned.len(), 1, "{text}");
    assert!(!warned[0].contains("csrf_token"), "{text}");
    world.stop(&engine);
}

/// bn-oy72: the `not-a-login` hint names the login it found by a method
/// label and a gated path: a login sent as `hunter2 /signin/hunter2` with the
/// password `hunter2` is named `other`, its path left out.
#[test]
fn the_not_a_login_hint_names_no_method_or_path_that_holds_a_value() {
    let world = World::new();
    let (site, served) = stand_in_site(
        2,
        "/home".to_owned(), // skip-guard: test data: a path given to the code under test, never looked up here
        vec!["sid=long-session-token-31; Path=/; HttpOnly".to_owned()],
        None,
    );
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();
    world.json(&["scope", "add", "127.0.0.1"], 0);
    let answer = send(
        Some(&listener),
        site,
        "hunter2",
        "/signin/hunter2",
        &[("content-type", "application/x-www-form-urlencoded")],
        "username=alice&password=hunter2",
    );
    assert!(answer.starts_with("HTTP/1.1 302"), "{answer}");
    let session = [("cookie", "sid=long-session-token-31")];
    // skip-guard: test data: a path given to the code under test, never looked up here
    let page = send(Some(&listener), site, "GET", "/home", &session, "");
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    served.join().expect("the site");
    wait_for("two flows", || world.flow_count() == 2);
    let (refused, all) = world.json(
        &["sessions", "capture", "carol", "--from", "2", "--dry-run"],
        1,
    );
    assert_eq!(refused["error"]["reason"], "not-a-login", "{refused}");
    let message = refused["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("flow 1 looks like the login: other (its path is not shown"),
        "{message}"
    );
    assert!(
        refused["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot sessions capture carol --from 1")),
        "{refused}"
    );
    assert!(!all.contains("hunter2"), "{all}");
    let text = world.run(&["sessions", "capture", "carol", "--from", "2", "--dry-run"]);
    let text = format!("{}{}", stdout(&text), stderr(&text));
    assert!(!text.contains("hunter2"), "{text}");
    world.stop(&engine);
}

/// bn-oy72: a login whose path holds its password is refused
/// (`capture-leak`): the macro's method and URL are literals the leak check
/// reads, so no step's method or path can show a value. Nothing is written
/// and no output holds the password.
#[test]
fn a_login_whose_path_holds_the_password_is_refused_and_shows_no_value() {
    const PASSWORD: &str = "hunter2-pw-77";
    let world = World::new();
    let (site, served) = stand_in_site(
        1,
        "/home".to_owned(), // skip-guard: test data: a path given to the code under test, never looked up here
        vec!["sid=long-session-token-31; Path=/; HttpOnly".to_owned()],
        None,
    );
    let engine = world.start();
    let listener = engine["listener"].as_str().expect("listener").to_owned();
    world.json(&["scope", "add", "127.0.0.1"], 0);
    let answer = send(
        Some(&listener),
        site,
        "POST",
        &format!("/signin/{PASSWORD}"),
        &[("content-type", "application/x-www-form-urlencoded")],
        &format!("username=alice&password={PASSWORD}"),
    );
    assert!(answer.starts_with("HTTP/1.1 302"), "{answer}");
    served.join().expect("the site");
    wait_for("one flow", || world.flow_count() == 1);
    let (refused, all) = world.json(&["sessions", "capture", "alice", "--from", "1"], 2);
    assert_eq!(refused["error"]["reason"], "capture-leak", "{refused}");
    let text = world.run(&["sessions", "capture", "alice", "--from", "1"]);
    let text = format!("{}{}", stdout(&text), stderr(&text));
    for out in [&all, &text] {
        for needle in [PASSWORD, "hunter2"] {
            assert!(!out.contains(needle), "{needle}:\n{out}");
        }
    }
    assert!(
        !world
            .project()
            .join(".teapot/macros/login-alice.toml")
            .exists(),
        "nothing written"
    );
    world.stop(&engine);
}
