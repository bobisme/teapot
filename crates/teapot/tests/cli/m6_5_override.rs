//! bn-2zg9: `teapot upstream override list|clear`, through the built binary
//! and a real engine on loopback.
//!
//! With `challenge.auto-impersonate` on, a scan's challenge switches the
//! testbed host (`127.0.0.1`) to the impersonate backend on every port. A
//! POST whose body is past the request-body limit (the proxy buffer limit,
//! set to its 1 KiB minimum here; the backend sends smaller bodies since
//! bn-1x3zm) is then refused before anything is sent, on both ports, and the
//! refusal names the backend, the host and the exact clear command. After
//! `upstream override clear`, the same POST goes native on both ports. A
//! later challenge does not switch the host back; scope and a stop still
//! refuse a send; the audit log and the engine log keep no request secret.
//!
//! The end-to-end test needs the impersonate backend, so it runs in `just
//! check-impersonate`. The surface below is checked by every build.

use crate::m6_surface::Surface;

pub const SURFACE: Surface = Surface {
    bone: "bn-2zg9",
    commands: &["upstream.override.list", "upstream.override.clear"],
    structural_only: &[(
        "upstream.override.clear",
        "it needs a running engine with a runtime override; m6_5_override.rs runs it after a real challenge switch",
    )],
    example_exits: &[
        // A scratch project runs no engine: clear says so (exit 2).
        ("teapot upstream override clear app.example.test", 2),
        ("teapot upstream override clear app.example.test --json", 2),
    ],
    no_captured: &[
        (
            "upstream.override.list",
            "hosts the engine switched, the challenge vendor slug, a flow ID and times; never a byte a peer sent",
        ),
        (
            "upstream.override.clear",
            "the host the caller typed, the backend names, the vendor slug, a flow ID and a time",
        ),
    ],
    real_output: |case| {
        case(&["upstream", "override", "list"], &[0]);
    },
    printed_templates: &[
        (
            "teapot upstream override clear {}",
            "crates/teapot/tests/cli/m6_5_override.rs",
        ),
        (
            "teapot upstream backend set {} impersonate",
            "crates/teapot/tests/cli/m6_5_override.rs",
        ),
        (
            "teapot upstream backend unset {}",
            "crates/teapot/tests/cli/m6_5_override.rs",
        ),
    ],
    printed_as_is: &[("teapot upstream override list", 0)],
    ..Surface::EMPTY
};

#[cfg(feature = "impersonate")]
mod live {
    use std::fs;
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    use serde_json::Value;

    use crate::macros_run::{World, nothing_connected, serve};

    /// bn-zpj2: a name, pinned to loopback with `hosts add`. The impersonate
    /// backend carries a DNS name only (its TLS server name), so a challenge
    /// switches a name and leaves an address on native.
    const HOST: &str = "profile.example.test";
    /// An address the testbed answers on.
    const ADDRESS: &str = "127.0.0.1";
    /// A request secret: it must reach the native peer after the clear and
    /// never the audit log or the engine log.
    const SECRET: &str = "override-secret-7f3a";
    const CLEAR: &str = "teapot upstream override clear profile.example.test";
    /// Hang guard for one wait.
    const GUARD: Duration = Duration::from_secs(45);

    fn world() -> World {
        let w = World::with_config(
            &[],
            &[
                ("challenge.auto-impersonate", "true"),
                ("challenge.solve", "false"),
                // bn-1x3zm: below the POST body of `post`.
                ("proxy.buffer-limit-bytes", "1024"),
            ],
        );
        let (exit, value) = w.json(&["hosts", "add", &format!("{HOST}={ADDRESS}")]);
        assert_eq!(exit, 0, "{value:#}");
        let (exit, value) = w.json(&["scope", "add", HOST]);
        assert_eq!(exit, 0, "{value:#}");
        // A running engine reads pins at start.
        let (exit, value) = w.json(&["proxy", "stop", "--timeout", "10"]);
        assert_eq!(exit, 0, "{value:#}");
        let (exit, value) = w.json(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &w.pass_path().to_string_lossy(),
        ]);
        assert_eq!(exit, 0, "{value:#}");
        w
    }

    /// `127.0.0.1:PORT` as the pinned name on the same port.
    fn named(address_origin: &str) -> String {
        address_origin.replace(ADDRESS, HOST)
    }

    /// One HTTP crawl of the testbed's Cloudflare-shaped fixture: its first
    /// job request meets the challenge on the native backend.
    fn scan_challenge(w: &World) -> Value {
        let target = format!("{}/app/challenge/clearance", named(&w.tb_origin()));
        let (exit, value) = w.json(&["crawl", "start", &target, "--session", "none", "--wait"]);
        assert!(matches!(exit, 0 | 3), "crawl: exit {exit}: {value:#}");
        value
    }

    fn advice_with<'a>(value: &'a Value, needle: &str) -> Option<&'a Value> {
        value["advice"].as_array()?.iter().find(|a| {
            a["type"] == "challenge-backend"
                && a["message"].as_str().is_some_and(|m| m.contains(needle))
        })
    }

    /// A printed command line without the `--project` the CLI adds.
    fn line(value: &Value) -> String {
        let text = value.as_str().unwrap_or_default();
        text.split(" --project ").next().unwrap_or(text).to_owned()
    }

    fn post(w: &World, origin: &str) -> (i32, Value) {
        w.json(&[
            "requests",
            "send",
            "POST",
            &format!("{origin}/echo/raw"),
            "--header",
            &format!("Authorization: Bearer {SECRET}"),
            "--body",
            &format!("token={SECRET}&pad={}", "x".repeat(1100)),
        ])
    }

    fn assert_refused_by_override(origin: &str, exit: i32, value: &Value) {
        assert_eq!(exit, 4, "{origin}: {value:#}");
        let error = &value["error"];
        assert_eq!(error["reason"], "backend-refused", "{value:#}");
        let message = error["message"].as_str().expect("message");
        for needle in [
            "the impersonate backend refused the request to profile.example.test",
            "request-body limit",
            "nothing was sent",
            "because a challenge switched it",
            CLEAR,
        ] {
            assert!(message.contains(needle), "{needle:?} in {message}");
        }
        assert!(!message.contains(SECRET), "{message}");
        assert_eq!(line(&error["fix"]), CLEAR, "{value:#}");
    }

    fn overrides(w: &World) -> Vec<Value> {
        let (exit, value) = w.json(&["upstream", "override", "list"]);
        assert_eq!(exit, 0, "{value:#}");
        value["overrides"]
            .as_array()
            .cloned()
            .unwrap_or_else(|| panic!("no rows: {value:#}"))
    }

    /// Marks the pass revoked and waits until the engine latched the stop.
    fn revoke_pass(w: &World) {
        let path = w.pass_path();
        let text = fs::read_to_string(&path).expect("pass");
        let revoked = text.replace("revoked = false", "revoked = true");
        assert_ne!(revoked, text, "the pass names revoked");
        let mut next = tempfile::NamedTempFile::new_in(w.root()).expect("pass edit");
        std::io::Write::write_all(&mut next, revoked.as_bytes()).expect("write pass");
        next.persist(&path).expect("replace pass");
        let began = Instant::now();
        loop {
            let (_, status) = w.json(&["proxy", "status"]);
            if status.to_string().contains("pass-revoked") {
                return;
            }
            assert!(began.elapsed() < GUARD, "no pass stop: {status:#}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn engine_logs(w: &World) -> String {
        let mut out = String::new();
        for entry in fs::read_dir(w.root().join("state/teapot/logs"))
            .into_iter()
            .flatten()
            .flatten()
        {
            out.push_str(&fs::read_to_string(entry.path()).unwrap_or_default());
        }
        out
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one engine walked through the whole recovery, in order"
    )]
    fn a_challenge_switch_refuses_a_post_on_every_port_until_the_override_is_cleared() {
        let w = world();
        let tb = named(&w.tb_origin());
        let other = named(&format!("http://{}", w.authority_a()));

        // 1. A job request meets the challenge: the host switches.
        let scanned = scan_challenge(&w);
        let switched = advice_with(&scanned, "now presents a browser fingerprint")
            .unwrap_or_else(|| panic!("no switch notice: {scanned:#}"));
        assert_eq!(line(&switched["command"]), CLEAR, "{switched:#}");
        let rows = overrides(&w);
        assert_eq!(rows.len(), 1, "{rows:#?}");
        let row = &rows[0];
        assert_eq!(row["host"], HOST);
        assert_eq!(row["state"], "active");
        assert_eq!(row["backend"], "impersonate");
        assert_eq!(row["ports"], "all");
        assert_eq!(row["vendor"], "cloudflare");
        let challenged = row["flow"].as_u64().expect("challenged flow");
        assert!(row["switched_at"].is_string(), "{row:#}");
        let tagged = w.flow(challenged);
        assert!(tagged.to_string().contains("challenge"), "{tagged:#}");

        // 2. A POST is refused before anything is sent, on both ports.
        let before = w.testbed().recorder().request_count();
        let (exit, refused) = post(&w, &tb);
        assert_refused_by_override(&tb, exit, &refused);
        let (exit, refused) = post(&w, &other);
        assert_refused_by_override(&other, exit, &refused);
        assert_eq!(w.testbed().recorder().request_count(), before);
        assert!(nothing_connected(&w.a), "the second port was reached");

        // 3. The clear: native on every port, automatic switching off.
        let (exit, cleared) = w.json(&["upstream", "override", "clear", HOST]);
        assert_eq!(exit, 0, "{cleared:#}");
        let result = &cleared["override"];
        assert_eq!(result["host"], HOST, "{cleared:#}");
        assert_eq!(result["backend"], "native");
        assert_eq!(result["previous"], "impersonate");
        assert_eq!(result["ports"], "all");
        assert_eq!(result["auto_switch"], "off");
        assert_eq!(result["flow"], challenged);
        let rows = overrides(&w);
        assert_eq!(rows.len(), 1, "{rows:#?}");
        assert_eq!(rows[0]["state"], "cleared");
        assert_eq!(rows[0]["backend"], "native");
        assert_eq!(rows[0]["flow"], challenged, "the evidence is kept");

        // 4. The same POST goes native, on both ports.
        let (exit, sent) = post(&w, &tb);
        assert_eq!(exit, 0, "{sent:#}");
        let hop = &sent["sent"]["hops"][0];
        assert_eq!(hop["backend"], "native", "{sent:#}");
        assert_eq!(hop["status"], 200, "{sent:#}");
        assert_eq!(w.testbed().recorder().request_count(), before + 1);
        let peer = serve(
            &w.a,
            vec!["HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_owned()],
        );
        let (exit, sent) = post(&w, &other);
        assert_eq!(exit, 0, "{sent:#}");
        assert_eq!(sent["sent"]["hops"][0]["backend"], "native", "{sent:#}");
        let seen = peer.join().expect("second port peer");
        assert!(seen[0].starts_with("POST /echo/raw"), "{seen:?}");
        assert!(seen[0].contains(&format!("token={SECRET}")), "{seen:?}");

        // 5. A second clear changes nothing; a later challenge is reported,
        // never switched back.
        let (exit, again) = w.json(&["upstream", "override", "clear", HOST]);
        assert_eq!(exit, 1, "{again:#}");
        assert_eq!(again["error"]["reason"], "no-runtime-override", "{again:#}");
        let rescanned = scan_challenge(&w);
        let told = advice_with(&rescanned, "turned automatic switching off")
            .unwrap_or_else(|| panic!("no cleared notice: {rescanned:#}"));
        assert_eq!(
            line(&told["command"]),
            "teapot upstream backend set profile.example.test impersonate",
            "{told:#}"
        );
        assert!(advice_with(&rescanned, "now presents a browser fingerprint").is_none());
        let rows = overrides(&w);
        assert_eq!(rows.len(), 1, "{rows:#?}");
        assert_eq!(rows[0]["state"], "cleared");

        // 6. The normal checks still decide: out of scope, a revoked pass and
        // a stopped engine send nothing.
        let (exit, value) = w.json(&["scope", "remove", HOST]);
        assert_eq!(exit, 0, "{value:#}");
        let counted = w.testbed().recorder().request_count();
        let (exit, value) = post(&w, &tb);
        assert_eq!(exit, 4, "{value:#}");
        assert_eq!(value["error"]["reason"], "out-of-scope", "{value:#}");
        assert_eq!(w.testbed().recorder().request_count(), counted);
        let (exit, value) = w.json(&["scope", "add", HOST]);
        assert_eq!(exit, 0, "{value:#}");
        revoke_pass(&w);
        let (exit, value) = post(&w, &tb);
        assert_eq!(exit, 4, "{value:#}");
        assert_eq!(w.testbed().recorder().request_count(), counted);
        let (exit, value) = w.json(&["proxy", "stop", "--timeout", "10"]);
        assert_eq!(exit, 0, "{value:#}");
        let (exit, value) = post(&w, &tb);
        assert_ne!(exit, 0, "{value:#}");
        assert_eq!(w.testbed().recorder().request_count(), counted);
        assert!(nothing_connected(&w.a), "the second port was reached");

        // 7. Each clear is audited, the refused one too; no secret is kept.
        let audit = w.audited("upstream.override.clear", 2);
        let clears = audit
            .iter()
            .filter(|e| e.command == "upstream.override.clear")
            .count();
        assert_eq!(clears, 2, "{audit:#?}");
        for row in &audit {
            assert!(!format!("{row:?}").contains(SECRET), "{row:?}");
        }
        let logs = engine_logs(&w);
        assert!(!logs.is_empty(), "no engine log");
        assert!(!logs.contains(SECRET), "the engine log holds the secret");
    }

    /// A listener the pass does not list stays unreached after the clear.
    #[test]
    fn a_cleared_host_still_needs_the_pass_for_every_port() {
        let w = world();
        scan_challenge(&w);
        let (exit, value) = w.json(&["upstream", "override", "clear", HOST]);
        assert_eq!(exit, 0, "{value:#}");
        let unlisted = TcpListener::bind("127.0.0.1:0").expect("unlisted port");
        let origin = named(&format!("http://{}", unlisted.local_addr().expect("addr")));
        let (exit, value) = post(&w, &origin);
        assert_eq!(exit, 4, "{value:#}");
        assert_ne!(value["error"]["reason"], "backend-refused", "{value:#}");
        assert!(nothing_connected(&unlisted));
    }

    /// bn-zpj2: a crawl of the testbed by its address meets the challenge and
    /// is not switched (the impersonate backend carries a DNS name only), so
    /// robots.txt and sitemap.xml are fetched natively: it reported
    /// `backend-refused 2`, the two GETs, with no reason beyond "the checked
    /// request scope is invalid". The summary says why nothing switched and
    /// refuses nothing.
    #[test]
    fn a_crawl_of_an_address_behind_a_challenge_stays_native_and_refuses_nothing() {
        let w = world();
        let target = format!("{}/app/challenge/clearance", w.tb_origin());
        let (exit, value) = w.json(&["crawl", "start", &target, "--session", "none", "--wait"]);
        assert!(matches!(exit, 0 | 3), "crawl: exit {exit}: {value:#}");
        let crawl = &value["crawl"];
        assert_eq!(
            crawl["refused_by_reason"],
            serde_json::json!([]),
            "{value:#}"
        );
        assert!(crawl.get("backend_refused").is_none(), "{value:#}");
        let told = advice_with(&value, "IP address").unwrap_or_else(|| panic!("{value:#}"));
        let message = told["message"].as_str().expect("message");
        for needle in [
            "127.0.0.1 is behind cloudflare",
            "stayed on native",
            "DNS name",
            "flow ",
        ] {
            assert!(message.contains(needle), "{needle:?} in {message}");
        }
        assert!(advice_with(&value, "now presents a browser fingerprint").is_none());
        assert!(overrides(&w).is_empty(), "an address is never switched");
        let seen = w.testbed_targets();
        for want in ["/robots.txt", "/sitemap.xml"] {
            assert!(
                seen.iter().any(|t| t.ends_with(want)),
                "{want} was not fetched: {seen:?}"
            );
        }
    }
}
