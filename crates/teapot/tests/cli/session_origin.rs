//! CLI tests of the origin gate on `sessions capture` (bn-oy72).
//!
//! A session is bound to the origin of the flow it is captured from: it
//! sends its secrets there. An origin that holds a value the session would
//! send (the token, a cookie, the password) cannot be replaced by a label, so
//! the capture is refused (`capture-leak`) before anything is read, set,
//! written or shown: no origin in any output, no session, no macro. The flows
//! come from a HAR import, so no host is ever resolved or contacted.
//!
//! Owner: bn-oy72.

use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::sessions_capture::World;

/// One HAR entry.
fn entry(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    status: u16,
    response_headers: &[(&str, &str)],
) -> Value {
    let pairs = |list: &[(&str, &str)]| -> Vec<Value> {
        list.iter()
            .map(|(n, v)| json!({"name": n, "value": v}))
            .collect()
    };
    let mut request = json!({
        "method": method,
        "url": url,
        "httpVersion": "HTTP/1.1",
        "headers": pairs(headers),
        "queryString": [],
        "cookies": [],
        "headersSize": -1,
        "bodySize": body.map_or(0, str::len),
    });
    if let Some(text) = body {
        request["postData"] = json!({
            "mimeType": "application/x-www-form-urlencoded",
            "text": text,
        });
    }
    json!({
        "startedDateTime": "2026-12-01T10:00:00.000Z",
        "time": 1,
        "request": request,
        "response": {
            "status": status,
            "statusText": "",
            "httpVersion": "HTTP/1.1",
            "headers": pairs(response_headers),
            "cookies": [],
            "content": {"size": 2, "mimeType": "application/json", "text": "{}"},
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": 2,
        },
        "cache": {},
        "timings": {"send": 0, "wait": 1, "receive": 0},
    })
}

/// Imports `entries` as flows 1, 2, ... of `world`'s project.
fn import(world: &World, entries: &[Value]) {
    let har = json!({"log": {
        "version": "1.2",
        "creator": {"name": "test", "version": "1"},
        "entries": entries,
    }});
    let root = world.project();
    world.json(&["projects", "init", root.to_str().expect("path")], 0);
    let path: PathBuf = root.join("flows.har");
    fs::write(&path, har.to_string()).expect("har");
    world.json(&["flows", "import", path.to_str().expect("path")], 0);
    fs::remove_file(&path).expect("remove the har");
}

/// Every file under the project's `.teapot` directory that is text a user
/// reads (config and macros), concatenated.
fn project_text(world: &World) -> String {
    let dir = world.project().join(".teapot");
    let mut out = fs::read_to_string(dir.join("config.toml")).unwrap_or_default();
    if let Ok(macros) = fs::read_dir(dir.join("macros")) {
        for file in macros.flatten() {
            out.push_str(&fs::read_to_string(file.path()).unwrap_or_default());
        }
    }
    out
}

/// Runs `args` as JSON and as text, both refused with `capture-leak` that
/// names the origin; returns both outputs.
fn refused(world: &World, case: &str, args: &[&str]) -> Vec<String> {
    let (v, all) = world.json(args, 2);
    assert_eq!(
        v["error"]["reason"], "capture-leak",
        "{case}: {args:?}: {v}"
    );
    let message = v["error"]["message"].as_str().expect("message");
    assert!(
        message.starts_with("the target's origin holds a value the session sends"),
        "{case}: {message}"
    );
    let text = world.text(args, 2);
    vec![all, text]
}

/// A header session from a flow whose host holds its bearer token, or a
/// cookie it sends, is refused on a dry run, a create, a `--replace` of a
/// session with no origin, and a `--replace` of a session bound elsewhere
/// (the mismatch path, which would quote the origin): nothing is written and
/// no output, file or later `sessions show`/`list` holds the marker.
#[test]
fn a_header_session_whose_origin_holds_its_token_or_cookie_is_refused() {
    const CLEAN: &str = "Bearer tok-clean-5521-q";
    for (case, marker, url, headers) in [
        (
            "bearer",
            "hunter2x",
            "http://hunter2x.example/api/me",
            vec![("Authorization", "Bearer hunter2x")],
        ),
        (
            "cookie",
            "k9cookie77",
            "http://k9cookie77.example/api/me",
            vec![
                ("Authorization", "Bearer tok-zz81-other-q"),
                ("Cookie", "sid=k9cookie77"),
            ],
        ),
    ] {
        let world = World::new();
        import(
            &world,
            &[
                entry(
                    "GET",
                    "http://clean.example/api/me",
                    &[("Authorization", CLEAN)],
                    None,
                    200,
                    &[],
                ),
                entry("GET", url, &headers, None, 200, &[]),
            ],
        );
        // A session bound to the clean origin, and one with no origin.
        world.json(&["sessions", "capture", "alice", "--from", "1"], 0);
        world.json(&["sessions", "create", "carol"], 0);
        let before = project_text(&world);

        let mut outputs = Vec::new();
        for args in [
            vec!["sessions", "capture", "bob", "--from", "2", "--dry-run"],
            vec!["sessions", "capture", "bob", "--from", "2"],
            vec!["sessions", "capture", "carol", "--from", "2", "--replace"],
            vec!["sessions", "capture", "alice", "--from", "2", "--replace"],
            vec![
                "sessions",
                "capture",
                "alice",
                "--from",
                "2",
                "--replace",
                "--dry-run",
            ],
        ] {
            outputs.extend(refused(&world, case, &args));
        }
        assert_eq!(project_text(&world), before, "{case}: nothing written");
        let (list, all) = world.json(&["sessions", "list"], 0);
        outputs.push(all);
        assert!(
            !list["sessions"]
                .as_array()
                .expect("sessions")
                .iter()
                .any(|s| s["name"] == "bob"),
            "{case}: {list}"
        );
        let (alice, all) = world.json(&["sessions", "show", "alice"], 0);
        outputs.push(all);
        assert!(
            alice.to_string().contains("http://clean.example"),
            "{case}: {alice}"
        );
        let (carol, all) = world.json(&["sessions", "show", "carol"], 0);
        outputs.push(all);
        assert!(
            !carol.to_string().contains("Authorization"),
            "{case}: carol gained no header: {carol}"
        );
        outputs.push(world.text(&["sessions", "list"], 0));
        outputs.push(project_text(&world));
        for (i, out) in outputs.iter().enumerate() {
            assert!(
                !out.contains(marker),
                "{case}: output {i} holds {marker}:\n{out}"
            );
        }
    }
}

/// A login whose host label is its password is refused the same way:
/// nothing is written, no output names the host.
#[test]
fn a_login_capture_whose_host_holds_the_password_is_refused() {
    const PASSWORD: &str = "pw-label-77";
    let world = World::new();
    import(
        &world,
        &[entry(
            "POST",
            &format!("http://{PASSWORD}.example/signin"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            Some(&format!("username=alice&password={PASSWORD}")),
            302,
            &[
                ("Location", "/home"), // skip-guard: test data: a path given to the code under test, never looked up here
                ("Set-Cookie", "sid=long-session-token-31; Path=/; HttpOnly"),
            ],
        )],
    );
    let mut outputs = Vec::new();
    for args in [
        vec!["sessions", "capture", "alice", "--from", "1", "--dry-run"],
        vec!["sessions", "capture", "alice", "--from", "1"],
    ] {
        outputs.extend(refused(&world, "login", &args));
    }
    let (list, all) = world.json(&["sessions", "list"], 0);
    assert_eq!(list["sessions"], json!([]), "{list}");
    outputs.push(all);
    outputs.push(project_text(&world));
    assert!(
        !world
            .project()
            .join(".teapot/macros/login-alice.toml")
            .exists(),
        "no macro"
    );
    for (i, out) in outputs.iter().enumerate() {
        assert!(!out.contains(PASSWORD), "output {i}:\n{out}");
    }
}
