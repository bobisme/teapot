//! Tests of the `hosts` handlers (bn-2sh): atomic comment-preserving edits,
//! canonical names, and `suggest` never pinning.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use serde_json::json;
use teapot_api::registry::Exit;

use super::*;
use crate::commands::projects::tests::call;

fn project() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("acme");
    call(&dir, "projects.init", json!({})).expect("init");
    (tmp, dir)
}

fn config_text(dir: &Path) -> String {
    fs::read_to_string(dir.join(".teapot/config.toml")).expect("config")
}

fn add(dir: &Path, pin: &str) -> Result<teapot_api::registry::Envelope, CommandError> {
    call(dir, "hosts.add", json!({"pin": pin}))
}

#[test]
fn add_list_and_remove_round_trip_and_keep_the_comments() {
    let (_tmp, dir) = project();
    let before = config_text(&dir);

    let out = add(&dir, "app.example.test=192.0.2.10").expect("add");
    assert_eq!(out.key, "pin");
    assert_eq!(out.value["addresses"], json!(["192.0.2.10"]));
    assert_eq!(out.value["previous"], json!([]));
    assert_eq!(out.value["saved"], true);
    add(&dir, "api.example.test=192.0.2.11,2001:db8::11").expect("two");

    let listed = call(&dir, "hosts.list", json!({})).expect("list");
    assert_eq!(
        listed.value,
        json!([
            {"name": "api.example.test", "addresses": ["192.0.2.11", "2001:db8::11"]},
            {"name": "app.example.test", "addresses": ["192.0.2.10"]},
        ])
    );
    let text = config_text(&dir);
    assert!(text.contains(before.trim_end()), "{text}");
    assert!(
        text.contains("\"app.example.test\" = \"192.0.2.10\""),
        "{text}"
    );

    let out = call(&dir, "hosts.remove", json!({"name": "app.example.test"})).expect("remove");
    assert_eq!(out.value["previous"], json!(["192.0.2.10"]));
    assert_eq!(out.value["addresses"], json!([]));
    let listed = call(&dir, "hosts.list", json!({})).expect("list");
    assert_eq!(listed.value.as_array().map(Vec::len), Some(1));
    assert!(!config_text(&dir).contains("app.example.test"));

    let leftovers: Vec<_> = fs::read_dir(dir.join(".teapot"))
        .expect("dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty());
}

#[test]
fn names_are_stored_in_the_form_the_gate_asks_with() {
    let (_tmp, dir) = project();
    let out = add(&dir, "App.Example.TEST.=192.0.2.10").expect("add");
    assert_eq!(out.value["name"], "app.example.test");
    assert!(out.advice.iter().any(|a| a.kind == "name-canonicalized"));
    let out = add(&dir, "bücher.test=192.0.2.12").expect("idn");
    assert_eq!(out.value["name"], "xn--bcher-kva.test");
    let text = config_text(&dir);
    assert!(text.contains("\"xn--bcher-kva.test\""), "{text}");
    // Removing by any spelling finds it.
    call(&dir, "hosts.remove", json!({"name": "BÜCHER.test."})).expect("remove");
}

#[test]
fn bad_pins_are_usage_errors_and_the_file_is_untouched() {
    let (_tmp, dir) = project();
    let before = config_text(&dir);
    for (pin, reason) in [
        ("app.example.test", "invalid-pin"),
        ("app.example.test=", "invalid-pin"),
        ("app.example.test=not-an-ip", "invalid-pin"),
        ("192.0.2.1=192.0.2.2", "invalid-name"),
        ("[::1]=192.0.2.2", "invalid-name"),
        ("*.example.test=192.0.2.2", "invalid-name"),
        ("a b.test=192.0.2.2", "invalid-name"),
        ("=192.0.2.2", "invalid-name"),
        ("a.test=192.0.2.1,192.0.2.1", "invalid-pin"),
        ("a.test=::ffff:192.0.2.1", "invalid-pin"),
    ] {
        let err = add(&dir, pin).expect_err(pin);
        assert_eq!((err.exit(), err.reason()), (Exit::Usage, reason), "{pin}");
        assert!(err.fix().is_some(), "{pin}");
    }
    assert_eq!(config_text(&dir), before);
}

#[test]
fn pinning_a_pinned_name_to_other_addresses_needs_replace() {
    let (_tmp, dir) = project();
    add(&dir, "app.example.test=192.0.2.10").expect("add");
    let same = add(&dir, "app.example.test=192.0.2.10").expect("same is fine");
    assert_eq!(same.value["saved"], false);
    let err = add(&dir, "app.example.test=192.0.2.20").expect_err("differs");
    assert_eq!(err.reason(), "already-pinned");
    assert_eq!(
        err.fix(),
        Some("teapot hosts add app.example.test=192.0.2.20 --replace")
    );
    let out = call(
        &dir,
        "hosts.add",
        json!({"pin": "app.example.test=192.0.2.20", "replace": true}),
    )
    .expect("replace");
    assert_eq!(out.value["previous"], json!(["192.0.2.10"]));
    assert_eq!(out.value["addresses"], json!(["192.0.2.20"]));
}

#[test]
fn removing_a_name_that_is_not_pinned_lists_the_pinned_ones() {
    let (_tmp, dir) = project();
    add(&dir, "app.example.test=192.0.2.10").expect("add");
    let err = call(&dir, "hosts.remove", json!({"name": "nope.example.test"})).expect_err("no");
    assert_eq!((err.exit(), err.reason()), (Exit::Usage, "not-pinned"));
    assert!(
        err.message().contains("app.example.test"),
        "{}",
        err.message()
    );
}

#[test]
fn dry_run_checks_but_writes_nothing() {
    let (_tmp, dir) = project();
    let before = config_text(&dir);
    let out = call(
        &dir,
        "hosts.add",
        json!({"pin": "app.example.test=192.0.2.10", "dry_run": true}),
    )
    .expect("dry");
    assert_eq!(
        (out.value["saved"].clone(), out.value["addresses"].clone()),
        (json!(false), json!(["192.0.2.10"]))
    );
    assert_eq!(config_text(&dir), before);
    add(&dir, "app.example.test=192.0.2.10").expect("add");
    let kept = config_text(&dir);
    let out = call(
        &dir,
        "hosts.remove",
        json!({"name": "app.example.test", "dry_run": true}),
    )
    .expect("dry remove");
    assert_eq!(out.value["saved"], false);
    assert_eq!(config_text(&dir), kept);
}

#[test]
fn list_with_nothing_pinned_says_so() {
    let (_tmp, dir) = project();
    let out = call(&dir, "hosts.list", json!({})).expect("list");
    assert_eq!(out.value, json!([]));
    assert!(out.advice.iter().any(|a| a.kind == "nothing-pinned"));
}

#[test]
fn hosts_changes_are_audited() {
    let (_tmp, dir) = project();
    add(&dir, "app.example.test=192.0.2.10").expect("add");
    let _ = call(&dir, "hosts.remove", json!({"name": "nope.example.test"}));
    let conn =
        teapot_store::open::open_read(&teapot_store::project::ProjectDir::new(&dir)).expect("open");
    let rows = teapot_store::audit::recent(&conn, 100).expect("events");
    assert!(
        rows.iter()
            .any(|r| r.command == "hosts.add" && r.exit_code == 0)
    );
    assert!(
        rows.iter()
            .any(|r| r.command == "hosts.remove" && r.exit_code == 1)
    );
}

// ---- suggest ------------------------------------------------------------------

fn pass(destinations: &str) -> hallpass::Pass {
    let text = format!(
        r#"format = 1
id = "s-1"
name = "suggest"
[approval]
owner = "Owner"
reference = "ref"
operator = "op"
valid_from = "2020-01-01T00:00:00Z"
valid_until = "2099-01-01T00:00:00Z"
revoked = false
{destinations}
"#
    );
    hallpass::Pass::parse(&text).unwrap_or_else(|p| panic!("{p:?}"))
}

const SUGGEST_DESTINATIONS: &str = r#"
[[destination]]
label = "app"
address = "192.0.2.10"
protocol = "tcp"
ports = "443"
hostname = "app.example.test"
names = ["app.example.test", "moved.example.test", "gone.example.test"]

[[destination]]
label = "web"
address = "192.0.2.20"
protocol = "tcp"
ports = "80"
hostname = "Web.Example.Test"
"#;

fn fake(asked: &str) -> Result<Vec<IpAddr>, ResolveError> {
    let ips = |list: &[&str]| list.iter().map(|a| a.parse().expect("ip")).collect();
    match asked {
        "app.example.test" => Ok(ips(&["192.0.2.10", "198.51.100.1"])),
        "moved.example.test" => Ok(ips(&["198.51.100.7"])),
        _ => Err(ResolveError::NoSuchName {
            name: asked.to_owned(),
        }),
    }
}

#[test]
fn suggest_offers_only_names_that_resolve_to_listed_addresses() {
    let pass = pass(SUGGEST_DESTINATIONS);
    let out = suggestions(&pass, &Hosts::default(), &fake);
    let by = |name: &str| {
        out.iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("{name}: {out:?}"))
    };

    let app = by("app.example.test");
    assert_eq!(app.status, "suggested");
    assert_eq!(app.addresses, ["192.0.2.10"]);
    assert_eq!(app.unlisted, ["198.51.100.1"]);
    assert_eq!(
        app.command.as_deref(),
        Some("teapot hosts add app.example.test=192.0.2.10")
    );
    // The `hostname` and `names` entries of one destination are one suggestion.
    assert_eq!(
        out.iter().filter(|s| s.name == "app.example.test").count(),
        1
    );

    // Resolves, but the pass does not list the address: not offered.
    let moved = by("moved.example.test");
    assert_eq!(
        (moved.status.as_str(), moved.command.as_deref()),
        ("unlisted", None)
    );
    assert_eq!(moved.unlisted, ["198.51.100.7"]);
    // Does not resolve.
    assert_eq!(by("gone.example.test").status, "unresolved");
    // `hostname` is informational and may be spelt any way: it is read as the
    // gate reads names, and here it does not resolve.
    let web = by("web.example.test");
    assert_eq!(
        (web.status.as_str(), web.from.as_str()),
        ("unresolved", "hostname")
    );
    assert!(web.command.is_none());
}

#[test]
fn suggest_knows_what_is_pinned_already() {
    let pass = pass(SUGGEST_DESTINATIONS);
    let same =
        Hosts::try_from_pins([("app.example.test", vec!["192.0.2.10".parse().expect("ip")])])
            .expect("hosts");
    let out = suggestions(&pass, &same, &fake);
    assert_eq!(out[0].status, "pinned");
    assert!(out[0].command.is_none());
    let other =
        Hosts::try_from_pins([("app.example.test", vec!["192.0.2.99".parse().expect("ip")])])
            .expect("hosts");
    let out = suggestions(&pass, &other, &fake);
    assert_eq!(out[0].status, "suggested");
    assert!(
        out[0]
            .command
            .as_deref()
            .is_some_and(|c| c.ends_with("--replace"))
    );
}

#[test]
fn a_name_the_destination_does_not_list_is_not_offered_for_it() {
    // `moved.example.test` resolves to the other destination's address, but the
    // address is only approved for the names of the first.
    let pass = pass(SUGGEST_DESTINATIONS);
    let lookup = |asked: &str| -> Result<Vec<IpAddr>, ResolveError> {
        let _ = asked;
        Ok(vec!["192.0.2.20".parse().expect("ip")])
    };
    let out = suggestions(&pass, &Hosts::default(), &lookup);
    let moved = out
        .iter()
        .find(|s| s.name == "moved.example.test")
        .expect("moved");
    assert_eq!(moved.status, "unlisted", "{moved:?}");
}

#[test]
fn a_lookup_that_times_out_stops_the_rest() {
    let pass = pass(SUGGEST_DESTINATIONS);
    let calls = std::cell::Cell::new(0);
    let hang = |asked: &str| -> Result<Vec<IpAddr>, ResolveError> {
        calls.set(calls.get() + 1);
        Err(ResolveError::Failed {
            name: asked.to_owned(),
            source: std::io::Error::new(std::io::ErrorKind::TimedOut, "no answer"),
        })
    };
    let out = suggestions(&pass, &Hosts::default(), &hang);
    assert_eq!(calls.get(), 1);
    assert!(out.iter().filter(|s| s.status == "unresolved").count() >= 3);
}

#[test]
fn suggest_never_pins_and_writes_nothing() {
    let (tmp, dir) = project();
    let text = SUGGEST_DESTINATIONS_PASS;
    let file = tmp.path().join("s.pass.toml");
    fs::write(&file, text).expect("write");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).expect("mode");
    call(&dir, "pass.attach", json!({"file": file.to_string_lossy()})).expect("attach");
    let before = config_text(&dir);

    // The registry's handler resolves through the system; this test uses the
    // same code with a faked resolver, so no lookup leaves the machine.
    let out = suggest(&Offline::new(Some(dir.clone())), &fake).expect("suggest");
    let first = &out.value[0];
    assert_eq!(first.name, "app.example.test");
    assert_eq!(first.status, "suggested");
    assert_eq!(
        first.command.as_deref(),
        Some("teapot hosts add app.example.test=192.0.2.10")
    );
    assert!(out.advice.iter().any(|a| a.kind == "confirm-each"));
    assert_eq!(config_text(&dir), before);
    let listed = call(&dir, "hosts.list", json!({})).expect("list");
    assert_eq!(listed.value, json!([]));
}

const SUGGEST_DESTINATIONS_PASS: &str = r#"format = 1
id = "s-2"
name = "suggest"
[approval]
owner = "Owner"
reference = "ref"
operator = "op"
valid_from = "2020-01-01T00:00:00Z"
valid_until = "2099-01-01T00:00:00Z"
revoked = false
[[destination]]
label = "app"
address = "192.0.2.10"
protocol = "tcp"
ports = "443"
names = ["app.example.test"]
"#;

#[test]
fn suggest_without_a_pass_says_to_attach_one() {
    let (_tmp, dir) = project();
    let err = call(&dir, "hosts.suggest", json!({})).expect_err("no pass");
    assert_eq!((err.exit(), err.reason()), (Exit::Usage, "no-pass"));
    assert_eq!(err.fix(), Some("teapot pass attach <file>"));
}
