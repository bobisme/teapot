//! CLI coverage for exact-host browser clearance revocation (bn-2m4t) and the
//! listing that shows each clearance's recorded ALPN offer (bn-nfl4).

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::session::{
    AlpnOffer, Clearance, ClearanceRecordId, EgressIdentity, Secret, TransportGeneration,
};
use teapot_store::project::ProjectDir;

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::project;

fn clearance(host: &str, marker: u8) -> Clearance {
    Clearance {
        record_id: ClearanceRecordId::from_bytes([marker; 16]),
        host: host.to_owned(),
        cookies: BTreeMap::from([("teapot_clearance".to_owned(), Secret::new("private"))]),
        user_agent: Secret::new("Fixture Browser/1"),
        client_hints: BTreeMap::new(),
        earned_at: time::OffsetDateTime::from_unix_timestamp(10).expect("time"),
        expires_at: None,
        egress: EgressIdentity::direct(
            TransportGeneration::parse("00000000000000000000000000000001").expect("generation"),
            UpstreamBackend::Native,
        ),
    }
}

fn run(root: &Path, args: &[&str]) -> std::process::Output {
    run_as(root, args, &["--json"])
}

fn run_as(root: &Path, args: &[&str], format: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(args)
        .args(["--project", root.to_str().expect("utf8 path")])
        .args(format)
        .env("HOME", root)
        .env_remove("XDG_DATA_HOME")
        .env_remove("TEAPOT_PASS")
        .env_remove("TEAPOT_FORMAT")
        .current_dir(root)
        .output()
        .expect("teapot runs")
}

#[test]
fn drop_is_idempotent_and_never_matches_a_child_host() {
    let (_tmp, root) = project(Vec::new());
    let dir = ProjectDir::new(&root);
    let acquired = dir.acquire("clearances-cli-test").expect("project");
    let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("write");
    teapot_store::clearances::replace(&conn, clearance("app.example.test", 1)).expect("parent");
    teapot_store::clearances::replace(&conn, clearance("child.app.example.test", 2))
        .expect("child");
    drop(conn);
    drop(acquired);

    let out = run(&root, &["clearances", "drop", "App.Example.Test."]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(!stdout(&out).contains("private"));
    let value: Value = serde_json::from_str(stdout(&out).trim()).expect("JSON");
    assert_eq!(value["clearance"]["host"], "app.example.test");
    assert_eq!(value["clearance"]["dropped"], true);

    let conn = teapot_store::open::open_read(&dir).expect("read");
    assert!(
        teapot_store::clearances::load(&conn, "app.example.test")
            .expect("load parent")
            .is_none()
    );
    assert!(
        teapot_store::clearances::load(&conn, "child.app.example.test")
            .expect("load child")
            .is_some()
    );
    drop(conn);

    let again = run(&root, &["clearances", "drop", "app.example.test"]);
    assert_eq!(code(&again), 0, "{}", stderr(&again));
    let value: Value = serde_json::from_str(stdout(&again).trim()).expect("JSON");
    assert_eq!(value["clearance"]["dropped"], false);

    let invalid = run(&root, &["clearances", "drop", "*.example.test"]);
    assert_eq!(code(&invalid), 1, "{}", stderr(&invalid));
}

/// The commands of the `next` advice in a JSON envelope, in order.
fn next(value: &Value) -> Vec<String> {
    value["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter(|advice| advice["type"] == "next")
        .map(|advice| advice["message"].as_str().expect("next line").to_owned())
        .collect()
}

/// A project holding three clearances: one earned with `h2`, one with
/// `http/1.1`, and one stored before teapot recorded the offer.
fn seeded() -> (tempfile::TempDir, std::path::PathBuf) {
    let (tmp, root) = project(Vec::new());
    let dir = ProjectDir::new(&root);
    let acquired = dir.acquire("clearances-cli-test").expect("project");
    let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("write");
    let with = |host: &str, marker: u8, alpn: Option<AlpnOffer>| {
        let mut row = clearance(host, marker);
        if let Some(alpn) = alpn {
            row.egress = row.egress.with_alpn(alpn);
        }
        row
    };
    for row in [
        with("h2.example.test", 1, Some(AlpnOffer::H2Http1)),
        with("h1.example.test", 2, Some(AlpnOffer::Http1)),
        with("legacy.example.test", 3, None),
    ] {
        teapot_store::clearances::replace(&conn, row).expect("row");
    }
    (tmp, root)
}

/// No output of `list` or `show` carries a cookie or the User-Agent.
fn assert_no_credential(out: &std::process::Output) {
    for marker in ["private", "teapot_clearance", "Fixture Browser"] {
        assert!(!stdout(out).contains(marker), "{}", stdout(out));
    }
}

/// bn-nfl4: `list` prints the ALPN offer each clearance was earned with, and
/// `unrecorded` for a row stored before teapot recorded it, in JSON and in
/// the text table's `alpn` column; never a cookie or the User-Agent.
#[test]
fn list_prints_the_recorded_alpn_offer() {
    let (_tmp, root) = seeded();
    let out = run(&root, &["clearances", "list"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_no_credential(&out);
    let value: Value = serde_json::from_str(stdout(&out).trim()).expect("JSON");
    let rows: BTreeMap<&str, &str> = value["clearances"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|row| {
            (
                row["host"].as_str().expect("host"),
                row["alpn"].as_str().expect("alpn"),
            )
        })
        .collect();
    let expected = [
        ("h1.example.test", "http/1.1"),
        ("h2.example.test", "h2,http/1.1"),
        ("legacy.example.test", "unrecorded"),
    ];
    assert_eq!(rows, BTreeMap::from(expected));
    assert_eq!(
        next(&value),
        vec!["teapot clearances show h1.example.test"],
        "{value:#}"
    );

    let text = run_as(&root, &["clearances", "list"], &[]);
    assert_eq!(code(&text), 0, "{}", stderr(&text));
    assert_no_credential(&text);
    let text = stdout(&text);
    let header = text.lines().next().expect("header row");
    assert!(header.contains("alpn"), "{text}");
    for (host, alpn) in expected {
        let line = text
            .lines()
            .find(|line| line.starts_with(host))
            .unwrap_or_else(|| panic!("{host} in {text}"));
        assert!(line.contains(alpn), "{line}");
    }
}

/// bn-nfl4: `show` prints one exact host's recorded ALPN offer, in JSON and
/// as the text `alpn` line; a legacy row shows `unrecorded` with the advice
/// to drop it; a child host has none.
#[test]
fn show_prints_the_recorded_alpn_offer() {
    let (_tmp, root) = seeded();
    for (host, alpn) in [
        ("h2.example.test", "h2,http/1.1"),
        ("H1.Example.Test.", "http/1.1"),
    ] {
        let out = run(&root, &["clearances", "show", host]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        assert_no_credential(&out);
        let value: Value = serde_json::from_str(stdout(&out).trim()).expect("JSON");
        assert_eq!(value["clearance"]["alpn"], alpn, "{value:#}");
        let canonical = host.trim_end_matches('.').to_ascii_lowercase();
        assert_eq!(
            next(&value),
            vec![format!("teapot clearances drop {canonical}")],
            "{value:#}"
        );
        let text = run_as(&root, &["clearances", "show", host], &[]);
        let alpn_line = stdout(&text)
            .lines()
            .find(|line| line.starts_with("alpn "))
            .map(|line| line.trim_start_matches("alpn").trim().to_owned());
        assert_eq!(alpn_line.as_deref(), Some(alpn), "{}", stdout(&text));
    }

    let legacy = run(&root, &["clearances", "show", "legacy.example.test"]);
    assert_eq!(code(&legacy), 0, "{}", stderr(&legacy));
    assert_no_credential(&legacy);
    let value: Value = serde_json::from_str(stdout(&legacy).trim()).expect("JSON");
    assert_eq!(value["clearance"]["alpn"], "unrecorded");
    assert!(
        value["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|advice| advice["type"] == "clearance-alpn-unrecorded"
                && advice["command"] == "teapot clearances drop legacy.example.test"),
        "{value:#}"
    );

    let missing = run(&root, &["clearances", "show", "child.h2.example.test"]);
    assert_eq!(code(&missing), 1, "{}", stderr(&missing));
    let error = format!("{}{}", stdout(&missing), stderr(&missing));
    assert!(error.contains("no-such-clearance"), "{error}");
}
