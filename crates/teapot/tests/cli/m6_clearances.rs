//! CLI coverage for exact-host browser clearance revocation. Owner: bn-2m4t.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::session::{
    Clearance, ClearanceRecordId, EgressIdentity, Secret, TransportGeneration,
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
    Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(args)
        .args(["--project", root.to_str().expect("utf8 path"), "--json"])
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
