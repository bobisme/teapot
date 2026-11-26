//! CLI tests of per-reference unit accounting (bn-6e58): each request of a
//! `requests send --ref REF` is its own hallpass debit under a reference
//! derived from REF, and `requests lookup REF` checks the send's debits
//! against hallpass's receipts (`accounting`).
//!
//! The world is `requests_ref`'s: the built binary, real engines on
//! loopback, a private HOME and XDG directories (the hallpass witness is
//! under the test's own `state`), a pass listing the loopback origin, and an
//! origin that counts every request it receives. The ledger is read as the
//! file hallpass writes beside the pass.
//!
//! The crash case kills the engine with SIGKILL, only the engine this test
//! started (the pid in its own project's lock file), at a point it holds
//! from outside: hallpass's witness lock (so the debit waits), then the
//! store's write lock (so the debit's record waits). Every wait has a hang
//! guard; nothing asserts a wall-clock duration. Sends go only to
//! 127.0.0.1.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::process::Stdio;

use serde_json::Value;
use teapot_api::commands::runs::RunsShow;
use teapot_api::registry::CommandInfo;
use teapot_engine::allocator::spender::{Charge, SpendChargesRequest, StateDir};
use teapot_engine::allocator::{Spender as _, StateDirSpender};

use crate::requests_ref::{GUARD, World, wait_for};

/// The pass id of `requests_ref`'s world.
const PASS_ID: &str = "teapot-requests-ref-cli";

/// The debit lines of the ledger that carry a caller reference.
fn referenced(ledger: &[Value]) -> Vec<&Value> {
    ledger
        .iter()
        .filter(|l| l["receipt"]["caller_ref"].is_string())
        .collect()
}

/// The ledger's spend lines without a reference: the shared blocks.
fn blocks(ledger: &[Value]) -> Vec<&Value> {
    ledger.iter().filter(|l| l["receipt"].is_null()).collect()
}

fn accounting(lookup: &Value) -> &Value {
    &lookup["accounting"]
}

/// The one charge of an established single-request send: its reference.
fn one_established_charge(lookup: &Value) -> (String, u64) {
    let a = accounting(lookup);
    assert_eq!(a["established"], true, "{lookup:#}");
    assert_eq!(a["why"], Value::Null, "{lookup:#}");
    assert_eq!(a["units"]["charged"], 1, "{lookup:#}");
    assert_eq!(a["units"]["used"], 1, "{lookup:#}");
    assert_eq!(a["units"]["unused"], 0, "{lookup:#}");
    let charges = a["charges"].as_array().expect("charges");
    assert_eq!(charges.len(), 1, "{lookup:#}");
    let c = &charges[0];
    assert_eq!(c["hop"], 0, "{lookup:#}");
    assert_eq!(c["receipt"], "found", "{lookup:#}");
    assert_eq!(c["recorded"], true, "{lookup:#}");
    assert_eq!(c["amount"], 1, "{lookup:#}");
    let sequence = c["sequence"].as_u64().expect("sequence");
    assert_eq!(c["matches"], serde_json::json!([sequence]), "{lookup:#}");
    (
        c["reference"].as_str().expect("reference").to_owned(),
        sequence,
    )
}

fn established_run(snapshot: &Value) {
    let info = CommandInfo::of::<RunsShow>().expect("runs show schema");
    let errors = crate::json_schema::check(&info.schema().result, snapshot);
    assert!(errors.is_empty(), "run schema: {errors:#?}\n{snapshot:#}");
    let run = &snapshot["run"];
    assert_eq!(run["run"], "verified-run", "{snapshot:#}");
    let members = run["members"].as_array().expect("run members");
    assert_eq!(members.len(), 2, "{snapshot:#}");
    let member = |reference: &str| {
        members
            .iter()
            .find(|member| member["ref"] == reference)
            .unwrap_or_else(|| panic!("missing {reference}: {snapshot:#}"))
    };
    let send = member("verified-send");
    let job = member("verified-race");
    assert_eq!(send["member"], "send", "{send:#}");
    assert_eq!(job["member"], "job", "{job:#}");
    for (member, turns) in [(send, 1), (job, 2)] {
        assert_eq!(member["established"], true, "{member:#}");
        let accounting = &member["accounting"];
        assert_eq!(accounting["established"], true, "{member:#}");
        assert_eq!(accounting["why"], Value::Null, "{member:#}");
        assert_eq!(accounting["units"]["charged"], turns, "{member:#}");
        assert_eq!(accounting["units"]["used"], turns, "{member:#}");
        assert_eq!(accounting["units"]["unused"], 0, "{member:#}");
        let charges = accounting["charges"].as_array().expect("charges");
        assert_eq!(charges.len(), turns, "{member:#}");
        assert!(
            charges.iter().all(|charge| {
                charge["recorded"] == true
                    && charge["receipt"] == "found"
                    && charge["amount"] == 1
                    && charge["receipt_amount"] == 1
                    && charge["matches"]
                        .as_array()
                        .is_some_and(|matches| matches.len() == 1)
            }),
            "receipt-backed member: {member:#}"
        );
    }
    let aggregate = &run["accounting"];
    assert_eq!(aggregate["established"], true, "{snapshot:#}");
    assert_eq!(aggregate["why"], Value::Null, "{snapshot:#}");
    assert_eq!(aggregate["member_count"], 2, "{snapshot:#}");
    assert_eq!(aggregate["units"]["charged"], 3, "{snapshot:#}");
    assert_eq!(aggregate["units"]["used"], 3, "{snapshot:#}");
    assert_eq!(aggregate["units"]["unused"], 0, "{snapshot:#}");
}

fn requests_status(w: &World) -> Value {
    let (exit, status) = w.json(&["proxy", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    status["proxy"]["health"]["requests"].clone()
}

fn left(w: &World) -> u64 {
    let (exit, value) = w.json(&["pass", "show"]);
    assert_eq!(exit, 0, "{value:#}");
    value["pass"]["ceilings"]
        .as_array()
        .and_then(|c| c.iter().find(|c| c["counter"] == "requests"))
        .and_then(|c| c["left"].as_u64())
        .unwrap_or_else(|| panic!("no requests ceiling: {value:#}"))
}

/// The bone's required case: a shared block is already drawn (a send
/// without a reference), then two referenced sends. Each lookup's
/// accounting is established with its own ledger sequence and one unit; the
/// block's units are attributed to no reference and stay in hand; both
/// count against the ceiling. Offline (the engine stopped) the lookups
/// verify against the ledger file the same way.
#[test]
fn two_references_after_a_shared_block_are_each_charged_their_own_debit() {
    let w = World::new();
    let url = w.url("/health");
    let (exit, plain) = w.json(&["requests", "send", "GET", &url]);
    assert_eq!(exit, 0, "{plain:#}");
    let before = requests_status(&w);
    assert_eq!(before["blocks"], 1, "{before:#}");
    assert_eq!(before["in_hand"], 9, "{before:#}");
    let (spent, left_before) = (w.spent(), left(&w));
    assert_eq!(spent, 1);

    for reference in ["run-1.a", "run-1.b"] {
        let (exit, reply) = w.json(&["requests", "send", "GET", &url, "--ref", reference]);
        assert_eq!(exit, 0, "{reply:#}");
    }
    assert_eq!(w.origin.count(), 3);
    let (ref_a, seq_a) = one_established_charge(&w.found("run-1.a"));
    let (ref_b, seq_b) = one_established_charge(&w.found("run-1.b"));
    assert_eq!((seq_a, seq_b), (2, 3));
    assert!(
        ref_a.starts_with("teapot/") && ref_a.ends_with("/run-1.a"),
        "{ref_a}"
    );
    assert!(ref_b.ends_with("/run-1.b"), "{ref_b}");

    // The ledger: the block (no reference, 10 units) and one debit of 1 per
    // reference, nothing else.
    let ledger = w.ledger();
    assert_eq!(ledger.len(), 3, "{ledger:#?}");
    let block = blocks(&ledger);
    assert_eq!(block.len(), 1, "{ledger:#?}");
    assert_eq!(block[0]["seq"], 1);
    assert_eq!(block[0]["n"], 10, "{ledger:#?}");
    let debits = referenced(&ledger);
    assert_eq!(debits.len(), 2, "{ledger:#?}");
    for (line, (reference, seq)) in debits.iter().zip([(&ref_a, seq_a), (&ref_b, seq_b)]) {
        assert_eq!(line["seq"], seq, "{line:#}");
        assert_eq!(
            line["receipt"]["caller_ref"],
            reference.as_str(),
            "{line:#}"
        );
        assert_eq!(
            line["charges"],
            serde_json::json!([{"counter": "requests", "n": 1}]),
            "{line:#}"
        );
    }

    // The block is untouched: still 9 in hand, still one block; the two
    // referenced units count against the ceiling.
    let after = requests_status(&w);
    assert_eq!(after["in_hand"], 9, "{after:#}");
    assert_eq!(after["blocks"], 1, "{after:#}");
    assert_eq!(w.spent(), spent + 2);
    assert_eq!(left(&w), left_before - 2);

    // Offline: the same verdict from the ledger file.
    w.stop_engine();
    assert_eq!(one_established_charge(&w.found("run-1.a")), (ref_a, seq_a));
    assert_eq!(one_established_charge(&w.found("run-1.b")), (ref_b, seq_b));
    assert_eq!(w.origin.count(), 3, "a lookup sent something");
}

/// Acceptance for run accounting: a real referenced send and a real
/// referenced job debit the metered Hallpass ledger, survive an engine
/// restart, and produce the same established receipt-backed aggregate with
/// the engine stopped.
#[test]
fn a_metered_send_and_job_form_one_verified_run_after_restart_and_offline() {
    let w = World::new();
    let (exit, sent) = w.json(&[
        "requests",
        "send",
        "GET",
        &w.url("/health"),
        "--ref",
        "verified-send",
        "--run",
        "verified-run",
    ]);
    assert_eq!(exit, 0, "{sent:#}");
    let (exit, raced) = w.json(&[
        "flows",
        "race",
        "@last",
        "--times",
        "2",
        "--ref",
        "verified-race",
        "--run",
        "verified-run",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{raced:#}");
    assert_eq!(w.origin.count(), 3, "one send and two race members");

    let (exit, running) = w.json(&["runs", "show", "verified-run"]);
    assert_eq!(exit, 0, "{running:#}");
    established_run(&running);

    w.stop_engine();
    w.start_engine();
    let (exit, restarted) = w.json(&["runs", "show", "verified-run"]);
    assert_eq!(exit, 0, "{restarted:#}");
    established_run(&restarted);
    assert_eq!(restarted["run"], running["run"], "durable restart");

    w.stop_engine();
    let (exit, offline) = w.json(&["runs", "show", "verified-run"]);
    assert_eq!(exit, 0, "{offline:#}");
    established_run(&offline);
    assert_eq!(offline["run"], running["run"], "offline receipt lookup");
    assert_eq!(w.origin.count(), 3, "run lookup never sends");
}

/// Job dry runs return before `Jobs::start`, but reference grammar remains a
/// command invariant and is rejected by the handler's shared preflight.
#[test]
fn a_job_dry_run_rejects_an_invalid_reference_before_planning() {
    let w = World::new();
    let (exit, value) = w.json(&[
        "crawl",
        "start",
        &w.url("/health"),
        "--dry-run",
        "--ref",
        "bad/ref",
        "--run",
        "batch-7",
    ]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "invalid-ref", "{value:#}");
    assert_eq!(
        value["error"]["message"],
        "`bad/ref` is not a send reference: it has a character other than A-Z a-z 0-9 . _ : -",
        "{value:#}"
    );
    assert_eq!(w.origin.count(), 0, "invalid dry run reached the origin");
}

/// The Scourge reproduction (two-projects-pass): two engines live on one
/// 100-request pass, one referenced GET from each, one after the other. The
/// ledger holds exactly two reference debits of 1, one per project, beside
/// whatever blocks; each lookup is established with its own sequence. The
/// same REF in both projects is two references (REF is unique per project).
#[test]
fn two_engines_on_one_pass_each_charge_their_referenced_send_one_debit() {
    let w = World::new();
    w.add_project("p2", true);
    let url = w.url("/health");
    let (exit, one) = w.json(&["requests", "send", "GET", &url, "--ref", "probe"]);
    assert_eq!(exit, 0, "{one:#}");
    let (exit, two) = w.json_in("p2", &["requests", "send", "GET", &url, "--ref", "probe"]);
    assert_eq!(exit, 0, "{two:#}");
    assert_eq!(w.origin.count(), 2);

    let (ref_1, seq_1) = one_established_charge(&w.found("probe"));
    let (ref_2, seq_2) = one_established_charge(&w.found_in("p2", "probe"));
    assert_ne!(ref_1, ref_2, "two projects share a reference");
    assert_ne!(seq_1, seq_2);
    let ledger = w.ledger();
    let debits = referenced(&ledger);
    assert_eq!(debits.len(), 2, "{ledger:#?}");
    assert!(blocks(&ledger).is_empty(), "{ledger:#?}");
    for line in &debits {
        assert_eq!(
            line["charges"],
            serde_json::json!([{"counter": "requests", "n": 1}]),
            "{line:#}"
        );
    }
    // Pass-wide spent includes the other project's charge (`pass show`'s
    // help says so; the lookup is the per-send figure).
    let (exit, shown) = w.json_in("p2", &["pass", "show"]);
    assert_eq!(exit, 0, "{shown:#}");
    let requests = shown["pass"]["ceilings"]
        .as_array()
        .and_then(|c| c.iter().find(|c| c["counter"] == "requests"))
        .cloned()
        .expect("requests ceiling");
    assert_eq!(requests["spent"], 2, "{requests:#}");

    // Sends without a reference then draw a block each; the two debits and
    // their lookups are unchanged.
    let (exit, value) = w.json(&["requests", "send", "GET", &url]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, value) = w.json_in("p2", &["requests", "send", "GET", &url]);
    assert_eq!(exit, 0, "{value:#}");
    let ledger = w.ledger();
    assert_eq!(referenced(&ledger).len(), 2, "{ledger:#?}");
    assert_eq!(blocks(&ledger).len(), 2, "{ledger:#?}");
    assert_eq!(one_established_charge(&w.found("probe")), (ref_1, seq_1));
    assert_eq!(
        one_established_charge(&w.found_in("p2", "probe")),
        (ref_2, seq_2)
    );
    assert_eq!(w.origin.count(), 4);
}

/// `--follow`: one debit per hop, in order, the first under the derived
/// reference and the next under it with `/1`; both targets recorded.
#[test]
fn a_followed_redirect_is_charged_one_debit_per_hop_in_order() {
    let w = World::new();
    let (exit, sent) = w.json(&[
        "requests",
        "send",
        "GET",
        &w.url("/redir-ok"),
        "--follow",
        "2",
        "--ref",
        "hops",
    ]);
    assert_eq!(exit, 0, "{sent:#}");
    assert_eq!(w.origin.count(), 2);
    let found = w.found("hops");
    let a = accounting(&found);
    assert_eq!(a["established"], true, "{found:#}");
    assert_eq!(a["units"]["charged"], 2, "{found:#}");
    assert_eq!(a["units"]["used"], 2, "{found:#}");
    let charges = a["charges"].as_array().expect("charges");
    assert_eq!(charges.len(), 2, "{found:#}");
    let first = charges[0]["reference"].as_str().expect("reference");
    assert_eq!(charges[0]["hop"], 0);
    assert_eq!(charges[1]["hop"], 1);
    assert_eq!(
        charges[1]["reference"].as_str(),
        Some(format!("{first}/1").as_str())
    );
    assert_eq!(charges[0]["sequence"], 1);
    assert_eq!(charges[1]["sequence"], 2);
    let target = format!("127.0.0.1:{}/tcp", w.origin.port);
    for c in charges {
        assert_eq!(c["receipt"], "found", "{found:#}");
        assert_eq!(c["target"], target.as_str(), "{found:#}");
    }
    assert_eq!(referenced(&w.ledger()).len(), 2);
}

/// Refused before the debit (out of scope): nothing is debited, and the
/// accounting says so: established, no charge, 0 charged. The ledger is
/// untouched.
#[test]
fn a_refused_send_debits_nothing_and_the_accounting_says_so() {
    let w = World::new();
    let (exit, value) = w.json(&["scope", "clear", "--yes"]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, refused) = w.json(&["requests", "send", "GET", &w.url("/x"), "--ref", "out"]);
    assert_eq!(exit, 4, "{refused:#}");
    let found = w.found("out");
    assert_eq!(found["state"], "refused", "{found:#}");
    let a = accounting(&found);
    assert_eq!(a["established"], true, "{found:#}");
    assert_eq!(a["charges"], Value::Array(Vec::new()), "{found:#}");
    assert_eq!(a["units"]["charged"], 0);
    assert_eq!(a["units"]["used"], 0);
    assert!(w.ledger().is_empty(), "{:#?}", w.ledger());
    assert_eq!(w.origin.count(), 0);
}

/// A referenced send counts against the pass's ceiling like any request:
/// under a ceiling of 1, the first referenced send takes the unit, the
/// second is refused `ceiling-reached` before anything is dialled (no
/// debit), and so is a send without a reference.
#[test]
fn a_referenced_send_counts_against_the_ceiling() {
    let w = World::new();
    w.stop_engine();
    w.write_pass_with("", 1);
    w.start_engine();
    let url = w.url("/health");
    let (exit, sent) = w.json(&["requests", "send", "GET", &url, "--ref", "first"]);
    assert_eq!(exit, 0, "{sent:#}");
    let (exit, second) = w.json(&["requests", "send", "GET", &url, "--ref", "second"]);
    assert_eq!(exit, 4, "{second:#}");
    assert_eq!(second["error"]["reason"], "ceiling-reached", "{second:#}");
    let (exit, plain) = w.json(&["requests", "send", "GET", &url]);
    assert_eq!(exit, 4, "{plain:#}");
    assert_eq!(plain["error"]["reason"], "ceiling-reached", "{plain:#}");
    assert_eq!(w.origin.count(), 1);
    assert_eq!(referenced(&w.ledger()).len(), 1);
    let found = w.found("second");
    assert_eq!(found["state"], "refused", "{found:#}");
    assert_eq!(found["reason"], "ceiling-reached");
    assert_eq!(accounting(&found)["established"], true);
    assert_eq!(accounting(&found)["units"]["charged"], 0);
    one_established_charge(&w.found("first"));
}

/// The exchange did not complete after the request was written (the peer
/// read it and closed): failed, charged 1 and used 1.
#[test]
fn a_failed_send_is_charged_one_and_used_one() {
    let w = World::new();
    let (exit, sent) = w.json(&[
        "requests",
        "send",
        "GET",
        &w.url("/close"),
        "--ref",
        "cut-off",
    ]);
    assert_eq!(exit, 2, "{sent:#}");
    let found = w.found("cut-off");
    assert_eq!(found["state"], "failed", "{found:#}");
    one_established_charge(&found);
}

#[test]
fn a_debit_whose_charge_cannot_be_recorded_never_reaches_the_origin() {
    let w = World::new();
    let witness_dir = w.root().join("state/hallpass");
    fs::create_dir_all(&witness_dir).expect("witness directory");
    fs::set_permissions(&witness_dir, fs::Permissions::from_mode(0o700))
        .expect("private witness directory");
    let witness = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(witness_dir.join(format!("{PASS_ID}.lock")))
        .expect("witness lock");
    witness.lock().expect("hold the debit");
    let send = w
        .command(&[
            "requests",
            "send",
            "GET",
            &w.url("/health"),
            "--ref",
            "fail-charge",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the referenced send");
    w.wait_lookup("fail-charge", |l| {
        l["state"] == "in-progress" && l["evidence"]["last_recorded"] == "recorded"
    });
    let conn = teapot_store::annotate::Connection::open(w.dir().db_path()).expect("open");
    conn.busy_timeout(GUARD).expect("busy");
    let pass: (String, String) = conn
        .query_row(
            "SELECT pass_id, pass_path FROM send_refs WHERE ref = 'fail-charge'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("dedicated record");
    // The send already chose its dedicated debit. Make only its charge
    // append fail while leaving the reference writable for its refusal.
    conn.execute(
        "UPDATE send_refs SET accounting = 'not-metered', pass_id = NULL, pass_path = NULL
         WHERE ref = 'fail-charge'",
        [],
    )
    .expect("refuse the charge append");
    witness.unlock().expect("release the debit");
    let reply = send.wait_with_output().expect("send reply");
    let value: Value = serde_json::from_slice(&reply.stderr).expect("reply JSON");
    assert_eq!(reply.status.code(), Some(2), "{value:#}");
    assert_eq!(value["error"]["reason"], "ref-unrecorded", "{value:#}");
    assert_eq!(w.origin.count(), 0);
    conn.execute(
        "UPDATE send_refs SET accounting = 'dedicated', pass_id = ?1, pass_path = ?2
         WHERE ref = 'fail-charge'",
        [pass.0, pass.1],
    )
    .expect("restore the pass identity for receipt lookup");
    drop(conn);
    let found = w.found("fail-charge");
    assert_eq!(found["state"], "refused", "{found:#}");
    let a = accounting(&found);
    assert_eq!(a["units"]["charged"], 1, "{found:#}");
    assert_eq!(a["units"]["used"], 0, "{found:#}");
    assert_eq!(a["charges"][0]["recorded"], false, "{found:#}");
    assert_eq!(a["charges"][0]["receipt"], "found", "{found:#}");

    // Fence the listener's accept queue. The first connection it accepts
    // must be this one, even if an early dial sent no HTTP bytes.
    let mut fence = TcpStream::connect(("127.0.0.1", w.origin.port)).expect("dial fence");
    fence.set_read_timeout(Some(GUARD)).expect("read guard");
    fence
        .write_all(b"GET /accounting-fence HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .expect("send fence");
    fence
        .read_exact(&mut [0])
        .expect("the origin accepted the fence");
    assert_eq!(
        w.origin.connections(),
        1,
        "the referenced send dialed early"
    );
}

/// Window: hallpass recorded the debit and the send's record did not get to
/// name it (the store's write lock held from here). After a kill: uncertain,
/// recorded, the dial not started; the accounting finds the debit in the
/// ledger anyway: charged 1, used 0, `record-incomplete`, never established.
/// The next engine sends nothing.
#[test]
fn a_kill_after_the_debit_before_its_record_reads_charged_one_used_none() {
    let w = World::new();
    let url = w.url("/health");
    // A send without a reference first: the witness lock file exists.
    let (exit, value) = w.json(&["requests", "send", "GET", &url]);
    assert_eq!(exit, 0, "{value:#}");
    let lock_path = w
        .root()
        .join("state")
        .join("hallpass")
        .join(format!("{PASS_ID}.lock"));
    let witness = fs::OpenOptions::new()
        .write(true)
        .open(&lock_path)
        .expect("the witness lock");
    witness.lock().expect("hold the witness lock");
    let mut send = w.send_in_background(&["GET", &url, "--ref", "cut"]);
    // Recorded, and the debit waits for the lock.
    w.wait_lookup("cut", |l| {
        l["state"] == "in-progress" && l["evidence"]["last_recorded"] == "recorded"
    });
    let conn = teapot_store::annotate::Connection::open(w.dir().db_path()).expect("open");
    conn.busy_timeout(GUARD).expect("busy");
    conn.execute_batch("BEGIN IMMEDIATE").expect("write lock");
    witness.unlock().expect("release the witness lock");
    wait_for("the debit in the ledger", || {
        referenced(&w.ledger()).iter().any(|l| {
            l["receipt"]["caller_ref"]
                .as_str()
                .is_some_and(|r| r.ends_with("/cut"))
        })
    });
    w.kill_engine();
    let _ = send.wait();
    conn.execute_batch("ROLLBACK").expect("release");
    drop(conn);

    let offline = w.found("cut");
    assert_eq!(offline["state"], "uncertain", "{offline:#}");
    assert_eq!(offline["evidence"]["last_recorded"], "recorded");
    assert_eq!(offline["evidence"]["dial"], "not-started");
    let a = accounting(&offline);
    assert_eq!(a["established"], false, "{offline:#}");
    assert_eq!(a["why"], "record-incomplete", "{offline:#}");
    assert_eq!(a["units"]["charged"], 1, "{offline:#}");
    assert_eq!(a["units"]["used"], 0, "{offline:#}");
    assert_eq!(a["units"]["unused"], 1, "{offline:#}");
    let charges = a["charges"].as_array().expect("charges");
    assert_eq!(charges.len(), 1, "{offline:#}");
    assert_eq!(charges[0]["recorded"], false);
    assert_eq!(charges[0]["receipt"], "found");
    assert_eq!(charges[0]["sequence"], 2);
    w.start_engine();
    let after = w.found("cut");
    assert_eq!(after["state"], "uncertain", "{after:#}");
    assert_eq!(accounting(&after)["units"]["charged"], 1);
    assert_eq!(w.origin.count(), 1, "the next engine sent it");
}

/// A project with no pass: the send goes (nothing meters it), and nothing
/// is charged: `no-pass`, never established.
#[test]
fn a_project_with_no_pass_is_charged_nothing_and_says_no_pass() {
    let w = World::with_pass(false);
    let (exit, sent) = w.json(&[
        "requests",
        "send",
        "GET",
        &w.url("/health"),
        "--ref",
        "free",
    ]);
    assert_eq!(exit, 0, "{sent:#}");
    let found = w.found("free");
    assert_eq!(found["state"], "completed", "{found:#}");
    let a = accounting(&found);
    assert_eq!(a["established"], false, "{found:#}");
    assert_eq!(a["why"], "no-pass", "{found:#}");
    assert_eq!(a["units"]["charged"], 0);
    assert_eq!(a["units"]["used"], 1);
    assert_eq!(a["pass"], Value::Null);
    assert_eq!(w.ledger(), Vec::<Value>::new());
}

/// The ledger changed after the send: another writer debited the same
/// reference (ambiguous); a line copied by hand (hallpass refuses the
/// ledger: an error); the ledger and its witness gone (absent). Never
/// established.
#[test]
fn a_ledger_changed_after_the_send_is_never_established() {
    let w = World::new();
    let (exit, sent) = w.json(&[
        "requests",
        "send",
        "GET",
        &w.url("/health"),
        "--ref",
        "twice",
    ]);
    assert_eq!(exit, 0, "{sent:#}");
    let (reference, _) = one_established_charge(&w.found("twice"));
    w.stop_engine();
    let state = StateDir::new(w.root().join("state").join("hallpass"));

    // Another writer (no require_new_ref) debits the same reference.
    let charges = [Charge {
        counter: "requests",
        amount: 1,
    }];
    let mut request = SpendChargesRequest::new(&charges);
    request.caller_ref = Some(&reference);
    let outcome = StateDirSpender(state)
        .spend_charges(&w.pass_path(), &request, time::OffsetDateTime::now_utc())
        .expect("spend");
    assert_eq!(outcome.refusal, None);
    let found = w.found("twice");
    let a = accounting(&found);
    assert_eq!(a["established"], false, "{found:#}");
    assert_eq!(a["why"], "receipt-ambiguous", "{found:#}");
    assert_eq!(a["charges"][0]["matches"], serde_json::json!([1, 2]));
    assert_eq!(a["units"]["charged"], Value::Null);

    // A line copied by hand: the ledger does not verify.
    let ledger_path = w.root().join("engagement.pass.toml.ledger");
    let text = fs::read_to_string(&ledger_path).expect("ledger");
    let last = text.lines().last().expect("a line").to_owned();
    fs::write(&ledger_path, format!("{text}{last}\n")).expect("copy a line");
    let found = w.found("twice");
    assert_eq!(accounting(&found)["established"], false, "{found:#}");
    assert_eq!(accounting(&found)["why"], "receipt-error", "{found:#}");

    // The ledger and its witness gone: a fresh history without the debit.
    fs::remove_file(&ledger_path).expect("remove the ledger");
    fs::remove_file(
        w.root()
            .join("state")
            .join("hallpass")
            .join(format!("{PASS_ID}.witness")),
    )
    .expect("remove the witness");
    let found = w.found("twice");
    assert_eq!(accounting(&found)["established"], false, "{found:#}");
    assert_eq!(accounting(&found)["why"], "receipt-absent", "{found:#}");
    assert_eq!(accounting(&found)["charges"][0]["receipt"], "absent");
    assert_eq!(accounting(&found)["units"]["charged"], 0);
}

/// A reference, the edits to its first recorded charge, and the reason
/// the lookup must give.
type Case = (
    &'static str,
    &'static [(&'static str, &'static str)],
    &'static str,
);

/// Sets `edit` (a `json_set` path and SQL value) on the first recorded
/// charge of `reference`'s row, the engine stopped.
fn edit_charge(w: &World, reference: &str, edits: &[(&str, &str)]) {
    let dir = w.dir();
    let acquired = dir.acquire("restore").expect("acquire");
    let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
    for (path, value) in edits {
        let changed = conn
            .execute(
                &format!(
                    "UPDATE send_refs SET charges = json_set(charges, '$[0].{path}', {value}) WHERE ref = ?1"
                ),
                [reference],
            )
            .expect("edit the record");
        assert_eq!(changed, 1);
    }
}

/// The send's own record edited after it completed (the ledger untouched):
/// the digest, the sequence, the amount, then the digest and the amount
/// together. Each reads not established with its reason (`digest-differs`
/// before `charge-differs`), exits 0, and `charged` is the receipt's 1,
/// never the record's figure.
#[test]
fn a_record_that_disagrees_with_its_receipt_is_never_established() {
    let w = World::new();
    let url = w.url("/health");
    let cases: [Case; 4] = [
        (
            "d",
            &[("digest", "'sha256:' || hex(zeroblob(32))")],
            "digest-differs",
        ),
        ("s", &[("seq", "999")], "charge-differs"),
        ("a", &[("amount", "7")], "charge-differs"),
        (
            "both",
            &[
                ("digest", "'sha256:' || hex(zeroblob(32))"),
                ("amount", "7"),
            ],
            "digest-differs",
        ),
    ];
    for (reference, _, _) in &cases {
        let (exit, sent) = w.json(&["requests", "send", "GET", &url, "--ref", reference]);
        assert_eq!(exit, 0, "{sent:#}");
        one_established_charge(&w.found(reference));
    }
    w.stop_engine();
    let path = w.root().join("engagement.pass.toml.ledger");
    let ledger = fs::read(&path).expect("ledger");
    for (reference, edits, why) in cases {
        edit_charge(&w, reference, edits);
        let (exit, value) = w.lookup(reference);
        assert_eq!(exit, 0, "{value:#}");
        let found = &value["lookup"];
        let a = accounting(found);
        assert_eq!(a["established"], false, "{found:#}");
        assert_eq!(a["why"], why, "{found:#}");
        assert_eq!(a["units"]["charged"], 1, "{found:#}");
        assert_eq!(a["units"]["used"], 1, "{found:#}");
        assert_eq!(a["charges"][0]["receipt"], "found", "{found:#}");
        assert_eq!(a["charges"][0]["receipt_amount"], 1, "{found:#}");
        assert_eq!(a["charges"][0]["recorded"], true, "{found:#}");
    }
    assert_eq!(
        fs::read(&path).expect("ledger"),
        ledger,
        "the ledger changed"
    );
    assert_eq!(w.origin.count(), 4);
}

/// An earlier copy of this project's store used the reference (the row is
/// gone, the ledger kept it): the send is refused `duplicate-reference`
/// before anything is dialled, with its fix line, and its lookup charges it
/// nothing (the earlier debit is not this send's).
#[test]
fn a_reference_already_in_the_ledger_is_refused_before_dispatch() {
    let w = World::new();
    let url = w.url("/health");
    let (exit, sent) = w.json(&["requests", "send", "GET", &url, "--ref", "life"]);
    assert_eq!(exit, 0, "{sent:#}");
    w.stop_engine();
    {
        let dir = w.dir();
        let acquired = dir.acquire("restore").expect("acquire");
        let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        conn.execute("DELETE FROM send_refs WHERE ref = 'life'", [])
            .expect("forget the row");
    }
    w.start_engine();
    let (exit, again) = w.json(&["requests", "send", "GET", &url, "--ref", "life"]);
    assert_eq!(exit, 4, "{again:#}");
    assert_eq!(again["error"]["reason"], "duplicate-reference", "{again:#}");
    let fix = again["error"]["fix"].as_str().expect("fix");
    assert!(fix.contains("requests lookup"), "{fix}");
    assert_eq!(w.origin.count(), 1, "a refused send reached the origin");
    assert_eq!(referenced(&w.ledger()).len(), 1);
    let found = w.found("life");
    assert_eq!(found["state"], "refused", "{found:#}");
    assert_eq!(found["reason"], "duplicate-reference");
    let a = accounting(&found);
    assert_eq!(a["established"], true, "{found:#}");
    assert_eq!(a["units"]["charged"], 0, "{found:#}");
    assert_eq!(a["charges"], Value::Array(Vec::new()), "{found:#}");
}

/// A pass with `require_target_v1`: a block of units has no target, so a
/// send without a reference is refused `target-required` (with its fix);
/// a referenced send to the listed IP address carries its target and is
/// charged.
#[test]
fn under_require_target_a_referenced_send_to_a_listed_address_is_charged() {
    let w = World::new();
    w.stop_engine();
    w.write_pass_with("require_target_v1 = true\n", 100);
    w.start_engine();
    let url = w.url("/health");
    let (exit, plain) = w.json(&["requests", "send", "GET", &url]);
    assert_eq!(exit, 4, "{plain:#}");
    assert_eq!(plain["error"]["reason"], "target-required", "{plain:#}");
    let fix = plain["error"]["fix"].as_str().expect("fix");
    assert!(fix.contains("--ref"), "{fix}");
    let (exit, sent) = w.json(&["requests", "send", "GET", &url, "--ref", "aimed"]);
    assert_eq!(exit, 0, "{sent:#}");
    let found = w.found("aimed");
    one_established_charge(&found);
    assert_eq!(
        accounting(&found)["charges"][0]["target"],
        format!("127.0.0.1:{}/tcp", w.origin.port).as_str()
    );
    assert_eq!(w.origin.count(), 1);
}
