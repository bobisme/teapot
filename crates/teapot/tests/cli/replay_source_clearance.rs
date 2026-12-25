//! bn-2phr: every command that sends from a stored flow starts from
//! `replay_source`, so a flow of clearance provenance never sends its
//! captured clearance identity again.
//!
//! One flow per command is written into the project while the engine is
//! stopped: provenance `clearance` (the shape `ReplayClient` records after
//! the clearance manager applied a record), its request carrying a
//! clearance cookie, `User-Agent`, `Sec-CH-UA` and `Sec-CH-UA-Platform`.
//! No clearance record exists for the testbed, so nothing applies them
//! again. Each command then runs on its flow through the real engine, and
//! the testbed's recorder reads every request head the command sent: none
//! may carry a captured value, and at least one must arrive.

use std::collections::BTreeSet;

use teapot_core::flow::{Destination, Flow, Origin, Provenance, Scheme};

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{Spec, flow, spec, write_flows};
use crate::macros_run::World;

/// Every captured value starts with this; none may reach the testbed.
pub const MARK: &str = "bn2phr-captured";
pub const COOKIE: &str = "cf_clearance=bn2phr-captured-cookie";
pub const AGENT: &str = "bn2phr-captured-agent/1";
pub const HINT: &str = "\"bn2phr-captured-hint\";v=\"1\"";
pub const PLATFORM: &str = "\"bn2phr-captured-platform\"";

/// A user check for `scan start`: one probe at the query point.
pub const CHECK: &str = r#"local t = require("teapot")
t.check.active{
  id = "bn2phr.source", title = "bn-2phr replay source", severity = "info", payloads = 1,
  points = { "query" },
  run = function(ctx)
    local r = ctx:send(ctx.point:with("bn2phr"))
    ctx:report{ confidence = "firm", evidence = { r },
                detail = { verify = "status:" .. r.status } }
    return {}
  end,
}
"#;

/// The commands that build sends from one stored flow, each with its own
/// flow (`case`) and the exits it may end in. A sending command that takes
/// a stored flow belongs here.
pub const CASES: &[(&str, &[&str], &[i32])] = &[
    ("flows.replay", &["flows", "replay", "FLOW"], &[0]),
    (
        "flows.race",
        &["flows", "race", "FLOW", "--times", "2", "--yes"],
        &[0],
    ),
    (
        "flows.minimise",
        &[
            "flows",
            "minimise",
            "FLOW",
            "--keep",
            "status:200",
            "--max-requests",
            "4",
            "--yes",
        ],
        &[0, 3],
    ),
    (
        "fuzz.start",
        &[
            "fuzz",
            "start",
            "FLOW",
            "--at",
            "query:page",
            "--payloads",
            "range:1-2",
            "--baseline",
            "1",
            "--wait",
            "--yes",
        ],
        &[0, 3],
    ),
    (
        "scan.start",
        &[
            "scan",
            "start",
            "FLOW",
            "--checks",
            "bn2phr.source",
            "--wait",
            "--yes",
        ],
        &[0, 3],
    ),
    (
        "params.discover",
        &[
            "params",
            "discover",
            "FLOW",
            "--class",
            "query",
            "--max-candidates",
            "4",
            "--batch-size",
            "2",
            "--max-depth",
            "1",
            "--methods",
            "all",
            "--yes",
        ],
        &[0, 3],
    ),
    // bn-1hvi: the flow carries a bearer token; /hello takes any token and
    // any non-token, so the controls are inconclusive (exit 3) after the
    // nine control sends.
    (
        "token.attack",
        &["token", "attack", "FLOW", "--accept-status", "200"],
        &[0, 3],
    ),
    // bn-2r2w: the flow carries a bearer token; the edited or signed token
    // goes in its place in one replay.
    (
        "token.edit",
        &[
            "token",
            "edit",
            "--apply",
            "FLOW",
            "--set",
            "/role=\"admin\"",
            "--yes",
        ],
        &[0],
    ),
    (
        "token.sign",
        &[
            "token",
            "sign",
            "--apply",
            "FLOW",
            "--set",
            "/role=\"admin\"",
            "--key",
            teapot_testbed::endpoints::app::jwt::PUBLIC_TEST_STRONG_SECRET,
            "--yes",
        ],
        &[0],
    ),
    (
        "authz.compare",
        &[
            "authz",
            "compare",
            "tag:bn2phr-authz-compare",
            "--sessions",
            "alice,anon",
            "--reference",
            "anon",
            "--wait",
            "--yes",
        ],
        &[0, 3],
    ),
];

/// The flow of `case`: a `GET /hello?case=<case>&page=base` to the testbed
/// as a clearance-applied send recorded it.
pub fn captured(world: &World, case: &str) -> Flow {
    let addr = world.testbed().http_addr();
    let path = format!("/hello?case={case}&page=base");
    let mut request_headers = vec![
        (b"host".to_vec(), addr.to_string().into_bytes()),
        (b"cookie".to_vec(), COOKIE.as_bytes().to_vec()),
        (b"user-agent".to_vec(), AGENT.as_bytes().to_vec()),
        (b"sec-ch-ua".to_vec(), HINT.as_bytes().to_vec()),
        (b"sec-ch-ua-platform".to_vec(), PLATFORM.as_bytes().to_vec()),
        (b"accept".to_vec(), b"text/plain".to_vec()),
    ];
    if case.starts_with("token.") {
        // The token under attack (a testbed token; it signs nothing real),
        // one per case: a token one case sent is held by the masker, so the
        // next case could not take it again.
        let token = teapot_testbed::endpoints::app::jwt::issue(
            teapot_testbed::endpoints::app::jwt::PUBLIC_TEST_STRONG_SECRET,
            &format!("bn2phr-{case}"),
            "user",
            teapot_testbed::endpoints::app::challenge::FIXED_NOW,
        );
        request_headers.push((
            b"authorization".to_vec(),
            format!("Bearer {token}").into_bytes(),
        ));
    }
    let mut f = flow(Spec {
        request_headers,
        ..spec(&path)
    });
    f.destination = Some(Destination {
        scheme: Scheme::Http,
        host: addr.ip().to_string(),
        port: addr.port(),
    });
    f.origin = Origin::Replay;
    f.provenance = Provenance::Clearance;
    f.request_sent = Some(f.request.clone());
    f.annotations.tags.insert(tag(case));
    f
}

/// The tag of `case`'s flow.
pub fn tag(case: &str) -> String {
    format!("bn2phr-{}", case.replace('.', "-"))
}

/// The id of the flow tagged for `case`.
pub fn flow_of(world: &World, case: &str) -> String {
    let (exit, listed) = world.json(&["flows", "list", &format!("tag:{}", tag(case))]);
    assert_eq!(exit, 0, "{listed:#}");
    let ids: Vec<u64> = listed["flows"]
        .as_array()
        .expect("flows")
        .iter()
        .filter_map(|f| f["id"].as_u64())
        .collect();
    assert_eq!(ids.len(), 1, "{case}: {listed:#}");
    ids[0].to_string()
}

/// The request heads the testbed read on connections from `from` on.
pub fn heads_since(world: &World, from: usize) -> Vec<String> {
    world
        .testbed()
        .recorder()
        .connections()
        .into_iter()
        .skip(from)
        .flat_map(|c| c.heads)
        .map(|h| String::from_utf8_lossy(&h).into_owned())
        .collect()
}

/// Runs `args` (`FLOW` replaced by `flow`) and checks what reached the
/// testbed: something, and no captured value. The failure, if any.
fn sent_clean(
    world: &World,
    name: &str,
    args: &[&str],
    exits: &[i32],
    flow: &str,
) -> Option<String> {
    let args: Vec<&str> = args
        .iter()
        .map(|a| if *a == "FLOW" { flow } else { a })
        .collect();
    let from = world.testbed().recorder().connection_count();
    let (exit, value) = world.json(&args);
    if !exits.contains(&exit) {
        return Some(format!("{name}: exit {exit}: {value:#}"));
    }
    let heads = heads_since(world, from);
    if heads.is_empty() {
        return Some(format!("{name} sent nothing: {value:#}"));
    }
    heads
        .iter()
        .find(|head| head.contains(MARK))
        .map(|head| format!("{name} sent a captured clearance value again:\n{head}"))
}

/// bn-2phr: each command, on a flow captured under a clearance.
#[test]
fn no_send_from_a_clearance_flow_carries_its_captured_identity() {
    let world = World::with_scripts(&[], &[("bn2phr-source", CHECK)]);
    let out = world.run(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let mut flows: Vec<Flow> = CASES
        .iter()
        .map(|(name, _, _)| captured(&world, name))
        .collect();
    flows.push(captured(&world, "macros.create"));
    write_flows(&world.project(), &flows);
    let (exit, started) = world.json(&[
        "proxy",
        "start",
        "--detach",
        "--listen",
        "127.0.0.1:0",
        "--pass",
        &world.pass_path().to_string_lossy(),
    ]);
    assert_eq!(exit, 0, "{started:#}");

    let mut failed = Vec::new();
    for (name, args, exits) in CASES {
        let flow = flow_of(&world, name);
        failed.extend(sent_clean(&world, name, args, exits, &flow));
    }

    // A macro made from the flow sends its step on every run, and its file
    // keeps none of the captured values.
    let flow = flow_of(&world, "macros.create");
    let (exit, made) = world.json(&["macros", "create", "bn2phr", "--from", &flow]);
    if exit == 0 {
        let file = std::fs::read_to_string(world.project().join(".teapot/macros/bn2phr.toml"))
            .expect("macro file");
        if file.contains(MARK) {
            failed.push(format!("macros.create wrote a captured value:\n{file}"));
        }
        failed.extend(sent_clean(
            &world,
            "macros.run",
            &["macros", "run", "bn2phr", "--session", "none", "--yes"],
            &[0],
            &flow,
        ));
    } else {
        failed.push(format!("macros.create: exit {exit}: {made:#}"));
    }
    assert!(failed.is_empty(), "{}", failed.join("\n\n"));
}

/// Every sending command of the registry that takes a stored flow has a
/// case above (or says here why it needs none).
#[test]
fn every_sender_from_a_stored_flow_has_a_case() {
    // Sends that do not start from one stored flow's request: a URL or a
    // macro file (`macros.run` and `macros.verify`; a macro made from flows
    // is checked above), a finding (`findings.repro --verify` replays its
    // flow through `flows replay`'s build), a crawl, a browser visit (a URL)
    // and the doctor.
    const NOT_FROM_A_FLOW: &[&str] = &[
        "browser.visit",
        "crawl.start",
        "doctor",
        "findings.repro",
        "macros.run",
        "macros.verify",
        "requests.send",
    ];
    let sending: BTreeSet<&str> = teapot_api::commands::all()
        .expect("registry")
        .iter()
        .filter(|info| info.spec().sends)
        .map(teapot_api::registry::CommandInfo::name)
        .filter(|name| !NOT_FROM_A_FLOW.contains(name))
        .collect();
    // `authz compare` is not `.sends()` (its sessions are its own flags),
    // but it sends from stored flows.
    let covered: BTreeSet<&str> = CASES
        .iter()
        .map(|(name, _, _)| *name)
        .filter(|name| *name != "authz.compare")
        .collect();
    assert_eq!(sending, covered, "add a case for a new sender from a flow");
}
