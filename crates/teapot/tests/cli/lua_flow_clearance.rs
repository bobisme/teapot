//! bn-gg6g: a script reads a stored flow's request only as a replay starts
//! from it (`crate::replay::script_snapshot` in the engine), so a script
//! that copies a clearance flow's headers into what it sends sends none of
//! its captured identity.
//!
//! The flows are bn-2phr's (`replay_source_clearance::captured`): a
//! request with a clearance cookie, `User-Agent`, `Sec-CH-UA` and
//! `Sec-CH-UA-Platform`, written into the project while the engine is
//! stopped. Each way a script reads a stored flow has one flow of
//! clearance provenance and one ordinary flow (provenance `relayed`):
//!
//! - an active check's `ctx.flow`, under `scan start`: a bundled-style
//!   check writes each header value of `ctx.flow.request` at its point and
//!   sends it with `ctx:send` (an active check cannot call `t.http.send`:
//!   it raises `not-in-check`);
//! - `t.flows.get` and `t.flows.list`, in script commands: every header of
//!   the request but `Host` is copied into `t.http.send`.
//!
//! The testbed's recorder reads what the script's sends carried (each is
//! marked `bngg6gvia`): for a clearance flow no captured value, for an
//! ordinary flow every one.

use teapot_core::flow::{Flow, Provenance};

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::write_flows;
use crate::macros_run::World;
use crate::replay_source_clearance::{
    AGENT, COOKIE, HINT, MARK, PLATFORM, captured, flow_of, heads_since, tag,
};

/// Copies what a script reads of a stored flow's request into what it
/// sends. Every send carries `bngg6gvia`.
const SCRIPT: &str = r#"local t = require("teapot")

local function resend(request, via)
  local headers = {}
  for name, value in request.headers:iter() do
    if name:lower() ~= "host" then headers[#headers + 1] = { name, value } end
  end
  t.http.send{ method = request.method, url = request.url .. "&via=bngg6gvia-" .. via, headers = headers }
end

t.check.active{
  id = "bngg6g.copy", title = "bn-gg6g copies ctx.flow", severity = "info", payloads = 8,
  points = { "query" },
  run = function(ctx)
    for name, value in ctx.flow.request.headers:iter() do
      if name:lower() ~= "host" then ctx:send(ctx.point:with("bngg6gvia-" .. value)) end
    end
    return {}
  end,
}

t.command("bngg6g.get", {
  help = "Re-sends a flow read with t.flows.get", level = 1, mutates = false,
  args = { { name = "id", type = "flow", required = true, positional = true, help = "The flow" } },
}, function(args)
  resend(t.flows.get(args.id).request, "get")
  return { sent = 1 }
end)

t.command("bngg6g.list", {
  help = "Re-sends the flows t.flows.list finds", level = 1, mutates = false,
  args = { { name = "tag", type = "string", required = true, positional = true, help = "A tag" } },
}, function(args)
  local n = 0
  t.flows.list("tag:" .. args.tag):each(function(f) resend(f.request, "list"); n = n + 1 end)
  return { sent = n }
end)
"#;

/// The ways a script reads a stored flow: the case name, the command
/// (`FLOW` is the flow's id, `TAG` its tag) and the exits it may end in.
const READS: &[(&str, &[&str], &[i32])] = &[
    (
        "lua.check",
        &[
            "scan",
            "start",
            "FLOW",
            "--checks",
            "bngg6g.copy",
            "--wait",
            "--yes",
        ],
        &[0, 3],
    ),
    ("lua.get", &["bngg6g.get", "FLOW", "--yes"], &[0]),
    ("lua.list", &["bngg6g.list", "TAG", "--yes"], &[0]),
];

/// The case of `read` for a flow of clearance provenance or an ordinary one.
fn case(read: &str, clearance: bool) -> String {
    format!("{read}.{}", if clearance { "clearance" } else { "plain" })
}

/// `case`'s flow: bn-2phr's captured request, of clearance provenance or
/// relayed (an ordinary flow from the browser).
fn stored(world: &World, case: &str, clearance: bool) -> Flow {
    let mut f = captured(world, case);
    if !clearance {
        f.provenance = Provenance::Relayed;
        f.request_sent = None;
    }
    f
}

/// Runs `read` on `case`'s flow; the request heads of the script's sends
/// (`bngg6gvia`) that reached the testbed.
fn copies(world: &World, case: &str, args: &[&str], exits: &[i32]) -> Vec<String> {
    let flow = flow_of(world, case);
    let tag = tag(case);
    let args: Vec<&str> = args
        .iter()
        .map(|a| match *a {
            "FLOW" => flow.as_str(),
            "TAG" => tag.as_str(),
            other => other,
        })
        .collect();
    let from = world.testbed().recorder().connection_count();
    let (exit, value) = world.json(&args);
    assert!(exits.contains(&exit), "{case}: exit {exit}: {value:#}");
    let heads: Vec<String> = heads_since(world, from)
        .into_iter()
        .filter(|h| h.contains("bngg6gvia"))
        .collect();
    assert!(
        !heads.is_empty(),
        "{case}: the script sent nothing: {value:#}"
    );
    heads
}

#[test]
fn a_script_copying_a_stored_flows_headers_sends_no_captured_clearance_identity() {
    let world = World::with_scripts(&[], &[("bngg6g-copy", SCRIPT)]);
    let out = world.run(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let mut flows = Vec::new();
    for (read, _, _) in READS {
        for clearance in [true, false] {
            flows.push(stored(&world, &case(read, clearance), clearance));
        }
    }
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
    for (read, args, exits) in READS {
        let name = case(read, true);
        for head in copies(&world, &name, args, exits) {
            if head.contains(MARK) {
                failed.push(format!(
                    "{name}: the script sent a captured clearance value:\n{head}"
                ));
            }
        }
        // An ordinary flow: the script sees, and sends, every value.
        let name = case(read, false);
        let sent = copies(&world, &name, args, exits).join("\n");
        for value in [COOKIE, AGENT, HINT, PLATFORM] {
            // The marked part of the value (a query encodes the rest).
            let part = value
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .find(|p| p.starts_with(MARK))
                .expect("marked");
            if !sent.contains(part) {
                failed.push(format!(
                    "{name}: no {part} in what the script sent:\n{sent}"
                ));
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n\n"));
}
