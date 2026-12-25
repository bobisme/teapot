//! bn-28pg: CLI surface registrations and guide-walk tests for M6.
//!
//! Each command owner registers its own surface under its slot. The shared
//! CLI snapshot checks consume these rows alongside the M5 surfaces.

use std::process::Output;

use teapot_api::commands::guide::split_command_line;

use crate::exit_codes::{code, stderr, stdout};

pub use crate::m5_surface::Surface;

/// The M6 additions to the command surface checks.
pub const SURFACES: &[&Surface] = &[
    // M6.5 (notes/m6-5-layout.md): one surface per owning bone.
    // bn-3hnr: api import (`m6_5_api_import.rs`).
    &crate::m6_5_api_import::SURFACE,
    // bn-1r35: api import from a URL.
    // bn-2u1k: api infer (`m6_5_api_infer.rs`).
    &crate::m6_5_api_infer::SURFACE,
    // bn-3907: api diff (`m6_5_api_diff.rs`).
    &crate::m6_5_api_diff::SURFACE,
    // bn-35go: crawl start --from-api.
    // bn-2bvs: params discover (`m6_5_params_discover.rs`).
    &crate::m6_5_params_discover::SURFACE,
    // bn-1m2s: params list discoveries.
    // bn-1645: token decode (`m6_5_token.rs`).
    &crate::m6_5_token::SURFACE,
    // bn-2znx: token edit|sign (`m6_5_token_edit.rs`).
    &crate::m6_5_token_edit::SURFACE,
    // bn-1r3d: token crack (`m6_5_token_crack.rs`).
    &crate::m6_5_token_crack::SURFACE,
    // bn-1hvi: token attack (`m6_5_token_attack.rs`).
    &crate::m6_5_token_attack::SURFACE,
    // bn-2r2w: token --apply: in bn-2znx's surface, whose commands it
    // extends (`m6_5_token_apply.rs`).
    // bn-i3c1: baselines save|list|show|export|import.
    &crate::m6_5_baselines::SURFACE,
    // bn-3rkk: baselines diff.
    &crate::m6_5_baselines_diff::SURFACE,
    // bn-3ba1: scan start --baseline --fail-on new.
    // bn-3czy: engine pipe.
    // A front-end command, not in the registry: `m6_5_engine_pipe.rs`.
    // bn-1n7m: --remote.
    // bn-1wcr: proxy setup (`m6_5_proxy_setup.rs`).
    &crate::m6_5_proxy_setup::SURFACE,
    // bn-2id7: proxy qr (`m6_5_proxy_qr.rs`).
    &crate::m6_5_proxy_qr::SURFACE,
    // bn-2zg9: upstream override list|clear.
    &crate::m6_5_override::SURFACE,
    // M7 (plan 9.12): bn-a4rr: oob status|mint|poll|show|export
    // (`oob_binding.rs`).
    &crate::oob_binding::SURFACE,
    // bn-2c0uw (plan 9.10): templates list (`templates.rs`).
    &crate::templates::SURFACE,
    // M6 (notes/m6-layout.md): one surface per owning bone.
    // bn-2m4t: clearance revocation.
    CLEARANCES,
    // bn-nfl4: clearance listing with the recorded ALPN offer.
    CLEARANCE_LISTING,
    // bn-2je8: WebSocket commands (`m6_websocket.rs`).
    &crate::m6_websocket::SURFACE,
    // bn-3pxi: Demo (`m6_demo.rs`).
    &crate::m6_demo::SURFACE,
    // bn-lc16: SOCKS tool options (`m6_socks.rs`).
    &crate::m6_socks::SURFACE,
    // bn-hty8: HTTP protocol selectors (`m6_http2_replay.rs`).
    &crate::m6_http2_replay::SURFACE,
    // bn-2ytv: Protocol output (`m6_http2_protocol.rs`).
    &crate::m6_http2_protocol::SURFACE,
    // bn-sp8v: Race command protocol (`m6_http2_race.rs`).
    &crate::m6_http2_race::SURFACE,
    // bn-yzb1: Doctor target option (`m6_doctor_target.rs`).
    &crate::m6_doctor_target::SURFACE,
    // bn-2fg4: upstream backend set|unset|list (`m6_upstream_backend.rs`).
    &crate::m6_upstream_backend::SURFACE,
];

// Existing coverage is in the sessions guide and shared snapshot tables.
const CLEARANCES: &Surface = &Surface {
    bone: "bn-2m4t",
    commands: &["clearances.drop"],
    ..Surface::EMPTY
};

// bn-nfl4: `list` and `show` (`m6_clearances.rs` runs them on stored rows).
const CLEARANCE_LISTING: &Surface = &Surface {
    bone: "bn-nfl4",
    commands: &["clearances.list", "clearances.show"],
    structural_only: &[(
        "clearances.show",
        "a scratch project stores no clearance, so show exits 1; m6_clearances.rs runs it on stored rows",
    )],
    example_exits: &[
        // A scratch project stores no clearance: the exact host has none.
        ("teapot clearances show app.example.test", 1),
        ("teapot clearances show app.example.test --json", 1),
    ],
    no_captured: &[
        (
            "clearances.list",
            "canonical hosts, the ALPN offer teapot recorded and times; never a cookie, header or other byte a peer sent",
        ),
        (
            "clearances.show",
            "the canonical host, the ALPN offer teapot recorded and times; never a cookie, header or other byte a peer sent",
        ),
    ],
    real_output: clearance_listing_output,
    printed_templates: &[
        (
            "teapot clearances show {}",
            "teapot/tests/cli/m6_clearances.rs",
        ),
        (
            "teapot clearances drop {}",
            "teapot/tests/cli/m6_clearances.rs",
        ),
    ],
    ..Surface::EMPTY
};

fn clearance_listing_output(case: &mut crate::m5_surface::Case<'_>) {
    case(&["clearances", "list"], &[0]);
    case(&["clearances", "show", "app.example.test"], &[1]);
}

// A new declaration in the M6 slot must be mapped and given a surface.
const M6_DECLARATIONS: &[(&str, &str)] = &[
    ("clearances::ClearancesDrop", "clearances.drop"),
    ("clearances::ClearancesList", "clearances.list"),
    ("clearances::ClearancesShow", "clearances.show"),
    ("flows_ws::FlowsWsList", "flows.ws.list"),
    ("flows_ws::FlowsWsShow", "flows.ws.show"),
    ("flows_ws::FlowsWsSend", "flows.ws.send"),
    ("intercept_ws::WsRulesAdd", "intercept.ws.rules.add"),
    ("intercept_ws::WsRulesList", "intercept.ws.rules.list"),
    ("intercept_ws::WsRulesRemove", "intercept.ws.rules.remove"),
    ("intercept_ws::WsQueueList", "intercept.ws.queue.list"),
    ("intercept_ws::WsQueueShow", "intercept.ws.queue.show"),
    ("intercept_ws::WsForward", "intercept.ws.forward"),
    ("intercept_ws::WsDrop", "intercept.ws.drop"),
    ("intercept_ws::WsEdit", "intercept.ws.edit"),
    ("demo::Demo", "demo"),
    ("upstream::UpstreamBackendList", "upstream.backend.list"),
    ("upstream::UpstreamBackendSet", "upstream.backend.set"),
    ("upstream::UpstreamBackendUnset", "upstream.backend.unset"),
];

#[test]
fn every_m6_command_has_exactly_one_surface_and_published_snapshots() {
    use std::collections::{BTreeMap, BTreeSet};
    use teapot_api::commands::all;

    let registry = include_str!("../../../teapot-api/src/commands/mod.rs");
    let slot = registry
        .split("// M6 (notes/m6-layout.md): register each command")
        .nth(1)
        .expect("M6 registry slot")
        .split("\n];")
        .next()
        .expect("end of slot");
    let declarations: BTreeSet<_> = slot
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("CommandInfo::of::<")?
                .split_once('>')
                .map(|(name, _)| name)
        })
        .collect();
    let mapped: BTreeSet<_> = M6_DECLARATIONS.iter().map(|(decl, _)| *decl).collect();
    assert_eq!(
        declarations, mapped,
        "update the M6 declaration mapping and register a surface"
    );

    let infos = all().expect("registry");
    let snapshots = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cli/snapshots");
    let mut owners = BTreeMap::new();
    for surface in SURFACES {
        assert!(!surface.bone.is_empty(), "surface without a bone");
        for &command in surface.commands {
            assert!(
                infos.iter().any(|info| info.name() == command),
                "{}: {command} is not registered",
                surface.bone
            );
            assert!(
                owners.insert(command, surface.bone).is_none(),
                "{command} has multiple M6 surfaces"
            );
            for kind in ["help", "schema"] {
                let path = snapshots.join(format!("cli__snapshots__{kind}-{command}.snap"));
                assert!(
                    path.is_file(),
                    "{}: missing {}",
                    surface.bone,
                    path.display()
                );
            }
        }
        for name in surface
            .structural_only
            .iter()
            .chain(surface.not_run)
            .chain(surface.no_captured)
            .chain(surface.escape_tested_in)
            .map(|(name, _)| *name)
            .chain(surface.fixtures.iter().map(|(name, _)| *name))
            .chain(surface.shows_captured.iter().copied())
        {
            assert!(
                surface.commands.contains(&name),
                "{}: row names unowned {name}",
                surface.bone
            );
        }
    }
    for &(_, command) in M6_DECLARATIONS {
        assert!(owners.contains_key(command), "{command} has no M6 surface");
    }
}

/// bn-23n5: the M6.5 slot of the registry (`commands/mod.rs`, from the
/// M6.5 line to the M6 line, the M7 `oob` commands with it), declaration
/// to command. The M6 check above reads only the M6 slot.
pub const M6_5_DECLARATIONS: &[(&str, &str)] = &[
    ("api_import::ApiImport", "api.import"),
    ("api_infer::ApiInfer", "api.infer"),
    ("api_diff::ApiDiff", "api.diff"),
    ("params_discover::ParamsDiscover", "params.discover"),
    ("token::TokenDecode", "token.decode"),
    ("token_edit::TokenEdit", "token.edit"),
    ("token_edit::TokenSign", "token.sign"),
    ("token_crack::TokenCrack", "token.crack"),
    ("token_attack::TokenAttack", "token.attack"),
    ("baselines::BaselinesSave", "baselines.save"),
    ("baselines::BaselinesList", "baselines.list"),
    ("baselines::BaselinesShow", "baselines.show"),
    ("baselines::BaselinesExport", "baselines.export"),
    ("baselines::BaselinesImport", "baselines.import"),
    ("baselines_diff::BaselinesDiff", "baselines.diff"),
    ("proxy_setup::ProxySetupCommand", "proxy.setup"),
    ("proxy_qr::ProxyQrCommand", "proxy.qr"),
    (
        "upstream_override::UpstreamOverrideList",
        "upstream.override.list",
    ),
    (
        "upstream_override::UpstreamOverrideClear",
        "upstream.override.clear",
    ),
    ("templates::TemplatesList", "templates.list"),
    ("oob::OobStatus", "oob.status"),
    ("oob::OobMint", "oob.mint"),
    ("oob::OobPoll", "oob.poll"),
    ("oob::OobShow", "oob.show"),
    ("oob::OobExport", "oob.export"),
];

/// bn-23n5: every command of the M6.5 slot is mapped, registered, owned by
/// exactly one surface of [`SURFACES`] and has its help and schema
/// snapshots (the M6 check above covers the M6 slot only).
#[test]
fn every_m6_5_command_has_exactly_one_surface_and_published_snapshots() {
    use std::collections::BTreeSet;
    use teapot_api::commands::all;

    let registry = include_str!("../../../teapot-api/src/commands/mod.rs");
    let slot = registry
        .split("// M6.5 (notes/m6-5-layout.md): register each command")
        .nth(1)
        .expect("M6.5 registry slot")
        .split("// M6 (notes/m6-layout.md): register each command")
        .next()
        .expect("end of slot");
    let declarations: BTreeSet<_> = slot
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("CommandInfo::of::<")?
                .split_once('>')
                .map(|(name, _)| name)
        })
        .collect();
    let mapped: BTreeSet<_> = M6_5_DECLARATIONS.iter().map(|(decl, _)| *decl).collect();
    assert_eq!(
        declarations, mapped,
        "update the M6.5 declaration mapping and register a surface"
    );
    let infos = all().expect("registry");
    let snapshots = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cli/snapshots");
    for &(_, command) in M6_5_DECLARATIONS {
        assert!(
            infos.iter().any(|info| info.name() == command),
            "{command} is not registered"
        );
        let owners: Vec<&str> = SURFACES
            .iter()
            .filter(|s| s.commands.contains(&command))
            .map(|s| s.bone)
            .collect();
        assert_eq!(owners.len(), 1, "{command}: surfaces {owners:?}");
        for kind in ["help", "schema"] {
            let path = snapshots.join(format!("cli__snapshots__{kind}-{command}.snap"));
            assert!(path.is_file(), "{command}: missing {}", path.display());
        }
    }
}

/// Run the public guide JSON and return the published lines in order.
pub fn guide_commands(name: &str) -> Vec<String> {
    let out = crate::exit_codes::teapot(&["guide", name, "--json"]);
    assert_eq!(code(&out), 0, "{name}: {}", stderr(&out));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("guide JSON");
    json["guide"]["steps"]
        .as_array()
        .expect("guide steps")
        .iter()
        .map(|step| step["command"].as_str().expect("step command").to_owned())
        .collect()
}

pub fn command_args(line: &str) -> Vec<String> {
    let mut words = split_command_line(line).into_iter();
    assert_eq!(words.next().as_deref(), Some("teapot"), "{line}");
    words.collect()
}

pub fn run_line(run: impl Fn(&[&str]) -> Output, line: &str, expected: i32) -> Output {
    let words = command_args(line);
    let args: Vec<_> = words.iter().map(String::as_str).collect();
    let out = run(&args);
    assert_eq!(
        code(&out),
        expected,
        "{line}\n{}{}",
        stdout(&out),
        stderr(&out)
    );
    out
}

#[test]
fn printed_m6_lines_run_against_the_testbed() {
    let world = crate::macros_run::World::new(&[]);
    let mut ran = 0;
    for surface in SURFACES {
        for &(line, expected) in surface.printed_as_is {
            run_line(|args| world.run(args), line, expected);
            ran += 1;
        }
    }
    assert!(ran >= 2, "the registered printed rows disappeared");
}

#[test]
fn http2_guide_runs_in_order_against_the_testbed() {
    let world = crate::macros_run::World::new(&[]);
    crate::m5_guide::browse_all(&world, &["/hello"]);
    // The testbed request above is HTTP/1. Seed an HTTP/2 capture so the
    // guide's filtered export has a matching flow as well.
    let har = format!(
        r#"{{"log":{{"version":"1.2","creator":{{"name":"test"}},"entries":[{{"startedDateTime":"2026-11-19T10:00:00Z","request":{{"method":"GET","url":"{}/hello","httpVersion":"HTTP/2","headers":[],"bodySize":0}},"response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/2","headers":[],"bodySize":2,"content":{{"size":2,"text":"ok"}}}}}}]}}}}"#,
        world.tb_origin()
    );
    let path = world.root().join("h2.har");
    std::fs::write(&path, har).expect("HAR fixture");
    let imported = world.run(&["flows", "import", &path.to_string_lossy()]);
    assert_eq!(code(&imported), 0, "{}", stderr(&imported));
    let expected = [
        "teapot flows list proto:h2 --fields id,proto,host,path",
        "teapot flows list 'proto:h1 or proto:ws' --json",
        "teapot flows show @last --part headers --json",
        "teapot flows export proto:h2 --as har",
    ];
    let lines = guide_commands("http2");
    assert_eq!(lines, expected);
    for line in lines {
        run_line(|args| world.run(args), &line, 0);
    }
}
